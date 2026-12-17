package engine

import (
	"context"
	"log/slog"
	"math"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// UsageMaxKeys bounds the unwritten accumulators (spec §8): minute, destination
// and WAN keys together. StaleRateFactor is how many poll intervals a rate
// is shown for before it is stale (spec §7).
const (
	UsageMaxKeys    = 20000
	StaleRateFactor = 2
)

// usageCap is UsageMaxKeys behind a variable, so a test can shrink it.
var usageCap = UsageMaxKeys

// UsageConfig wires the usage unit.
type UsageConfig struct {
	Store   *store.Store
	Attr    *Attribution
	Answers *Answers
	Now     func() time.Time
	// Local is the household's timezone, for "today" (D13). Nil is
	// time.Local, which is what TZ in the compose file sets.
	Local *time.Location
	// CountReserved counts connections whose far end is reserved space
	// (D5 says never). The CHR rig sets it: every address on the rig is
	// private, and a rig that counted nothing would prove nothing.
	CountReserved bool
}

// tuple is a connection's identity in the table: RouterOS reports one row
// per (protocol, source, destination) with the ports on both ends.
type tuple struct {
	proto, src, dst  string
	srcPort, dstPort int
}

// sample is what the unit keeps per tuple between polls (spec §5).
type sample struct {
	orig, repl int64
	device     int64  // 0 for nobody (D6)
	up         bool   // the device is the source: orig is upload
	remote     string // the far end's address
	port       int    // the connection's original destination port: the service
	proto      string
	name       string // the label taken at first sighting (spec §6)
	skip       bool   // the far end is reserved: never counted (D5)
}

type minuteKey struct {
	device int64
	ts     int64 // minute start, unix
}

type destKey struct {
	device int64
	ts     int64 // UTC hour start, unix
	ip     string
	port   int
	proto  string
}

type bucket struct {
	up, down int64
	conns    int
	name     string
}

type wanBucket struct{ rx, tx int64 }

type rate struct {
	up, down int64 // bytes per second
	at       time.Time
	interval time.Duration
}

// Talker is one device's live rate (spec §7).
type Talker struct {
	DeviceID       int64
	UpBps, DownBps int64
	At             time.Time
}

// TodayTotals is the day so far: what Amberwall attributed, and what the
// router counted on the internet link (spec §7, §10).
type TodayTotals struct{ Up, Down, RouterUp, RouterDown int64 }

// UsageStats is what the writer holds and what it has lost.
type UsageStats struct{ Buffered, Dropped int }

// UsageLast is the last poll's shape, for the health block (spec §11).
type UsageLast struct {
	Entries    int
	Unreadable int
	Interval   time.Duration
	At         time.Time
}

// Usage is the accounting unit (spec §5): it diffs the connection table
// against its last poll, attributes the deltas and folds them into the
// buckets the writer (usagelog.go) lands. Observe and ObserveWAN are called
// from the single serve-loop goroutine; the readers may be called from any.
type Usage struct {
	cfg UsageConfig

	mu        sync.Mutex
	prev      map[tuple]*sample
	minutes   map[minuteKey]*bucket
	dests     map[destKey]*bucket
	wan       map[int64]*wanBucket
	rates     map[int64]rate
	lastObsAt time.Time
	last      UsageLast
	prevWAN   ifaceSample
	haveWAN   bool
	today     TodayTotals
	day       time.Time

	// The writer's own state (usagelog.go): Task 7's Flush and Seed take the
	// lock and keep the streak.
	flushMu     sync.Mutex
	failedTicks int
	dropped     int
	lastDropLog time.Time
}

// NewUsage builds the unit. It counts nothing until Observe is called.
func NewUsage(cfg UsageConfig) *Usage {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Local == nil {
		cfg.Local = time.Local
	}
	if cfg.Attr == nil {
		cfg.Attr = NewAttribution(cfg.Store, cfg.Now)
	}
	return &Usage{cfg: cfg, prev: map[tuple]*sample{}, minutes: map[minuteKey]*bucket{},
		dests: map[destKey]*bucket{}, wan: map[int64]*wanBucket{}, rates: map[int64]rate{}}
}

// DayStart is the local midnight of t's day (D13).
func (u *Usage) DayStart(t time.Time) time.Time {
	y, m, d := t.In(u.cfg.Local).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, u.cfg.Local)
}

// Observe takes one conntrack poll (spec §5's five branches).
func (u *Usage) Observe(ctx context.Context, obs collect.Observation) {
	ct := obs.Conntrack
	if ct == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.lastObsAt.IsZero() && !obs.At.After(u.lastObsAt) {
		return // a clock that went backwards: skip the sample, as the interface rates do
	}
	u.rollDayLocked(obs.At)
	var elapsed time.Duration
	if !u.lastObsAt.IsZero() {
		elapsed = obs.At.Sub(u.lastObsAt)
	}
	seen := make(map[tuple]struct{}, len(ct.Connections))
	perDevice := map[int64]*[2]int64{}
	for _, c := range ct.Connections {
		key := tuple{c.Proto, c.Src, c.Dst, c.SrcPort, c.DstPort}
		seen[key] = struct{}{}
		s, ok := u.prev[key]
		switch {
		case !ok:
			// First sighting: the counters carry the connection's whole
			// history, which is not this window's (S6). Noted, not counted.
			s = u.resolve(ctx, c, obs.At)
			s.orig, s.repl = c.OrigBytes, c.ReplBytes
			u.prev[key] = s
			u.noteConnLocked(s, obs.At)
		case c.OrigBytes < s.orig || c.ReplBytes < s.repl:
			// A counter fell: a new connection reusing the tuple inside the
			// window, so the full value is the window's (master §8.5).
			s = u.resolve(ctx, c, obs.At)
			s.orig, s.repl = c.OrigBytes, c.ReplBytes
			u.prev[key] = s
			u.noteConnLocked(s, obs.At)
			u.countLocked(s, c.OrigBytes, c.ReplBytes, obs.At, perDevice)
		default:
			dOrig, dRepl := c.OrigBytes-s.orig, c.ReplBytes-s.repl
			s.orig, s.repl = c.OrigBytes, c.ReplBytes
			if dOrig != 0 || dRepl != 0 {
				u.countLocked(s, dOrig, dRepl, obs.At, perDevice)
			}
		}
	}
	// A tuple absent from this poll is forgotten: its tail after the last
	// poll is lost, the accepted approximation the docs state (D4).
	for key := range u.prev {
		if _, ok := seen[key]; !ok {
			delete(u.prev, key)
		}
	}
	u.rates = make(map[int64]rate, len(perDevice))
	if elapsed > 0 {
		secs := elapsed.Seconds()
		for dev, d := range perDevice {
			u.rates[dev] = rate{up: int64(float64(d[0]) / secs), down: int64(float64(d[1]) / secs),
				at: obs.At, interval: ct.Interval}
		}
	}
	u.lastObsAt = obs.At
	u.last = UsageLast{Entries: ct.Entries, Unreadable: ct.Unreadable, Interval: ct.Interval, At: obs.At}
	u.capLocked()
}

// resolve decides whose connection this is and which way it points (spec
// §5). The attribution cache answers by address at the poll's time; a lease
// handover mid-connection keeps the connection with its first owner, which
// is right — the bytes were that device's — because a tuple is re-resolved
// only on a fallen counter.
func (u *Usage) resolve(ctx context.Context, c collect.Connection, at time.Time) *sample {
	s := &sample{remote: c.Dst, port: c.DstPort, proto: c.Proto}
	if id := u.cfg.Attr.DeviceFor(ctx, c.Src, at); id != nil {
		s.device = *id
	} else if id := u.cfg.Attr.DeviceFor(ctx, c.Dst, at); id != nil {
		s.device, s.remote = *id, c.Src
	} else if reservedAddr(c.Dst) && !reservedAddr(c.Src) {
		// Nobody's: the far end is whichever address is not reserved, or
		// the destination when both are.
		s.remote = c.Src
	}
	s.up = s.remote == c.Dst
	far, err := netip.ParseAddr(s.remote)
	switch {
	case err != nil:
		s.skip = true
	case feeds.Reserved(far) && !u.cfg.CountReserved:
		s.skip = true // not internet traffic (D5)
	case s.device != 0 && u.cfg.Answers != nil:
		s.name = u.cfg.Answers.Name(s.device, far, at)
	}
	return s
}

func reservedAddr(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err != nil || feeds.Reserved(a)
}

// noteConnLocked counts one more connection under the tuple's destination
// key for the hour (P20). Called with mu held.
func (u *Usage) noteConnLocked(s *sample, at time.Time) {
	if s.skip {
		return
	}
	d := u.destLocked(s, at)
	d.conns++
}

// countLocked folds one delta into the minute, the destination and today,
// oriented by which end the device is. Called with mu held.
func (u *Usage) countLocked(s *sample, dOrig, dRepl int64, at time.Time, perDevice map[int64]*[2]int64) {
	if s.skip {
		return
	}
	up, down := dOrig, dRepl
	if !s.up {
		up, down = dRepl, dOrig
	}
	mk := minuteKey{device: s.device, ts: at.Truncate(time.Minute).Unix()}
	b := u.minutes[mk]
	if b == nil {
		b = &bucket{}
		u.minutes[mk] = b
	}
	b.up += up
	b.down += down
	d := u.destLocked(s, at)
	d.up += up
	d.down += down
	u.today.Up += up
	u.today.Down += down
	pd := perDevice[s.device]
	if pd == nil {
		pd = &[2]int64{}
		perDevice[s.device] = pd
	}
	pd[0] += up
	pd[1] += down
}

func (u *Usage) destLocked(s *sample, at time.Time) *bucket {
	dk := destKey{device: s.device, ts: at.Truncate(time.Hour).Unix(), ip: s.remote, port: s.port, proto: s.proto}
	d := u.dests[dk]
	if d == nil {
		d = &bucket{name: s.name}
		u.dests[dk] = d
	} else if d.name == "" {
		// A bucket the hour's first tuple created before its address had a
		// name takes the first name a later tuple to the same far end brings
		// (m3c.md:358-359). The store's AddBatch already fills an empty name
		// this way; without this the label only appeared after a flush, so
		// the hour in progress read as a bare address. A name already there
		// is never replaced: the first label wins, on both sides.
		d.name = s.name
	}
	return d
}

// rollDayLocked starts a new day when at has crossed local midnight.
func (u *Usage) rollDayLocked(at time.Time) {
	day := u.DayStart(at)
	if !day.Equal(u.day) {
		u.day = day
		u.today = TodayTotals{}
	}
}

// ObserveWAN takes the WAN interface's cumulative counters from an interface
// poll (spec §10, P2): the first sighting and a reset count nothing, a
// delta lands in the minute and in today's router figure.
func (u *Usage) ObserveWAN(at time.Time, rx, tx uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	prev := u.prevWAN
	u.prevWAN = ifaceSample{at: at, rx: rx, tx: tx}
	if !u.haveWAN {
		u.haveWAN = true
		return
	}
	if !at.After(prev.at) || rx < prev.rx || tx < prev.tx {
		return // clock skew or a counter reset: the next delta starts here
	}
	u.rollDayLocked(at)
	drx, dtx := int64(rx-prev.rx), int64(tx-prev.tx)
	if drx == 0 && dtx == 0 {
		return
	}
	k := at.Truncate(time.Minute).Unix()
	w := u.wan[k]
	if w == nil {
		w = &wanBucket{}
		u.wan[k] = w
	}
	w.rx += drx
	w.tx += dtx
	u.today.RouterDown += drx
	u.today.RouterUp += dtx
}

// capLocked keeps the accumulators under usageCap by dropping the oldest
// hour's keys, counted as dropped (spec §8). Called with mu held.
func (u *Usage) capLocked() {
	for len(u.minutes)+len(u.dests)+len(u.wan) > usageCap {
		oldest := int64(math.MaxInt64)
		for k := range u.minutes {
			if h := k.ts - k.ts%3600; h < oldest {
				oldest = h
			}
		}
		for k := range u.dests {
			if k.ts < oldest {
				oldest = k.ts
			}
		}
		for k := range u.wan {
			if h := k - k%3600; h < oldest {
				oldest = h
			}
		}
		n := 0
		for k := range u.minutes {
			if k.ts-k.ts%3600 == oldest {
				delete(u.minutes, k)
				n++
			}
		}
		for k := range u.dests {
			if k.ts == oldest {
				delete(u.dests, k)
				n++
			}
		}
		for k := range u.wan {
			if k-k%3600 == oldest {
				delete(u.wan, k)
				n++
			}
		}
		if n == 0 {
			return
		}
		u.noteDropLocked("the unwritten buffer is full", n)
	}
}

// noteDropLocked counts rows the caps or a minute of failed writes dropped
// and says so at most once a minute. Called with mu held.
func (u *Usage) noteDropLocked(why string, n int) {
	u.dropped += n
	now := u.cfg.Now()
	if !u.lastDropLog.IsZero() && now.Sub(u.lastDropLog) < time.Minute {
		return
	}
	u.lastDropLog = now
	slog.Warn("usage rows were dropped", "why", why, "dropped so far", u.dropped)
}

func stale(r rate, now time.Time) bool {
	return now.Sub(r.at) > time.Duration(StaleRateFactor)*r.interval
}

// TopTalkers is the n busiest devices right now (spec §7): device zero and
// stale rates excluded, ties broken by id so the card does not shuffle.
func (u *Usage) TopTalkers(n int, now time.Time) []Talker {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]Talker, 0, len(u.rates))
	for dev, r := range u.rates {
		if dev == 0 || r.up+r.down <= 0 || stale(r, now) {
			continue
		}
		out = append(out, Talker{DeviceID: dev, UpBps: r.up, DownBps: r.down, At: r.at})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.UpBps+a.DownBps != b.UpBps+b.DownBps {
			return a.UpBps+a.DownBps > b.UpBps+b.DownBps
		}
		return a.DeviceID < b.DeviceID
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Rate is one device's live rate: zero when the last poll counted nothing
// for it, absent when the last poll is stale or there has been none.
func (u *Usage) Rate(device int64, now time.Time) (Talker, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.lastObsAt.IsZero() || now.Sub(u.lastObsAt) > time.Duration(StaleRateFactor)*u.last.Interval {
		return Talker{}, false
	}
	r := u.rates[device]
	return Talker{DeviceID: device, UpBps: r.up, DownBps: r.down, At: u.lastObsAt}, true
}

// Today is the day so far, rolling over at local midnight even when nothing
// has been observed since.
func (u *Usage) Today(now time.Time) TodayTotals {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rollDayLocked(now)
	return u.today
}

// Stats is what the writer holds and what it has lost.
func (u *Usage) Stats() UsageStats {
	u.mu.Lock()
	defer u.mu.Unlock()
	return UsageStats{Buffered: len(u.minutes) + len(u.dests) + len(u.wan), Dropped: u.dropped}
}

// Last is the last poll's shape.
func (u *Usage) Last() UsageLast {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

// ForgetNames blanks the label on every live connection and every unflushed
// destination: the lookup log was switched off (D7). The bytes stay.
func (u *Usage) ForgetNames() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, s := range u.prev {
		s.name = ""
	}
	for _, b := range u.dests {
		b.name = ""
	}
}
