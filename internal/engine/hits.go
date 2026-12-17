package engine

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// HitsRetention is how long a blocked connection is kept (spec §7, D9). Seven
// days, as a constant rather than a setting: the router's own counters carry
// the long-run totals and this table exists to answer "what happened to this
// device lately".
const HitsRetention = 7 * 24 * time.Hour

// attemptGap is how long one connection attempt keeps swallowing lines (D10,
// decision P14). The router logs every SYN of an attempt — retransmissions are
// spaced 1, 2, 4, 8, 16 and 32 seconds — and the household counts connections,
// not packets. A fixed window from the attempt's first line would split a
// retry 63 s in into a second attempt, so the window is the gap between
// consecutive lines: a line within this much of the last one seen for the
// same key is the same attempt.
const attemptGap = 60 * time.Second

// attemptKey is what makes two firewall lines one attempt. The source PORT is
// deliberately not in it: a retransmission keeps it and a fresh attempt does
// not, so it separates nothing the destination does not. The feed is not in
// it either: two feeds naming the same connection is still one connection.
type attemptKey struct {
	kind      string
	direction string
	src       string
	dst       string
	dstPort   int
	proto     string
}

// HitsLogConfig wires the writer.
type HitsLogConfig struct {
	Store *store.Store
	// Attr is the shared attribution cache (decision P8). Nil builds one of
	// this log's own, which is what a unit test wants; cmd/amberwalld hands
	// the engine's, which the query log also holds.
	Attr      *Attribution
	Now       func() time.Time
	Retention time.Duration
}

// HitsLogStats is what the writer holds and what it has lost. Dropped is spec
// §7's DroppedHits, which M3c's status work is the first reader of.
type HitsLogStats struct {
	Buffered int
	Dropped  int
}

// HitsLog turns the firewall topic into rows in threat_hits (spec §7). It is
// DNSLog's buffer, with no pairing map: a firewall line is complete on its
// own, so there is nothing to wait for and no PairWindow. What it does hold is
// one time per attempt already counted, so a connection's SYN retransmissions
// are one row rather than six (D10).
type HitsLog struct {
	cfg HitsLogConfig

	// writeMu serialises this log's own writes: one Flush at a time, and one
	// prune at a time. Lock order is always writeMu → mu.
	writeMu sync.Mutex

	mu          sync.Mutex
	buffer      []store.ThreatHit
	failedTicks int
	stats       HitsLogStats
	lastHour    time.Time
	prunes      int
	lastDropLog time.Time
	// attempts is the last line seen per attempt key. It is only ever as
	// large as the traffic of the last attemptGap: Tick drops a key the gap
	// has closed on.
	attempts map[attemptKey]time.Time
}

// NewHitsLog builds the writer. It writes nothing until Observe is called.
func NewHitsLog(cfg HitsLogConfig) *HitsLog {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Retention == 0 {
		cfg.Retention = HitsRetention
	}
	if cfg.Attr == nil {
		cfg.Attr = NewAttribution(cfg.Store, cfg.Now)
	}
	return &HitsLog{cfg: cfg, attempts: map[attemptKey]time.Time{}}
}

// Observe takes one syslog line. It reports whether the line has an owner
// here: false sends it to the raw ring exactly as before. A line repeating an
// attempt already counted is owned all the same — it is this log's line, just
// not a second connection (D10).
func (l *HitsLog) Observe(ctx context.Context, line collect.SyslogLine) bool {
	obs := line.Firewall
	if obs == nil {
		return false
	}
	key := attemptKey{kind: obs.Kind, direction: obs.Direction, src: obs.Src,
		dst: obs.Dst, dstPort: obs.DstPort, proto: obs.Proto}
	l.mu.Lock()
	if last, ok := l.attempts[key]; ok && line.At.Sub(last).Abs() <= attemptGap {
		// A retransmission of an attempt whose row is buffered or already
		// written. The map moves to the newer stamp, so what is measured is
		// the gap between consecutive lines and a retry chain (1, 2, 4, 8,
		// 16, 32 s apart) stays one attempt however long it runs; nothing is
		// buffered. Observe still returns true: the caller's alarm path has
		// its own dedupe and depends on this line reaching it (P10).
		if line.At.After(last) {
			l.attempts[key] = line.At
		}
		l.mu.Unlock()
		return true
	}
	l.attempts[key] = line.At
	l.mu.Unlock()
	hit := store.ThreatHit{At: line.At, Kind: obs.Kind, Direction: obs.Direction,
		Src: obs.Src, Dst: obs.Dst, DstPort: obs.DstPort, Proto: obs.Proto, Feed: obs.Feed}
	// An inbound hit has no device: nobody on the household's side was
	// involved, and D7 is why it is counted and shown but never notified.
	// Everything else is the source: a threat hit's, a port scan's, a bypass
	// attempt's. The MAC is tried first because it is exact; the address is
	// the fallback for a line that carried none, and for a MAC nobody has
	// seen — a device that has just joined and has not been polled yet.
	if obs.Direction == "out" {
		if id := l.cfg.Attr.DeviceForMAC(ctx, obs.SrcMAC); id != nil {
			hit.DeviceID = id
		} else {
			hit.DeviceID = l.cfg.Attr.DeviceFor(ctx, obs.Src, line.At)
		}
	}
	l.mu.Lock()
	if over := len(l.buffer) + 1 - maxBuffer; over > 0 {
		l.buffer = l.buffer[over:]
		l.noteDropLocked("the unwritten buffer is full", over)
	}
	l.buffer = append(l.buffer, hit)
	l.mu.Unlock()
	return true
}

// noteDropLocked counts hits the caps have dropped and says so at most once a
// minute. Called with mu held.
func (l *HitsLog) noteDropLocked(why string, n int) {
	l.stats.Dropped += n
	now := l.cfg.Now()
	if !l.lastDropLog.IsZero() && now.Sub(l.lastDropLog) < time.Minute {
		return
	}
	l.lastDropLog = now
	slog.Warn("blocked connections were dropped", "why", why, "dropped so far", l.stats.Dropped)
}

// Flush writes the buffer in transactions of at most maxBatch rows. A failure
// keeps the buffer for the next tick and, after maxFailedTicks of them, drops
// it and counts what was lost (spec §7).
func (l *HitsLog) Flush(ctx context.Context) {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	l.mu.Lock()
	waiting := len(l.buffer)
	l.mu.Unlock()
	if waiting == 0 {
		// Nothing to write is not a failed tick: the counter is untouched.
		return
	}
	for {
		l.mu.Lock()
		n := min(len(l.buffer), maxBatch)
		var batch []store.ThreatHit
		if n > 0 {
			batch = append(batch, l.buffer[:n]...)
		}
		l.mu.Unlock()
		if n == 0 {
			break
		}
		if err := l.cfg.Store.ThreatHits.InsertBatch(ctx, batch); err != nil {
			l.mu.Lock()
			l.failedTicks++
			if l.failedTicks >= maxFailedTicks {
				l.stats.Dropped += len(l.buffer)
				l.buffer = nil
				l.failedTicks = 0
				slog.Error("the blocked-connection log could not be written for a minute; what was buffered has been dropped", "err", err)
			}
			l.mu.Unlock()
			// The counter is per TICK, not per transaction: a store that can
			// write a little and no more must not hold the buffer for ever.
			return
		}
		l.mu.Lock()
		if len(l.buffer) >= n {
			l.buffer = l.buffer[n:]
		} else {
			l.buffer = nil
		}
		l.mu.Unlock()
	}
	l.mu.Lock()
	l.failedTicks = 0
	l.mu.Unlock()
}

// Tick does the hourly work: prune past the retention window and sweep the
// attribution cache. It also drops the attempt keys the gap has closed on,
// and that part runs on EVERY call rather than with the hour: this is called
// once a second from Run, so the map is bounded by attemptGap and not by the
// hour.
func (l *HitsLog) Tick(ctx context.Context, now time.Time) error {
	hour := now.Truncate(time.Hour)
	l.mu.Lock()
	// The attempt map's own prune, before the hourly gate: this runs once a
	// second and must not hold an evening's connections until the hour turns.
	// A key the gap has closed on can never swallow another line.
	for key, last := range l.attempts {
		if now.Sub(last) > attemptGap {
			delete(l.attempts, key)
		}
	}
	if !l.lastHour.IsZero() && !hour.After(l.lastHour) {
		l.mu.Unlock()
		return nil
	}
	l.lastHour = hour
	l.prunes++
	l.mu.Unlock()
	l.writeMu.Lock()
	err := l.cfg.Store.ThreatHits.Prune(ctx, now.Add(-l.cfg.Retention))
	l.writeMu.Unlock()
	// The cache has no bound of its own, and this is the one place that runs
	// once an hour with nothing else to do.
	l.cfg.Attr.Sweep(now)
	return err
}

// Run is the writer's own ticker: the one-second flush, and the hourly prune
// on the same tick, so this has one goroutine and one clock seam.
func (l *HitsLog) Run(ctx context.Context) {
	t := time.NewTicker(FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// One last flush, so a clean shutdown does not lose the last
			// second. Every buffered hit is complete — there is no pairing
			// window to wait out — so nothing is left behind.
			l.Flush(context.WithoutCancel(ctx))
			return
		case <-t.C:
			l.Flush(ctx)
			if err := l.Tick(ctx, l.cfg.Now()); err != nil {
				slog.Warn("the blocked-connection log's hourly work failed", "err", err)
			}
		}
	}
}

// Stats is what the writer holds and what it has lost.
func (l *HitsLog) Stats() HitsLogStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.stats
	s.Buffered = len(l.buffer)
	return s
}

// pruneCount is the hourly tick's own test seam.
func (l *HitsLog) pruneCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prunes
}
