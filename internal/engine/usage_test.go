package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

var (
	usageAt   = time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	pollGap   = 10 * time.Second
	phoneIP   = "192.168.88.20"
	remoteIP  = "203.0.113.9"
	remoteIP2 = "198.51.100.7"
)

// usageRig is a usage unit over a real store with one device that owns
// phoneIP from usageAt on.
func usageRig(t *testing.T, loc *time.Location) (*Usage, *store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st := testStore(t)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: usageAt.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, phoneIP, usageAt.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return usageAt }
	u := NewUsage(UsageConfig{Store: st, Attr: NewAttribution(st, now), Answers: NewAnswers(), Now: now, Local: loc})
	return u, st, dev.ID
}

func ctObs(at time.Time, interval time.Duration, conns ...collect.Connection) collect.Observation {
	return collect.Observation{Kind: collect.KindConntrack, At: at,
		Conntrack: &collect.Conntrack{Connections: conns, Entries: len(conns), Interval: interval}}
}

func tcp(src string, sport int, dst string, dport int, orig, repl int64) collect.Connection {
	return collect.Connection{Proto: "tcp", Src: src, SrcPort: sport, Dst: dst, DstPort: dport, OrigBytes: orig, ReplBytes: repl}
}

func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestUsageDeltaRules(t *testing.T) {
	ctx := context.Background()
	u, _, dev := usageRig(t, time.UTC)
	minute := minuteKey{device: dev, ts: usageAt.Unix()}
	dest := destKey{device: dev, ts: usageAt.Unix(), ip: remoteIP, port: 443, proto: "tcp"}

	// 1. First sighting: the whole history is not the window's (S6). The
	//    connection is noted, its bytes are not.
	u.Observe(ctx, ctObs(usageAt, pollGap, tcp(phoneIP, 51234, remoteIP, 443, 1000, 100_000)))
	if b := u.minutes[minute]; b != nil {
		t.Fatalf("a first sighting counted %+v", *b)
	}
	if d := u.dests[dest]; d == nil || d.conns != 1 || d.up != 0 || d.down != 0 {
		t.Fatalf("a first sighting's destination = %+v, want conns 1 and no bytes", d)
	}
	// 2. Growth counts the difference: the device is the source, so orig is
	//    upload and repl is download.
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap, tcp(phoneIP, 51234, remoteIP, 443, 1500, 180_000)))
	if b := u.minutes[minute]; b == nil || b.up != 500 || b.down != 80_000 {
		t.Fatalf("after growth: %+v, want up 500 down 80000", b)
	}
	if d := u.dests[dest]; d.up != 500 || d.down != 80_000 || d.conns != 1 {
		t.Fatalf("destination after growth = %+v", *d)
	}
	// 3. A counter that fell is a new connection reusing the tuple: the full
	//    value counts, and it is one more connection.
	u.Observe(ctx, ctObs(usageAt.Add(20*time.Second), pollGap, tcp(phoneIP, 51234, remoteIP, 443, 200, 300)))
	if b := u.minutes[minute]; b.up != 700 || b.down != 80_300 {
		t.Fatalf("after a fallen counter: %+v, want up 700 down 80300", b)
	}
	if d := u.dests[dest]; d.conns != 2 {
		t.Fatalf("conns after a fallen counter = %d, want 2", d.conns)
	}
	// 4. A tuple absent from a poll is forgotten; when it comes back it is a
	//    first sighting again.
	u.Observe(ctx, ctObs(usageAt.Add(30*time.Second), pollGap))
	if len(u.prev) != 0 {
		t.Fatalf("prev after the tuple vanished = %d, want 0", len(u.prev))
	}
	u.Observe(ctx, ctObs(usageAt.Add(40*time.Second), pollGap, tcp(phoneIP, 51234, remoteIP, 443, 9_000_000, 9_000_000)))
	if b := u.minutes[minute]; b.up != 700 || b.down != 80_300 {
		t.Fatalf("a reappearing tuple counted its history: %+v", b)
	}
	if d := u.dests[dest]; d.conns != 3 {
		t.Fatalf("conns after the reappearance = %d, want 3", d.conns)
	}
	// 5. A clock that went backwards skips the whole observation.
	u.Observe(ctx, ctObs(usageAt.Add(35*time.Second), pollGap, tcp(phoneIP, 51234, remoteIP, 443, 9_000_500, 9_000_500)))
	if b := u.minutes[minute]; b.up != 700 {
		t.Fatalf("a backwards clock counted: %+v", b)
	}
	// 6. Zero growth writes nothing.
	u.Observe(ctx, ctObs(usageAt.Add(50*time.Second), pollGap, tcp(phoneIP, 51234, remoteIP, 443, 9_000_000, 9_000_000)))
	if b := u.minutes[minute]; b.up != 700 || b.down != 80_300 {
		t.Fatalf("zero growth changed the bucket: %+v", b)
	}
}

func TestUsageOrientationAndTheReservedSkip(t *testing.T) {
	ctx := context.Background()
	u, _, dev := usageRig(t, time.UTC)
	// The device as the DESTINATION of a connection (something on the
	// internet reached it): repl is its upload.
	u.Observe(ctx, ctObs(usageAt, pollGap,
		tcp(remoteIP2, 40000, phoneIP, 8080, 100, 100),
		// The device talking to the router's own DNS: reserved far end, never counted.
		collect.Connection{Proto: "udp", Src: phoneIP, SrcPort: 5353, Dst: "192.168.88.1", DstPort: 53, OrigBytes: 60, ReplBytes: 120},
		// The router's own outbound connection: nobody's, counted under zero.
		tcp("192.168.88.1", 40001, "9.9.9.9", 443, 10, 10),
	))
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap,
		tcp(remoteIP2, 40000, phoneIP, 8080, 1100, 3100),
		collect.Connection{Proto: "udp", Src: phoneIP, SrcPort: 5353, Dst: "192.168.88.1", DstPort: 53, OrigBytes: 600, ReplBytes: 1200},
		tcp("192.168.88.1", 40001, "9.9.9.9", 443, 20, 30),
	))
	minute := minuteKey{device: dev, ts: usageAt.Unix()}
	if b := u.minutes[minute]; b == nil || b.up != 3000 || b.down != 1000 {
		t.Fatalf("device as destination: %+v, want up 3000 (repl) down 1000 (orig)", b)
	}
	// The service port is the connection's original destination port —
	// the device's own 8080 here (spec §5).
	if d := u.dests[destKey{device: dev, ts: usageAt.Unix(), ip: remoteIP2, port: 8080, proto: "tcp"}]; d == nil || d.up != 3000 {
		t.Fatalf("inbound destination missing or wrong: %+v; dests = %v", d, u.dests)
	}
	for k := range u.dests {
		if k.ip == "192.168.88.1" {
			t.Fatalf("a reserved far end was bucketed: %+v", k)
		}
	}
	if b := u.minutes[minuteKey{device: 0, ts: usageAt.Unix()}]; b == nil || b.up != 10 || b.down != 20 {
		t.Fatalf("nobody's bytes: %+v, want up 10 down 20", b)
	}
	// With CountReserved (the rig's option) the local connection counts.
	u.cfg.CountReserved = true
	u.Observe(ctx, ctObs(usageAt.Add(20*time.Second), pollGap,
		collect.Connection{Proto: "udp", Src: phoneIP, SrcPort: 5354, Dst: "192.168.88.1", DstPort: 53, OrigBytes: 60, ReplBytes: 120}))
	u.Observe(ctx, ctObs(usageAt.Add(30*time.Second), pollGap,
		collect.Connection{Proto: "udp", Src: phoneIP, SrcPort: 5354, Dst: "192.168.88.1", DstPort: 53, OrigBytes: 160, ReplBytes: 320}))
	if b := u.minutes[minute]; b.up != 3100 || b.down != 1200 {
		t.Fatalf("with CountReserved: %+v, want up 3100 down 1200", b)
	}
}

func TestUsageBucketsAcrossMinuteAndHourBoundaries(t *testing.T) {
	ctx := context.Background()
	u, _, dev := usageRig(t, time.UTC)
	end := usageAt.Add(time.Hour).Add(-5 * time.Second) // 14:59:55
	u.Observe(ctx, ctObs(end, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(end.Add(pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 100, 200)))        // 15:00:05
	u.Observe(ctx, ctObs(end.Add(20*time.Second), pollGap, tcp(phoneIP, 1, remoteIP, 443, 300, 600))) // 15:00:15
	hour15 := usageAt.Add(time.Hour)
	if b := u.minutes[minuteKey{device: dev, ts: hour15.Unix()}]; b == nil || b.up != 300 || b.down != 600 {
		t.Fatalf("the 15:00 minute = %+v, want 300/600: both deltas landed after the boundary", b)
	}
	if b := u.minutes[minuteKey{device: dev, ts: end.Truncate(time.Minute).Unix()}]; b != nil {
		t.Fatalf("the 14:59 minute = %+v, want nothing: the first sighting counted nothing", b)
	}
	// The destination bucket is keyed by the hour the delta was observed in;
	// the connection was first seen in the 14:00 hour, so its conns count
	// sits there and its bytes in the 15:00 hour.
	if d := u.dests[destKey{device: dev, ts: usageAt.Unix(), ip: remoteIP, port: 443, proto: "tcp"}]; d == nil || d.conns != 1 {
		t.Fatalf("the 14:00 destination = %+v", d)
	}
	if d := u.dests[destKey{device: dev, ts: hour15.Unix(), ip: remoteIP, port: 443, proto: "tcp"}]; d == nil || d.up != 300 || d.conns != 0 {
		t.Fatalf("the 15:00 destination = %+v, want up 300 and no new connections", d)
	}
}

func TestUsageRatesAndTopTalkers(t *testing.T) {
	ctx := context.Background()
	u, st, dev := usageRig(t, time.UTC)
	other, _, _ := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:02", At: usageAt.Add(-time.Hour)})
	_ = st.Devices.RecordIP(ctx, other.ID, "192.168.88.21", usageAt.Add(-time.Hour))
	first := ctObs(usageAt, pollGap,
		tcp(phoneIP, 1, remoteIP, 443, 0, 0),
		tcp("192.168.88.21", 2, remoteIP, 443, 0, 0),
		tcp("192.168.88.1", 3, "9.9.9.9", 443, 0, 0))
	u.Observe(ctx, first)
	if got := u.TopTalkers(5, usageAt); len(got) != 0 {
		t.Fatalf("talkers after a first sighting = %+v, want none", got)
	}
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap,
		tcp(phoneIP, 1, remoteIP, 443, 1000, 20_000),
		tcp("192.168.88.21", 2, remoteIP, 443, 5000, 5000),
		tcp("192.168.88.1", 3, "9.9.9.9", 443, 100_000, 100_000))) // nobody's: never a talker
	got := u.TopTalkers(5, usageAt.Add(pollGap))
	if len(got) != 2 || got[0].DeviceID != dev || got[0].UpBps != 100 || got[0].DownBps != 2000 ||
		got[1].DeviceID != other.ID || got[1].UpBps != 500 {
		t.Fatalf("talkers = %+v, want the phone at 100/2000 then the other at 500/500", got)
	}
	if got := u.TopTalkers(1, usageAt.Add(pollGap)); len(got) != 1 || got[0].DeviceID != dev {
		t.Fatalf("top 1 = %+v", got)
	}
	// A rate is stale after twice its interval and disappears.
	if got := u.TopTalkers(5, usageAt.Add(pollGap).Add(StaleRateFactor*pollGap+time.Second)); len(got) != 0 {
		t.Fatalf("stale talkers = %+v, want none", got)
	}
	// A device with no delta in a fresh poll has a rate of zero, which is a
	// rate; a stale poll has none at all.
	u.Observe(ctx, ctObs(usageAt.Add(20*time.Second), pollGap,
		tcp(phoneIP, 1, remoteIP, 443, 1000, 20_000),
		tcp("192.168.88.21", 2, remoteIP, 443, 6000, 6000)))
	if r, ok := u.Rate(dev, usageAt.Add(21*time.Second)); !ok || r.UpBps != 0 || r.DownBps != 0 {
		t.Fatalf("the phone's rate with no delta = %+v %v, want zero and present", r, ok)
	}
	if _, ok := u.Rate(dev, usageAt.Add(time.Minute)); ok {
		t.Fatal("a stale rate was reported")
	}
	if last := u.Last(); last.Entries != 2 || last.Interval != pollGap || !last.At.Equal(usageAt.Add(20*time.Second)) {
		t.Fatalf("last = %+v", last)
	}
}

func TestUsageTodayAndTheLocalDay(t *testing.T) {
	ctx := context.Background()
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	u, _, _ := usageRig(t, kolkata)
	// 18:29 UTC on the 10th is 23:59 on the 10th in Kolkata; 18:30 is the 11th.
	before := time.Date(2026, 9, 10, 18, 29, 0, 0, time.UTC)
	u.Observe(ctx, ctObs(before.Add(-pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(before, pollGap, tcp(phoneIP, 1, remoteIP, 443, 100, 200)))
	if got := u.Today(before); got.Up != 100 || got.Down != 200 {
		t.Fatalf("today before midnight = %+v", got)
	}
	if ds := u.DayStart(before); !ds.Equal(time.Date(2026, 9, 10, 0, 0, 0, 0, kolkata)) {
		t.Fatalf("day start = %v", ds)
	}
	// The WAN counters ride the same day.
	u.ObserveWAN(before.Add(-5*time.Second), 1_000_000, 500_000)
	u.ObserveWAN(before, 1_000_300, 500_100)
	if got := u.Today(before); got.RouterDown != 300 || got.RouterUp != 100 {
		t.Fatalf("today's router figure = %+v, want down 300 up 100", got)
	}
	// Midnight in Kolkata: a new day, everything back to zero, and the next
	// delta lands in it.
	after := before.Add(time.Minute)
	if got := u.Today(after); got != (TodayTotals{}) {
		t.Fatalf("today after midnight = %+v, want zeroes", got)
	}
	u.Observe(ctx, ctObs(after, pollGap, tcp(phoneIP, 1, remoteIP, 443, 150, 260)))
	if got := u.Today(after); got.Up != 50 || got.Down != 60 {
		t.Fatalf("today after the first delta of the new day = %+v", got)
	}
}

func TestUsageWANFirstSightingAndReset(t *testing.T) {
	u, _, _ := usageRig(t, time.UTC)
	u.ObserveWAN(usageAt, 5000, 1000)
	if len(u.wan) != 0 {
		t.Fatal("a first WAN sighting counted")
	}
	u.ObserveWAN(usageAt.Add(5*time.Second), 6000, 1200)
	if w := u.wan[usageAt.Unix()]; w == nil || w.rx != 1000 || w.tx != 200 {
		t.Fatalf("the WAN minute = %+v, want rx 1000 tx 200", w)
	}
	// A reset (reboot) is a first sighting again.
	u.ObserveWAN(usageAt.Add(10*time.Second), 100, 50)
	u.ObserveWAN(usageAt.Add(15*time.Second), 400, 100)
	if w := u.wan[usageAt.Unix()]; w.rx != 1300 || w.tx != 250 {
		t.Fatalf("after a reset: %+v, want rx 1300 tx 250", w)
	}
}

// TestObserveWANIgnoresABackwardsClockBeforeTheDayRoll pins the order
// Observe already had: a sample whose clock went backwards is skipped whole,
// so it cannot roll the day and zero today's router figures (final review,
// fix wave).
func TestObserveWANIgnoresABackwardsClockBeforeTheDayRoll(t *testing.T) {
	u, _, _ := usageRig(t, time.UTC)
	u.ObserveWAN(usageAt, 5000, 1000)
	u.ObserveWAN(usageAt.Add(5*time.Second), 6000, 1200)
	after := usageAt.Add(5 * time.Second)
	if got := u.Today(after); got.RouterUp != 200 || got.RouterDown != 1000 {
		t.Fatalf("today after a WAN delta = %+v, want up 200 down 1000", got)
	}
	// Yesterday's clock, and a counter above the last sample's: the guard
	// has to skip it before the roll.
	u.ObserveWAN(usageAt.Add(-24*time.Hour), 7000, 1500)
	if got := u.Today(after); got.RouterUp != 200 || got.RouterDown != 1000 {
		t.Fatalf("a backwards clock zeroed today: %+v", got)
	}
}

func TestUsageLabelsATupleOnceAtFirstSighting(t *testing.T) {
	ctx := context.Background()
	u, _, dev := usageRig(t, time.UTC)
	remote := netipMust(remoteIP)
	u.cfg.Answers.Note(dev, remote, "video.example", usageAt.Add(-time.Minute))
	u.Observe(ctx, ctObs(usageAt, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	// Two hours on, the cache entry has expired; the tuple keeps its name and
	// the new hour's bucket carries it.
	later := usageAt.Add(2 * time.Hour)
	u.Observe(ctx, ctObs(later, pollGap, tcp(phoneIP, 1, remoteIP, 443, 10, 10)))
	if d := u.dests[destKey{device: dev, ts: later.Truncate(time.Hour).Unix(), ip: remoteIP, port: 443, proto: "tcp"}]; d == nil || d.name != "video.example" {
		t.Fatalf("the later hour's bucket = %+v, want the name kept", d)
	}
	// A tuple first seen after the expiry is unnamed.
	u.Observe(ctx, ctObs(later.Add(pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 10, 10), tcp(phoneIP, 2, remoteIP, 8443, 0, 0)))
	if d := u.dests[destKey{device: dev, ts: later.Truncate(time.Hour).Unix(), ip: remoteIP, port: 8443, proto: "tcp"}]; d == nil || d.name != "" {
		t.Fatalf("a tuple first seen after the expiry = %+v, want no name", d)
	}
}

// TestForgottenNamesDoNotLabelLaterConnections pins D7's in-memory half:
// switching the lookup log off runs the cache's Reset and the unit's
// ForgetNames (the pair OnDisabled wires), so a connection sighted
// afterwards is named by nothing while its bytes still count.
func TestForgottenNamesDoNotLabelLaterConnections(t *testing.T) {
	ctx := context.Background()
	u, st, dev := usageRig(t, time.UTC)
	remote := netipMust(remoteIP)
	u.cfg.Answers.Note(dev, remote, "video.example", usageAt.Add(-time.Minute))
	u.Observe(ctx, ctObs(usageAt, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 100, 2000)))
	// The household switches the log off.
	u.cfg.Answers.Reset()
	u.ForgetNames()
	if name := u.cfg.Answers.Name(dev, remote, usageAt); name != "" {
		t.Fatalf("the cache still answered %q after Reset", name)
	}
	// A new tuple to the same far end, sighted after the switch: another
	// source port, so its first poll is a first sighting.
	u.Observe(ctx, ctObs(usageAt.Add(2*pollGap), pollGap, tcp(phoneIP, 2, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(usageAt.Add(3*pollGap), pollGap, tcp(phoneIP, 2, remoteIP, 443, 50, 500)))
	u.Flush(ctx)
	dests, err := st.Usage.Destinations(ctx, dev, usageAt.Truncate(time.Hour), usageAt.Add(time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(dests) != 1 || dests[0].Name != "" || dests[0].Address != remoteIP {
		t.Fatalf("destinations after the switch-off = %+v, want one unnamed row for %s", dests, remoteIP)
	}
	if dests[0].Up != 150 || dests[0].Down != 2500 {
		t.Fatalf("the forgotten names took the bytes with them: %+v", dests[0])
	}
}

// TestUsageKeepsTheLastPollsUnreadableRows pins the health block's second
// usage number: the rows of the last poll the parser could not read, which
// turn the router page's Usage row amber (final review, I3).
func TestUsageKeepsTheLastPollsUnreadableRows(t *testing.T) {
	ctx := context.Background()
	u, _, _ := usageRig(t, time.UTC)
	obs := ctObs(usageAt, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0))
	obs.Conntrack.Unreadable = 3
	u.Observe(ctx, obs)
	if last := u.Last(); last.Unreadable != 3 {
		t.Fatalf("last = %+v, want the three unreadable rows", last)
	}
}

func TestUsageCapDropsTheOldestHour(t *testing.T) {
	ctx := context.Background()
	u, _, _ := usageRig(t, time.UTC)
	prev := usageCap
	usageCap = 4
	t.Cleanup(func() { usageCap = prev })
	// Nobody's traffic to four far ends across two hours: eight keys of
	// which four are destinations (the minutes make two more).
	for i, at := range []time.Time{usageAt, usageAt.Add(time.Hour)} {
		u.Observe(ctx, ctObs(at, pollGap,
			tcp("192.168.88.1", 1, remoteIP, 443, int64(i), 0), tcp("192.168.88.1", 2, remoteIP2, 443, int64(i), 0)))
		u.Observe(ctx, ctObs(at.Add(pollGap), pollGap,
			tcp("192.168.88.1", 1, remoteIP, 443, int64(i)+10, 0), tcp("192.168.88.1", 2, remoteIP2, 443, int64(i)+10, 0)))
	}
	if s := u.Stats(); s.Buffered > usageCap || s.Dropped == 0 {
		t.Fatalf("stats over the cap = %+v, want at most %d buffered and a drop count", s, usageCap)
	}
	for k := range u.dests {
		if k.ts == usageAt.Unix() {
			t.Fatalf("the oldest hour survived the cap: %+v", k)
		}
	}
}

// TestAnUnnamedHourBucketTakesALaterTuplesName pins m3c.md:358-359: a
// destination bucket the hour's first, still-unnamed tuple created stayed
// unnamed in memory until a flush let the store fill it. The household's own
// lookup usually pairs a second or two after the connection is first seen, so
// the hour in progress read as a bare address on the device page while every
// written hour read as a name.
func TestAnUnnamedHourBucketTakesALaterTuplesName(t *testing.T) {
	ctx := context.Background()
	u, st, dev := usageRig(t, time.UTC)
	dk := destKey{device: dev, ts: usageAt.Unix(), ip: remoteIP, port: 443, proto: "tcp"}

	// The hour's first tuple is sighted before the lookup that named the
	// address has been paired, so the bucket it creates carries no name.
	u.Observe(ctx, ctObs(usageAt, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 100, 2000)))
	if d := u.dests[dk]; d == nil || d.name != "" {
		t.Fatalf("the first tuple's bucket = %+v, want it unnamed", d)
	}

	// The answer lands, and a second tuple to the same far end — another
	// source port, so its first poll is a first sighting — is labelled at
	// that sighting. The hour's bucket the two share takes the name.
	u.cfg.Answers.Note(dev, netipMust(remoteIP), "video.example", usageAt.Add(pollGap))
	u.Observe(ctx, ctObs(usageAt.Add(2*pollGap), pollGap,
		tcp(phoneIP, 1, remoteIP, 443, 100, 2000), tcp(phoneIP, 2, remoteIP, 443, 0, 0)))
	if d := u.dests[dk]; d == nil || d.name != "video.example" {
		t.Fatalf("the hour's bucket after a named tuple = %+v, want video.example", d)
	}

	// A name already there is kept: the first label wins, exactly as the
	// store's own AddBatch keeps the first non-empty name.
	u.cfg.Answers.Note(dev, netipMust(remoteIP), "cdn.example", usageAt.Add(2*pollGap))
	u.Observe(ctx, ctObs(usageAt.Add(3*pollGap), pollGap,
		tcp(phoneIP, 1, remoteIP, 443, 100, 2000), tcp(phoneIP, 2, remoteIP, 443, 0, 0),
		tcp(phoneIP, 3, remoteIP, 443, 0, 0)))
	if d := u.dests[dk]; d.name != "video.example" {
		t.Fatalf("the hour's bucket after a second name = %+v, want the first one kept", d)
	}

	// And the store agrees once the hour is written.
	u.Flush(ctx)
	dests, err := st.Usage.Destinations(ctx, dev, usageAt.Truncate(time.Hour), usageAt.Add(time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(dests) != 1 || dests[0].Name != "video.example" || dests[0].Address != "" {
		t.Fatalf("destinations = %+v, want one row named video.example", dests)
	}
}
