package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// fwLine wraps a firewall observation in the syslog line the engine sees.
func fwLine(at time.Time, obs collect.FirewallObservation) collect.SyslogLine {
	return collect.SyslogLine{At: at, Class: "firewall", Firewall: &obs}
}

// hitsRows is what the log has written, newest first.
func hitsRows(t testing.TB, st *store.Store) []store.ThreatHit {
	t.Helper()
	rows, _, err := st.ThreatHits.List(context.Background(), store.ThreatHitFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestHitsLogWritesAttributedRows(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	dev, _, _ := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at})
	_ = st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", at)
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})

	cases := []struct {
		name   string
		obs    collect.FirewallObservation
		device *int64
	}{
		{"an outbound threat hit is attributed by MAC",
			collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
				SrcMAC: "AA:BB:CC:00:00:01", Src: "192.168.88.20", Dst: "203.0.113.9",
				DstPort: 443, Proto: "TCP"}, &dev.ID},
		{"a hit with no MAC is attributed by the source address at that moment",
			collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
				Src: "192.168.88.20", Dst: "198.51.100.7", DstPort: 80, Proto: "TCP"}, &dev.ID},
		{"an inbound hit has no device at all",
			collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "in",
				Src: "203.0.113.9", Dst: "192.0.2.1", DstPort: 22, Proto: "TCP"}, nil},
		{"an outbound hit from an address nobody owns is kept bare",
			collect.FirewallObservation{Kind: "threat", Feed: "dshield", Direction: "out",
				Src: "192.168.88.99", Dst: "203.0.113.9", Proto: "TCP"}, nil},
	}
	for _, c := range cases {
		if !l.Observe(ctx, fwLine(at, c.obs)) {
			t.Fatalf("%s: Observe returned false", c.name)
		}
	}
	// A line with nothing parsed goes to the raw ring, exactly as it does now.
	if l.Observe(ctx, collect.SyslogLine{At: at, Message: "something else"}) {
		t.Fatal("Observe claimed a line it cannot read")
	}
	l.Flush(ctx)
	rows, _, err := st.ThreatHits.List(ctx, store.ThreatHitFilter{Limit: 100})
	if err != nil || len(rows) != len(cases) {
		t.Fatalf("%d rows %v, want %d", len(rows), err, len(cases))
	}
	// Newest first, so the table's order is the reverse of the cases'.
	for i, c := range cases {
		got := rows[len(rows)-1-i]
		switch {
		case c.device == nil && got.DeviceID != nil:
			t.Errorf("%s: device = %d, want none", c.name, *got.DeviceID)
		case c.device != nil && (got.DeviceID == nil || *got.DeviceID != *c.device):
			t.Errorf("%s: device = %v, want %d", c.name, got.DeviceID, *c.device)
		}
		if got.Kind != c.obs.Kind || got.Direction != c.obs.Direction || got.Dst != c.obs.Dst {
			t.Errorf("%s: row = %+v", c.name, got)
		}
	}
}

func TestHitsLogRetriesAndThenDropsWithACounter(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
	l.Observe(ctx, fwLine(at, collect.FirewallObservation{Kind: "threat", Feed: "feodo",
		Direction: "out", Src: "192.168.88.20", Dst: "203.0.113.9"}))
	// A store that will not answer keeps the buffer for the next tick.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for i := range maxFailedTicks - 1 {
		l.Flush(ctx)
		if l.Stats().Buffered != 1 {
			t.Fatalf("the buffer was dropped after %d failed ticks, want %d", i+1, maxFailedTicks)
		}
	}
	l.Flush(ctx)
	s := l.Stats()
	if s.Buffered != 0 || s.Dropped != 1 {
		t.Fatalf("stats after a minute of failures = %+v, want the buffer dropped and counted", s)
	}
}

// TestHitsLogRunFlushesOnTheTickerAndOnTheWayOut is the only test that starts
// Run — every other one calls Flush or Tick itself — and it covers both halves
// of what Run owns: the one-second ticker, and the last flush on the way out,
// which is the one a SIGTERM depends on.
func TestHitsLogRunFlushesOnTheTickerAndOnTheWayOut(t *testing.T) {
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Run(ctx)
	}()
	hit := func(dst string) {
		if !l.Observe(ctx, fwLine(at, collect.FirewallObservation{Kind: "threat", Feed: "feodo",
			Direction: "out", Src: "192.168.88.20", Dst: dst})) {
			t.Fatal("Observe returned false for a firewall line")
		}
	}
	rows := func() int {
		got, _, err := st.ThreatHits.List(context.Background(), store.ThreatHitFilter{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	hit("203.0.113.9")
	deadline := time.Now().Add(15 * time.Second)
	for rows() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := rows(); n != 1 {
		t.Fatalf("rows after a tick = %d, want the ticker itself to have written the buffered hit", n)
	}
	// The second hit is observed between two ticks and the context is
	// cancelled at once, so what puts it on disk is Run's last act — on a
	// context that is not the cancelled one.
	hit("198.51.100.7")
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return on a cancelled context")
	}
	if n := rows(); n != 2 {
		t.Fatalf("rows after the shutdown flush = %d, want 2", n)
	}
}

func TestHitsLogPrunesHourly(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Unix(1_757_000_000, 0).UTC().Truncate(time.Hour)
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return now }})
	old := now.Add(-HitsRetention - time.Hour)
	if err := st.ThreatHits.InsertBatch(ctx, []store.ThreatHit{
		{At: old, Kind: "threat", Direction: "in", Src: "203.0.113.9", Dst: "192.0.2.1"},
		{At: now.Add(-time.Hour), Kind: "threat", Direction: "in", Src: "203.0.113.9", Dst: "192.0.2.1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := st.ThreatHits.List(ctx, store.ThreatHitFilter{Limit: 10})
	if len(rows) != 1 {
		t.Fatalf("%d rows after the prune, want the one inside the window", len(rows))
	}
	// Hourly, not every tick: Run calls this once a second.
	if err := l.Tick(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if l.pruneCount() != 1 {
		t.Fatalf("%d prunes within one hour, want one", l.pruneCount())
	}
}

func TestProcessSyslogGivesAFirewallLineToTheHitsLog(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	e := New(st, Config{})
	at := time.Unix(1_757_000_000, 0).UTC()
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
	e.SetHitsLog(l)
	line, ok := collect.ParseSyslog("<30>Aug 31 19:47:51 home-router aw-threat:dshield:out: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64", at)
	if !ok {
		t.Fatal("the captured line must parse")
	}
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &line}); err != nil {
		t.Fatal(err)
	}
	l.Flush(ctx)
	rows, _, _ := st.ThreatHits.List(ctx, store.ThreatHitFilter{Limit: 10})
	if len(rows) != 1 || rows[0].Feed != "dshield" {
		t.Fatalf("rows = %+v", rows)
	}
	// And it is NOT also stored raw: the topic has an owner now.
	raw, err := st.Syslog.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 0 {
		t.Fatalf("the line was stored raw as well: %+v", raw)
	}
	// A firewall line the parser cannot read still goes to the ring.
	bad, _ := collect.ParseSyslog("<30>Aug 31 19:47:51 home-router aw-threat:dshield: prerouting: in:bridge out:(unknown 0), proto TCP (SYN), 1.2.3.4:1->5.6.7.8:2, len 64", at)
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &bad}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := st.Syslog.List(ctx, 10); len(raw) != 1 {
		t.Fatalf("an unreadable firewall line did not reach the raw ring: %d rows", len(raw))
	}
}

// TestThirteenLinesOfThreeConnectionsCountAsTwo is finding 22's own case: one
// source, thirteen outbound threat lines, and only three connections behind
// them (decision P14).
func TestThirteenLinesOfThreeConnectionsCountAsTwo(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
	threat := func(secs int, dst string, port int) {
		t.Helper()
		obs := collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
			Src: "192.168.88.20", Dst: dst, DstPort: port, Proto: "TCP"}
		if !l.Observe(ctx, fwLine(at.Add(time.Duration(secs)*time.Second), obs)) {
			t.Fatalf("Observe returned false at T+%ds", secs)
		}
	}
	// One connection to 192.0.2.1:80 and the SYN retries of a second one to
	// the same address, started 24 s after the first — every line is within
	// the gap of the one before it, so the two are one row — and then a
	// different destination, which is a row of its own.
	for _, secs := range []int{0, 1, 3, 7, 15, 24, 25, 27, 31, 39, 55} {
		threat(secs, "192.0.2.1", 80)
	}
	for _, secs := range []int{100, 101} {
		threat(secs, "192.0.2.77", 8080)
	}
	l.Flush(ctx)
	if n := len(hitsRows(t, st)); n != 2 {
		t.Fatalf("%d rows for thirteen lines of three attempts, want 2", n)
	}
	sum, err := st.ThreatHits.Summary(ctx, at.Add(-time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Outbound != 2 {
		t.Fatalf("the Threats card's outbound count = %d, want 2", sum.Outbound)
	}
}

// TestAnAttemptIsLinesWithinOneGapOfTheLast pins the window's own edges in
// both directions: the line a minute after the last one is still the same
// attempt, the one a second later is not, and a line dated before the last
// one is measured the same way.
func TestAnAttemptIsLinesWithinOneGapOfTheLast(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		between time.Duration
		rows    int
	}{
		{"a minute after the last line is the same attempt", time.Minute, 1},
		{"a minute and a second after it is a new one", time.Minute + time.Second, 2},
		{"a minute before it is the same attempt too", -time.Minute, 1},
		{"a minute and a second before it is a new one", -time.Minute - time.Second, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := testStore(t)
			at := time.Unix(1_757_000_000, 0).UTC()
			l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
			obs := collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
				Src: "192.168.88.20", Dst: "203.0.113.9", DstPort: 443, Proto: "TCP"}
			l.Observe(ctx, fwLine(at, obs))
			// A retransmission has an owner here all the same: it is this
			// log's line, it is only not a second attempt.
			if !l.Observe(ctx, fwLine(at.Add(c.between), obs)) {
				t.Fatal("Observe returned false for a repeat of an attempt")
			}
			l.Flush(ctx)
			if n := len(hitsRows(t, st)); n != c.rows {
				t.Fatalf("%d rows after a %v step, want %d", n, c.between, c.rows)
			}
		})
	}
}

// TestTheGapSlidesWithTheAttemptsLastLine is the other half of D10's rule: a
// line the attempt swallows moves its window to the newer stamp, so the
// window is a gap between lines and not one measured from the first. A
// connection retrying every 55 s for nearly three minutes is one attempt,
// though its last line is 165 s after its first; without the slide, its third
// retry would be counted as a second connection.
func TestTheGapSlidesWithTheAttemptsLastLine(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
	obs := collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
		Src: "192.168.88.20", Dst: "203.0.113.9", DstPort: 443, Proto: "TCP"}
	for _, secs := range []int{0, 55, 110, 165} {
		if !l.Observe(ctx, fwLine(at.Add(time.Duration(secs)*time.Second), obs)) {
			t.Fatalf("Observe returned false at T+%ds", secs)
		}
	}
	l.Flush(ctx)
	if n := len(hitsRows(t, st)); n != 1 {
		t.Fatalf("%d rows for one connection retrying every 55 s, want 1", n)
	}
}

// TestAttemptsDifferByEveryPartOfTheKey walks the key's own terms. The two
// lines are always two seconds apart, so it is the key and nothing else that
// keeps them apart — and the first case is finding 22's duplicate bypass pair,
// which the device page showed twice.
func TestAttemptsDifferByEveryPartOfTheKey(t *testing.T) {
	ctx := context.Background()
	base := collect.FirewallObservation{Kind: "bypass", Feed: "dot", Direction: "out",
		Src: "192.168.88.20", Dst: "9.9.9.9", DstPort: 5053, Proto: "TCP"}
	changed := func(change func(*collect.FirewallObservation)) collect.FirewallObservation {
		o := base
		change(&o)
		return o
	}
	cases := []struct {
		name   string
		second collect.FirewallObservation
		rows   int
	}{
		{"the same attempt twice is one row", base, 1},
		{"another destination port is another attempt",
			changed(func(o *collect.FirewallObservation) { o.DstPort = 443 }), 2},
		{"another kind is another attempt",
			changed(func(o *collect.FirewallObservation) { o.Kind = "threat" }), 2},
		{"another direction is another attempt",
			changed(func(o *collect.FirewallObservation) { o.Direction = "in" }), 2},
		{"another source is another attempt",
			changed(func(o *collect.FirewallObservation) { o.Src = "192.168.88.21" }), 2},
		{"another destination is another attempt",
			changed(func(o *collect.FirewallObservation) { o.Dst = "8.8.4.4" }), 2},
		{"another protocol is another attempt",
			changed(func(o *collect.FirewallObservation) { o.Proto = "UDP" }), 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := testStore(t)
			at := time.Unix(1_757_000_000, 0).UTC()
			l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
			for _, line := range []collect.SyslogLine{fwLine(at, base), fwLine(at.Add(2*time.Second), c.second)} {
				if !l.Observe(ctx, line) {
					t.Fatal("Observe returned false for a firewall line")
				}
			}
			l.Flush(ctx)
			if n := len(hitsRows(t, st)); n != c.rows {
				t.Fatalf("%d rows, want %d", n, c.rows)
			}
		})
	}
}

// attemptKeys is the collapsing map's own size. Test-only: nothing outside
// this file has a use for it, and nothing else can see that Tick forgets.
func (l *HitsLog) attemptKeys() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.attempts)
}

// TestTickForgetsAttemptsOlderThanTheGap covers Tick's other half. Tick is
// called every second and does its hourly work once an hour, so a map that
// was only dropped with the hour would hold an evening's every connection
// until the next one.
func TestTickForgetsAttemptsOlderThanTheGap(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	l := NewHitsLog(HitsLogConfig{Store: st, Now: func() time.Time { return at }})
	threat := func(secs int, dst string) {
		t.Helper()
		obs := collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
			Src: "192.168.88.20", Dst: dst, DstPort: 80, Proto: "TCP"}
		if !l.Observe(ctx, fwLine(at.Add(time.Duration(secs)*time.Second), obs)) {
			t.Fatalf("Observe returned false at T+%ds", secs)
		}
	}
	threat(0, "192.0.2.1")
	threat(55, "192.0.2.1")
	threat(101, "192.0.2.77")
	if n := l.attemptKeys(); n != 2 {
		t.Fatalf("%d attempts held for two connections, want 2", n)
	}
	// T+200 is more than a gap after both keys' last lines, so the first
	// Tick of the hour leaves nothing behind it.
	if err := l.Tick(ctx, at.Add(200*time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := l.attemptKeys(); n != 0 {
		t.Fatalf("%d attempts after the gap closed on both, want none", n)
	}
	// The second call pins both remaining edges at once. The first Tick
	// above has set the hour, so this one's hourly half does not run — and
	// the map is still swept, which is the whole reason it does not grow
	// with the evening. Of the two lines, the one exactly a gap old stays
	// (a line arriving now is still within the gap of it) and the one a
	// shade older goes: the prune is "older than the gap", not "as old as".
	threat(140, "198.51.100.7")
	threat(130, "198.51.100.8")
	if err := l.Tick(ctx, at.Add(200*time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := l.attemptKeys(); n != 1 {
		t.Fatalf("%d attempts after an in-hour tick, want the one the gap has not closed on", n)
	}
}
