package engine

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func syslogObs(at time.Time) collect.Observation {
	return collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &collect.SyslogLine{At: at, Message: "something the router said"}}
}

// TestSyslogGapRaisesOnceAndTheNextLineAcknowledges pins P15: no line for
// fifteen minutes while the router still polls raises the syslog half of
// telemetry_gap once; the next accepted line acknowledges it and writes the
// recovery event; and a router that has never sent a line is not a gap.
func TestSyslogGapRaisesOnceAndTheNextLineAcknowledges(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	// The syslog half only: the REST half keys on "telemetry" and is not
	// what this test is about — every tick below is preceded by a poll at
	// the same instant, so it never fires either.
	gaps := func() []store.Alarm {
		t.Helper()
		alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
		if err != nil {
			t.Fatal(err)
		}
		out := alarms[:0:0]
		for _, a := range alarms {
			if a.DedupeKey == "telemetry:syslog" {
				out = append(out, a)
			}
		}
		return out
	}
	poll := func(when time.Time) {
		t.Helper()
		if err := e.Process(ctx, ifaceObs(when, uint64(when.Unix()), uint64(when.Unix()), true)); err != nil {
			t.Fatal(err)
		}
	}
	// Polling fine, never a line: no gap, however long.
	poll(at)
	poll(at.Add(30 * time.Minute))
	if err := e.Tick(ctx, at.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := len(gaps()); n != 0 {
		t.Fatalf("alarms before any line = %d", n)
	}
	if e.SyslogGapOpen() || !e.LastSyslogAt().IsZero() {
		t.Fatal("a gap is open, or a line is recorded, before any line")
	}
	// A line, then silence while the polls keep coming.
	if err := e.Process(ctx, syslogObs(at)); err != nil {
		t.Fatal(err)
	}
	if got := e.LastSyslogAt(); !got.Equal(at) {
		t.Fatalf("LastSyslogAt = %v, want %v", got, at)
	}
	// Sixteen minutes of silence after the line, with the router still
	// answering polls: the syslog half, not the REST half.
	later := at.Add(16 * time.Minute)
	poll(later)
	for _, tick := range []time.Time{later, later.Add(time.Minute)} {
		poll(tick)
		if err := e.Tick(ctx, tick); err != nil {
			t.Fatal(err)
		}
	}
	alarms := gaps()
	if len(alarms) != 1 || alarms[0].DedupeKey != "telemetry:syslog" || alarms[0].State != "new" {
		t.Fatalf("alarms after sixteen silent minutes = %+v, want one open syslog gap", alarms)
	}
	var payload map[string]string
	_ = json.Unmarshal(alarms[0].Payload, &payload)
	if payload["source"] != "syslog" || payload["lastLineAt"] != at.Format(time.RFC3339) {
		t.Fatalf("payload = %v", payload)
	}
	if !e.SyslogGapOpen() {
		t.Fatal("the gap is not reported open")
	}
	// The next line acknowledges the alarm, records the recovery, and a later
	// silence raises again.
	if err := e.Process(ctx, syslogObs(later.Add(2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	if alarms := gaps(); len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Fatalf("after the next line: %+v, want the gap acknowledged", alarms)
	}
	evs, err := st.Events.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	recovered := false
	for _, ev := range evs {
		if ev.Type == "telemetry_recovered" {
			var p map[string]string
			_ = json.Unmarshal(ev.Payload, &p)
			recovered = p["source"] == "syslog"
		}
	}
	if !recovered {
		t.Fatalf("no telemetry_recovered event with source syslog in %+v", evs)
	}
	much := later.Add(40 * time.Minute)
	poll(much)
	if err := e.Tick(ctx, much); err != nil {
		t.Fatal(err)
	}
	if alarms := gaps(); len(alarms) != 2 {
		t.Fatalf("a second silence did not raise again: %+v", alarms)
	}
}

// A router that is unreachable is not "silent on syslog": that is the REST
// half's alarm, and the two must not both fire for one outage.
func TestSyslogGapNeedsAReachableRouter(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	if err := e.Process(ctx, syslogObs(at)); err != nil {
		t.Fatal(err)
	}
	// No poll at all in the last thirty seconds when the tick runs.
	if err := e.Tick(ctx, at.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
	for _, a := range alarms {
		if a.DedupeKey == "telemetry:syslog" {
			t.Fatalf("the syslog half fired while the router was unreachable: %+v", alarms)
		}
	}
}

// TestLinesWithAHeaderHoursBehindNeverLoopTheGapAlarm is the time-zone loop
// (launch-safety spec S2 (d)). A router in a zone west of this host's writes
// headers hours behind this host's clock. Dated from the header, every line
// looked hours old: each tick raised telemetry_gap, the next line
// acknowledged it, and the next tick raised a fresh one, a push every 15 s.
// A line is dated when it arrives now, so the router's zone can't matter.
func TestLinesWithAHeaderHoursBehindNeverLoopTheGapAlarm(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	start := time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	for i := range 8 {
		now := start.Add(time.Duration(i) * 15 * time.Second)
		// The router's clock reads four hours behind this host's.
		header := now.Add(-4 * time.Hour).Format("Jan _2 15:04:05")
		line, ok := collect.ParseSyslog("<30>"+header+" home-router user amberwall logged in from 10.73.31.204 via ssh", now)
		if !ok {
			t.Fatal("the line did not parse")
		}
		// Handed on as the receiver hands it (internal/collect/syslog.go, handle).
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: line.At, Syslog: &line}); err != nil {
			t.Fatal(err)
		}
		// The router answers its polls, so a silent log would be a real gap.
		if err := e.Process(ctx, ifaceObs(now, uint64(1000+i), uint64(1000+i), true)); err != nil {
			t.Fatal(err)
		}
		if err := e.Tick(ctx, now.Add(10*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 0 {
		t.Fatalf("telemetry_gap was raised %d times in two minutes of steady lines, want never", len(alarms))
	}
}

// openGap raises a telemetry_gap directly in the store, as a previous run of
// the daemon would have left it: still "new", with the dedupe key that half
// is keyed on.
func openGap(t *testing.T, st *store.Store, dedupeKey string, at time.Time, payload map[string]string) {
	t.Helper()
	if _, raised, err := st.Alarms.Raise(context.Background(), store.NewAlarm{
		Type: "telemetry_gap", DedupeKey: dedupeKey, At: at, Payload: payload}); err != nil || !raised {
		t.Fatalf("seeding the open alarm: %v %v", raised, err)
	}
}

// TestASeededRESTGapMakesTheNextPollRecordTheRecovery pins P10's first half
// and closes m3c.md:352-354. The two gap flags live in memory, so a
// telemetry_gap the previous run raised was never closed by anything after a
// restart. The first Tick now seeds them from the store's open alarms.
//
// Since M4a the two halves are symmetric: the poll that resumes acknowledges
// the REST alarm and writes the recovery, exactly as the next line does for
// the syslog half. The asymmetry this test used to pin is the defect M4a
// closed — it left the alarm "new" for seedGaps to find again at the next
// restart, for ever.
func TestASeededRESTGapMakesTheNextPollRecordTheRecovery(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	openGap(t, st, "telemetry", at.Add(-time.Hour),
		map[string]string{"lastPollAt": at.Add(-2 * time.Hour).UTC().Format(time.RFC3339)})

	// The first tick after the restart. No poll has happened yet, so nothing
	// here can raise a gap of its own.
	if err := e.Tick(ctx, at); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	seeded := e.gapOpen
	e.mu.Unlock()
	if !seeded {
		t.Fatal("the first tick did not seed the REST gap flag from the open alarm")
	}

	// Polling resumes.
	if err := e.Process(ctx, ifaceObs(at.Add(time.Second), 1000, 2000, true)); err != nil {
		t.Fatal(err)
	}
	evs, err := st.Events.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var recovered bool
	for _, ev := range evs {
		if ev.Type == "telemetry_recovered" {
			var p map[string]string
			_ = json.Unmarshal(ev.Payload, &p)
			if p["source"] == "" && p["at"] == at.Add(time.Second).UTC().Format(time.RFC3339) {
				recovered = true
			}
		}
	}
	if !recovered {
		t.Fatalf("no telemetry_recovered event for the poll that resumed: %+v", evs)
	}
	// The alarm is closed by the poll that resumed, so the next restart's
	// seedGaps finds nothing to raise (TestARESTGapIsAcknowledgedSoARestartDoesNotReSeedIt
	// is the whole of that loop).
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
	if err != nil || len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Fatalf("alarms after the recovery = %+v %v, want the one alarm acknowledged", alarms, err)
	}
	// And the flag is down, so a second poll does not write a second event.
	if err := e.Process(ctx, ifaceObs(at.Add(2*time.Second), 2000, 3000, true)); err != nil {
		t.Fatal(err)
	}
	evs, _ = st.Events.List(ctx, 50, 0)
	n := 0
	for _, ev := range evs {
		if ev.Type == "telemetry_recovered" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("telemetry_recovered events = %d, want one", n)
	}
}

// TestARESTGapIsAcknowledgedSoARestartDoesNotReSeedIt closes M3d's carried
// defect. The proof is not that AckOpen ran once — it is that the loop is
// shut: a second engine over the same store, which is what a restart is,
// finds nothing left to seed, so the poll that follows writes no second
// recovery and the alarm is not still sitting there "new" for the next
// restart to find.
func TestARESTGapIsAcknowledgedSoARestartDoesNotReSeedIt(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	openGap(t, st, "telemetry", at.Add(-time.Hour),
		map[string]string{"lastPollAt": at.Add(-2 * time.Hour).UTC().Format(time.RFC3339)})

	recoveries := func() int {
		t.Helper()
		evs, err := st.Events.List(ctx, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range evs {
			if ev.Type == "telemetry_recovered" {
				n++
			}
		}
		return n
	}
	gapState := func() string {
		t.Helper()
		alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
		if err != nil || len(alarms) != 1 {
			t.Fatalf("alarms = %+v %v, want exactly the one seeded gap", alarms, err)
		}
		return alarms[0].State
	}

	// The run that comes back: the first tick seeds the flag from the open
	// alarm, and the first poll closes both halves of it.
	if err := e.Tick(ctx, at); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, ifaceObs(at.Add(time.Second), 1000, 2000, true)); err != nil {
		t.Fatal(err)
	}
	if got := gapState(); got != "acknowledged" {
		t.Fatalf("alarm state after the poll that resumed = %q, want acknowledged", got)
	}
	if n := recoveries(); n != 1 {
		t.Fatalf("telemetry_recovered events = %d, want one", n)
	}

	// The restart: a new engine over the same store, with the same first
	// tick. Nothing is open, so nothing is seeded, so the poll after it is an
	// ordinary poll and writes no event of its own.
	restarted := New(st, Config{})
	if err := restarted.Tick(ctx, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	restarted.mu.Lock()
	seeded := restarted.gapOpen
	restarted.mu.Unlock()
	if seeded {
		t.Fatal("the restart re-seeded the REST gap flag from an alarm that was already acknowledged")
	}
	if err := restarted.Process(ctx, ifaceObs(at.Add(2*time.Minute), 3000, 4000, true)); err != nil {
		t.Fatal(err)
	}
	if n := recoveries(); n != 1 {
		t.Fatalf("telemetry_recovered events after the restart = %d, want still one", n)
	}
	if got := gapState(); got != "acknowledged" {
		t.Fatalf("alarm state after the restart = %q, want it to stay acknowledged", got)
	}
}

// TestASeededSyslogGapIsAcknowledgedByTheNextLine pins P10's second half: the
// syslog half's own dedupe key, and the acknowledgement noteSyslog does make.
func TestASeededSyslogGapIsAcknowledgedByTheNextLine(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	openGap(t, st, "telemetry:syslog", at.Add(-time.Hour), map[string]string{
		"source": "syslog", "lastLineAt": at.Add(-2 * time.Hour).UTC().Format(time.RFC3339)})

	if err := e.Tick(ctx, at); err != nil {
		t.Fatal(err)
	}
	if !e.SyslogGapOpen() {
		t.Fatal("the first tick did not seed the syslog gap flag from the open alarm")
	}
	// The router's log starts arriving again.
	if err := e.Process(ctx, syslogObs(at.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
	if err != nil || len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Fatalf("alarms after the line = %+v %v, want the seeded one acknowledged", alarms, err)
	}
	if e.SyslogGapOpen() {
		t.Fatal("the gap is still open after a line arrived")
	}
	evs, err := st.Events.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var recovered bool
	for _, ev := range evs {
		if ev.Type == "telemetry_recovered" {
			var p map[string]string
			_ = json.Unmarshal(ev.Payload, &p)
			recovered = recovered || p["source"] == "syslog"
		}
	}
	if !recovered {
		t.Fatalf("no telemetry_recovered event with source syslog in %+v", evs)
	}
}

// An alarm a household has already acknowledged is not seeded: the flag would
// otherwise make the next poll write a recovery for a gap nobody is watching,
// and the pair would be out of step for the rest of the process's life.
func TestAnAcknowledgedGapIsNotSeeded(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	openGap(t, st, "telemetry:syslog", at.Add(-time.Hour), map[string]string{"source": "syslog"})
	if _, err := st.Alarms.AckOpen(ctx, "telemetry_gap", "telemetry:syslog"); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, at); err != nil {
		t.Fatal(err)
	}
	if e.SyslogGapOpen() {
		t.Fatal("an acknowledged alarm seeded the gap flag")
	}
	e.mu.Lock()
	rest := e.gapOpen
	e.mu.Unlock()
	if rest {
		t.Fatal("an alarm with the syslog half's key seeded the REST half")
	}
}
