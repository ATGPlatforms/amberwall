package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// gapStart is when the router in these tests last answered a poll.
var gapStart = time.Date(2026, 9, 26, 10, 0, 0, 0, time.UTC)

// reportRESTFailure hands the engine the router manager's report that the
// kind of the latest failed REST call changed (M5c §3.4, ⚑6), as runServe's
// engine goroutine does: a certificate mismatch, or any other failure.
func reportRESTFailure(t *testing.T, e *Engine, mismatch bool) {
	t.Helper()
	obs := collect.Observation{Kind: collect.KindRESTFailure, At: time.Now(),
		RESTFailure: &collect.RESTFailure{Mismatch: mismatch}}
	if err := e.Process(context.Background(), obs); err != nil {
		t.Fatal(err)
	}
}

// gapPoll hands the engine a poll the router answered at at.
func gapPoll(t *testing.T, e *Engine, at time.Time) {
	t.Helper()
	if err := e.Process(context.Background(), collect.Observation{Kind: collect.KindARP, At: at}); err != nil {
		t.Fatal(err)
	}
}

// gapTick runs the engine's Tick at now.
func gapTick(t *testing.T, e *Engine, now time.Time) {
	t.Helper()
	if err := e.Tick(context.Background(), now); err != nil {
		t.Fatal(err)
	}
}

// lostContactAlarms is every alarm of the REST half of telemetry_gap, "Lost
// contact with the router", newest first.
func lostContactAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	var out []store.Alarm
	for _, a := range trustAlarms(t, st, "telemetry_gap") {
		if a.DedupeKey == "telemetry" {
			out = append(out, a)
		}
	}
	return out
}

// recoveries is how many telemetry_recovered events the timeline holds.
func recoveries(t *testing.T, st *store.Store) int {
	t.Helper()
	evs, err := st.Events.List(context.Background(), 100, 0)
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

// TestLostContactIsHeldBackWhileTheRouterAnswersWithAnotherCertificate is
// ⚑6 (M5c §3.4): while the router's identity alarm is open and the latest
// REST failure is a certificate mismatch, the router is answering, so "Lost
// contact with the router" would be false. It is not raised, however long
// both hold.
func TestLostContactIsHeldBackWhileTheRouterAnswersWithAnotherCertificate(t *testing.T) {
	e, st := testEngine(t)
	gapPoll(t, e, gapStart)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	reportRESTFailure(t, e, true)
	for _, after := range []time.Duration{3 * time.Minute, 30 * time.Minute, 6 * time.Hour} {
		gapTick(t, e, gapStart.Add(after))
		if got := lostContactAlarms(t, st); len(got) != 0 {
			t.Fatalf("%v without a poll: Lost contact alarms %+v, want none while the router answers with another certificate", after, got)
		}
	}
	if n := len(pushedOf(e, "telemetry_gap")); n != 0 {
		t.Errorf("Lost contact pushed %d times, want none", n)
	}
}

// TestUntilACheckRaisesTheIdentityAlarmLostContactKeepsItsUsualTiming: a
// certificate mismatch alone holds nothing back. The router's REST calls fail
// while no identity alarm is open, and "Lost contact" comes after its two
// minutes and stays open, as it always has.
func TestUntilACheckRaisesTheIdentityAlarmLostContactKeepsItsUsualTiming(t *testing.T) {
	e, st := testEngine(t)
	gapPoll(t, e, gapStart)
	reportRESTFailure(t, e, true)
	for _, after := range []time.Duration{3 * time.Minute, time.Hour} {
		gapTick(t, e, gapStart.Add(after))
		if got := lostContactAlarms(t, st); len(got) != 1 || got[0].State != "new" {
			t.Fatalf("%v without a poll: Lost contact alarms %+v, want one, new: no identity alarm is open", after, got)
		}
	}
}

// TestLostContactIsRaisedWhenTheLatestFailureIsNoMismatch: the identity alarm
// is open, but the router's REST calls now fail another way: it does not
// answer at all. The router is lost, and "Lost contact" is raised and stays
// open.
func TestLostContactIsRaisedWhenTheLatestFailureIsNoMismatch(t *testing.T) {
	e, st := testEngine(t)
	gapPoll(t, e, gapStart)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	reportRESTFailure(t, e, true)
	reportRESTFailure(t, e, false)
	for _, after := range []time.Duration{3 * time.Minute, time.Hour} {
		gapTick(t, e, gapStart.Add(after))
		if got := lostContactAlarms(t, st); len(got) != 1 || got[0].State != "new" {
			t.Fatalf("%v without a poll: Lost contact alarms %+v, want one, new: the latest failure is no mismatch", after, got)
		}
	}
}

// TestLostContactAlreadyOpenClosesWhenBothStartToHold: "Lost contact" was
// raised before the check raised the identity alarm. When both start to
// hold, in either order, the next tick closes it, and it is not raised again
// while they hold. It closes without a telemetry_recovered event, since no
// poll was answered, and the poll the router answers later writes none
// either: the alarm it would close is closed already.
func TestLostContactAlreadyOpenClosesWhenBothStartToHold(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start func(t *testing.T, e *Engine)
	}{
		{"the identity alarm opens last", func(t *testing.T, e *Engine) {
			reportRESTFailure(t, e, true)
			reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
		}},
		{"the mismatch comes last", func(t *testing.T, e *Engine) {
			reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
			reportRESTFailure(t, e, true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st := testEngine(t)
			gapPoll(t, e, gapStart)
			gapTick(t, e, gapStart.Add(3*time.Minute))
			if got := lostContactAlarms(t, st); len(got) != 1 || got[0].State != "new" {
				t.Fatalf("before: Lost contact alarms %+v, want one, new", got)
			}
			tc.start(t, e)
			gapTick(t, e, gapStart.Add(3*time.Minute+15*time.Second))
			gapTick(t, e, gapStart.Add(time.Hour))
			if got := lostContactAlarms(t, st); len(got) != 1 || got[0].State != "acknowledged" {
				t.Fatalf("Lost contact alarms %+v, want the one already open closed, and no other", got)
			}
			gapPoll(t, e, gapStart.Add(time.Hour+time.Minute))
			if n := recoveries(t, st); n != 0 {
				t.Errorf("%d telemetry_recovered events, want none: the hold closed Lost contact, not a poll", n)
			}
		})
	}
}

// TestWhenTheHoldEndsLostContactKeepsItsUsualTimingFromThen: "Lost contact"
// is held back for an hour. When the hold ends, the router gets the usual two
// minutes, counted from the last tick that held it back rather than from its
// last poll an hour ago: a router whose new certificate was just confirmed
// has two minutes to answer a poll, and one that stops answering is lost two
// minutes later. The alarm still says when the router last answered a poll.
func TestWhenTheHoldEndsLostContactKeepsItsUsualTimingFromThen(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(t *testing.T, e *Engine)
	}{
		{"a check confirms the new certificate", func(t *testing.T, e *Engine) {
			reportTrust(t, e, confirmedCert(trustPin, trustNewCert))
		}},
		{"the router stops answering", func(t *testing.T, e *Engine) {
			reportRESTFailure(t, e, false)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st := testEngine(t)
			gapPoll(t, e, gapStart)
			reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
			reportRESTFailure(t, e, true)
			held := gapStart.Add(time.Hour)
			gapTick(t, e, held)
			tc.end(t, e)
			gapTick(t, e, held.Add(15*time.Second))
			if got := lostContactAlarms(t, st); len(got) != 0 {
				t.Fatalf("15 s after the hold ended: Lost contact alarms %+v, want none yet", got)
			}
			gapTick(t, e, held.Add(2*time.Minute))
			got := lostContactAlarms(t, st)
			if len(got) != 1 || got[0].State != "new" {
				t.Fatalf("two minutes after the hold ended: Lost contact alarms %+v, want one, new", got)
			}
			if pl := payloadOf(t, got[0]); pl["lastPollAt"] != gapStart.Format(time.RFC3339) {
				t.Errorf("payload %v, want lastPollAt %s, the router's last poll", pl, gapStart.Format(time.RFC3339))
			}
		})
	}
}

// TestTheHoldLeavesTheLogsHalfAlone: the syslog half of telemetry_gap, "The
// router has stopped sending its log", is not held back. Here the router
// serves the pinned certificate again, and answers every poll, before any
// check has found it so: its identity alarm is still open, and its latest
// failure was a mismatch.
func TestTheHoldLeavesTheLogsHalfAlone(t *testing.T) {
	e, st := testEngine(t)
	if err := e.Process(context.Background(), syslogObs(gapStart)); err != nil {
		t.Fatal(err)
	}
	gapPoll(t, e, gapStart)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	reportRESTFailure(t, e, true)
	gapPoll(t, e, gapStart.Add(16*time.Minute))
	gapTick(t, e, gapStart.Add(16*time.Minute))
	var logs []store.Alarm
	for _, a := range trustAlarms(t, st, "telemetry_gap") {
		if a.DedupeKey == "telemetry:syslog" {
			logs = append(logs, a)
		}
	}
	if len(logs) != 1 || logs[0].State != "new" {
		t.Fatalf("the log's alarms %+v, want one, new: the hold is the REST half's alone", logs)
	}
}
