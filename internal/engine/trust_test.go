package engine

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The fingerprints the router trust tests use: the pin, two certificates
// the router presents in its place, and two SSH host keys.
var (
	trustPin      = strings.Repeat("a", 64)
	trustNewCert  = strings.Repeat("b", 64)
	trustNewCert2 = strings.Repeat("c", 64)
	trustHostKey  = strings.Repeat("1", 64)
	trustHostKey2 = strings.Repeat("2", 64)
)

const trustRouter = "192.0.2.1"

// reportTrust hands the engine one report of the router trust watch, as
// runServe's engine goroutine does.
func reportTrust(t *testing.T, e *Engine, r collect.RouterTrust) {
	t.Helper()
	obs := collect.Observation{Kind: collect.KindRouterTrust, At: time.Now(), RouterTrust: &r}
	if err := e.Process(context.Background(), obs); err != nil {
		t.Fatal(err)
	}
}

// unconfirmedCert is the certificate episode's report when the router could
// not confirm the certificate it presents.
func unconfirmedCert(cause, presented string) collect.RouterTrust {
	return collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustUnconfirmed, Cause: cause,
		Host: trustRouter, Pinned: trustPin, Presented: presented}
}

// confirmedCert is the report of a check that confirmed presented and
// swapped the pin from previous to it.
func confirmedCert(previous, presented string) collect.RouterTrust {
	return collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustConfirmed,
		Host: trustRouter, Pinned: previous, Presented: presented, Certificate: "aw-rest", Previous: previous}
}

// trustAlarms is every alarm of typ, newest first.
func trustAlarms(t *testing.T, st *store.Store, typ string) []store.Alarm {
	t.Helper()
	alarms, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: typ})
	if err != nil {
		t.Fatal(err)
	}
	return alarms
}

// pushedOf is what pushedAlarms drained, narrowed to typ.
func pushedOf(e *Engine, typ string) []store.Alarm {
	var out []store.Alarm
	for _, a := range pushedAlarms(e) {
		if a.Type == typ {
			out = append(out, a)
		}
	}
	return out
}

// alarmEvents is how many "alarm" events the timeline holds for typ: raise
// mirrors each alarm it raises there.
func alarmEvents(t *testing.T, st *store.Store, typ string) int {
	t.Helper()
	evs, err := st.Events.List(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		var a struct{ Type string }
		if ev.Type == "alarm" && json.Unmarshal(ev.Payload, &a) == nil && a.Type == typ {
			n++
		}
	}
	return n
}

// acknowledge acknowledges a as the household does on the Alerts screen.
func acknowledge(t *testing.T, st *store.Store, a store.Alarm) {
	t.Helper()
	if _, err := st.Alarms.Ack(context.Background(), a.ID); err != nil {
		t.Fatal(err)
	}
}

// TestAConfirmedRepinRaisesTheCertificateAlarmOnce is M5c §3.4's first
// alarm: router_certificate_changed, keyed by the new fingerprint, with the
// old and the new one, the certificate's name and who vouched for it. It is
// raised once per confirmed re-pin, pushed, and mirrored into the timeline.
// The same report again raises nothing new; a re-pin to another certificate
// raises its own.
func TestAConfirmedRepinRaisesTheCertificateAlarmOnce(t *testing.T) {
	e, st := testEngine(t)
	reportTrust(t, e, confirmedCert(trustPin, trustNewCert))
	got := trustAlarms(t, st, "router_certificate_changed")
	if len(got) != 1 || got[0].DedupeKey != trustNewCert || got[0].State != "new" {
		t.Fatalf("router_certificate_changed alarms %+v, want one, new, keyed by the new fingerprint", got)
	}
	want := map[string]string{"previous": trustPin, "current": trustNewCert, "certificate": "aw-rest", "confirmedBy": "ssh"}
	if p := payloadOf(t, got[0]); !maps.Equal(p, want) {
		t.Errorf("payload %v, want %v", p, want)
	}
	if pushed := pushedOf(e, "router_certificate_changed"); len(pushed) != 1 || pushed[0].ID != got[0].ID {
		t.Errorf("pushed %+v, want the one alarm", pushed)
	}
	if n := alarmEvents(t, st, "router_certificate_changed"); n != 1 {
		t.Errorf("%d alarm events in the timeline, want one", n)
	}

	reportTrust(t, e, confirmedCert(trustPin, trustNewCert))
	if got := trustAlarms(t, st, "router_certificate_changed"); len(got) != 1 {
		t.Errorf("the same re-pin reported again left %d alarms, want the one", len(got))
	}
	if pushed := pushedOf(e, "router_certificate_changed"); len(pushed) != 0 {
		t.Errorf("the same re-pin reported again pushed %+v, want nothing", pushed)
	}

	reportTrust(t, e, confirmedCert(trustNewCert, trustNewCert2))
	got = trustAlarms(t, st, "router_certificate_changed")
	if len(got) != 2 || got[0].DedupeKey != trustNewCert2 || payloadOf(t, got[0])["previous"] != trustNewCert {
		t.Fatalf("after a second re-pin: %+v, want a second alarm keyed by the newer fingerprint", got)
	}
	if pushed := pushedOf(e, "router_certificate_changed"); len(pushed) != 1 || pushed[0].ID != got[0].ID {
		t.Errorf("the second re-pin pushed %+v, want its alarm", pushed)
	}
	if open := trustAlarms(t, st, "router_identity_unconfirmed"); len(open) != 0 {
		t.Errorf("a confirmed re-pin raised %+v, want no identity alarm", open)
	}
}

// TestAnUnconfirmedEpisodeRaisesTheIdentityAlarm is M5c §3.4's second
// alarm: router_identity_unconfirmed, keyed by the cause, a colon and the
// presented fingerprint, with the cause, both fingerprints and the host. It
// is pushed and mirrored into the timeline once; the next check's same
// report, while the alarm is still new, adds nothing.
func TestAnUnconfirmedEpisodeRaisesTheIdentityAlarm(t *testing.T) {
	e, st := testEngine(t)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	got := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(got) != 1 || got[0].DedupeKey != "ssh_unreachable:"+trustNewCert || got[0].State != "new" {
		t.Fatalf("router_identity_unconfirmed alarms %+v, want one, new, keyed ssh_unreachable:<presented>", got)
	}
	want := map[string]string{"cause": "ssh_unreachable", "presented": trustNewCert, "pinned": trustPin, "host": trustRouter}
	if p := payloadOf(t, got[0]); !maps.Equal(p, want) {
		t.Errorf("payload %v, want %v", p, want)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 1 || pushed[0].ID != got[0].ID {
		t.Errorf("pushed %+v, want the one alarm", pushed)
	}
	if n := alarmEvents(t, st, "router_identity_unconfirmed"); n != 1 {
		t.Errorf("%d alarm events in the timeline, want one", n)
	}

	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	if got := trustAlarms(t, st, "router_identity_unconfirmed"); len(got) != 1 || got[0].State != "new" {
		t.Errorf("the next check's same report left %+v, want the one alarm, still new", got)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 0 {
		t.Errorf("the next check's same report pushed %+v, want nothing", pushed)
	}
}

// TestAnAcknowledgedIdentityAlarmStaysQuiet is §5.1's first transition: an
// unchanged cause stays quiet once it is acknowledged. The next check
// raises nothing and pushes nothing, and the alarm stays acknowledged.
func TestAnAcknowledgedIdentityAlarmStaysQuiet(t *testing.T) {
	e, st := testEngine(t)
	reportTrust(t, e, unconfirmedCert("auth_refused", trustNewCert))
	first := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(first) != 1 {
		t.Fatalf("the first check raised %+v, want one alarm", first)
	}
	acknowledge(t, st, first[0])
	pushedAlarms(e)

	reportTrust(t, e, unconfirmedCert("auth_refused", trustNewCert))
	got := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(got) != 1 || got[0].ID != first[0].ID || got[0].State != "acknowledged" || got[0].DedupeKey != first[0].DedupeKey {
		t.Errorf("after the next check: %+v, want the one alarm, still acknowledged", got)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 0 {
		t.Errorf("the next check pushed %+v, want nothing: the household acknowledged it", pushed)
	}
}

// TestANewCauseRetiresTheIdentityAlarmAndPushesAgain is §5.1's second
// transition, for the cause: the old alarm closes, and the new one pushes.
func TestANewCauseRetiresTheIdentityAlarmAndPushesAgain(t *testing.T) {
	e, st := testEngine(t)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	pushedAlarms(e)
	reportTrust(t, e, unconfirmedCert("auth_refused", trustNewCert))
	got := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(got) != 2 {
		t.Fatalf("alarms %+v, want the old one and the new one", got)
	}
	if got[1].State != "acknowledged" || got[1].DedupeKey != "retired:ssh_unreachable:"+trustNewCert {
		t.Errorf("the old alarm is %s under %q, want it acknowledged and retired", got[1].State, got[1].DedupeKey)
	}
	if got[0].State != "new" || got[0].DedupeKey != "auth_refused:"+trustNewCert {
		t.Errorf("the new alarm is %s under %q, want it new, keyed auth_refused:<presented>", got[0].State, got[0].DedupeKey)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 1 || pushed[0].ID != got[0].ID {
		t.Errorf("pushed %+v, want the new alarm", pushed)
	}
}

// TestANewPresentedCertificateRetiresTheIdentityAlarmAndPushesAgain is
// §5.1's second transition, for the presented certificate: the same cause
// for another certificate closes the old alarm, acknowledged or not, and
// pushes the new one.
func TestANewPresentedCertificateRetiresTheIdentityAlarmAndPushesAgain(t *testing.T) {
	e, st := testEngine(t)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	first := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(first) != 1 {
		t.Fatalf("the first check raised %+v, want one alarm", first)
	}
	acknowledge(t, st, first[0])
	pushedAlarms(e)
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert2))
	got := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(got) != 2 {
		t.Fatalf("alarms %+v, want the old one and the new one", got)
	}
	if got[1].DedupeKey != "retired:ssh_unreachable:"+trustNewCert {
		t.Errorf("the old alarm is under %q, want it retired", got[1].DedupeKey)
	}
	if got[0].State != "new" || got[0].DedupeKey != "ssh_unreachable:"+trustNewCert2 {
		t.Errorf("the new alarm is %s under %q, want it new, keyed by the newer certificate", got[0].State, got[0].DedupeKey)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 1 || pushed[0].ID != got[0].ID {
		t.Errorf("pushed %+v, want the new alarm", pushed)
	}
}

// TestTheIdentityAlarmClosesWhenItsEpisodeEnds is §3.3's "When an
// unconfirmed episode ends", one subtest per way it ends, and §5.1's third
// transition: the alarm closes without a push, and a cause that comes back
// afterwards pushes again.
func TestTheIdentityAlarmClosesWhenItsEpisodeEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  collect.RouterTrust
	}{
		{"a check finds the pinned certificate again", collect.RouterTrust{Kind: collect.TrustCertificate,
			State: collect.TrustMatches, Host: trustRouter, Pinned: trustPin, Presented: trustPin}},
		{"a check confirms", confirmedCert(trustPin, trustNewCert)},
		{"the router's connection moved past the episode", collect.RouterTrust{Kind: collect.TrustCertificate,
			State: collect.TrustEnded}},
		{"the router was disconnected or connected afresh", collect.RouterTrust{State: collect.TrustEnded}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st := testEngine(t)
			reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
			pushedAlarms(e)
			reportTrust(t, e, tc.end)
			got := trustAlarms(t, st, "router_identity_unconfirmed")
			if len(got) != 1 || got[0].State != "acknowledged" || got[0].DedupeKey != "retired:ssh_unreachable:"+trustNewCert {
				t.Fatalf("after the episode ended: %+v, want the alarm acknowledged and retired", got)
			}
			if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 0 {
				t.Errorf("the end pushed %+v, want nothing", pushed)
			}
			reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
			got = trustAlarms(t, st, "router_identity_unconfirmed")
			if len(got) != 2 || got[0].State != "new" || got[0].DedupeKey != "ssh_unreachable:"+trustNewCert {
				t.Errorf("the cause came back: %+v, want a new alarm", got)
			}
			if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 1 {
				t.Errorf("the cause came back and pushed %+v, want one push", pushed)
			}
		})
	}
}

// TestTheNextCheckRetiresAnOrphanedIdentityAlarm is §5.1's fourth
// transition: an alarm left open under an old key, by a check that failed
// in the store part of the way through, is retired by the next check.
func TestTheNextCheckRetiresAnOrphanedIdentityAlarm(t *testing.T) {
	e, st := testEngine(t)
	if _, raised, err := st.Alarms.Raise(context.Background(), store.NewAlarm{Type: "router_identity_unconfirmed",
		DedupeKey: "ssh_unreachable:" + trustNewCert2, At: time.Now()}); err != nil || !raised {
		t.Fatalf("seeding the orphan: %v %v", raised, err)
	}
	reportTrust(t, e, unconfirmedCert("answer_unreadable", trustNewCert))
	got := trustAlarms(t, st, "router_identity_unconfirmed")
	if len(got) != 2 {
		t.Fatalf("alarms %+v, want the orphan and the current one", got)
	}
	if got[1].State != "acknowledged" || got[1].DedupeKey != "retired:ssh_unreachable:"+trustNewCert2 {
		t.Errorf("the orphan is %s under %q, want it acknowledged and retired", got[1].State, got[1].DedupeKey)
	}
	if got[0].State != "new" || got[0].DedupeKey != "answer_unreadable:"+trustNewCert {
		t.Errorf("the current alarm is %s under %q, want it new", got[0].State, got[0].DedupeKey)
	}
}

// TestBothPinsUnconfirmedKeepOneIdentityAlarm: the watch keeps one episode
// per pin, and both can be unconfirmed at once. The household has one
// identity alarm, the certificate's while it has one, and the rechecks of
// both pins do not take turns retiring each other's alarm and pushing
// their own. When the certificate's episode ends, the host key's alarm is
// raised; one pin's end leaves the other pin's alarm alone.
func TestBothPinsUnconfirmedKeepOneIdentityAlarm(t *testing.T) {
	e, st := testEngine(t)
	hostKey := collect.RouterTrust{Kind: collect.TrustHostKey, State: collect.TrustUnconfirmed, Cause: "hostkey_changed",
		Host: trustRouter, Pinned: trustHostKey, Presented: trustHostKey2}
	open := func() []store.Alarm {
		t.Helper()
		var out []store.Alarm
		for _, a := range trustAlarms(t, st, "router_identity_unconfirmed") {
			if a.State == "new" {
				out = append(out, a)
			}
		}
		return out
	}
	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
	reportTrust(t, e, hostKey)
	for range 3 {
		reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert))
		reportTrust(t, e, hostKey)
	}
	if got := open(); len(got) != 1 || got[0].DedupeKey != "ssh_unreachable:"+trustNewCert {
		t.Fatalf("open identity alarms %+v, want the certificate's alone", got)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 1 {
		t.Errorf("both pins' rechecks pushed %d times, want once", len(pushed))
	}

	reportTrust(t, e, collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustMatches,
		Host: trustRouter, Pinned: trustPin, Presented: trustPin})
	got := open()
	if len(got) != 1 || got[0].DedupeKey != "hostkey_changed:"+trustHostKey2 {
		t.Fatalf("after the certificate's episode ended: %+v, want the host key's alarm", got)
	}
	want := map[string]string{"cause": "hostkey_changed", "presented": trustHostKey2, "pinned": trustHostKey, "host": trustRouter}
	if p := payloadOf(t, got[0]); !maps.Equal(p, want) {
		t.Errorf("payload %v, want %v", p, want)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 1 {
		t.Errorf("the host key's alarm was pushed %d times, want once", len(pushed))
	}

	reportTrust(t, e, unconfirmedCert("ssh_unreachable", trustNewCert2))
	reportTrust(t, e, collect.RouterTrust{Kind: collect.TrustHostKey, State: collect.TrustMatches,
		Host: trustRouter, Pinned: trustHostKey})
	if got := open(); len(got) != 1 || got[0].DedupeKey != "ssh_unreachable:"+trustNewCert2 {
		t.Errorf("after the host key's episode ended: %+v, want the certificate's alarm left open", got)
	}
	pushedAlarms(e)
	reportTrust(t, e, collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustEnded})
	if got := open(); len(got) != 0 {
		t.Errorf("after both episodes ended: %+v, want no identity alarm open", got)
	}
	if pushed := pushedOf(e, "router_identity_unconfirmed"); len(pushed) != 0 {
		t.Errorf("the ends pushed %+v, want nothing", pushed)
	}
}

// TestARefusedRESTFailureHoldsLostContact: while the router's identity alarm
// is open and the latest REST failure is a refused password, the router
// answers and only Amberwall's sign-in fails, so "Lost contact with the
// router" would be false. It is held back, as for a certificate mismatch.
// Without the alarm, or once the router stops answering, it comes as usual.
func TestARefusedRESTFailureHoldsLostContact(t *testing.T) {
	refused := collect.RouterTrust{Kind: collect.TrustHostKey, State: collect.TrustUnconfirmed, Cause: "password_refused",
		Host: trustRouter, Pinned: trustHostKey}
	for _, tc := range []struct {
		name     string
		card     bool
		failures []collect.RESTFailure
		held     bool
	}{
		{"the sign-in card open and a refused password", true, []collect.RESTFailure{{Refused: true}}, true},
		{"a refused password, with no card", false, []collect.RESTFailure{{Refused: true}}, false},
		{"the card open, then the router stops answering", true, []collect.RESTFailure{{Refused: true}, {}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st := testEngine(t)
			gapPoll(t, e, gapStart)
			if tc.card {
				reportTrust(t, e, refused)
			}
			for _, f := range tc.failures {
				obs := collect.Observation{Kind: collect.KindRESTFailure, At: time.Now(), RESTFailure: &f}
				if err := e.Process(context.Background(), obs); err != nil {
					t.Fatal(err)
				}
			}
			for _, after := range []time.Duration{3 * time.Minute, time.Hour} {
				gapTick(t, e, gapStart.Add(after))
			}
			got := lostContactAlarms(t, st)
			if tc.held && len(got) != 0 {
				t.Errorf("Lost contact alarms %+v, want none while the sign-in card is open", got)
			}
			if !tc.held && (len(got) != 1 || got[0].State != "new") {
				t.Errorf("Lost contact alarms %+v, want one, new", got)
			}
		})
	}
}
