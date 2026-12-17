package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The two kinds of failed REST call ⚑6 tells apart: the router answers with
// another certificate than the pinned one, or it does not answer at all.
var (
	errPresentsAnother = &routeros.CertificateMismatchError{Pinned: trustPinned, Presented: trustPresented}
	errNoAnswer        = errors.New("dial tcp 192.0.2.1:443: i/o timeout")
)

// failureReports is the kind of each report of a failed REST call m has
// queued for the engine: true for a certificate mismatch.
func failureReports(m *routerManager) []bool {
	m.reportsMu.Lock()
	defer m.reportsMu.Unlock()
	var out []bool
	for _, o := range m.reports {
		if o.Kind == collect.KindRESTFailure {
			out = append(out, o.RESTFailure.Mismatch)
		}
	}
	return out
}

// lostContactAlarms is every alarm of the REST half of telemetry_gap, "Lost
// contact with the router".
func lostContactAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	var out []store.Alarm
	for _, a := range routerAlarms(t, st, "telemetry_gap") {
		if a.DedupeKey == "telemetry" {
			out = append(out, a)
		}
	}
	return out
}

// TestTheDecoratorTellsTheEngineWhenTheKindOfTheLatestFailureChanges is
// ⚑6's "how the engine knows" (M5c §3.4). noteREST sees every REST call's
// result, and tells the engine each time the kind of the latest failure
// changes: a certificate mismatch, or any other failure. The engine starts
// at "no mismatch". A success is no failure, and changes nothing. noteREST
// runs on the pollers' goroutines, so it must never wait, and nothing drains
// this manager's reports.
func TestTheDecoratorTellsTheEngineWhenTheKindOfTheLatestFailureChanges(t *testing.T) {
	st, eng := openTestStore(t)
	for _, tc := range []struct {
		name    string
		results []error
		want    []bool
	}{
		{"a mismatch", []error{errPresentsAnother}, []bool{true}},
		{"the same kind again", []error{errPresentsAnother, errPresentsAnother, errPresentsAnother}, []bool{true}},
		{"the router stops answering", []error{errPresentsAnother, errNoAnswer}, []bool{true, false}},
		{"a mismatch again after that", []error{errPresentsAnother, errNoAnswer, errNoAnswer, errPresentsAnother},
			[]bool{true, false, true}},
		{"another kind first", []error{errNoAnswer}, nil},
		{"a success in between", []error{errPresentsAnother, nil, errPresentsAnother}, []bool{true}},
		{"a mismatch its caller wrapped", []error{fmt.Errorf("print /ip/arp: %w", errPresentsAnother)}, []bool{true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newRouterManager(st, eng)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for _, err := range tc.results {
					m.noteREST(trustRigHost, "", err)
				}
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("noteREST waited: it runs on the pollers' goroutines, and must never block")
			}
			if got := failureReports(m); !slices.Equal(got, tc.want) {
				t.Errorf("reported %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAMismatchWhileTheIdentityAlarmIsOpenClosesLostContact: the whole route,
// from a failed REST call to the engine. "Lost contact" is open when the
// check raises the identity alarm. The next REST call fails with a
// certificate mismatch, and the decorator tells the engine: the next tick
// closes "Lost contact", and it is not raised again while both hold.
func TestAMismatchWhileTheIdentityAlarmIsOpenClosesLostContact(t *testing.T) {
	r := newTrustRig(t)
	ctx := context.Background()
	t0 := time.Now()
	// A poll, then more than two minutes without one. Before the pipe
	// starts, so the test is the engine's only caller.
	if err := r.m.eng.Process(ctx, collect.Observation{Kind: collect.KindARP, At: t0}); err != nil {
		t.Fatal(err)
	}
	if err := r.m.eng.Tick(ctx, t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := lostContactAlarms(t, r.st); len(got) != 1 || got[0].State != "new" {
		t.Fatalf("before: Lost contact alarms %+v, want one, new", got)
	}
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	r.m.noteREST(trustRigHost, "", errPresentsAnother)
	p.flush()
	for _, after := range []time.Duration{3*time.Minute + 15*time.Second, time.Hour} {
		if err := r.m.eng.Tick(ctx, t0.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	if got := lostContactAlarms(t, r.st); len(got) != 1 || got[0].State != "acknowledged" {
		t.Fatalf("Lost contact alarms %+v, want the one already open closed, and no other", got)
	}
	if n := len(p.pushed("telemetry_gap")); n != 1 {
		t.Errorf("Lost contact pushed %d times, want once, before the check", n)
	}
}

// TestARouterThatStopsAnsweringLosesContactAsUsual: "Lost contact" is held
// back while the identity alarm is open and REST calls fail with a
// certificate mismatch. Then the router stops answering altogether. The
// decorator tells the engine, and "Lost contact" is raised two minutes after
// the last tick that held it back.
func TestARouterThatStopsAnsweringLosesContactAsUsual(t *testing.T) {
	r := newTrustRig(t)
	ctx := context.Background()
	t0 := time.Now()
	if err := r.m.eng.Process(ctx, collect.Observation{Kind: collect.KindARP, At: t0}); err != nil {
		t.Fatal(err)
	}
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	r.m.noteREST(trustRigHost, "", errPresentsAnother)
	p.flush()
	held := t0.Add(10 * time.Minute)
	if err := r.m.eng.Tick(ctx, held); err != nil {
		t.Fatal(err)
	}
	if got := lostContactAlarms(t, r.st); len(got) != 0 {
		t.Fatalf("Lost contact alarms %+v while it is held back, want none", got)
	}
	r.m.noteREST(trustRigHost, "", errNoAnswer)
	p.flush()
	if err := r.m.eng.Tick(ctx, held.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := lostContactAlarms(t, r.st); len(got) != 1 || got[0].State != "new" {
		t.Fatalf("Lost contact alarms %+v, want one, new: the router stopped answering", got)
	}
	if n := len(p.pushed("telemetry_gap")); n != 1 {
		t.Errorf("Lost contact pushed %d times, want once", n)
	}
}

// failureKinds is the kind of each report of a failed REST call m has
// queued for the engine: mismatch, refused or other.
func failureKinds(m *routerManager) []string {
	m.reportsMu.Lock()
	defer m.reportsMu.Unlock()
	var out []string
	for _, o := range m.reports {
		if o.Kind != collect.KindRESTFailure {
			continue
		}
		switch f := o.RESTFailure; {
		case f.Mismatch && f.Refused:
			out = append(out, "both")
		case f.Mismatch:
			out = append(out, "mismatch")
		case f.Refused:
			out = append(out, "refused")
		default:
			out = append(out, "other")
		}
	}
	return out
}

// TestARefusedPasswordIsAFailureOfItsOwnKind: a call the router refuses is a
// failure of its own kind, and the engine is told whenever the kind of the
// latest failure changes, as for a certificate mismatch. On a router with no
// pinned host key, one set from the environment, it is any other failure.
func TestARefusedPasswordIsAFailureOfItsOwnKind(t *testing.T) {
	st, eng := openTestStore(t)
	for _, tc := range []struct {
		name    string
		sshFP   string
		results []error
		want    []string
	}{
		{"a refusal", "k1", []error{errRefused}, []string{"refused"}},
		{"the same refusal again", "k1", []error{errRefused, errRefused, errRefused}, []string{"refused"}},
		{"a refusal, then a mismatch", "k1", []error{errRefused, errPresentsAnother}, []string{"refused", "mismatch"}},
		{"a mismatch, then a refusal", "k1", []error{errPresentsAnother, errRefused}, []string{"mismatch", "refused"}},
		{"a refusal, then no answer", "k1", []error{errRefused, errNoAnswer}, []string{"refused", "other"}},
		{"a refusal its caller wrapped", "k1", []error{fmt.Errorf("print /ip/arp: %w", errRefused)}, []string{"refused"}},
		{"a refusal on a router from the environment", "", []error{errPresentsAnother, errRefused},
			[]string{"mismatch", "other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newRouterManager(st, eng)
			for _, err := range tc.results {
				m.noteREST(trustRigHost, tc.sshFP, err)
			}
			if got := failureKinds(m); !slices.Equal(got, tc.want) {
				t.Errorf("reported %v, want %v", got, tc.want)
			}
		})
	}
}

// TestARefusedPasswordHoldsLostContact: the whole route, from a refused REST
// call to the engine. The check concludes password_refused, and the engine
// is told that the latest failure is a refused password: "Lost contact" is
// held back while the sign-in card is open, however long no poll answers.
func TestARefusedPasswordHoldsLostContact(t *testing.T) {
	r := newTrustRig(t)
	ctx := context.Background()
	t0 := time.Now()
	// A poll, before the pipe starts, so the test is the engine's only
	// caller.
	if err := r.m.eng.Process(ctx, collect.Observation{Kind: collect.KindARP, At: t0}); err != nil {
		t.Fatal(err)
	}
	p := startTrustPipe(r)
	r.connect()
	r.presented.Store(trustPinned)
	r.password.Store("changed-on-the-router")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call = %v, want the router's 401", err)
	}
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causePasswordRefused {
		t.Fatalf("concluded %+v, want password_refused", c.outcome)
	}
	p.flush()
	for _, after := range []time.Duration{3 * time.Minute, time.Hour} {
		if err := r.m.eng.Tick(ctx, t0.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	if got := lostContactAlarms(t, r.st); len(got) != 0 {
		t.Errorf("Lost contact alarms %+v while the sign-in card is open, want none", got)
	}
	if open := openIdentityAlarms(t, r.st); len(open) != 1 || open[0].DedupeKey != "password_refused:" {
		t.Errorf("open identity alarms %+v, want the refused password's", open)
	}
}
