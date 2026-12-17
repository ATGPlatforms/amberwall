package main

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The certificates the audit's certificate fix moves between (M5c §3.7): the
// one it makes, which its re-pin expects, and the one it replaces, which the
// rollback's re-pin expects back once the guard has put the change back.
const (
	repinNewName = "aw-rest-20260926"
	repinOldName = "aw-rest"
)

// repinDisagrees is the re-pin's refusal when the router's secure shell names
// another fingerprint than the one presented: §3.3's "disagrees", as a
// clause.
const repinDisagrees = "the router says it is using a different certificate from the one Amberwall was shown"

// vouchAs makes the router's secure shell say www-ssl serves the certificate
// name, whose fingerprint is fp.
func vouchAs(r *trustRig, fp, name string) {
	r.answer.Store(func() (string, int) { return "aw-www-ssl fp=" + fp + " name=" + name + "\r\n", 0 })
}

// newRepinRig is a trust rig in the middle of the audit's certificate fix:
// the router is stored, pinned to trustPinned, an apply is running (the fix's
// own), and the manager is started, so a re-pin that goes through relaunches
// the pollers.
func newRepinRig(t *testing.T) *trustRig {
	t.Helper()
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.busy.Store(true)
	return r
}

// autoRepins is every router.repin.auto row in the audit log.
func autoRepins(t *testing.T, st *store.Store) []store.AuditEntry {
	t.Helper()
	rows, err := st.Audit.List(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var auto []store.AuditEntry
	for _, row := range rows {
		if row.Action == "router.repin.auto" {
			auto = append(auto, row)
		}
	}
	return auto
}

// TestTheAuditFixRepinIsTheVerifiedCheck is M5c §3.7: RepinREST is the
// verified check, with an expected name. The pin moves only when the router's
// secure shell names the certificate the fix expects, with the fingerprint
// the router presents, and the rollback's re-pin, which expects the old
// certificate back, is verified the same way. The apply it is part of does
// not hold it up. The router is asked with connectMu free, and no Fetch
// carries a password. A re-pin that goes through is a confirmation, as the
// worker's is (§3.3): the pin, the records, the relaunch, the conclusion.
// Anything else fails closed and says why in the household's words: nothing
// is written, recorded, relaunched or concluded. Each is handed no pin to go
// back to, as the fix's own re-pin is: what a rollback that confirms the pin
// the fix began with reports is the owner's decision, tested below.
func TestTheAuditFixRepinIsTheVerifiedCheck(t *testing.T) {
	third, fourth := strings.Repeat("c", 64), strings.Repeat("d", 64)
	for _, tc := range []struct {
		name           string
		pin, presented string // the stored pin, and the certificate the router presents
		want           string // the name the re-pin expects
		setup          func(r *trustRig)
		err            string // "" when the re-pin goes through
		pinAfter       string // the pin a refusal leaves, when not pin
	}{
		{"the fix's: the new certificate, named and presented", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) { vouchAs(r, trustPresented, repinNewName) }, "", ""},
		{"the rollback's: the old certificate back", trustPresented, trustPinned, repinOldName,
			func(r *trustRig) { vouchAs(r, trustPinned, repinOldName) }, "", ""},
		{"the fix's: another name", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) { vouchAs(r, trustPresented, repinOldName) },
			`the router says its web service uses the certificate "aw-rest", not "aw-rest-20260926"`, ""},
		{"the rollback's: another name", trustPresented, trustPinned, repinOldName,
			func(r *trustRig) { vouchAs(r, trustPinned, repinNewName) },
			`the router says its web service uses the certificate "aw-rest-20260926", not "aw-rest"`, ""},
		{"the fix's: another fingerprint", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) { vouchAs(r, third, repinNewName) }, repinDisagrees, ""},
		{"the rollback's: another fingerprint", trustPresented, trustPinned, repinOldName,
			func(r *trustRig) { vouchAs(r, third, repinOldName) }, repinDisagrees, ""},
		{"the certificate moves between the Fetches", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) {
				vouchAs(r, trustPresented, repinNewName)
				r.fetchSeq <- trustPresented
				r.presented.Store(third)
			},
			"the router's web certificate changed while Amberwall was checking it", ""},
		{"the shell presents another host key", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) {
				vouchAs(r, trustPresented, repinNewName)
				storeTrustSSH(r.t, r.st, strings.Repeat("0", 64))
			},
			"the router's identity changed completely, as if it was reset or replaced", ""},
		{"the shell refuses Amberwall's key", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) {
				vouchAs(r, trustPresented, repinNewName)
				r.srv.RejectKeys = true
			},
			"the router no longer accepts Amberwall's key", ""},
		{"nothing answers at the secure shell", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) { r.sshAddr.Store(closedAddr(r.t)) },
			"Amberwall couldn't reach the router's secure shell to check", ""},
		{"the answer cannot be read", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) { unreadableAnswer(r) },
			"the router's answer couldn't be read", ""},
		{"the router's web service does not answer", trustPinned, trustPresented, repinNewName,
			func(*trustRig) {
				// The rig puts the Fetch back when the test ends.
				fetchRESTFingerprint = func(context.Context, string, string, string) (string, error) {
					return "", errors.New("dial tcp 192.0.2.1:443: connect: connection refused")
				}
			},
			"the router's web service didn't answer", ""},
		{"a Connect pins the router afresh while it is asked", trustPinned, trustPresented, repinNewName,
			func(r *trustRig) {
				vouchAs(r, trustPresented, repinNewName)
				r.onQuery.Store(func() {
					if err := r.st.Settings.Set(context.Background(), "router.rest_fingerprint", fourth); err != nil {
						r.t.Error(err)
					}
				})
			},
			"the router's connection changed while Amberwall was checking it", fourth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepinRig(t)
			storeTrustRouter(t, r.st, trustRigHost, tc.pin)
			r.presented.Store(tc.presented)
			tc.setup(r)

			err := r.m.repinREST(context.Background(), tc.want, "")
			if !r.m.connectMu.TryLock() {
				t.Error("connectMu is still held after the re-pin, want it let go")
			} else {
				r.m.connectMu.Unlock()
			}
			pws := r.fetches()
			for _, pw := range pws {
				if pw != "" {
					t.Errorf("a Fetch carried a password: %q", pws)
					break
				}
			}
			auto := autoRepins(t, r.st)
			c, concluded := r.m.lastTrust(certificateEpisode)
			if tc.err != "" {
				if err == nil || err.Error() != tc.err {
					t.Fatalf("repinREST = %v, want the refusal %q", err, tc.err)
				}
				want := tc.pin
				if tc.pinAfter != "" {
					want = tc.pinAfter
				}
				if pin := r.setting("router.rest_fingerprint"); pin != want {
					t.Errorf("router.rest_fingerprint = %q, want %q: a refused re-pin writes nothing", pin, want)
				}
				if pins := r.clientPins(); len(pins) != 0 {
					t.Errorf("REST clients built with pins %q, want no relaunch", pins)
				}
				if prev := r.setting("router.previous_rest_fingerprint"); prev != "" || len(auto) != 0 {
					t.Errorf("previous fingerprint %q, router.repin.auto rows %+v; want nothing recorded", prev, auto)
				}
				if concluded {
					t.Errorf("a refused re-pin concluded %+v", c)
				}
				return
			}
			if err != nil {
				t.Fatalf("repinREST = %v, want the re-pin to go through", err)
			}
			if pin := r.setting("router.rest_fingerprint"); pin != tc.presented {
				t.Errorf("router.rest_fingerprint = %q, want the confirmed %q", pin, tc.presented)
			}
			if pins := r.clientPins(); len(pins) != 1 || pins[0] != tc.presented || r.runner() == nil {
				t.Errorf("REST clients built with pins %q, runner %p; want the pollers relaunched on the new pin", pins, r.runner())
			}
			wantAuto := tc.pin + "→" + tc.presented + " certificate=" + tc.want
			if prev := r.setting("router.previous_rest_fingerprint"); prev != tc.pin || len(auto) != 1 || auto[0].Detail != wantAuto {
				t.Errorf("previous fingerprint %q, router.repin.auto rows %+v; want %q and one row with %q", prev, auto, tc.pin, wantAuto)
			}
			wantEp := trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: tc.pin, presented: tc.presented}
			wantOut := trustOutcome{state: trustConfirmed, presented: tc.presented, certificate: tc.want, previous: tc.pin}
			if !concluded || c.episode != wantEp || c.outcome != wantOut {
				t.Errorf("concluded %+v (%v), want %+v for %+v", c, concluded, wantOut, wantEp)
			}
			if len(pws) != 2 {
				t.Errorf("%d Fetches, want two", len(pws))
			}
			r.mu.Lock()
			free, taken := r.lockFree, r.lockTaken
			r.mu.Unlock()
			if free != 1 || taken != 0 {
				t.Errorf("the secure shell answered %d times with connectMu held, %d with it free; want once, free", taken, free)
			}
		})
	}
}

// TestTheAuditFixRepinLeavesThePinnedCertificateAlone: a router that presents
// the pinned certificate needs no re-pin, whatever name is expected. The
// rollback after a re-pin that was refused finds the old certificate still
// pinned, and so does one whose old name could not be read. Nothing is asked,
// written or relaunched, as a check's step 3 ends there (§3.2). A pin stored
// in capitals is the same pin. Each is handed the pin the fix began with, as
// reconcile hands the rollback's re-pin: the fix's own re-pin was refused, so
// that is still the pinned one, and nothing changes (ruling PW-67).
func TestTheAuditFixRepinLeavesThePinnedCertificateAlone(t *testing.T) {
	for _, tc := range []struct{ name, stored, want string }{
		{"the rollback's, expecting the old name", trustPinned, repinOldName},
		{"the rollback's, with the old name unknown", trustPinned, ""},
		{"the pin stored in capitals", strings.ToUpper(trustPinned), repinOldName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepinRig(t)
			storeTrustRouter(t, r.st, trustRigHost, tc.stored)
			r.presented.Store(trustPinned)
			if err := r.m.repinREST(context.Background(), tc.want, tc.stored); err != nil {
				t.Fatalf("repinREST = %v, want nothing to do", err)
			}
			if pws := r.fetches(); len(pws) != 1 || pws[0] != "" {
				t.Errorf("Fetches carried passwords %q, want one, with none", pws)
			}
			if n := r.queries(); n != 0 {
				t.Errorf("the secure shell was asked %d times, want never", n)
			}
			if pin := r.setting("router.rest_fingerprint"); pin != tc.stored {
				t.Errorf("router.rest_fingerprint = %q, want %q left as it was", pin, tc.stored)
			}
			if pins := r.clientPins(); len(pins) != 0 {
				t.Errorf("REST clients built with pins %q, want no relaunch", pins)
			}
			if auto := autoRepins(t, r.st); len(auto) != 0 {
				t.Errorf("router.repin.auto rows %+v, want none", auto)
			}
			if c, ok := r.m.lastTrust(certificateEpisode); ok {
				t.Errorf("concluded %+v, want nothing", c)
			}
		})
	}
}

// TestTheAuditFixRepinNeedsAName: a rollback whose old certificate's name is
// unknown (reconcile hands it "") has nothing to hold the router's answer
// to, so a router that presents another certificate is refused before it is
// asked.
func TestTheAuditFixRepinNeedsAName(t *testing.T) {
	r := newRepinRig(t)
	vouchAs(r, trustPresented, repinOldName)
	err := r.m.repinREST(context.Background(), "", trustPinned)
	if want := "Amberwall doesn't know which certificate the router should be using"; err == nil || err.Error() != want {
		t.Fatalf("repinREST = %v, want %q", err, want)
	}
	if n := r.queries(); n != 0 {
		t.Errorf("the secure shell was asked %d times, want never", n)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Errorf("router.rest_fingerprint = %q, want it unchanged", pin)
	}
}

// TestTheAuditFixRepinFailsClosedForAnEnvironmentRouter: a router set from
// AW_ROUTER_* has no key to check with, and never confirms (M5c §3.10). The
// re-pin is refused before anything is fetched or asked, and nothing is
// stored.
func TestTheAuditFixRepinFailsClosedForAnEnvironmentRouter(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.busy.Store(true)
	t.Setenv("AW_ROUTER_HOST", trustRigHost)
	t.Setenv("AW_ROUTER_FINGERPRINT", trustPinned)
	vouchAs(r, trustPresented, repinNewName)
	err := r.m.repinREST(context.Background(), repinNewName, "")
	if want := "this router's connection is set in the server's environment, so Amberwall can't check it"; err == nil || err.Error() != want {
		t.Fatalf("repinREST = %v, want %q", err, want)
	}
	if pws := r.fetches(); len(pws) != 0 {
		t.Errorf("%d Fetches, want none", len(pws))
	}
	if n := r.queries(); n != 0 {
		t.Errorf("the secure shell was asked %d times, want never", n)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != "" {
		t.Errorf("router.rest_fingerprint = %q, want nothing stored", pin)
	}
	if pins := r.clientPins(); len(pins) != 0 {
		t.Errorf("REST clients built with pins %q, want no relaunch", pins)
	}
}

// TestTheAuditFixRepinFailsClosedWhenItsContextEndsMidCheck: a re-pin whose
// context ends during the check has concluded nothing, and fails closed in
// the words Check again uses.
func TestTheAuditFixRepinFailsClosedWhenItsContextEndsMidCheck(t *testing.T) {
	r := newRepinRig(t)
	vouchAs(r, trustPresented, repinNewName)
	fetching := make(chan struct{}, 1)
	r.fetchWait.Store(fetching)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.m.repinREST(ctx, repinNewName, "") }()
	select {
	case <-fetching:
	case <-time.After(5 * time.Second):
		t.Fatal("the re-pin never fetched the router's certificate")
	}
	cancel()
	select {
	case err := <-done:
		if want := "Amberwall couldn't finish the check"; err == nil || err.Error() != want {
			t.Fatalf("repinREST = %v, want %q", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the re-pin went on after its context ended")
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Errorf("router.rest_fingerprint = %q, want it unchanged", pin)
	}
}

// TestTheAuditFixRepinWaitsForConnectMu is M5c §3.7's "It waits for the
// lock": when a background check, or a Connect, holds connectMu as the fix's
// re-pin gets there, the re-pin waits for it rather than failing, so the
// probe does not fail and the guard does not put the fix back. The router is
// asked first, and only then is the lock waited for.
func TestTheAuditFixRepinWaitsForConnectMu(t *testing.T) {
	r := newRepinRig(t)
	vouchAs(r, trustPresented, repinNewName)
	r.m.connectMu.Lock()
	held := true
	defer func() {
		if held {
			r.m.connectMu.Unlock()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- r.m.repinREST(context.Background(), repinNewName, "") }()
	waitForCond(t, 5*time.Second, "the re-pin's second Fetch", func() bool { return len(r.fetches()) == 2 })
	select {
	case err := <-done:
		t.Fatalf("repinREST = %v while connectMu was held, want it to wait", err)
	case <-time.After(200 * time.Millisecond):
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Fatalf("router.rest_fingerprint = %q while connectMu was held, want it unchanged", pin)
	}
	held = false
	r.m.connectMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("repinREST = %v once connectMu was free, want the re-pin to go through", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the re-pin never took connectMu once it was free")
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPresented {
		t.Errorf("router.rest_fingerprint = %q, want the confirmed %q", pin, trustPresented)
	}
}

// TestTheAuditFixRepinGivesUpWhenItsContextEnds: the wait is within the
// re-pin's context (M5c §3.7), the apply's. When it ends first (here it is
// cancelled; a deadline ends it the same way) the re-pin fails closed: no
// pin is written, and the lock stays with its holder.
func TestTheAuditFixRepinGivesUpWhenItsContextEnds(t *testing.T) {
	r := newRepinRig(t)
	vouchAs(r, trustPresented, repinNewName)
	r.m.connectMu.Lock()
	defer r.m.connectMu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.m.repinREST(ctx, repinNewName, "") }()
	waitForCond(t, 5*time.Second, "the re-pin's second Fetch", func() bool { return len(r.fetches()) == 2 })
	cancel()
	select {
	case err := <-done:
		if want := "the router's connection was still being changed when time ran out"; err == nil || err.Error() != want {
			t.Fatalf("repinREST = %v, want %q", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the re-pin went on waiting after its context ended")
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Errorf("router.rest_fingerprint = %q, want it unchanged", pin)
	}
	if pins := r.clientPins(); len(pins) != 0 {
		t.Errorf("REST clients built with pins %q, want no relaunch", pins)
	}
	if r.m.connectMu.TryLock() {
		r.m.connectMu.Unlock()
		t.Error("connectMu was free after the re-pin gave up, want it still held by its holder")
	}
}

// TestTheAuditFixRepinAfterACheckLastLookStillClosesTheAlarm is ruling
// PW-47's seam for the re-pin: a background check found that the router
// could not confirm, and took its last look at the router's settings just
// before the fix's re-pin swapped the pin. The re-pin's confirmation is
// reported after the check's conclusion, never before it, so the alarm the
// check raises ends closed, and the Router screen shows no card.
func TestTheAuditFixRepinAfterACheckLastLookStillClosesTheAlarm(t *testing.T) {
	r := newTrustRig(t)
	looked, report := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.m.beforeReport = func() {
		once.Do(func() {
			close(looked)
			<-report
		})
	}
	p := startTrustPipe(r)
	r.connect()
	unreadableAnswer(r)
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	select {
	case <-looked:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never reached its report")
	}
	// The fix's apply starts, and the router now names the certificate the
	// fix made.
	r.busy.Store(true)
	vouchAs(r, trustPresented, repinNewName)
	repinned := make(chan error, 1)
	go func() { repinned <- r.m.repinREST(context.Background(), repinNewName, "") }()
	// A re-pin that does not wait for the check's report returns now.
	var err error
	returned := false
	select {
	case err = <-repinned:
		returned = true
	case <-time.After(500 * time.Millisecond):
	}
	close(report)
	if !returned {
		select {
		case err = <-repinned:
		case <-time.After(5 * time.Second):
			t.Fatal("the re-pin never returned")
		}
	}
	if err != nil {
		t.Fatalf("repinREST = %v", err)
	}
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v, want the check's closed by the re-pin's confirmation", open)
	}
	if info := r.m.trustInfo(); info.State != api.TrustOK {
		t.Errorf("trust = %+v, want ok: the re-pin concluded last", info)
	}
}

// TestTheAuditFixRepinClosesTheIdentityAlarm: a re-pin that goes through is
// reported through the engine as the worker's confirmation is (M5c §3.3,
// §3.4): router_certificate_changed is raised, naming the certificate the fix
// expected, the identity alarm open about the certificate closes, and the
// Router screen's card goes.
func TestTheAuditFixRepinClosesTheIdentityAlarm(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	r.busy.Store(true)
	vouchAs(r, trustPresented, repinNewName)
	if err := r.m.repinREST(context.Background(), repinNewName, ""); err != nil {
		t.Fatalf("repinREST = %v", err)
	}
	p.flush()
	got := routerAlarms(t, r.st, "router_certificate_changed")
	want := map[string]string{"previous": trustPinned, "current": trustPresented, "certificate": repinNewName, "confirmedBy": "ssh"}
	if len(got) != 1 || got[0].DedupeKey != trustPresented || !maps.Equal(trustPayload(t, got[0]), want) {
		t.Fatalf("router_certificate_changed alarms %+v, want one, keyed by the new fingerprint, with %v", got, want)
	}
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v, want none: the router confirmed", open)
	}
	if info := r.m.trustInfo(); info.State != api.TrustOK {
		t.Errorf("trust = %+v, want ok: the card goes", info)
	}
}

// repinWithin is the re-pin with a context that ends after 5 s, as the
// tests' other waits do. Reconcile's rollback has no deadline, so a re-pin
// that could never take connectMu would otherwise hang the test.
func repinWithin(r *trustRig, want, pinnedBefore string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.m.repinREST(ctx, want, pinnedBefore)
}

// fixPutBack is the audit's certificate fix put back by the guard (M5c
// §3.7), with the engine behind the manager. The router was pinned to
// pinned when the fix began. The fix's own re-pin confirmed the certificate
// the fix made, trustPresented, so router_certificate_changed was raised for
// it and pushed. Then the guard put the change back: the router now
// presents back, which its secure shell names as the old certificate. The
// rollback's re-pin is the test's.
func fixPutBack(t *testing.T, pinned, back string) (*trustRig, *trustPipe) {
	t.Helper()
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	storeTrustRouter(t, r.st, trustRigHost, pinned)
	r.busy.Store(true)
	vouchAs(r, trustPresented, repinNewName)
	if err := repinWithin(r, repinNewName, ""); err != nil {
		t.Fatalf("the fix's re-pin = %v, want it to go through", err)
	}
	r.presented.Store(back)
	vouchAs(r, back, repinOldName)
	return r, p
}

// listedCertificateAlarms is every router_certificate_changed alarm the
// Alerts list shows: those still new, newest first.
func listedCertificateAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	listed, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: "router_certificate_changed", State: "new"})
	if err != nil {
		t.Fatal(err)
	}
	return listed
}

// TestTheAuditFixRepinBackToThePinBeforeTheFixRaisesNothing is the owner's
// decision on a fix the guard puts back (ruling PW-67). Reconcile hands the
// rollback's re-pin the fingerprint pinned before the fix began, and a
// re-pin that confirms it puts the router back on a certificate Amberwall
// trusted already: router_certificate_changed is not raised for it, and the
// household's phones get the fix's own push alone. A pin stored in capitals
// is the same pin. Only the alarm goes quiet: the swap is recorded as any
// other, with the pin, its router.repin.auto row and the previous
// fingerprint.
func TestTheAuditFixRepinBackToThePinBeforeTheFixRaisesNothing(t *testing.T) {
	for _, tc := range []struct{ name, pinned string }{
		{"the pin as the fix found it", trustPinned},
		{"the pin stored in capitals", strings.ToUpper(trustPinned)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, p := fixPutBack(t, tc.pinned, trustPinned)
			if err := repinWithin(r, repinOldName, tc.pinned); err != nil {
				t.Fatalf("the rollback's re-pin = %v, want it to go through", err)
			}
			p.flush()
			if got := routerAlarms(t, r.st, "router_certificate_changed"); len(got) != 1 || got[0].DedupeKey != trustPresented {
				t.Errorf("router_certificate_changed alarms %+v, want the fix's own alone", got)
			}
			if got := p.pushed("router_certificate_changed"); len(got) != 1 || got[0].DedupeKey != trustPresented {
				t.Errorf("pushed %+v, want the fix's own alone", got)
			}
			if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
				t.Errorf("router.rest_fingerprint = %q, want the confirmed %q", pin, trustPinned)
			}
			var rows []string
			for _, row := range autoRepins(t, r.st) {
				rows = append(rows, row.Detail)
			}
			want := []string{tc.pinned + "→" + trustPresented + " certificate=" + repinNewName,
				trustPresented + "→" + trustPinned + " certificate=" + repinOldName}
			slices.Sort(rows)
			slices.Sort(want)
			if prev := r.setting("router.previous_rest_fingerprint"); prev != trustPresented || !slices.Equal(rows, want) {
				t.Errorf("previous fingerprint %q, router.repin.auto rows %q; want %q and the rows %q", prev, rows, trustPresented, want)
			}
		})
	}
}

// TestTheAuditFixRepinBackToThePinBeforeTheFixRetiresTheFixsAlarm: the same
// rollback retires the alarm the fix's own re-pin raised, keyed by the
// certificate the fix made (ruling PW-67), so the Alerts list no longer
// shows it. It is acknowledged, not deleted: the history keeps it. An
// earlier change the household has not looked at yet stays listed.
func TestTheAuditFixRepinBackToThePinBeforeTheFixRetiresTheFixsAlarm(t *testing.T) {
	r, p := fixPutBack(t, trustPinned, trustPinned)
	earlier := strings.Repeat("e", 64)
	if _, _, err := r.st.Alarms.Raise(context.Background(), store.NewAlarm{Type: "router_certificate_changed",
		DedupeKey: earlier, At: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := repinWithin(r, repinOldName, trustPinned); err != nil {
		t.Fatalf("the rollback's re-pin = %v, want it to go through", err)
	}
	p.flush()
	if listed := listedCertificateAlarms(t, r.st); len(listed) != 1 || listed[0].DedupeKey != earlier {
		t.Errorf("router_certificate_changed alarms listed %+v, want the earlier one alone: the fix's retired", listed)
	}
	var fixs []store.Alarm
	for _, a := range routerAlarms(t, r.st, "router_certificate_changed") {
		if a.DedupeKey == trustPresented {
			fixs = append(fixs, a)
		}
	}
	if len(fixs) != 1 || fixs[0].State != "acknowledged" {
		t.Errorf("the fix's alarm %+v, want it kept, acknowledged", fixs)
	}
}

// TestTheAuditFixRepinBackToAnotherCertificateRaises: a rollback whose
// re-pin confirms any other fingerprint than the one pinned before the fix
// began raises router_certificate_changed as any confirmed re-pin does,
// because that certificate is new (ruling PW-67), and retires nothing. So
// does one Amberwall trusted before an earlier re-pin: the
// previous-fingerprint record names whatever the last swap replaced, which
// is not the pin the fix began with.
func TestTheAuditFixRepinBackToAnotherCertificateRaises(t *testing.T) {
	third := strings.Repeat("c", 64)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) (*trustRig, *trustPipe)
		from  string // the pin the rollback's re-pin replaces
	}{
		{"the fix's certificate was confirmed", func(t *testing.T) (*trustRig, *trustPipe) {
			return fixPutBack(t, trustPinned, third)
		}, trustPresented},
		{"the fix's certificate was refused, after an earlier re-pin", func(t *testing.T) (*trustRig, *trustPipe) {
			r := newTrustRig(t)
			p := startTrustPipe(r)
			r.connect()
			r.busy.Store(true)
			// An earlier re-pin replaced third with the pin the fix began with.
			if err := r.st.Settings.Set(context.Background(), "router.previous_rest_fingerprint", third); err != nil {
				t.Fatal(err)
			}
			vouchAs(r, trustPresented, repinOldName)
			if err := repinWithin(r, repinNewName, ""); err == nil {
				t.Fatal("the fix's re-pin went through, want it refused: the router named another certificate")
			}
			r.presented.Store(third)
			vouchAs(r, third, repinOldName)
			return r, p
		}, trustPinned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, p := tc.setup(t)
			p.flush()
			wantKeys := []string{third}
			for _, a := range listedCertificateAlarms(t, r.st) {
				wantKeys = append(wantKeys, a.DedupeKey)
			}
			if err := repinWithin(r, repinOldName, trustPinned); err != nil {
				t.Fatalf("the rollback's re-pin = %v, want it to go through", err)
			}
			p.flush()
			listed := listedCertificateAlarms(t, r.st)
			var keys []string
			for _, a := range listed {
				keys = append(keys, a.DedupeKey)
			}
			if !slices.Equal(keys, wantKeys) {
				t.Fatalf("router_certificate_changed alarms listed %q, want the rollback's above those listed before, %q", keys, wantKeys)
			}
			want := map[string]string{"previous": tc.from, "current": third, "certificate": repinOldName, "confirmedBy": "ssh"}
			if got := trustPayload(t, listed[0]); !maps.Equal(got, want) {
				t.Errorf("the rollback's alarm says %v, want %v", got, want)
			}
		})
	}
}
