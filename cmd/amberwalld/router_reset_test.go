package main

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// resetClock is the manager's clock in these tests: the router's web port
// has refused for as long as the test says, with no waiting.
type resetClock struct {
	mu    sync.Mutex
	start time.Time
	at    time.Time
}

func newResetClock() *resetClock {
	t0 := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	return &resetClock{start: t0, at: t0}
}

func (c *resetClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

// set moves the clock to d after the test's start.
func (c *resetClock) set(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.start.Add(d)
}

// webPortClosed is a REST call's error when the router's web port refuses
// the connection, as on a router reset to its defaults: a real client's call
// to a port nothing listens on.
func webPortClosed(t *testing.T) error {
	t.Helper()
	c, err := routeros.NewREST(routeros.RESTConfig{Host: closedAddr(t), User: "amberwall", Password: "pw",
		Fingerprint: trustPinned})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Print(context.Background(), "system/identity", nil)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("a call to a closed port = %v, want a refused connection", err)
	}
	return err
}

// newResetRig is the trust rig on the manager's clock, with a router whose
// web port refuses every REST call's connection.
func newResetRig(t *testing.T) (*trustRig, *resetClock) {
	t.Helper()
	r := newTrustRig(t)
	clock := newResetClock()
	r.m.now = clock.now
	refused := webPortClosed(t)
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return failingClient{err: refused}, nil }
	return r, clock
}

// refusedAt is one REST call through the watched client at d after the
// test's start, which the router's web port refuses.
func (r *trustRig) refusedAt(clock *resetClock, d time.Duration) {
	r.t.Helper()
	clock.set(d)
	if err := r.call(); !errors.Is(err, syscall.ECONNREFUSED) {
		r.t.Fatalf("the REST call at %v = %v, want a refused connection", d, err)
	}
}

// checkedEpisodes is every episode the worker ran the check for.
type checkedEpisodes struct {
	mu  sync.Mutex
	eps []trustEpisode
}

// recordChecks records each episode the worker checks, then runs the real
// check. Call it before the manager starts.
func recordChecks(r *trustRig) *checkedEpisodes {
	rec := &checkedEpisodes{}
	check := r.m.check
	r.m.check = func(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
		rec.mu.Lock()
		rec.eps = append(rec.eps, ep)
		rec.mu.Unlock()
		return check(ctx, ep, conn)
	}
	return rec
}

func (c *checkedEpisodes) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.eps)
}

// TestAWebPortThatKeepsRefusingStartsAHostKeyCheck: every REST call is
// refused a connection, as on a router reset to its defaults. Once the
// refusals have lasted the engine's gap, two minutes, the next one hands the
// worker a check of the pinned SSH host key, and while they last, one more at
// most every five minutes. A call that answers, or fails any other way,
// starts the count again. A reset, a timeout, an unreachable host and a
// refused password are not refusals. A router set from the environment has
// no host key to check.
func TestAWebPortThatKeepsRefusingStartsAHostKeyCheck(t *testing.T) {
	st, eng := openTestStore(t)
	refused := webPortClosed(t)
	reset := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	timedOut := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	unreachable := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}
	type call struct {
		at  time.Duration
		err error
	}
	for _, tc := range []struct {
		name   string
		sshFP  string
		calls  []call
		handed []time.Duration // when a call handed the worker a check
	}{
		{"refused for less than two minutes", "k1",
			[]call{{0, refused}, {time.Minute, refused}, {2*time.Minute - time.Second, refused}}, nil},
		{"refused for two minutes", "k1",
			[]call{{0, refused}, {time.Minute, refused}, {2 * time.Minute, refused}},
			[]time.Duration{2 * time.Minute}},
		{"an answer starts the count again", "k1",
			[]call{{0, refused}, {time.Minute, nil}, {90 * time.Second, refused}, {3 * time.Minute, refused},
				{3*time.Minute + 30*time.Second, refused}},
			[]time.Duration{3*time.Minute + 30*time.Second}},
		{"another failure starts the count again", "k1",
			[]call{{0, refused}, {time.Minute, errNoAnswer}, {90 * time.Second, refused}, {3 * time.Minute, refused},
				{3*time.Minute + 30*time.Second, refused}},
			[]time.Duration{3*time.Minute + 30*time.Second}},
		{"a connection reset is not a refusal", "k1",
			[]call{{0, reset}, {2 * time.Minute, reset}, {3 * time.Minute, reset}}, nil},
		{"a timeout is not a refusal", "k1",
			[]call{{0, timedOut}, {2 * time.Minute, timedOut}, {3 * time.Minute, timedOut}}, nil},
		{"an unreachable host is not a refusal", "k1",
			[]call{{0, unreachable}, {2 * time.Minute, unreachable}, {3 * time.Minute, unreachable}}, nil},
		{"a refused password is not a refused connection", "k1",
			[]call{{0, errRefused}, {2 * time.Minute, errRefused}, {3 * time.Minute, errRefused}}, nil},
		{"again every five minutes while the refusals last", "k1",
			[]call{{0, refused}, {2 * time.Minute, refused}, {2*time.Minute + 10*time.Second, refused},
				{7*time.Minute - time.Second, refused}, {7 * time.Minute, refused}, {12 * time.Minute, refused}},
			[]time.Duration{2 * time.Minute, 7 * time.Minute, 12 * time.Minute}},
		{"a new run of refusals waits for the five minutes too", "k1",
			[]call{{0, refused}, {2 * time.Minute, refused}, {150 * time.Second, nil}, {3 * time.Minute, refused},
				{5 * time.Minute, refused}, {7 * time.Minute, refused}},
			[]time.Duration{2 * time.Minute, 7 * time.Minute}},
		{"a router set from the environment", "",
			[]call{{0, refused}, {2 * time.Minute, refused}, {10 * time.Minute, refused}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newRouterManager(st, eng) // not started: a check waits in the slot
			clock := newResetClock()
			m.now = clock.now
			var handed []time.Duration
			for _, c := range tc.calls {
				clock.set(c.at)
				m.noteREST(trustRigHost, tc.sshFP, c.err)
				select {
				case ep := <-m.mismatches:
					if ep.refused && routeros.IsUnauthorized(c.err) {
						break // the refused password's own episode
					}
					if ep.kind != hostKeyEpisode || ep.host != trustRigHost || ep.pinned != tc.sshFP || ep.refused || !ep.closed {
						t.Errorf("the call at %v handed %+v, want a closed web port's check of the pinned host key %q", c.at, ep, tc.sshFP)
					}
					handed = append(handed, c.at)
				default:
				}
			}
			if !slices.Equal(handed, tc.handed) {
				t.Errorf("checks handed at %v, want %v", handed, tc.handed)
			}
		})
	}
}

// TestAClosedWebPortsCheckThatFindsTheSlotFullComesWithTheNextRefusal: the
// worker's slot holds another mismatch when two minutes of refusals would
// hand it the check. The next refusal hands it, not one five minutes later.
func TestAClosedWebPortsCheckThatFindsTheSlotFullComesWithTheNextRefusal(t *testing.T) {
	st, eng := openTestStore(t)
	refused := webPortClosed(t)
	m := newRouterManager(st, eng) // not started: a check waits in the slot
	clock := newResetClock()
	m.now = clock.now
	m.noteREST(trustRigHost, "k1", refused)
	other := rigCertEpisode(trustPresented)
	m.noteMismatch(other)
	clock.set(2 * time.Minute)
	m.noteREST(trustRigHost, "k1", refused)
	select {
	case ep := <-m.mismatches:
		if ep != other {
			t.Fatalf("the slot held %+v, want the other mismatch", ep)
		}
	default:
		t.Fatal("the slot was empty, want the other mismatch in it")
	}
	clock.set(2*time.Minute + 10*time.Second)
	m.noteREST(trustRigHost, "k1", refused)
	select {
	case ep := <-m.mismatches:
		if ep.kind != hostKeyEpisode || ep.host != trustRigHost || ep.pinned != "k1" || ep.refused || !ep.closed {
			t.Errorf("handed %+v, want a closed web port's check of the pinned host key", ep)
		}
	default:
		t.Error("the refusal after the full slot handed the worker nothing")
	}
}

// TestAResetRouterRaisesTheCardWithSetUpAgain: someone resets the router
// behind Amberwall's back. Its web port refuses every connection, and its
// secure shell presents a new host key. Two minutes of refusals start a
// check of the pinned host key, which concludes hostkey_changed: the trust
// card, which offers Set up again, and one identity push. Nothing is checked
// before the two minutes, and while the card stays, the refusals after it
// check nothing more.
func TestAResetRouterRaisesTheCardWithSetUpAgain(t *testing.T) {
	r, clock := newResetRig(t)
	checks := recordChecks(r)
	p := startTrustPipe(r)
	r.connect()
	reset := sshtest.Start(t, "unused") // the router's secure shell after the reset
	r.sshAddr.Store(reset.Addr)

	r.refusedAt(clock, 0)
	r.refusedAt(clock, 2*time.Minute-time.Second)
	r.settle()
	if n := checks.count(); n != 0 {
		t.Fatalf("%d checks after refusals for less than two minutes, want none", n)
	}
	r.refusedAt(clock, 2*time.Minute)
	c := r.conclusion(hostKeyEpisode)
	want := trustOutcome{state: trustUnconfirmed, cause: causeHostKeyChanged, presented: reset.HostKeyFingerprint}
	if c.outcome != want || c.episode.host != trustRigHost || c.episode.pinned != r.srv.HostKeyFingerprint {
		t.Fatalf("concluded %+v for %+v, want %+v for the pinned host key", c.outcome, c.episode, want)
	}
	if info := r.m.trustInfo(); info.State != api.TrustUnconfirmed || info.Cause != "hostkey_changed" ||
		info.Presented != reset.HostKeyFingerprint {
		t.Errorf("trust = %+v, want unconfirmed, hostkey_changed, with the new host key", info)
	}
	p.flush()
	got := openIdentityAlarms(t, r.st)
	if len(got) != 1 || got[0].DedupeKey != "hostkey_changed:"+reset.HostKeyFingerprint {
		t.Fatalf("open identity alarms %+v, want one, keyed hostkey_changed:%s", got, reset.HostKeyFingerprint)
	}
	if n := len(p.pushed("router_identity_unconfirmed")); n != 1 {
		t.Errorf("router_identity_unconfirmed pushed %d times, want once", n)
	}
	r.refusedAt(clock, 7*time.Minute)
	r.settle()
	if n := checks.count(); n != 1 {
		t.Errorf("%d checks, want one: the card stays, and the refusals after it check nothing more", n)
	}
}

// TestAClosedWebPortsCheckConcludesOnlyAChangedHostKey: the check two minutes
// of refusals start raises the card only when the router's secure shell
// presents another host key. Every other way it ends concludes nothing and
// raises no card: a router that is still starting, or one whose web service
// was turned off, was not reset. In any other check, a secure shell that
// refuses or never answers is ssh_unreachable, and that card offers Set up
// again too.
func TestAClosedWebPortsCheckConcludesOnlyAChangedHostKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(r *trustRig)
	}{
		{"the secure shell refuses the connection", func(r *trustRig) { r.sshAddr.Store(closedAddr(r.t)) }},
		{"the secure shell never answers", func(r *trustRig) {
			addr, _ := stallSSH(r.t)
			r.sshAddr.Store(addr)
			r.m.trustBound = 500 * time.Millisecond
		}},
		{"the secure shell presents the pinned host key", func(*trustRig) {}},
		{"the secure shell refuses Amberwall's key", func(r *trustRig) { r.srv.RejectKeys = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, clock := newResetRig(t)
			checks := recordChecks(r)
			p := startTrustPipe(r)
			r.connect()
			tc.setup(r)
			r.refusedAt(clock, 0)
			r.refusedAt(clock, 2*time.Minute)
			waitForCond(t, 5*time.Second, "the check", func() bool { return checks.count() == 1 })
			p.flush()
			if c, ok := r.m.lastTrust(hostKeyEpisode); ok {
				t.Errorf("the check concluded %+v, want nothing", c)
			}
			if info := r.m.trustInfo(); info.State != api.TrustOK {
				t.Errorf("trust = %+v, want ok: no card", info)
			}
			if got := openIdentityAlarms(t, r.st); len(got) != 0 {
				t.Errorf("open identity alarms %+v, want none", got)
			}
		})
	}
}

// TestAClosedWebPortIsCheckedAgainEveryFiveMinutes: while the router's web
// port keeps refusing and each check concludes nothing, the check runs again
// at most every five minutes: not 4m59s after the last one, and again at
// five minutes.
func TestAClosedWebPortIsCheckedAgainEveryFiveMinutes(t *testing.T) {
	r, clock := newResetRig(t)
	checks := recordChecks(r)
	r.start()
	r.connect()
	r.sshAddr.Store(closedAddr(t))
	for _, at := range []time.Duration{0, 2 * time.Minute, 2*time.Minute + 10*time.Second, 7*time.Minute - time.Second} {
		r.refusedAt(clock, at)
	}
	r.settle()
	if n := checks.count(); n != 1 {
		t.Fatalf("%d checks by 6m59s, want one, at 2m", n)
	}
	r.refusedAt(clock, 7*time.Minute)
	waitForCond(t, 5*time.Second, "the second check", func() bool { return checks.count() == 2 })
}

// TestThePinnedHostKeyEndsTheCardAClosedPortRaised: the card two minutes of
// refusals raised stays while the router's secure shell presents its new
// host key. Once the shell presents the pinned one again, as a router whose
// own backup was put back does, the next check ends the card, as it ends any
// host key's card. After that, the pinned key concludes nothing more.
func TestThePinnedHostKeyEndsTheCardAClosedPortRaised(t *testing.T) {
	r, clock := newResetRig(t)
	log := captureTrustLog(t)
	p := startTrustPipe(r)
	r.connect()
	reset := sshtest.Start(t, "unused")
	r.sshAddr.Store(reset.Addr)
	r.refusedAt(clock, 0)
	r.refusedAt(clock, 2*time.Minute)
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causeHostKeyChanged {
		t.Fatalf("concluded %+v, want hostkey_changed", c.outcome)
	}
	r.sshAddr.Store(r.srv.Addr)
	r.timers.waitArmed(t, trustRecheckEvery, 1)
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the card's end", func() bool { return r.m.trustInfo().State == api.TrustOK })
	p.flush()
	if got := openIdentityAlarms(t, r.st); len(got) != 0 {
		t.Errorf("open identity alarms %+v, want the card's closed", got)
	}
	r.refusedAt(clock, 7*time.Minute)
	r.settle()
	if n := strings.Count(log.String(), "a router trust check concluded"); n != 2 {
		t.Errorf("%d conclusions, want two: the card, and its end", n)
	}
}

// TestAClosedWebPortsCheckLeavesAnotherCardAlone: the router refused
// Amberwall's key, and that card is up. Then its web port refuses for two
// minutes, and the check finds the pinned host key, and a key that signs in
// again. It concludes nothing, so the card it did not raise stays.
func TestAClosedWebPortsCheckLeavesAnotherCardAlone(t *testing.T) {
	r, clock := newResetRig(t)
	checks := recordChecks(r)
	r.start()
	r.connect()
	r.srv.RejectKeys = true
	noteWithin(t, r.m, r.refusedEpisode())
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causeAuthRefused {
		t.Fatalf("concluded %+v, want auth_refused", c.outcome)
	}
	r.srv.RejectKeys = false
	r.refusedAt(clock, 0)
	r.refusedAt(clock, 2*time.Minute)
	waitForCond(t, 5*time.Second, "the closed port's check", func() bool { return checks.count() == 2 })
	r.settle()
	if info := r.m.trustInfo(); info.State != api.TrustUnconfirmed || info.Cause != "auth_refused" {
		t.Errorf("trust = %+v, want the auth_refused card still up", info)
	}
}

// TestAClosedWebPortWaitsForTheEnginesGap: the refusals must last the
// engine's gap, whatever it is set to.
func TestAClosedWebPortWaitsForTheEnginesGap(t *testing.T) {
	st, _ := openTestStore(t)
	m := newRouterManager(st, engine.New(st, engine.Config{GapAfter: 3 * time.Minute}))
	clock := newResetClock()
	m.now = clock.now
	refused := webPortClosed(t)
	for _, d := range []time.Duration{0, 2 * time.Minute, 3*time.Minute - time.Second} {
		clock.set(d)
		m.noteREST(trustRigHost, "k1", refused)
	}
	select {
	case ep := <-m.mismatches:
		t.Fatalf("handed %+v before the engine's gap of 3m", ep)
	default:
	}
	clock.set(3 * time.Minute)
	m.noteREST(trustRigHost, "k1", refused)
	select {
	case <-m.mismatches:
	default:
		t.Fatal("nothing handed once the refusals lasted the engine's gap of 3m")
	}
}

// TestCheckAgainOnAClosedWebPortsCardSaysTheRouterDidNotAnswer: the card two
// minutes of refusals raised is up, and now the router's secure shell
// refuses the connection too, as a router that is switched off does. Check
// again says the router didn't answer, and the card stays.
func TestCheckAgainOnAClosedWebPortsCardSaysTheRouterDidNotAnswer(t *testing.T) {
	r, clock := newResetRig(t)
	r.start()
	r.connect()
	reset := sshtest.Start(t, "unused")
	r.sshAddr.Store(reset.Addr)
	r.refusedAt(clock, 0)
	r.refusedAt(clock, 2*time.Minute)
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causeHostKeyChanged {
		t.Fatalf("concluded %+v, want hostkey_changed", c.outcome)
	}
	r.sshAddr.Store(closedAddr(t))
	if a := answerWithin(t, pressCheckAgain(r.m)); a.err != nil || a.res != (api.TrustCheck{State: api.CheckUnreachable}) {
		t.Errorf("Check again = %+v, %v; want unreachable: the router didn't answer", a.res, a.err)
	}
	if info := r.m.trustInfo(); info.State != api.TrustUnconfirmed || info.Cause != "hostkey_changed" {
		t.Errorf("trust = %+v, want the hostkey_changed card still up", info)
	}
}

// TestCheckAgainDuringAClosedWebPortsCheckChecksTheCard: a host key's card is
// up, and the router's secure shell presents the pinned key again. Check
// again is pressed while the check two minutes of refusals started signs in.
// That check is not the card's, so Check again checks the card itself, and
// the pinned key ends it.
func TestCheckAgainDuringAClosedWebPortsCheckChecksTheCard(t *testing.T) {
	r, clock := newResetRig(t)
	dialing := make(chan struct{}, 1)
	inner := routerSSHAddr
	routerSSHAddr = func(host string) string {
		select {
		case dialing <- struct{}{}:
		default:
		}
		return inner(host)
	}
	r.start()
	r.connect()
	other := sshtest.Start(t, "unused")
	r.sshAddr.Store(other.Addr)
	noteWithin(t, r.m, trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: r.srv.HostKeyFingerprint,
		presented: other.HostKeyFingerprint})
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causeHostKeyChanged {
		t.Fatalf("concluded %+v, want hostkey_changed", c.outcome)
	}
	<-dialing // the card's check reached the secure shell
	r.sshAddr.Store(r.srv.Addr)
	hold := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)
	r.srv.KeyStall = hold
	r.refusedAt(clock, 0)
	r.refusedAt(clock, 2*time.Minute)
	select {
	case <-dialing: // the closed port's check is signing in, and holds there
	case <-time.After(5 * time.Second):
		t.Fatal("the closed port's check never reached the secure shell")
	}
	done := pressCheckAgain(r.m)
	waitForCond(t, 5*time.Second, "Check again to wait for the worker", func() bool {
		return len(r.m.trustRequests) == 1
	})
	release()
	if a := answerWithin(t, done); a.err != nil || a.res != (api.TrustCheck{State: api.CheckMatches}) {
		t.Errorf("Check again = %+v, %v; want matches, its own check of the card", a.res, a.err)
	}
	if info := r.m.trustInfo(); info.State != api.TrustOK {
		t.Errorf("trust = %+v, want ok: the pinned key ended the card", info)
	}
}

// TestCheckAgainDuringTheRecheckOfAClosedWebPortsCardWaitsForIt: the card two
// minutes of refusals raised is up, and the router's secure shell stops
// answering. Check again pressed while the worker's recheck of that card
// signs in waits for the recheck and takes its answer: one check, not two.
func TestCheckAgainDuringTheRecheckOfAClosedWebPortsCardWaitsForIt(t *testing.T) {
	r, clock := newResetRig(t)
	checks := recordChecks(r)
	r.start()
	r.connect()
	reset := sshtest.Start(t, "unused")
	r.sshAddr.Store(reset.Addr)
	r.refusedAt(clock, 0)
	r.refusedAt(clock, 2*time.Minute)
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causeHostKeyChanged {
		t.Fatalf("concluded %+v, want hostkey_changed", c.outcome)
	}
	addr, accepted := stallSSH(t)
	r.sshAddr.Store(addr)
	r.m.trustBound = 2 * time.Second
	r.timers.waitArmed(t, trustRecheckEvery, 1)
	r.timers.fire(t, trustRecheckEvery)
	select {
	case <-accepted: // the recheck is signing in, and holds there
	case <-time.After(5 * time.Second):
		t.Fatal("the recheck never reached the secure shell")
	}
	done := pressCheckAgain(r.m)
	waitForCond(t, 5*time.Second, "Check again to wait for the worker", func() bool {
		return len(r.m.trustRequests) == 1
	})
	if a := answerWithin(t, done); a.err != nil || a.res != (api.TrustCheck{State: api.CheckUnreachable}) {
		t.Errorf("Check again = %+v, %v; want unreachable, the recheck's answer", a.res, a.err)
	}
	if n := checks.count(); n != 2 {
		t.Errorf("%d checks, want two: the one that raised the card, and the recheck Check again waited for", n)
	}
}
