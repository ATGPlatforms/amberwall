package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// pressed is one Check again's answer.
type pressed struct {
	res api.TrustCheck
	err error
}

// pressCheckAgain presses Check again on its own goroutine, as the Router
// screen's request does, and hands back where its answer will arrive.
func pressCheckAgain(m *routerManager) <-chan pressed {
	done := make(chan pressed, 1)
	go func() {
		res, err := m.CheckAgain(context.Background())
		done <- pressed{res, err}
	}()
	return done
}

// answerWithin waits for a Check again's answer, and fails the test if it
// has not come after 10 s. Nothing here waits for the 45 s bound.
func answerWithin(t *testing.T, done <-chan pressed) pressed {
	t.Helper()
	select {
	case a := <-done:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("Check again did not answer within 10 s")
	}
	return pressed{}
}

// askCheckAgain presses Check again and returns its answer, failing the test
// on an error.
func askCheckAgain(t *testing.T, m *routerManager) api.TrustCheck {
	t.Helper()
	a := answerWithin(t, pressCheckAgain(m))
	if a.err != nil {
		t.Fatalf("Check again = %v", a.err)
	}
	return a.res
}

// stallQuestion holds the router's shell on the question until release, and
// signals asking once it is asked. release also runs when the test ends, so
// a failing test never leaves the worker waiting.
func stallQuestion(r *trustRig) (asking <-chan struct{}, release func()) {
	ask, hold := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	r.t.Cleanup(release)
	r.onQuery.Store(func() {
		select {
		case ask <- struct{}{}:
		default:
		}
		<-hold
	})
	return ask, release
}

// waitAsked waits for the router's shell to be asked the question.
func waitAsked(t *testing.T, asking <-chan struct{}) {
	t.Helper()
	select {
	case <-asking:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never asked the router's shell")
	}
}

// routerTrust is the Router screen's trust, as Info reads it.
func routerTrust(t *testing.T, m *routerManager) api.TrustInfo {
	t.Helper()
	info, err := m.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return info.Trust
}

// sameTrust compares a TrustInfo with the want, the time aside.
func sameTrust(got, want api.TrustInfo) bool {
	got.CheckedAt, want.CheckedAt = nil, nil
	return got == want
}

// withoutPollers makes every later launch start no pollers: a REST client
// cannot be built. The check never builds one, so nothing but the watch's
// own work can start a check.
func withoutPollers() {
	newClient = func(routeros.RESTConfig) (routeros.Client, error) {
		return nil, errors.New("no pollers in this test")
	}
}

// TestCheckAgainWaitsFortyFiveSeconds: Check again's bound is M5c §3.6's 45
// s, and a new manager waits that long.
func TestCheckAgainWaitsFortyFiveSeconds(t *testing.T) {
	if checkAgainBound != 45*time.Second {
		t.Errorf("checkAgainBound = %v, want 45s", checkAgainBound)
	}
	st, eng := openTestStore(t)
	if m := newRouterManager(st, eng); m.checkBound != checkAgainBound {
		t.Errorf("a new manager's Check again waits %v, want %v", m.checkBound, checkAgainBound)
	}
}

// TestEachOutcomeHasCheckAgainsAnswer is ruling PW-48's mapping: every way a
// check can end is one of Check again's answers, given where the router's
// identity then stands. A check the router's connection moved past, or one
// that found the router busy, says "busy"; one that concluded nothing is an
// error.
func TestEachOutcomeHasCheckAgainsAnswer(t *testing.T) {
	ok := api.TrustInfo{State: api.TrustOK}
	keyOpen := api.TrustInfo{State: api.TrustUnconfirmed, Cause: "hostkey_changed"}
	for _, tc := range []struct {
		name string
		out  trustOutcome
		now  api.TrustInfo
		want api.TrustCheck
	}{
		{"the pinned certificate", trustOutcome{state: trustMatches}, ok, api.TrustCheck{State: api.CheckMatches}},
		{"a certificate the router confirmed", trustOutcome{state: trustConfirmed}, ok,
			api.TrustCheck{State: api.CheckConfirmed}},
		{"a cause", trustOutcome{state: trustUnconfirmed, cause: causeDisagrees},
			api.TrustInfo{State: api.TrustUnconfirmed, Cause: "disagrees"},
			api.TrustCheck{State: api.CheckUnconfirmed, Cause: "disagrees"}},
		{"the pinned certificate, with the host key still unconfirmed", trustOutcome{state: trustMatches}, keyOpen,
			api.TrustCheck{State: api.CheckUnconfirmed, Cause: "hostkey_changed"}},
		{"a confirmation, with the host key still unconfirmed", trustOutcome{state: trustConfirmed}, keyOpen,
			api.TrustCheck{State: api.CheckUnconfirmed, Cause: "hostkey_changed"}},
		{"an apply, a take-over or a taken connectMu", trustOutcome{state: trustBusy}, ok,
			api.TrustCheck{State: api.CheckBusy}},
		{"an episode the router's connection moved past", trustOutcome{state: trustStale}, ok,
			api.TrustCheck{State: api.CheckBusy}},
		{"a Fetch that failed", trustOutcome{state: trustUnreachable}, ok,
			api.TrustCheck{State: api.CheckUnreachable}},
	} {
		got, err := trustCheckOf(tc.out, tc.now)
		if err != nil || got != tc.want {
			t.Errorf("%s: answered %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	if got, err := trustCheckOf(trustOutcome{}, ok); err == nil {
		t.Errorf("a check that concluded nothing answered %+v, want an error", got)
	}
}

// TestTheRouterScreenShowsWhereTheRoutersIdentityStands is M5c §3.4's
// RouterInfo trust: ok, or unconfirmed with the cause, the fingerprint
// presented and when that was concluded. The certificate's episode comes
// before the host key's, as the household's one identity alarm does.
func TestTheRouterScreenShowsWhereTheRoutersIdentityStands(t *testing.T) {
	t1, t2 := time.Date(2026, 9, 26, 10, 0, 0, 0, time.UTC), time.Date(2026, 9, 26, 11, 0, 0, 0, time.UTC)
	cert := rigCertEpisode(trustPresented)
	key := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: "k1", presented: "k2"}
	matches := trustOutcome{state: trustMatches}
	disagrees := trustOutcome{state: trustUnconfirmed, cause: causeDisagrees, presented: trustPresented}
	refused := trustOutcome{state: trustUnconfirmed, cause: causeAuthRefused}
	st, eng := openTestStore(t)
	for _, tc := range []struct {
		name string
		last []trustConclusion
		want api.TrustInfo
		at   *time.Time
	}{
		{"nothing checked since Amberwall started", nil, api.TrustInfo{State: api.TrustOK}, nil},
		{"the pinned certificate", []trustConclusion{{cert, matches, t1}}, api.TrustInfo{State: api.TrustOK}, &t1},
		{"a certificate the router could not confirm", []trustConclusion{{cert, disagrees, t1}},
			api.TrustInfo{State: api.TrustUnconfirmed, Cause: "disagrees", Presented: trustPresented}, &t1},
		{"an outcome that saw no fingerprint of its own", []trustConclusion{{cert,
			trustOutcome{state: trustUnconfirmed, cause: causeEnvConfigured}, t1}},
			api.TrustInfo{State: api.TrustUnconfirmed, Cause: "env_configured", Presented: trustPresented}, &t1},
		{"the host key's episode", []trustConclusion{{cert, matches, t1}, {key, refused, t2}},
			api.TrustInfo{State: api.TrustUnconfirmed, Cause: "auth_refused", Presented: "k2"}, &t2},
		{"both episodes", []trustConclusion{{cert, disagrees, t1}, {key, refused, t2}},
			api.TrustInfo{State: api.TrustUnconfirmed, Cause: "disagrees", Presented: trustPresented}, &t1},
		{"both pins matching", []trustConclusion{{cert, matches, t1}, {key, matches, t2}},
			api.TrustInfo{State: api.TrustOK}, &t2},
	} {
		m := newRouterManager(st, eng)
		for _, c := range tc.last {
			m.trustLast[c.episode.kind] = c
		}
		got := m.trustInfo()
		if !sameTrust(got, tc.want) || (got.CheckedAt == nil) != (tc.at == nil) ||
			(tc.at != nil && !got.CheckedAt.Equal(*tc.at)) {
			t.Errorf("%s: trust %+v (checked at %v), want %+v (checked at %v)", tc.name, got, got.CheckedAt, tc.want, tc.at)
		}
	}
}

// TestCheckAgainLooksAtTheRouterAfresh is M5c §3.6's Check again with no
// episode unconfirmed: a fresh look at the certificate the router presents,
// and the whole check when it is not the pinned one. One row per answer a
// look can give, and one per cause §3.3 names. The Router screen agrees with
// each answer.
func TestCheckAgainLooksAtTheRouterAfresh(t *testing.T) {
	ok := api.TrustInfo{State: api.TrustOK}
	unconfirmed := func(cause string) api.TrustInfo {
		return api.TrustInfo{State: api.TrustUnconfirmed, Cause: cause, Presented: trustPresented}
	}
	for _, tc := range []struct {
		name  string
		setup func(r *trustRig)
		want  api.TrustCheck
		trust api.TrustInfo
	}{
		{"the router presents the pinned certificate", func(r *trustRig) {
			r.connect()
			r.presented.Store(trustPinned)
		}, api.TrustCheck{State: api.CheckMatches}, ok},
		{"the router vouches for a new certificate", func(r *trustRig) { r.connect() },
			api.TrustCheck{State: api.CheckConfirmed}, ok},
		{"the router's shell names another certificate", func(r *trustRig) {
			r.connect()
			r.vouch(strings.Repeat("c", 64))
		}, api.TrustCheck{State: api.CheckUnconfirmed, Cause: "disagrees"}, unconfirmed("disagrees")},
		{"the shell presents another host key", func(r *trustRig) {
			r.connect()
			storeTrustSSH(r.t, r.st, strings.Repeat("0", 64))
		}, api.TrustCheck{State: api.CheckUnconfirmed, Cause: "hostkey_changed"}, unconfirmed("hostkey_changed")},
		{"the shell refuses Amberwall's key", func(r *trustRig) {
			r.connect()
			r.srv.RejectKeys = true
		}, api.TrustCheck{State: api.CheckUnconfirmed, Cause: "auth_refused"}, unconfirmed("auth_refused")},
		{"nothing answers at the shell", func(r *trustRig) {
			r.connect()
			r.sshAddr.Store(closedAddr(r.t))
		}, api.TrustCheck{State: api.CheckUnconfirmed, Cause: "ssh_unreachable"}, unconfirmed("ssh_unreachable")},
		{"the shell's answer is unreadable", func(r *trustRig) {
			r.connect()
			unreadableAnswer(r)
		}, api.TrustCheck{State: api.CheckUnconfirmed, Cause: "answer_unreadable"}, unconfirmed("answer_unreadable")},
		{"a router set from the environment", func(r *trustRig) {
			r.t.Setenv("AW_ROUTER_HOST", trustRigHost)
			r.t.Setenv("AW_ROUTER_FINGERPRINT", trustPinned)
			r.t.Setenv("AW_ROUTER_PASSWORD", "pw")
		}, api.TrustCheck{State: api.CheckUnconfirmed, Cause: "env_configured"}, unconfirmed("env_configured")},
		{"the router's web service does not answer", func(r *trustRig) {
			// The rig's Fetch reaches only trustRigHost.
			storeTrustRouter(r.t, r.st, "192.0.2.7", trustPinned)
			storeTrustSSH(r.t, r.st, r.srv.HostKeyFingerprint)
		}, api.TrustCheck{State: api.CheckUnreachable}, ok},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			startTrustPipe(r)
			tc.setup(r)
			if got := askCheckAgain(t, r.m); got != tc.want {
				t.Errorf("Check again = %+v, want %+v", got, tc.want)
			}
			if got := routerTrust(t, r.m); !sameTrust(got, tc.trust) {
				t.Errorf("the Router screen's trust = %+v, want %+v", got, tc.trust)
			}
		})
	}
}

// TestCheckAgainAtThePinnedCertificateLooksOnce: with no episode unconfirmed
// and the router presenting the pinned certificate, Check again's look is the
// whole answer. It asks the router's shell nothing and concludes nothing:
// there is no episode.
func TestCheckAgainAtThePinnedCertificateLooksOnce(t *testing.T) {
	r := newTrustRig(t)
	startTrustPipe(r)
	r.connect()
	r.presented.Store(trustPinned)
	if got := askCheckAgain(t, r.m); got != (api.TrustCheck{State: api.CheckMatches}) {
		t.Errorf("Check again = %+v, want matches", got)
	}
	if n := len(r.fetches()); n != 1 {
		t.Errorf("the router's certificate was fetched %d times, want once", n)
	}
	if n := r.queries(); n != 0 {
		t.Errorf("the router's shell was asked %d times, want never", n)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the look concluded %+v, want nothing: there was no episode", c)
	}
}

// TestCheckAgainLooksForNoRouterOnceItIsForgotten: a router forgotten
// between the press and the look is not looked for. There is no host to
// look at, and the look says so as a check the router's connection moved
// past does, which Check again answers "busy".
func TestCheckAgainLooksForNoRouterOnceItIsForgotten(t *testing.T) {
	r := newTrustRig(t)
	w := &trustWorker{m: r.m, retry: map[trustEpisodeKind]bool{}}
	if out := w.lookAgain(context.Background()); out.state != trustStale {
		t.Errorf("the look = %+v, want stale: there is no router", out)
	}
	if n := len(r.fetches()); n != 0 {
		t.Errorf("the look fetched a certificate %d times with no router, want never", n)
	}
}

// TestCheckAgainChecksTheUnconfirmedEpisodeAgain is M5c §3.6's Check again
// on the episode the Router screen shows, checked again whatever its last
// check concluded (§3.5, "Check again, whenever it is pressed"). The alarm
// closes when the episode ends (§3.3), and stays open, pushed once, while it
// does not. An episode the router's connection has moved past ended, and
// Check again looks at the router as it is now.
func TestCheckAgainChecksTheUnconfirmedEpisodeAgain(t *testing.T) {
	stillOpen := api.TrustInfo{State: api.TrustUnconfirmed, Cause: "answer_unreadable", Presented: trustPresented}
	for _, tc := range []struct {
		name    string
		change  func(r *trustRig)
		want    api.TrustCheck
		open    bool
		trust   api.TrustInfo
		queries int
	}{
		{"the router presents the pinned certificate again", func(r *trustRig) { r.presented.Store(trustPinned) },
			api.TrustCheck{State: api.CheckMatches}, false, api.TrustInfo{State: api.TrustOK}, 1},
		{"the router now vouches for the certificate it presents", func(r *trustRig) { r.vouch(trustPresented) },
			api.TrustCheck{State: api.CheckConfirmed}, false, api.TrustInfo{State: api.TrustOK}, 2},
		{"the shell's answer is still unreadable", func(*trustRig) {},
			api.TrustCheck{State: api.CheckUnconfirmed, Cause: "answer_unreadable"}, true, stillOpen, 2},
		{"the router's web service stops answering", func(r *trustRig) { r.fetchWait.Store(make(chan struct{}, 1)) },
			api.TrustCheck{State: api.CheckUnreachable}, true, stillOpen, 1},
		{"the router's connection has moved past the episode", func(r *trustRig) {
			// As a take-over's reconnect leaves it: pinned to what the router
			// presents. The episode ended; Check again looks afresh.
			if err := r.st.Settings.Set(context.Background(), "router.rest_fingerprint", trustPresented); err != nil {
				r.t.Fatal(err)
			}
		}, api.TrustCheck{State: api.CheckMatches}, false, api.TrustInfo{State: api.TrustOK}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			r.m.trustBound = 2 * time.Second // a Fetch that waits fails after it
			p := startTrustPipe(r)
			r.connect()
			first := identityAlarmOpen(t, r, p)
			tc.change(r)
			if got := askCheckAgain(t, r.m); got != tc.want {
				t.Errorf("Check again = %+v, want %+v", got, tc.want)
			}
			p.flush()
			open := openIdentityAlarms(t, r.st)
			if tc.open && (len(open) != 1 || open[0].ID != first.ID) {
				t.Errorf("open identity alarms %+v, want the first, still open", open)
			}
			if !tc.open && len(open) != 0 {
				t.Errorf("open identity alarms %+v, want none: the episode ended", open)
			}
			if n := len(p.pushed("router_identity_unconfirmed")); n != 1 {
				t.Errorf("router_identity_unconfirmed pushed %d times, want once", n)
			}
			if got := routerTrust(t, r.m); !sameTrust(got, tc.trust) {
				t.Errorf("the Router screen's trust = %+v, want %+v", got, tc.trust)
			}
			if n := r.queries(); n != tc.queries {
				t.Errorf("the router's shell was asked %d times, want %d", n, tc.queries)
			}
		})
	}
}

// TestCheckAgainIsBusyWhileTheRouterIsBusy is M5c §3.6's "busy": an apply or
// a take-over is running (routerBusy's two terms, one row each), a Connect,
// a Disconnect or the take-over's reconnect holds connectMu at step 8, or one
// changed the router's connection while the check ran, so its look is stale.
// Nothing is trusted or concluded, and the next press after it checks.
// While an apply or a take-over runs, the router's certificate is not even
// fetched (§3.5, "never during an apply or a take-over").
func TestCheckAgainIsBusyWhileTheRouterIsBusy(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		hold    func(t *testing.T, r *trustRig, rec *reconcile.Manager) (release func())
		fetches int
	}{
		{"an apply is running", func(t *testing.T, _ *trustRig, rec *reconcile.Manager) func() {
			done, err := rec.HoldApply("a change to the router")
			if err != nil {
				t.Fatal(err)
			}
			return func() { done(reconcile.Result{}) }
		}, 0},
		{"a take-over is under way", func(t *testing.T, r *trustRig, _ *reconcile.Manager) func() {
			job, err := r.st.Takeover.Put(ctx, store.TakeoverJob{State: string(takeover.StateReviewed),
				Step: string(takeover.StepReset), StartedAt: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			return func() {
				job.State = string(takeover.StateDone)
				if _, err := r.st.Takeover.Put(ctx, job); err != nil {
					t.Fatal(err)
				}
			}
		}, 0},
		// These two reach step 8: Check again's look, and the check's two
		// Fetches.
		{"the router's connection is being changed", func(_ *testing.T, r *trustRig, _ *reconcile.Manager) func() {
			r.m.connectMu.Lock()
			return r.m.connectMu.Unlock
		}, 3},
		{"the router's connection changes while the check runs", func(t *testing.T, r *trustRig, _ *reconcile.Manager) func() {
			pin := func(fp string) {
				if err := r.st.Settings.Set(context.Background(), "router.rest_fingerprint", fp); err != nil {
					t.Error(err)
				}
			}
			r.onQuery.Store(func() { pin(strings.Repeat("d", 64)) })
			return func() {
				r.onQuery.Store(func() {})
				pin(trustPinned)
			}
		}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			rec := reconcile.NewManager(reconcile.ManagerConfig{Store: r.st, Client: r.m.currentClient,
				SSH: r.m.dialSSH, Pause: r.m.pausePollers, Resume: r.m.resumePollers})
			r.m.busy = routerBusy(func() bool { return rec.ApplyState().Running }, r.st.Takeover.Active)
			startTrustPipe(r)
			r.connect()
			release := tc.hold(t, r, rec)
			if got := askCheckAgain(t, r.m); got != (api.TrustCheck{State: api.CheckBusy}) {
				t.Errorf("Check again = %+v, want busy", got)
			}
			if pin := r.setting("router.rest_fingerprint"); pin == trustPresented {
				t.Errorf("router.rest_fingerprint = %q: a busy check trusted the certificate it saw", pin)
			}
			if c, ok := r.m.lastTrust(certificateEpisode); ok {
				t.Errorf("a busy check concluded %+v", c)
			}
			if n := len(r.fetches()); n != tc.fetches {
				t.Errorf("the router's certificate was fetched %d times, want %d", n, tc.fetches)
			}
			release()
			if got := askCheckAgain(t, r.m); got != (api.TrustCheck{State: api.CheckConfirmed}) {
				t.Errorf("Check again once it had finished = %+v, want confirmed", got)
			}
		})
	}
}

// TestCheckAgainAnswersCheckingWhenTheCheckOutlastsItsWait is ruling PW-48:
// one check can outlast Check again's wait (60 s, or 130 s when the
// certificate moves, against 45 s). The answer is then "checking", the check
// goes on, and the Router screen's trust changes when it concludes.
func TestCheckAgainAnswersCheckingWhenTheCheckOutlastsItsWait(t *testing.T) {
	r := newTrustRig(t)
	r.m.checkBound = 200 * time.Millisecond
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	r.vouch(trustPresented)
	asking, release := stallQuestion(r)
	if got := askCheckAgain(t, r.m); got != (api.TrustCheck{State: api.CheckChecking}) {
		t.Fatalf("Check again = %+v, want checking", got)
	}
	waitAsked(t, asking)
	if got := routerTrust(t, r.m); got.State != api.TrustUnconfirmed {
		t.Fatalf("the Router screen's trust = %+v while the check goes on, want the episode still unconfirmed", got)
	}
	release()
	waitForCond(t, 5*time.Second, "the check to conclude", func() bool {
		c, _ := r.m.lastTrust(certificateEpisode)
		return c.outcome.state == trustConfirmed
	})
	if got := routerTrust(t, r.m); !sameTrust(got, api.TrustInfo{State: api.TrustOK}) {
		t.Errorf("the Router screen's trust = %+v after the check confirmed, want ok", got)
	}
}

// TestTwoCheckAgainsShareOneCheck is M5c §3.6's "A check already under way is
// waited for, never started twice": a second Check again while the first's
// check waits on the router's answer gets that check's outcome. The router's
// shell is asked once, and its certificate fetched three times: Check
// again's look, and the check's two Fetches.
func TestTwoCheckAgainsShareOneCheck(t *testing.T) {
	r := newTrustRig(t)
	startTrustPipe(r)
	r.connect()
	asking, release := stallQuestion(r)
	first := pressCheckAgain(r.m)
	waitAsked(t, asking)
	second := pressCheckAgain(r.m)
	waitForCond(t, 5*time.Second, "the second Check again to wait for the worker", func() bool {
		return len(r.m.trustRequests) == 1
	})
	release()
	for i, done := range []<-chan pressed{first, second} {
		if a := answerWithin(t, done); a.err != nil || a.res != (api.TrustCheck{State: api.CheckConfirmed}) {
			t.Errorf("Check again %d = %+v, %v; want confirmed, the one check's outcome", i+1, a.res, a.err)
		}
	}
	if n := r.queries(); n != 1 {
		t.Errorf("the router's shell was asked %d times, want once", n)
	}
	if n := len(r.fetches()); n != 3 {
		t.Errorf("the router's certificate was fetched %d times, want 3: one look, and one check's two", n)
	}
}

// TestCheckAgainJoinsACheckTheWorkerBegan: a Check again while the worker
// checks a mismatch of its own gets that check's outcome, and starts none.
func TestCheckAgainJoinsACheckTheWorkerBegan(t *testing.T) {
	r := newTrustRig(t)
	startTrustPipe(r)
	r.connect()
	asking, release := stallQuestion(r)
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	waitAsked(t, asking)
	done := pressCheckAgain(r.m)
	waitForCond(t, 5*time.Second, "Check again to wait for the worker", func() bool {
		return len(r.m.trustRequests) == 1
	})
	release()
	if a := answerWithin(t, done); a.err != nil || a.res != (api.TrustCheck{State: api.CheckConfirmed}) {
		t.Errorf("Check again = %+v, %v; want confirmed, the worker's check's outcome", a.res, a.err)
	}
	if n := r.queries(); n != 1 {
		t.Errorf("the router's shell was asked %d times, want once", n)
	}
	if n := len(r.fetches()); n != 2 {
		t.Errorf("the router's certificate was fetched %d times, want twice, as one check does", n)
	}
}

// TestCheckAgainWaitsForTheCheckAfterAMove: when the certificate moves during
// Check again's check, the whole check runs once more about 10 s later (M5c
// §3.2), and Check again answers with that one's outcome, not the move's. A
// press while that recheck waits starts nothing of its own: it waits for the
// recheck too.
func TestCheckAgainWaitsForTheCheckAfterAMove(t *testing.T) {
	next := strings.Repeat("c", 64)
	r := newTrustRig(t)
	startTrustPipe(r)
	r.connect()
	// Check again's look, then the check's two Fetches: the second sees the
	// move.
	r.fetchSeq <- trustPresented
	r.fetchSeq <- trustPresented
	r.fetchSeq <- next
	done := pressCheckAgain(r.m)
	r.timers.waitArmed(t, trustMovedAfter, 1)
	r.presented.Store(next)
	r.vouch(next)
	// The second press is sent from here, so the test knows when the worker
	// has taken it.
	second := trustRequest{reply: make(chan trustOutcome, 1)}
	r.m.trustRequests <- second
	waitForCond(t, 5*time.Second, "the worker to take the second press", func() bool {
		return len(r.m.trustRequests) == 0
	})
	r.timers.fire(t, trustMovedAfter)
	if a := answerWithin(t, done); a.err != nil || a.res != (api.TrustCheck{State: api.CheckConfirmed}) {
		t.Errorf("Check again = %+v, %v; want confirmed, the outcome of the check after the move", a.res, a.err)
	}
	select {
	case out := <-second.reply:
		if out.state != trustConfirmed {
			t.Errorf("the second press was answered %+v, want the recheck's confirmation", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second press was never answered")
	}
	if pin := r.setting("router.rest_fingerprint"); pin != next {
		t.Errorf("router.rest_fingerprint = %q, want %q", pin, next)
	}
}

// TestCheckAgainChecksTheScreensEpisodeAfterAnotherCheck: a Check again while
// the worker checks another episode than the one the Router screen shows
// waits for that check, then checks the screen's episode itself. Here the
// worker checks the host key, and the screen shows the certificate's
// episode, which the router now confirms.
func TestCheckAgainChecksTheScreensEpisodeAfterAnotherCheck(t *testing.T) {
	r := newTrustRig(t)
	dialing := make(chan struct{}, 1)
	inner := routerSSHAddr
	routerSSHAddr = func(host string) string {
		select {
		case dialing <- struct{}{}:
		default:
		}
		return inner(host)
	}
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	<-dialing // the certificate's check signed in once
	r.vouch(trustPresented)
	hold := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)
	r.srv.KeyStall = hold
	noteWithin(t, r.m, trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: r.srv.HostKeyFingerprint, presented: "k2"})
	select {
	case <-dialing: // the worker's check of the host key is signing in, and holds there
	case <-time.After(5 * time.Second):
		t.Fatal("the worker never checked the host key")
	}
	done := pressCheckAgain(r.m)
	waitForCond(t, 5*time.Second, "Check again to wait for the worker", func() bool {
		return len(r.m.trustRequests) == 1
	})
	release()
	if a := answerWithin(t, done); a.err != nil || a.res != (api.TrustCheck{State: api.CheckConfirmed}) {
		t.Errorf("Check again = %+v, %v; want confirmed, its own check of the screen's episode", a.res, a.err)
	}
	if c, ok := r.m.lastTrust(hostKeyEpisode); !ok || c.outcome.state != trustMatches {
		t.Errorf("the worker's check of the host key concluded %+v, want matches", c.outcome)
	}
	if n := r.queries(); n != 2 {
		t.Errorf("the router's shell was asked %d times, want 2: the first check's, and Check again's", n)
	}
}

// TestCheckAgainErrsWhenItCannotCheck: with no router there is nothing to
// check; a check that concluded nothing has nothing to say; and a stopped
// watch cannot check. Each is an error, which the Router screen shows.
func TestCheckAgainErrsWhenItCannotCheck(t *testing.T) {
	t.Run("no router", func(t *testing.T) {
		r := newTrustRig(t)
		r.start()
		if a := answerWithin(t, pressCheckAgain(r.m)); a.err == nil || a.err.Error() != "no router is connected yet" {
			t.Errorf("Check again with no router = %+v, %v; want \"no router is connected yet\"", a.res, a.err)
		}
	})
	t.Run("a check that concluded nothing", func(t *testing.T) {
		r := newTrustRig(t)
		r.m.check = func(context.Context, trustEpisode, routerConn) trustOutcome { return trustOutcome{} }
		r.start()
		r.connect()
		if a := answerWithin(t, pressCheckAgain(r.m)); !errors.Is(a.err, errTrustUnchecked) {
			t.Errorf("Check again = %+v, %v; want %v", a.res, a.err, errTrustUnchecked)
		}
	})
	t.Run("a stopped watch", func(t *testing.T) {
		r := newTrustRig(t)
		r.start()
		r.connect()
		r.stop()
		if a := answerWithin(t, pressCheckAgain(r.m)); !errors.Is(a.err, errTrustStopped) {
			t.Errorf("Check again after shutdown = %+v, %v; want %v", a.res, a.err, errTrustStopped)
		}
	})
	t.Run("a watch that never started", func(t *testing.T) {
		r := newTrustRig(t)
		r.connect()
		if a := answerWithin(t, pressCheckAgain(r.m)); !errors.Is(a.err, errTrustStopped) {
			t.Errorf("Check again before start = %+v, %v; want %v", a.res, a.err, errTrustStopped)
		}
	})
	t.Run("a caller that stopped waiting", func(t *testing.T) {
		r := newTrustRig(t)
		r.start()
		r.connect()
		asking, _ := stallQuestion(r)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan pressed, 1)
		go func() {
			res, err := r.m.CheckAgain(ctx)
			done <- pressed{res, err}
		}()
		waitAsked(t, asking)
		cancel()
		if a := answerWithin(t, done); !errors.Is(a.err, context.Canceled) {
			t.Errorf("Check again of a caller that left = %+v, %v; want %v, not \"checking\"", a.res, a.err, context.Canceled)
		}
	})
}

// TestAConfirmedChangeIsRecorded is M5c §3.4's "Where old and new are
// recorded": a confirmed re-pin writes the audit log's router.repin.auto
// row, by Amberwall itself, from no address, with the old pin, the new one
// and the certificate's name, and the previous fingerprint and the time the
// Router screen shows. A Disconnect forgets both, with the rest of router.*.
func TestAConfirmedChangeIsRecorded(t *testing.T) {
	ctx := context.Background()
	r := newTrustRig(t)
	r.start()
	r.connect()
	before := time.Now().Truncate(time.Second)
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", c.outcome)
	}
	after := time.Now()
	rows, err := r.st.Audit.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	var auto []store.AuditEntry
	for _, row := range rows {
		if row.Action == "router.repin.auto" {
			auto = append(auto, row)
		}
	}
	want := trustPinned + "→" + trustPresented + " certificate=aw-rest"
	if len(auto) != 1 || auto[0].User != "amberwall" || auto[0].From != "" || auto[0].Detail != want {
		t.Errorf("router.repin.auto rows %+v, want one by amberwall, from no address, with %q", auto, want)
	}
	info, err := r.m.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.PreviousRESTFingerprint != trustPinned {
		t.Errorf("previousRestFingerprint = %q, want the pin the check replaced", info.PreviousRESTFingerprint)
	}
	if at := info.RESTFingerprintChangedAt; at == nil || at.Before(before) || at.After(after) {
		t.Errorf("restFingerprintChangedAt = %v, want the time of the change, between %v and %v", at, before, after)
	}

	if err := r.m.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	info, err = r.m.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.PreviousRESTFingerprint != "" || info.RESTFingerprintChangedAt != nil {
		t.Errorf("after Disconnect: previous %q, changed at %v; want both forgotten", info.PreviousRESTFingerprint, info.RESTFingerprintChangedAt)
	}
	for _, key := range []string{"router.previous_rest_fingerprint", "router.rest_fingerprint_changed_at"} {
		if v := r.setting(key); v != "" {
			t.Errorf("%s = %q after Disconnect, want it gone", key, v)
		}
	}
}

// TestAConnectForgetsThePreviousCertificate is the Router screen's
// "Previously …" once the router is pinned afresh (M5c §3.6): a Connect
// pins what it bootstraps, so the certificate the last confirmed change
// replaced is no longer the one before the pin, and both settings go. The
// take-over's pins are TestRecordTakeoverForgetsThePreviousCertificate's.
func TestAConnectForgetsThePreviousCertificate(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 1, routeros.NewFake())
	m := newRouterManager(st, eng)
	storeTrustRouter(t, st, trustRigHost, trustPresented)
	for _, kv := range [][2]string{
		{"router.previous_rest_fingerprint", trustPinned},
		{"router.rest_fingerprint_changed_at", time.Now().UTC().Format(time.RFC3339)},
	} {
		if err := st.Settings.Set(ctx, kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := m.Info(ctx); err != nil || info.PreviousRESTFingerprint != trustPinned || info.RESTFingerprintChangedAt == nil {
		t.Fatalf("before the Connect: %+v %v, want the last confirmed change shown", info, err)
	}
	info, err := m.Connect(ctx, api.ConnectRequest{Host: trustRigHost, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if info.PreviousRESTFingerprint != "" || info.RESTFingerprintChangedAt != nil {
		t.Errorf("after the Connect: previous %q, changed at %v; want both forgotten", info.PreviousRESTFingerprint, info.RESTFingerprintChangedAt)
	}
	for _, key := range []string{"router.previous_rest_fingerprint", "router.rest_fingerprint_changed_at"} {
		if v, ok, err := st.Settings.Get(ctx, key); err != nil || ok {
			t.Errorf("%s = %q ok=%v err=%v after the Connect, want it gone", key, v, ok, err)
		}
	}
}

// TestStartSeedsTheEpisodeOfTheOpenIdentityAlarm is ruling PW-53's seed:
// the open identity alarm's episode, as its payload describes it, of the
// kind its pin names, concluded when it was raised. A closed alarm seeds
// nothing: retired, as the engine closes one, it stays "acknowledged". Nor
// does one whose payload is not an episode. The host key's alarm for a
// refused key or password seeds the episode a refused REST call starts, so
// the next one is the same episode; a certificate's alarm never does.
func TestStartSeedsTheEpisodeOfTheOpenIdentityAlarm(t *testing.T) {
	ctx := context.Background()
	hostKey := strings.Repeat("e", 64)
	raisedAt := time.Date(2026, 9, 26, 9, 0, 0, 0, time.UTC)
	raise := func(t *testing.T, st *store.Store, cause, presented, pinned string) store.Alarm {
		t.Helper()
		a, raised, err := st.Alarms.RaiseUnlessSeen(ctx, store.NewAlarm{Type: "router_identity_unconfirmed",
			DedupeKey: cause + ":" + presented, At: raisedAt,
			Payload: map[string]string{"cause": cause, "presented": presented, "pinned": pinned, "host": trustRigHost}})
		if err != nil || !raised {
			t.Fatalf("raise = %v, %v", raised, err)
		}
		return a
	}
	closeAll := func(t *testing.T, st *store.Store) {
		t.Helper()
		if _, err := st.Alarms.RetireExcept(ctx, "router_identity_unconfirmed", ""); err != nil {
			t.Fatal(err)
		}
	}
	cert := &trustConclusion{episode: rigCertEpisode(trustPresented),
		outcome: trustOutcome{state: trustUnconfirmed, cause: causeDisagrees, presented: trustPresented}, at: raisedAt}
	key := &trustConclusion{episode: trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: hostKey, presented: "k2"},
		outcome: trustOutcome{state: trustUnconfirmed, cause: causeHostKeyChanged, presented: "k2"}, at: raisedAt}
	refused := func(cause trustCause) *trustConclusion {
		return &trustConclusion{episode: trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: hostKey, refused: true},
			outcome: trustOutcome{state: trustUnconfirmed, cause: cause}, at: raisedAt}
	}
	certRefused := &trustConclusion{episode: rigCertEpisode(trustPresented),
		outcome: trustOutcome{state: trustUnconfirmed, cause: causeAuthRefused, presented: trustPresented}, at: raisedAt}
	for _, tc := range []struct {
		name   string
		alarms func(t *testing.T, st *store.Store)
		want   *trustConclusion
	}{
		{"no identity alarm", func(*testing.T, *store.Store) {}, nil},
		{"the certificate's", func(t *testing.T, st *store.Store) {
			raise(t, st, "disagrees", trustPresented, trustPinned)
		}, cert},
		{"the certificate's, acknowledged", func(t *testing.T, st *store.Store) {
			a := raise(t, st, "disagrees", trustPresented, trustPinned)
			if _, err := st.Alarms.Ack(ctx, a.ID); err != nil {
				t.Fatal(err)
			}
		}, cert},
		{"the host key's", func(t *testing.T, st *store.Store) {
			raise(t, st, "hostkey_changed", "k2", hostKey)
		}, key},
		{"the host key's, for a refused key", func(t *testing.T, st *store.Store) {
			raise(t, st, "auth_refused", "", hostKey)
		}, refused(causeAuthRefused)},
		{"the host key's, for a refused password", func(t *testing.T, st *store.Store) {
			raise(t, st, "password_refused", "", hostKey)
		}, refused(causePasswordRefused)},
		{"the certificate's, for a refused key", func(t *testing.T, st *store.Store) {
			raise(t, st, "auth_refused", trustPresented, trustPinned)
		}, certRefused},
		{"one the engine closed", func(t *testing.T, st *store.Store) {
			raise(t, st, "disagrees", trustPresented, trustPinned)
			closeAll(t, st)
		}, nil},
		{"one closed, and a later one open", func(t *testing.T, st *store.Store) {
			raise(t, st, "answer_unreadable", trustPresented, trustPinned)
			closeAll(t, st)
			raise(t, st, "hostkey_changed", "k2", hostKey)
		}, key},
		{"one whose payload cannot be read", func(t *testing.T, st *store.Store) {
			if _, _, err := st.Alarms.RaiseUnlessSeen(ctx, store.NewAlarm{Type: "router_identity_unconfirmed",
				DedupeKey: "disagrees:" + trustPresented, At: raisedAt, Payload: "not an episode"}); err != nil {
				t.Fatal(err)
			}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, eng := openTestStore(t)
			storeTrustRouter(t, st, trustRigHost, trustPinned)
			storeTrustSSH(t, st, hostKey)
			tc.alarms(t, st)
			m := newRouterManager(st, eng)
			m.seedTrust(ctx)
			var got *trustConclusion
			select {
			case c := <-m.trustSeed:
				got = &c
			default:
			}
			switch {
			case tc.want == nil && got != nil:
				t.Errorf("seeded %+v, want nothing", *got)
			case tc.want != nil && got == nil:
				t.Errorf("seeded nothing, want %+v", *tc.want)
			case tc.want != nil && (got.episode != tc.want.episode || got.outcome != tc.want.outcome || !got.at.Equal(tc.want.at)):
				t.Errorf("seeded %+v, want %+v", *got, *tc.want)
			}
		})
	}
}

// TestTheSeedGivesWayToAnEpisodeConcludedSinceStart: start's seed is the
// alarm's episode as the last run left it. A conclusion of its kind the
// worker reached since start is fresher, and stands: the seed is dropped,
// and nothing is checked for it. A conclusion of the other kind does not
// count.
func TestTheSeedGivesWayToAnEpisodeConcludedSinceStart(t *testing.T) {
	ctx := context.Background()
	seed := trustConclusion{episode: rigCertEpisode(trustPresented),
		outcome: trustOutcome{state: trustUnconfirmed, cause: causeDisagrees, presented: trustPresented},
		at:      time.Date(2026, 9, 26, 9, 0, 0, 0, time.UTC)}
	since := trustConclusion{episode: rigCertEpisode(strings.Repeat("c", 64)),
		outcome: trustOutcome{state: trustUnconfirmed, cause: causeAnswerUnreadable}, at: time.Now()}
	key := trustConclusion{episode: trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: "k1", presented: "k2"},
		outcome: trustOutcome{state: trustMatches}, at: time.Now()}
	for _, tc := range []struct {
		name   string
		last   []trustConclusion
		checks int
		want   trustEpisode
	}{
		{"nothing concluded since start", nil, 1, seed.episode},
		{"the certificate's episode concluded since start", []trustConclusion{since}, 0, since.episode},
		{"only the host key's concluded since start", []trustConclusion{key}, 1, seed.episode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, eng := openTestStore(t)
			storeTrustRouter(t, st, trustRigHost, trustPinned)
			m := newRouterManager(st, eng)
			var checked []trustEpisode
			m.check = func(_ context.Context, ep trustEpisode, _ routerConn) trustOutcome {
				checked = append(checked, ep)
				return trustOutcome{state: trustUnconfirmed, cause: causeAnswerUnreadable, presented: trustPresented}
			}
			for _, c := range tc.last {
				m.trustLast[c.episode.kind] = c
			}
			w := &trustWorker{m: m, retry: map[trustEpisodeKind]bool{}}
			w.seed(ctx, seed)
			if len(checked) != tc.checks {
				t.Errorf("checked %+v, want %d checks", checked, tc.checks)
			}
			if c, _ := m.lastTrust(certificateEpisode); c.episode != tc.want {
				t.Errorf("the certificate's episode is %+v, want %+v", c.episode, tc.want)
			}
		})
	}
}

// TestARestartChecksTheEpisodeOfAnOpenIdentityAlarm is ruling PW-53: after a
// restart no check runs until the next mismatch, so an episode that ended
// while Amberwall was down would leave its alarm open. Start checks the open
// alarm's episode once: here the router presents the pinned certificate
// again, and the alarm closes.
func TestARestartChecksTheEpisodeOfAnOpenIdentityAlarm(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	r.presented.Store(trustPinned) // while Amberwall is down
	withoutPollers()
	p = p.restart()
	waitForCond(t, 5*time.Second, "start's check of the alarm's episode", func() bool {
		c, _ := r.m.lastTrust(certificateEpisode)
		return c.outcome.state == trustMatches
	})
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v after start's check, want none: the router presents the pinned certificate", open)
	}
	if got := routerTrust(t, r.m); !sameTrust(got, api.TrustInfo{State: api.TrustOK}) {
		t.Errorf("the Router screen's trust = %+v, want ok", got)
	}
}

// TestARestartKeepsAnUnconfirmedEpisodesAlarmOpenAndQuiet is ruling PW-53's
// second row, and review focus 2: the household acknowledged the alarm, and
// the router still cannot confirm. The Router screen shows the alarm's
// episode from start, before start's check concludes. That check concludes
// the same, pushes nothing, and leaves the alarm open and acknowledged.
func TestARestartKeepsAnUnconfirmedEpisodesAlarmOpenAndQuiet(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	first := identityAlarmOpen(t, r, p)
	if _, err := r.st.Alarms.Ack(context.Background(), first.ID); err != nil {
		t.Fatal(err)
	}
	withoutPollers()
	asking, release := stallQuestion(r)
	p = p.restart()
	waitAsked(t, asking)
	want := api.TrustInfo{State: api.TrustUnconfirmed, Cause: "answer_unreadable", Presented: trustPresented}
	if trust := routerTrust(t, r.m); !sameTrust(trust, want) {
		t.Errorf("the Router screen's trust while start's check runs = %+v, want the alarm's episode, %+v", trust, want)
	}
	release()
	waitForCond(t, 5*time.Second, "start's check to ask the router", func() bool { return r.queries() == 2 })
	p.flush()
	if n := len(p.pushed("router_identity_unconfirmed")); n != 0 {
		t.Errorf("pushed %d times after the restart, want none: the household acknowledged the alarm", n)
	}
	got := routerAlarms(t, r.st, "router_identity_unconfirmed")
	if len(got) != 1 || got[0].ID != first.ID || got[0].State != "acknowledged" || got[0].DedupeKey != first.DedupeKey {
		t.Errorf("router_identity_unconfirmed alarms %+v after the restart, want %+v alone, open and acknowledged", got, first)
	}
	if trust := routerTrust(t, r.m); !sameTrust(trust, want) {
		t.Errorf("the Router screen's trust = %+v, want %+v", trust, want)
	}
}

// TestARestartClosesTheAlarmOfAnEpisodeThatEnded: the router's pin changed
// after the alarm was raised, as a take-over's reconnect leaves it, and
// Amberwall restarted before any check looked again. The open alarm's
// episode has ended: start's check finds it so, and the alarm closes (M5c
// §3.3, ruling PW-53).
func TestARestartClosesTheAlarmOfAnEpisodeThatEnded(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	if err := r.st.Settings.Set(context.Background(), "router.rest_fingerprint", trustPresented); err != nil {
		t.Fatal(err)
	}
	withoutPollers()
	p.restart()
	waitForCond(t, 5*time.Second, "start's check to close the alarm", func() bool {
		return len(openIdentityAlarms(t, r.st)) == 0
	})
	if n := r.queries(); n != 1 {
		t.Errorf("the router's shell was asked %d times, want once, before the restart: the episode had ended", n)
	}
}

// TestARestartKeepsAHostKeysIdentityAlarm: the open alarm is the host key's
// (its pin is the pinned host key), and the router's web certificate is
// fine. Start checks the host key's episode, not the certificate's: the
// alarm stays open and quiet, and the Router screen shows it.
func TestARestartKeepsAHostKeysIdentityAlarm(t *testing.T) {
	zeros := strings.Repeat("0", 64)
	r := newTrustRig(t)
	r.presented.Store(trustPinned)
	p := startTrustPipe(r)
	r.connect()
	storeTrustSSH(t, r.st, zeros)
	noteWithin(t, r.m, trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: zeros, presented: r.srv.HostKeyFingerprint})
	if c := r.conclusion(hostKeyEpisode); c.outcome.cause != causeHostKeyChanged {
		t.Fatalf("the host key's check concluded %+v, want hostkey_changed", c.outcome)
	}
	p.flush()
	open := openIdentityAlarms(t, r.st)
	if len(open) != 1 {
		t.Fatalf("open identity alarms %+v, want the host key's", open)
	}
	if _, err := r.st.Alarms.Ack(context.Background(), open[0].ID); err != nil {
		t.Fatal(err)
	}
	withoutPollers()
	restarted := time.Now()
	p = p.restart()
	waitForCond(t, 5*time.Second, "start's check of the host key", func() bool {
		c, ok := r.m.lastTrust(hostKeyEpisode)
		return ok && c.at.After(restarted)
	})
	p.flush()
	if n := len(p.pushed("router_identity_unconfirmed")); n != 0 {
		t.Errorf("pushed %d times after the restart, want none", n)
	}
	got := openIdentityAlarms(t, r.st)
	if len(got) != 1 || got[0].ID != open[0].ID || got[0].State != "acknowledged" {
		t.Errorf("open identity alarms %+v after the restart, want the host key's, still acknowledged", got)
	}
	want := api.TrustInfo{State: api.TrustUnconfirmed, Cause: "hostkey_changed", Presented: r.srv.HostKeyFingerprint}
	if trust := routerTrust(t, r.m); !sameTrust(trust, want) {
		t.Errorf("the Router screen's trust = %+v, want %+v", trust, want)
	}
}

// TestAConfirmedChangeStaysOutOfChangeHistory is the end of M5c §3.4's
// "Where old and new are recorded": they "are not recorded in Maintain's
// Change history" (owner, 2026-09-25). Change history is GET /versions, which
// lists reconcile's Versions, the versions table, and leaves out old pauses
// and resumes unless the household asks to see them. So the re-pin writes
// the pin, its two settings and its audit row, and the history, read as the
// route reads it with the pauses and resumes in, stays as it was.
func TestAConfirmedChangeStaysOutOfChangeHistory(t *testing.T) {
	ctx := context.Background()
	r := newTrustRig(t)
	rec := reconcile.NewManager(reconcile.ManagerConfig{Store: r.st, Client: r.m.currentClient,
		SSH: r.m.dialSSH, Pause: r.m.pausePollers, Resume: r.m.resumePollers})
	// A managed router's history, as a take-over leaves it: one version, current.
	v1, err := r.st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay", Source: "takeover",
		State: "applied", Guard: "reset", Summary: []string{"Set up from scratch"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.Versions.SetCurrent(ctx, v1.ID); err != nil {
		t.Fatal(err)
	}
	// A line is what the screen shows of a version, but its time.
	type line struct {
		id      int64
		source  string
		state   string
		user    string
		summary string
		current bool
	}
	history := func() []line {
		t.Helper()
		list, err := rec.Versions(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		var lines []line
		for _, v := range list {
			lines = append(lines, line{v.ID, v.Source, v.State, v.User, strings.Join(v.Summary, "; "), v.Current})
		}
		return lines
	}
	before := history()
	if len(before) != 1 || before[0].id != v1.ID || !before[0].current {
		t.Fatalf("Change history before the re-pin = %+v, want version %d, current", before, v1.ID)
	}
	r.start()
	r.connect()
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", c.outcome)
	}

	// The re-pin happened, and recorded itself where §3.4 says.
	if got := r.setting("router.rest_fingerprint"); got != trustPresented {
		t.Errorf("router.rest_fingerprint = %q, want the certificate the check confirmed", got)
	}
	rows, err := r.st.Audit.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	auto := 0
	for _, row := range rows {
		if row.Action == "router.repin.auto" {
			auto++
		}
	}
	if auto != 1 {
		t.Errorf("router.repin.auto rows = %d, want 1", auto)
	}
	if got := r.setting("router.previous_rest_fingerprint"); got != trustPinned {
		t.Errorf("router.previous_rest_fingerprint = %q, want the pin the check replaced", got)
	}
	if r.setting("router.rest_fingerprint_changed_at") == "" {
		t.Error("router.rest_fingerprint_changed_at is empty, want the time of the change")
	}

	// And nothing where Change history reads: the same versions, the same one current.
	after := history()
	same := len(after) == len(before)
	for i := 0; same && i < len(after); i++ {
		same = after[i] == before[i]
	}
	if !same {
		t.Errorf("Change history after the re-pin = %+v, want it as it was: %+v", after, before)
	}
}
