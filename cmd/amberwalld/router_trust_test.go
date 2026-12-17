package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

var (
	trustPinned    = strings.Repeat("a", 64)
	trustPresented = strings.Repeat("b", 64)
)

// pinFailingClient answers every call as a real REST client does once the
// router presents another certificate: the typed mismatch, inside the
// *url.Error that http.Client.Do returns.
type pinFailingClient struct{ pinned, presented string }

func (c pinFailingClient) fail(path string) error {
	return &url.Error{Op: "Get", URL: "https://192.0.2.1/rest/" + path,
		Err: &routeros.CertificateMismatchError{Pinned: c.pinned, Presented: c.presented}}
}

func (c pinFailingClient) Print(_ context.Context, path string, _ *routeros.PrintOptions) ([]routeros.Object, error) {
	return nil, c.fail(path)
}

func (c pinFailingClient) Add(_ context.Context, path string, _ map[string]string) (string, error) {
	return "", c.fail(path)
}

func (c pinFailingClient) Set(_ context.Context, path, _ string, _ map[string]string) error {
	return c.fail(path)
}

func (c pinFailingClient) Remove(_ context.Context, path, _ string) error { return c.fail(path) }

func (c pinFailingClient) Move(_ context.Context, path, _, _ string) error { return c.fail(path) }

func (c pinFailingClient) Command(_ context.Context, path string, _ map[string]string) ([]routeros.Object, error) {
	return nil, c.fail(path)
}

// cannedClient answers every call with a fixed answer and no error.
type cannedClient struct{}

func (cannedClient) Print(context.Context, string, *routeros.PrintOptions) ([]routeros.Object, error) {
	return []routeros.Object{{".id": "*1", "name": "ether1"}}, nil
}

func (cannedClient) Add(context.Context, string, map[string]string) (string, error) {
	return "*7", nil
}

func (cannedClient) Set(context.Context, string, string, map[string]string) error { return nil }

func (cannedClient) Remove(context.Context, string, string) error { return nil }

func (cannedClient) Move(context.Context, string, string, string) error { return nil }

func (cannedClient) Command(context.Context, string, map[string]string) ([]routeros.Object, error) {
	return []routeros.Object{{"ret": "done"}}, nil
}

// stubPinFailingClients points newClient at pinFailingClients, each pinned to
// the fingerprint the manager configures it with, as routeros.NewREST is, and
// presenting whatever presented holds at the time.
func stubPinFailingClients(t *testing.T, presented *atomic.Value) {
	t.Helper()
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(cfg routeros.RESTConfig) (routeros.Client, error) {
		return pinFailingClient{pinned: cfg.Fingerprint, presented: presented.Load().(string)}, nil
	}
}

// storeTrustRouter stores a connected router, as Connect leaves one.
func storeTrustRouter(t *testing.T, st *store.Store, host, pinned string) {
	t.Helper()
	ctx := context.Background()
	for _, kv := range [][2]string{{"router.host", host}, {"router.user", "amberwall"}, {"router.rest_fingerprint", pinned}} {
		if err := st.Settings.Set(ctx, kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "pw"); err != nil {
		t.Fatal(err)
	}
}

// storeTrustSSH stores the service user's key and the pinned host key.
func storeTrustSSH(t *testing.T, st *store.Store, hostKeyPin string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := xssh.MarshalPrivateKey(priv, "amberwall")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.Settings.SetSecret(ctx, "router.ssh_key", string(pem.EncodeToMemory(block))); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.Set(ctx, "router.ssh_fingerprint", hostKeyPin); err != nil {
		t.Fatal(err)
	}
}

// checkRecorder stands in for the check the worker runs. It records every
// episode it is handed and the most checks it saw running at once. With
// hold set, each check waits for release (or for its context).
type checkRecorder struct {
	hold    chan struct{}
	outcome trustOutcome

	once     sync.Once
	mu       sync.Mutex
	episodes []trustEpisode
	running  int
	most     int
}

func (r *checkRecorder) check(ctx context.Context, ep trustEpisode, _ routerConn) trustOutcome {
	r.mu.Lock()
	r.episodes = append(r.episodes, ep)
	r.running++
	r.most = max(r.most, r.running)
	r.mu.Unlock()
	if r.hold != nil {
		select {
		case <-r.hold:
		case <-ctx.Done():
		}
	}
	r.mu.Lock()
	r.running--
	r.mu.Unlock()
	return r.outcome
}

func (r *checkRecorder) release() { r.once.Do(func() { close(r.hold) }) }

func (r *checkRecorder) calls(ep trustEpisode) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.episodes {
		if e == ep {
			n++
		}
	}
	return n
}

func (r *checkRecorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.episodes)
}

func (r *checkRecorder) mostAtOnce() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.most
}

// drainObservations reads the pipeline until ctx ends, so no poller waits
// on it.
func drainObservations(ctx context.Context, out chan collect.Observation) {
	go func() {
		for {
			select {
			case <-out:
			case <-ctx.Done():
				return
			}
		}
	}()
}

var sshUnreachableOutcome = trustOutcome{state: trustUnconfirmed, cause: "ssh_unreachable"}

// noteWithin hands ep to the watch, as a failing call does, and fails the
// test if that call waits: the watch never holds up its caller.
func noteWithin(t *testing.T, m *routerManager, ep trustEpisode) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		m.noteMismatch(ep)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("noteMismatch waited: the watch held up its caller")
	}
}

// stopTrustTest ends a test's manager as runServe does: runCtx first, then
// shutdown. A shutdown that has not returned after 5 s fails the test rather
// than hanging it: a broken watch can leave a poller blocked for good.
func stopTrustTest(t *testing.T, m *routerManager, cancel context.CancelFunc) {
	t.Helper()
	cancel()
	done := make(chan struct{})
	go func() {
		m.shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("shutdown did not return: something a poller waits on never answered")
	}
}

// startWithin calls start (the test's m.start) and fails the test, rather
// than hanging it, if start has not returned after 5 s. With a router
// configured, start ends in launch, which waits for the pollers it replaces:
// a trust worker counted with them would hold it until runCtx ends. Defer
// stopTrustTest first: its cancel is what frees such a start.
func startWithin(t *testing.T, start func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		start()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("start did not return: its launch waited on something only shutdown ends")
	}
}

// TestTheWatchSeesAMismatchOnEveryCall: every method of the decorator hands
// the call's own answer back unchanged, and a certificate mismatch on any of
// them starts an episode (M5c §3.1, "Every call passes through it").
func TestTheWatchSeesAMismatchOnEveryCall(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng) // not started: an episode waits in the slot
	ctx := context.Background()
	calls := map[string]func(c routeros.Client) (string, error){
		"Print": func(c routeros.Client) (string, error) {
			rows, err := c.Print(ctx, "interface", nil)
			return fmt.Sprint(rows), err
		},
		"Add": func(c routeros.Client) (string, error) {
			return c.Add(ctx, "ip/dns/static", map[string]string{"name": "a"})
		},
		"Set": func(c routeros.Client) (string, error) {
			return "", c.Set(ctx, "ip/dns/static", "*1", map[string]string{"name": "b"})
		},
		"Remove": func(c routeros.Client) (string, error) {
			return "", c.Remove(ctx, "ip/dns/static", "*1")
		},
		"Move": func(c routeros.Client) (string, error) {
			return "", c.Move(ctx, "ip/firewall/filter", "*2", "*1")
		},
		"Command": func(c routeros.Client) (string, error) {
			rows, err := c.Command(ctx, "system/package/update/check-for-updates", nil)
			return fmt.Sprint(rows), err
		},
	}
	want := trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented}
	failing := m.watch("192.0.2.1", "", pinFailingClient{pinned: trustPinned, presented: trustPresented})
	passing := m.watch("192.0.2.1", "", cannedClient{})
	visited := 0
	for name, call := range calls {
		visited++
		_, err := call(failing)
		var mismatch *routeros.CertificateMismatchError
		if !errors.As(err, &mismatch) {
			t.Errorf("%s returned %v, want the client's own mismatch", name, err)
		}
		select {
		case ep := <-m.mismatches:
			if ep != want {
				t.Errorf("%s: episode %+v, want %+v", name, ep, want)
			}
		default:
			t.Errorf("%s: a certificate mismatch started no episode", name)
		}
		wantRes, _ := call(cannedClient{})
		if got, err := call(passing); got != wantRes || err != nil {
			t.Errorf("%s through the watch = %q, %v; want %q, <nil>", name, got, err, wantRes)
		}
		select {
		case ep := <-m.mismatches:
			t.Errorf("%s: a call that worked started an episode: %+v", name, ep)
		default:
		}
	}
	if visited != 6 {
		t.Fatalf("visited %d methods, want all 6 of routeros.Client's", visited)
	}
}

// TestTheWatchNeverWaitsForTheManagersLock: launch holds m.mu while it waits
// for the pollers to stop, and the pollers call the watch, so the watch must
// never take m.mu.
func TestTheWatchNeverWaitsForTheManagersLock(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	w := m.watch("192.0.2.1", "", pinFailingClient{pinned: trustPinned, presented: trustPresented})
	m.mu.Lock()
	defer m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		_, _ = w.Print(context.Background(), "interface", nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a failing call waited for m.mu, which launch holds while it waits for the pollers")
	}
	if len(m.mismatches) != 1 {
		t.Errorf("%d episodes in the slot, want the one the failing call started", len(m.mismatches))
	}
}

// TestAHundredMismatchesCostOneCheck is M5c §3.5's "100 failing polls cost
// one SSH sign-in", through currentClient, the client reconcile and the
// update check use. None of the calls waits for the check: it runs on the
// worker, never on the caller's goroutine.
func TestAHundredMismatchesCostOneCheck(t *testing.T) {
	st, eng := openTestStore(t)
	var presented atomic.Value
	presented.Store(trustPresented)
	stubPinFailingClients(t, &presented)
	m := newRouterManager(st, eng)
	rec := &checkRecorder{hold: make(chan struct{}), outcome: sshUnreachableOutcome}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	// Started before the router is stored, so no poller runs: every
	// mismatch below comes from currentClient.
	m.start(runCtx, make(chan collect.Observation, 1))
	defer stopTrustTest(t, m, cancel)
	defer rec.release()
	storeTrustRouter(t, st, "192.0.2.1", trustPinned)

	fail := func() error {
		c, err := m.currentClient()
		if err != nil {
			return err
		}
		_, _ = c.Print(context.Background(), "interface", nil)
		return nil
	}
	errs := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			if err := fail(); err != nil {
				errs <- err
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the failing calls waited for the check: the watch held up its caller")
	}
	select {
	case err := <-errs:
		t.Fatalf("currentClient: %v", err)
	default:
	}
	first := trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented}
	waitForCond(t, 5*time.Second, "the first mismatch's check", func() bool { return rec.calls(first) >= 1 })
	rec.release()
	// Another presented certificate is another episode. Once its check has
	// started, the worker has looked at every mismatch before it.
	presented.Store(strings.Repeat("c", 64))
	next := first
	next.presented = strings.Repeat("c", 64)
	waitForCond(t, 5*time.Second, "the next episode's check", func() bool {
		if err := fail(); err != nil {
			t.Fatalf("currentClient: %v", err)
		}
		return rec.calls(next) >= 1
	})
	if n := rec.calls(first); n != 1 {
		t.Errorf("100 failing calls cost %d checks, want 1", n)
	}
	if most := rec.mostAtOnce(); most != 1 {
		t.Errorf("%d checks ran at once, want at most 1", most)
	}
}

// TestABusyRouterLeavesTheEpisodeUnchecked is M5c §3.2 step 1: while an apply
// or a take-over runs, a mismatch is not checked, and the next mismatch after
// it starts the check.
func TestABusyRouterLeavesTheEpisodeUnchecked(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	var busy atomic.Bool
	busy.Store(true)
	var asked atomic.Int32
	m.busy = func(context.Context) error {
		asked.Add(1)
		if busy.Load() {
			return api.ErrRouterBusy
		}
		return nil
	}
	rec := &checkRecorder{outcome: sshUnreachableOutcome}
	var busyAtCheck atomic.Bool
	m.check = func(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
		busyAtCheck.Store(busy.Load())
		return rec.check(ctx, ep, conn)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	m.start(runCtx, make(chan collect.Observation, 1))
	defer stopTrustTest(t, m, cancel)
	storeTrustRouter(t, st, "192.0.2.1", trustPinned) // step 2 drops an episode for another router

	ep := trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented}
	noteWithin(t, m, ep)
	waitForCond(t, 5*time.Second, "the worker to ask whether the router is busy", func() bool { return asked.Load() == 1 })
	// A host key's mismatch, while still busy: once the worker has asked
	// about it, it has finished with the first.
	noteWithin(t, m, trustEpisode{kind: hostKeyEpisode, host: "192.0.2.1", pinned: "k1", presented: "k2"})
	waitForCond(t, 5*time.Second, "the worker to ask about the second mismatch", func() bool { return asked.Load() == 2 })
	if n := rec.total(); n != 0 {
		t.Fatalf("%d checks ran while an apply was running, want none", n)
	}
	if c, ok := m.lastTrust(certificateEpisode); ok {
		t.Fatalf("an episode left unchecked was recorded as concluded: %+v", c)
	}
	busy.Store(false)
	noteWithin(t, m, ep)
	waitForCond(t, 5*time.Second, "the next mismatch after the apply to start the check", func() bool { return rec.calls(ep) >= 1 })
	if busyAtCheck.Load() {
		t.Error("the check ran while the router was busy")
	}
}

// TestAnEpisodeThatEndedIsCheckedAgain: only an unconfirmed episode is
// remembered. One that ended, as when the router presents the pinned
// certificate again (the check's "matches", M5c §3.6), is checked afresh at
// its next mismatch.
func TestAnEpisodeThatEndedIsCheckedAgain(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	rec := &checkRecorder{outcome: trustOutcome{state: trustState("matches")}}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	m.start(runCtx, make(chan collect.Observation, 1))
	defer stopTrustTest(t, m, cancel)
	storeTrustRouter(t, st, "192.0.2.1", trustPinned) // step 2 drops an episode for another router

	ep := trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented}
	noteWithin(t, m, ep)
	waitForCond(t, 5*time.Second, "the first check", func() bool { return rec.calls(ep) >= 1 })
	waitForCond(t, 5*time.Second, "the first check's conclusion", func() bool {
		_, ok := m.lastTrust(certificateEpisode)
		return ok
	})
	noteWithin(t, m, ep)
	waitForCond(t, 5*time.Second, "the same mismatch, after the episode ended, to be checked again", func() bool {
		return rec.calls(ep) >= 2
	})
}

// TestEachKindKeepsItsOwnEpisode: a certificate's episode and a host key's,
// both unconfirmed and seen in turn (a replaced router shows both), cost one
// check each, however often they alternate.
func TestEachKindKeepsItsOwnEpisode(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	rec := &checkRecorder{outcome: sshUnreachableOutcome}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	m.start(runCtx, make(chan collect.Observation, 1))
	defer stopTrustTest(t, m, cancel)
	// The router both episodes name: step 2 drops an episode for another.
	storeTrustRouter(t, st, "192.0.2.1", trustPinned)
	storeTrustSSH(t, st, "k1")

	cert := trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented}
	key := trustEpisode{kind: hostKeyEpisode, host: "192.0.2.1", pinned: "k1", presented: "k2"}
	for i, ep := range []trustEpisode{cert, key, cert, key, cert} {
		noteWithin(t, m, ep)
		// The worker takes each from the slot before the next is sent.
		waitForCond(t, 5*time.Second, fmt.Sprintf("the worker to take mismatch %d", i+1), func() bool { return len(m.mismatches) == 0 })
	}
	// A third episode: once its check has started, the worker has finished
	// with everything before it.
	last := trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: strings.Repeat("c", 64)}
	noteWithin(t, m, last)
	waitForCond(t, 5*time.Second, "the third episode's check", func() bool { return rec.calls(last) >= 1 })
	if c, k := rec.calls(cert), rec.calls(key); c != 1 || k != 1 {
		t.Errorf("checks: certificate %d, host key %d; want one each", c, k)
	}
}

// TestAHostKeyMismatchStartsAHostKeyEpisode: dialSSH, the dial reconcile uses,
// starts a host-key episode when the router presents another host key. The
// trust check's own dial, dialPinnedSSH, starts none.
func TestAHostKeyMismatchStartsAHostKeyEpisode(t *testing.T) {
	srv := sshtest.Start(t, "unused")
	st, eng := openTestStore(t)
	// A documentation address: a dial that missed the seam would reach
	// nothing.
	storeTrustRouter(t, st, "[2001:db8::1]:8443", trustPinned)
	pinnedKey := strings.Repeat("0", 64)
	if pinnedKey == srv.HostKeyFingerprint {
		t.Fatal("the pin equals the server's host key; the dials below would succeed")
	}
	storeTrustSSH(t, st, pinnedKey)
	old := routerSSHAddr
	t.Cleanup(func() { routerSSHAddr = old })
	routerSSHAddr = func(string) string { return srv.Addr }
	m := newRouterManager(st, eng) // not started: an episode waits in the slot
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, _, err := m.dialPinnedSSH(ctx); !errors.As(err, new(*routeros.HostKeyMismatchError)) {
		t.Fatalf("dialPinnedSSH = %v, want the host key mismatch", err)
	}
	select {
	case ep := <-m.mismatches:
		t.Fatalf("the check's own dial started an episode: %+v", ep)
	default:
	}
	_, err := m.dialSSH(ctx)
	if !errors.As(err, new(*routeros.HostKeyMismatchError)) {
		t.Fatalf("dialSSH = %v, want the host key mismatch", err)
	}
	want := trustEpisode{kind: hostKeyEpisode, host: "[2001:db8::1]:8443", pinned: pinnedKey, presented: srv.HostKeyFingerprint}
	select {
	case ep := <-m.mismatches:
		if ep != want {
			t.Errorf("episode %+v, want %+v", ep, want)
		}
	default:
		t.Fatal("a host key mismatch started no episode")
	}
}

// TestAnEnvironmentRouterIsNeverChecked is M5c §3.10: a router set from
// AW_ROUTER_* has no SSH key, so its episode concludes env_configured and
// the check never runs. The mismatches come from the pollers, through the
// client launch hands them.
func TestAnEnvironmentRouterIsNeverChecked(t *testing.T) {
	st, eng := openTestStore(t)
	t.Setenv("AW_ROUTER_HOST", "192.0.2.1:8443")
	t.Setenv("AW_ROUTER_PASSWORD", "pw")
	t.Setenv("AW_ROUTER_FINGERPRINT", trustPinned)
	t.Setenv("AW_DEV_FAST_POLL", "1")
	var presented atomic.Value
	presented.Store(trustPresented)
	stubPinFailingClients(t, &presented)
	m := newRouterManager(st, eng)
	rec := &checkRecorder{outcome: sshUnreachableOutcome}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	out := make(chan collect.Observation, 64)
	drainObservations(runCtx, out)
	defer stopTrustTest(t, m, cancel)
	startWithin(t, func() { m.start(runCtx, out) })

	waitForCond(t, 10*time.Second, "the episode's conclusion", func() bool {
		_, ok := m.lastTrust(certificateEpisode)
		return ok
	})
	got, _ := m.lastTrust(certificateEpisode)
	want := trustEpisode{kind: certificateEpisode, host: "192.0.2.1:8443", pinned: trustPinned, presented: trustPresented}
	if got.episode != want {
		t.Errorf("episode %+v, want %+v", got.episode, want)
	}
	if wantOut := (trustOutcome{state: trustUnconfirmed, cause: causeEnvConfigured}); got.outcome != wantOut {
		t.Errorf("outcome %+v, want %+v", got.outcome, wantOut)
	}
	if n := rec.total(); n != 0 {
		t.Errorf("an environment router was checked %d times, want never", n)
	}
}

// TestACheckThatRelaunchesIsNotHeldUpByThePollers: a check can end in launch
// (M5c §3.2 step 8), which waits for the pollers it replaces to stop while
// they keep failing. They must never wait on the watch in turn.
func TestACheckThatRelaunchesIsNotHeldUpByThePollers(t *testing.T) {
	st, eng := openTestStore(t)
	storeTrustRouter(t, st, "192.0.2.1", trustPinned)
	var presented atomic.Value
	presented.Store(trustPresented)
	stubPinFailingClients(t, &presented)
	t.Setenv("AW_DEV_FAST_POLL", "1")
	m := newRouterManager(st, eng)
	started := make(chan struct{}, 1)
	relaunched := make(chan *collect.Runner, 1)
	m.check = func(ctx context.Context, _ trustEpisode, _ routerConn) trustOutcome {
		select {
		case started <- struct{}{}:
		default:
		}
		conn, err := m.load(ctx)
		if err != nil {
			return trustOutcome{}
		}
		m.launch(conn)
		m.mu.Lock()
		r := m.runner
		m.mu.Unlock()
		select {
		case relaunched <- r:
		default:
		}
		return trustOutcome{state: trustUnconfirmed, cause: "disagrees"}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	out := make(chan collect.Observation, 64)
	drainObservations(runCtx, out)
	defer stopTrustTest(t, m, cancel)
	startWithin(t, func() { m.start(runCtx, out) })
	m.mu.Lock()
	first := m.runner
	m.mu.Unlock()

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("no mismatch from the pollers reached the check")
	}
	select {
	case r := <-relaunched:
		if r == nil || r == first {
			t.Errorf("the check's launch left runner %p, want a new one (the first was %p)", r, first)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a check that ends in launch never finished: it waited on the pollers it replaces")
	}
}

// TestTheTrustWorkerStopsWithRunCtx: M5c §3.5, "Shutdown obeys runCtx". A
// check in flight sees its context end, and the worker returns.
func TestTheTrustWorkerStopsWithRunCtx(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	// A real check cut short answers as if the router could not be reached.
	rec := &checkRecorder{hold: make(chan struct{}), outcome: sshUnreachableOutcome}
	t.Cleanup(rec.release)
	var ended atomic.Bool
	m.check = func(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
		out := rec.check(ctx, ep, conn)
		ended.Store(ctx.Err() != nil)
		return out
	}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.start(runCtx, make(chan collect.Observation, 1))
	storeTrustRouter(t, st, "192.0.2.1", trustPinned) // step 2 drops an episode for another router
	noteWithin(t, m, trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented})
	waitForCond(t, 5*time.Second, "the check to start", func() bool { return rec.total() == 1 })
	cancel()
	done := make(chan struct{})
	go func() {
		m.trustWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the trust worker was still running after runCtx was cancelled")
	}
	if !ended.Load() {
		t.Error("the check's context did not end with runCtx")
	}
	if c, ok := m.lastTrust(certificateEpisode); ok {
		t.Errorf("a check cut short by shutdown was recorded as concluded: %+v", c)
	}
}

// TestShutdownStopsTheTrustWorker: shutdown alone stops the worker, and
// returns only once a check in flight has returned, before the store closes.
// A start after shutdown starts no worker.
func TestShutdownStopsTheTrustWorker(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	entered := make(chan struct{}, 1)
	var finished atomic.Bool
	m.check = func(ctx context.Context, _ trustEpisode, _ routerConn) trustOutcome {
		entered <- struct{}{}
		<-ctx.Done()
		time.Sleep(200 * time.Millisecond) // a check winding down still holds the store
		finished.Store(true)
		return trustOutcome{}
	}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.start(runCtx, make(chan collect.Observation, 1))
	storeTrustRouter(t, st, "192.0.2.1", trustPinned) // step 2 drops an episode for another router
	noteWithin(t, m, trustEpisode{kind: certificateEpisode, host: "192.0.2.1", pinned: trustPinned, presented: trustPresented})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never started")
	}
	done := make(chan struct{})
	go func() {
		m.shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not return: it never stopped the trust worker")
	}
	if !finished.Load() {
		t.Error("shutdown returned while a check was still running")
	}

	m.start(runCtx, make(chan collect.Observation, 1))
	joined := make(chan struct{})
	go func() {
		m.trustWG.Wait()
		close(joined)
	}()
	select {
	case <-joined:
	case <-time.After(2 * time.Second):
		t.Fatal("a start after shutdown started a trust worker")
	}
}

// TestRouterSSHAddrKeepsProductionOnPort22 is M5c §3.10's seam: the REST
// port is stripped, so DialSSH adds 22, unless the dev-only
// AW_ROUTER_SSH_ADDR names the whole address.
func TestRouterSSHAddrKeepsProductionOnPort22(t *testing.T) {
	t.Setenv("AW_ROUTER_SSH_ADDR", "")
	for host, want := range map[string]string{
		"192.168.88.1":      "192.168.88.1",
		"192.168.88.1:8443": "192.168.88.1",
		"[2001:db8::1]:443": "2001:db8::1",
		"router.lan":        "router.lan",
	} {
		if got := defaultRouterSSHAddr(host); got != want {
			t.Errorf("defaultRouterSSHAddr(%q) = %q, want %q", host, got, want)
		}
	}
	t.Setenv("AW_ROUTER_SSH_ADDR", "127.0.0.1:2222")
	if got := defaultRouterSSHAddr("192.168.88.1:8443"); got != "127.0.0.1:2222" {
		t.Errorf("with AW_ROUTER_SSH_ADDR set: %q, want %q", got, "127.0.0.1:2222")
	}
}

// TestDialSSHReachesTheAddressTheEnvironmentNames: dialSSH goes through the
// seam, so AW_ROUTER_SSH_ADDR reaches an SSH server on another port, as
// the CHR rig's is.
func TestDialSSHReachesTheAddressTheEnvironmentNames(t *testing.T) {
	srv := sshtest.Start(t, "unused")
	st, eng := openTestStore(t)
	// A documentation address: a dial that missed the seam would reach
	// nothing.
	storeTrustRouter(t, st, "[2001:db8::1]:8443", trustPinned)
	storeTrustSSH(t, st, srv.HostKeyFingerprint)
	t.Setenv("AW_ROUTER_SSH_ADDR", srv.Addr)
	m := newRouterManager(st, eng)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := m.dialSSH(ctx)
	if err != nil {
		t.Fatalf("dialSSH = %v, want it to reach the SSH server at AW_ROUTER_SSH_ADDR", err)
	}
	_ = s.Close()
}

// TestStartWarnsWhenTheSSHAddressIsSet: AW_ROUTER_SSH_ADDR is development
// only, and says so at start, as AW_DEV_FAST_POLL does.
func TestStartWarnsWhenTheSSHAddressIsSet(t *testing.T) {
	st, eng := openTestStore(t)
	t.Setenv("AW_ROUTER_SSH_ADDR", "127.0.0.1:2222")
	buf := withCapturedDefaultLog(t)
	m := newRouterManager(st, eng)
	runCtx, cancel := context.WithCancel(context.Background())
	m.start(runCtx, make(chan collect.Observation, 1))
	defer stopTrustTest(t, m, cancel)
	if log := buf.String(); !strings.Contains(log, "AW_ROUTER_SSH_ADDR") || !strings.Contains(log, "127.0.0.1:2222") {
		t.Errorf("log = %q, want a warning naming AW_ROUTER_SSH_ADDR and its address", log)
	}
}

// errRefused is a router's answer to a REST call whose password it does not
// take: a 401.
var errRefused = &routeros.Error{Status: 401, Message: "Unauthorized"}

// failingClient fails every call with err.
type failingClient struct{ err error }

func (c failingClient) Print(context.Context, string, *routeros.PrintOptions) ([]routeros.Object, error) {
	return nil, c.err
}

func (c failingClient) Add(context.Context, string, map[string]string) (string, error) {
	return "", c.err
}

func (c failingClient) Set(context.Context, string, string, map[string]string) error { return c.err }

func (c failingClient) Remove(context.Context, string, string) error { return c.err }

func (c failingClient) Move(context.Context, string, string, string) error { return c.err }

func (c failingClient) Command(context.Context, string, map[string]string) ([]routeros.Object, error) {
	return nil, c.err
}

// stubRefusingClients points newClient at clients whose every call the
// router refuses.
func stubRefusingClients(t *testing.T) {
	t.Helper()
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return failingClient{err: errRefused}, nil }
}

// TestARefusedRESTPasswordStartsAHostKeyEpisode: the router refuses
// Amberwall's password on a call through the watch, any of its methods. That
// starts an episode about the pinned SSH host key, marked refused, so its
// check asks whether the key still works. The call's own error comes back
// unchanged. Any other failure starts nothing.
func TestARefusedRESTPasswordStartsAHostKeyEpisode(t *testing.T) {
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng) // not started: an episode waits in the slot
	ctx := context.Background()
	calls := func(c routeros.Client) []func() error {
		return []func() error{
			func() error {
				_, err := c.Print(ctx, "interface", nil)
				return err
			},
			func() error {
				_, err := c.Add(ctx, "ip/dns/static", map[string]string{"name": "a"})
				return err
			},
			func() error { return c.Set(ctx, "ip/dns/static", "*1", map[string]string{"name": "b"}) },
			func() error { return c.Remove(ctx, "ip/dns/static", "*1") },
			func() error { return c.Move(ctx, "ip/firewall/filter", "*2", "*1") },
			func() error {
				_, err := c.Command(ctx, "system/package/update/check-for-updates", nil)
				return err
			},
		}
	}
	want := trustEpisode{kind: hostKeyEpisode, host: "192.0.2.1", pinned: "k1", refused: true}
	visited := 0
	for i, call := range calls(m.watch("192.0.2.1", "k1", failingClient{err: errRefused})) {
		visited++
		if err := call(); !errors.Is(err, errRefused) {
			t.Errorf("call %d returned %v, want the router's own refusal", i+1, err)
		}
		select {
		case ep := <-m.mismatches:
			if ep != want {
				t.Errorf("call %d: episode %+v, want %+v", i+1, ep, want)
			}
		default:
			t.Errorf("call %d: a refused password started no episode", i+1)
		}
	}
	if visited != 6 {
		t.Fatalf("visited %d methods, want all 6 of routeros.Client's", visited)
	}
	other := &routeros.Error{Status: 500, Message: "Internal Server Error"}
	for i, call := range calls(m.watch("192.0.2.1", "k1", failingClient{err: other})) {
		_ = call()
		select {
		case ep := <-m.mismatches:
			t.Errorf("call %d: a 500 started an episode: %+v", i+1, ep)
		default:
		}
	}
}

// TestThePollersRefusedPasswordStartsAHostKeyEpisode: the client launch hands
// the pollers carries the pinned SSH host key too, so their refused calls
// start the refused episode, and the worker checks it.
func TestThePollersRefusedPasswordStartsAHostKeyEpisode(t *testing.T) {
	st, eng := openTestStore(t)
	storeTrustRouter(t, st, "192.0.2.1", trustPinned)
	storeTrustSSH(t, st, "k1")
	stubRefusingClients(t)
	t.Setenv("AW_DEV_FAST_POLL", "1")
	m := newRouterManager(st, eng)
	rec := &checkRecorder{outcome: trustOutcome{state: trustUnconfirmed, cause: causePasswordRefused}}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	out := make(chan collect.Observation, 64)
	drainObservations(runCtx, out)
	defer stopTrustTest(t, m, cancel)
	startWithin(t, func() { m.start(runCtx, out) })

	want := trustEpisode{kind: hostKeyEpisode, host: "192.0.2.1", pinned: "k1", refused: true}
	waitForCond(t, 10*time.Second, "the refused episode's check", func() bool { return rec.calls(want) >= 1 })
}

// TestAfterConnectThePollersRefusedPasswordStartsAHostKeyEpisode: Connect
// launches the pollers with the host key the bootstrap pinned, so a refusal
// they meet before any restart starts the refused episode, as it does after
// one.
func TestAfterConnectThePollersRefusedPasswordStartsAHostKeyEpisode(t *testing.T) {
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, failingClient{err: errRefused})
	t.Setenv("AW_DEV_FAST_POLL", "1")
	m := newRouterManager(st, eng)
	rec := &checkRecorder{outcome: trustOutcome{state: trustUnconfirmed, cause: causePasswordRefused}}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	out := make(chan collect.Observation, 64)
	drainObservations(runCtx, out)
	defer stopTrustTest(t, m, cancel)
	startWithin(t, func() { m.start(runCtx, out) })
	if _, err := m.Connect(context.Background(), api.ConnectRequest{Host: "192.0.2.1", User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	want := trustEpisode{kind: hostKeyEpisode, host: "192.0.2.1", pinned: "bb22", refused: true}
	waitForCond(t, 10*time.Second, "the refused episode's check", func() bool { return rec.calls(want) >= 1 })
}

// TestManyRefusedCallsAreOneCheck: a hundred calls the router refuses,
// through currentClient, are one episode and cost one check, as a hundred
// mismatches do. None of the calls waits for the check.
func TestManyRefusedCallsAreOneCheck(t *testing.T) {
	st, eng := openTestStore(t)
	stubRefusingClients(t)
	m := newRouterManager(st, eng)
	rec := &checkRecorder{hold: make(chan struct{}),
		outcome: trustOutcome{state: trustUnconfirmed, cause: causePasswordRefused}}
	m.check = rec.check
	runCtx, cancel := context.WithCancel(context.Background())
	// Started before the router is stored, so no poller runs: every
	// refusal below comes from currentClient.
	m.start(runCtx, make(chan collect.Observation, 1))
	defer stopTrustTest(t, m, cancel)
	defer rec.release()
	storeTrustRouter(t, st, "192.0.2.1", trustPinned)
	storeTrustSSH(t, st, "k1")

	refuse := func() error {
		c, err := m.currentClient()
		if err != nil {
			return err
		}
		_, _ = c.Print(context.Background(), "interface", nil)
		return nil
	}
	errs := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			if err := refuse(); err != nil {
				errs <- err
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the refused calls waited for the check: the watch held up its caller")
	}
	select {
	case err := <-errs:
		t.Fatalf("currentClient: %v", err)
	default:
	}
	first := trustEpisode{kind: hostKeyEpisode, host: "192.0.2.1", pinned: "k1", refused: true}
	waitForCond(t, 5*time.Second, "the first refusal's check", func() bool { return rec.calls(first) >= 1 })
	rec.release()
	// Another pinned host key is another episode. Once its check has
	// started, the worker has looked at every refusal before it.
	if err := st.Settings.Set(context.Background(), "router.ssh_fingerprint", "k2"); err != nil {
		t.Fatal(err)
	}
	next := first
	next.pinned = "k2"
	waitForCond(t, 5*time.Second, "the next episode's check", func() bool {
		if err := refuse(); err != nil {
			t.Fatalf("currentClient: %v", err)
		}
		return rec.calls(next) >= 1
	})
	if n := rec.calls(first); n != 1 {
		t.Errorf("100 refused calls cost %d checks, want 1", n)
	}
	if most := rec.mostAtOnce(); most != 1 {
		t.Errorf("%d checks ran at once, want at most 1", most)
	}
}

// TestARouterFromTheEnvironmentStartsNoEpisodeOnARefusal: a router set from
// AW_ROUTER_* has no SSH key for Amberwall to check with, so a refused
// password starts nothing, even with a host key pin left in the store by a
// router connected before.
func TestARouterFromTheEnvironmentStartsNoEpisodeOnARefusal(t *testing.T) {
	st, eng := openTestStore(t)
	t.Setenv("AW_ROUTER_HOST", "192.0.2.1:8443")
	t.Setenv("AW_ROUTER_PASSWORD", "pw")
	t.Setenv("AW_ROUTER_FINGERPRINT", trustPinned)
	storeTrustSSH(t, st, "k1")
	stubRefusingClients(t)
	m := newRouterManager(st, eng) // not started: an episode waits in the slot
	c, err := m.currentClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Print(context.Background(), "interface", nil); !errors.Is(err, errRefused) {
		t.Fatalf("Print = %v, want the router's refusal", err)
	}
	select {
	case ep := <-m.mismatches:
		t.Errorf("a refused password on a router from the environment started an episode: %+v", ep)
	default:
	}
}
