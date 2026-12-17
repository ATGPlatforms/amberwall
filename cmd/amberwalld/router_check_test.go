package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// trustTimers stands in for time.After in the trust worker. It records every
// timer the worker arms, and a test fires the one it means, so no test waits
// 10 s or 30 minutes.
type trustTimers struct {
	mu    sync.Mutex
	armed []trustTimer
}

type trustTimer struct {
	d time.Duration
	c chan time.Time
}

func (f *trustTimers) after(d time.Duration) <-chan time.Time {
	c := make(chan time.Time, 1)
	f.mu.Lock()
	f.armed = append(f.armed, trustTimer{d: d, c: c})
	f.mu.Unlock()
	return c
}

// count is how many timers of d the worker has armed so far.
func (f *trustTimers) count(d time.Duration) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.armed {
		if a.d == d {
			n++
		}
	}
	return n
}

// fire fires the last timer of d the worker armed.
func (f *trustTimers) fire(t *testing.T, d time.Duration) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.armed) - 1; i >= 0; i-- {
		if f.armed[i].d == d {
			select {
			case f.armed[i].c <- time.Now():
			default:
				t.Fatalf("the last %v timer was fired already", d)
			}
			return
		}
	}
	t.Fatalf("no %v timer was armed", d)
}

// waitArmed waits until the worker has armed n timers of d.
func (f *trustTimers) waitArmed(t *testing.T, d time.Duration, n int) {
	t.Helper()
	waitForCond(t, 5*time.Second, fmt.Sprintf("%d timers of %v", n, d), func() bool { return f.count(d) >= n })
}

const trustRigHost = "192.0.2.1"

// trustRig is a router for the real check (M5c §3.2). presented is the
// certificate a TLS handshake with it sees: the REST clients' pin check and
// the check's Fetch both read it. Its secure shell is an sshtest server,
// which answers the www-ssl question through answer. A test starts the
// manager before it stores the router, so no poller runs until a check
// relaunches them.
type trustRig struct {
	t      *testing.T
	st     *store.Store
	m      *routerManager
	srv    *sshtest.Server
	timers *trustTimers
	out    chan collect.Observation
	cancel context.CancelFunc

	presented atomic.Value // string
	answer    atomic.Value // func() (string, int): the shell's reply to the question
	onQuery   atomic.Value // func(): runs while the shell answers
	sshAddr   atomic.Value // string: where dialPinnedSSH reaches the shell
	fetchWait atomic.Value // chan struct{}: non-nil, a Fetch signals it and waits for its context
	restWait  atomic.Value // chan struct{}: non-nil, a REST client's Print signals it and waits for its context
	password  atomic.Value // string: when set, the only password the web service takes, as rigClient says
	fetchSeq  chan string  // queued Fetch answers, taken before presented
	busy      atomic.Bool
	asked     atomic.Int32 // how often the worker asked whether the router is busy

	mu        sync.Mutex
	fetchPWs  []string // the password each Fetch carried
	pins      []string // the pin of each REST client built
	lockFree  int      // questions answered while connectMu was free
	lockTaken int      // questions answered while connectMu was held
}

func newTrustRig(t *testing.T) *trustRig {
	t.Helper()
	st, eng := openTestStore(t)
	r := &trustRig{t: t, st: st, srv: sshtest.Start(t, "unused"), timers: &trustTimers{},
		out: make(chan collect.Observation, 64), fetchSeq: make(chan string, 8)}
	r.m = newRouterManager(st, eng)
	r.m.trustAfter = r.timers.after
	r.m.trustBound = 5 * time.Second
	r.m.busy = func(context.Context) error {
		r.asked.Add(1)
		if r.busy.Load() {
			return api.ErrRouterBusy
		}
		return nil
	}
	r.presented.Store(trustPresented)
	r.sshAddr.Store(r.srv.Addr)
	r.onQuery.Store(func() {})
	r.vouch(trustPresented)
	r.srv.Exec = func(cmd string) (string, int) {
		if !strings.Contains(cmd, "aw-www-ssl fp=") {
			return "", 0
		}
		free := r.m.connectMu.TryLock()
		if free {
			r.m.connectMu.Unlock()
		}
		r.mu.Lock()
		if free {
			r.lockFree++
		} else {
			r.lockTaken++
		}
		r.mu.Unlock()
		r.onQuery.Load().(func())()
		return r.answer.Load().(func() (string, int))()
	}
	oldClient, oldFetch, oldAddr := newClient, fetchRESTFingerprint, routerSSHAddr
	t.Cleanup(func() { newClient, fetchRESTFingerprint, routerSSHAddr = oldClient, oldFetch, oldAddr })
	newClient = func(cfg routeros.RESTConfig) (routeros.Client, error) {
		r.mu.Lock()
		r.pins = append(r.pins, cfg.Fingerprint)
		r.mu.Unlock()
		return rigClient{r: r, cfg: cfg}, nil
	}
	fetchRESTFingerprint = func(ctx context.Context, host, _, password string) (string, error) {
		r.mu.Lock()
		r.fetchPWs = append(r.fetchPWs, password)
		r.mu.Unlock()
		if host != trustRigHost {
			return "", fmt.Errorf("the Fetch reached %q, not the router at %q", host, trustRigHost)
		}
		if c, ok := r.fetchWait.Load().(chan struct{}); ok && c != nil {
			select {
			case c <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return "", ctx.Err()
		}
		select {
		case fp := <-r.fetchSeq:
			return fp, nil
		default:
			return r.presented.Load().(string), nil
		}
	}
	routerSSHAddr = func(string) string { return r.sshAddr.Load().(string) }
	return r
}

// vouch makes the router's secure shell say www-ssl serves fp, under the
// name aw-rest.
func (r *trustRig) vouch(fp string) { r.vouchNamed(fp, "aw-rest") }

// vouchNamed makes the router's secure shell say www-ssl serves fp, under
// name.
func (r *trustRig) vouchNamed(fp, name string) {
	r.answer.Store(func() (string, int) { return "aw-www-ssl fp=" + fp + " name=" + name + "\r\n", 0 })
}

// start starts the manager, as runServe does, and stops it when the test
// ends.
func (r *trustRig) start() {
	r.t.Helper()
	runCtx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	drainObservations(runCtx, r.out)
	r.t.Cleanup(r.stop)
	startWithin(r.t, func() { r.m.start(runCtx, r.out) })
}

// stop stops the manager as runServe does: runCtx first, then shutdown.
func (r *trustRig) stop() { stopTrustTest(r.t, r.m, r.cancel) }

// connect stores the router as Connect leaves one: pinned to trustPinned, and
// to the host key of the rig's secure shell.
func (r *trustRig) connect() {
	r.t.Helper()
	storeTrustRouter(r.t, r.st, trustRigHost, trustPinned)
	storeTrustSSH(r.t, r.st, r.srv.HostKeyFingerprint)
}

// settle waits until the worker has finished with every mismatch handed to
// it so far. The worker takes a mismatch from the slot only between checks,
// so once a sentinel has been taken, what came before it is done. The
// sentinel names another router, so step 2 drops it. With no poller running,
// the test is the only sender, and the sentinel always finds the slot empty.
func (r *trustRig) settle() {
	r.t.Helper()
	empty := func() bool { return len(r.m.mismatches) == 0 }
	waitForCond(r.t, 5*time.Second, "the worker to take the last mismatch", empty)
	noteWithin(r.t, r.m, trustEpisode{kind: hostKeyEpisode, host: "192.0.2.99", pinned: "k9", presented: "k8"})
	waitForCond(r.t, 5*time.Second, "the worker to take the sentinel", empty)
}

// conclusion waits for kind's episode to conclude, and returns it.
func (r *trustRig) conclusion(kind trustEpisodeKind) trustConclusion {
	r.t.Helper()
	waitForCond(r.t, 5*time.Second, fmt.Sprintf("the %s episode's conclusion", kind), func() bool {
		_, ok := r.m.lastTrust(kind)
		return ok
	})
	c, _ := r.m.lastTrust(kind)
	return c
}

func (r *trustRig) setting(key string) string {
	r.t.Helper()
	v, _, err := r.st.Settings.Get(context.Background(), key)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

// queries is how many times the router's secure shell was asked the question.
func (r *trustRig) queries() int {
	n := 0
	for _, cmd := range r.srv.Commands() {
		if strings.Contains(cmd, "aw-www-ssl fp=") {
			n++
		}
	}
	return n
}

func (r *trustRig) fetches() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.fetchPWs...)
}

func (r *trustRig) clientPins() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.pins...)
}

func (r *trustRig) runner() *collect.Runner {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	return r.m.runner
}

// rigClient is a REST client built with cfg, talking to the rig's router:
// each call fails the pin check while the router presents another
// certificate, as routeros.REST's calls do. With the rig's password set, the
// router refuses every sign-in but amberwall's, at its host, with that
// password.
type rigClient struct {
	r   *trustRig
	cfg routeros.RESTConfig
}

func (c rigClient) now() routeros.Client {
	presented := c.r.presented.Load().(string)
	if !strings.EqualFold(c.cfg.Fingerprint, presented) {
		return pinFailingClient{pinned: strings.ToLower(c.cfg.Fingerprint), presented: presented}
	}
	if pw, ok := c.r.password.Load().(string); ok &&
		(c.cfg.Host != trustRigHost || c.cfg.User != "amberwall" || c.cfg.Password != pw) {
		return failingClient{err: errRefused}
	}
	return cannedClient{}
}

func (c rigClient) Print(ctx context.Context, path string, o *routeros.PrintOptions) ([]routeros.Object, error) {
	if err := c.r.waitREST(ctx); err != nil {
		return nil, err
	}
	return c.now().Print(ctx, path, o)
}

func (c rigClient) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	return c.now().Add(ctx, path, props)
}

func (c rigClient) Set(ctx context.Context, path, id string, props map[string]string) error {
	return c.now().Set(ctx, path, id, props)
}

func (c rigClient) Remove(ctx context.Context, path, id string) error {
	return c.now().Remove(ctx, path, id)
}

func (c rigClient) Move(ctx context.Context, path, id, before string) error {
	return c.now().Move(ctx, path, id, before)
}

func (c rigClient) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	return c.now().Command(ctx, path, args)
}

// rigCertEpisode is the mismatch a REST call sees once the router presents
// presented.
func rigCertEpisode(presented string) trustEpisode {
	return trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: trustPinned, presented: presented}
}

// captureTrustLog sends the default logger to a buffer the test can read
// while the worker writes to it.
func captureTrustLog(t *testing.T) *safeBuffer {
	t.Helper()
	var buf safeBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// cutProxy carries connections to addr until cut drops every one of them, as
// a network that goes away in the middle of a session does.
type cutProxy struct {
	addr  string
	mu    sync.Mutex
	conns []net.Conn
}

func startCutProxy(t *testing.T, addr string) *cutProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{addr: ln.Addr().String()}
	t.Cleanup(func() {
		_ = ln.Close()
		p.cut()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", addr)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, s)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(s, c); _ = s.Close() }()
			go func() { _, _ = io.Copy(c, s); _ = c.Close() }()
		}
	}()
	return p
}

func (p *cutProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// stallSSH is a secure shell that accepts a connection and never says a
// word, so a sign-in waits for its bound. accepted receives once it has a
// connection.
func stallSSH(t *testing.T) (addr string, accepted <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{}, 1)
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			select {
			case got <- struct{}{}:
			default:
			}
		}
	}()
	return ln.Addr().String(), got
}

// TestTheCheckConfirmsACertificateTheRouterVouchesFor is M5c §3.2's whole
// check, and §3.3's "Confirmed": the router presents a new certificate, and
// its secure shell says www-ssl serves that one. The pin is swapped, the
// pollers relaunch on it, and the secure shell was asked outside connectMu.
func TestTheCheckConfirmsACertificateTheRouterVouchesFor(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.connect()
	ep := rigCertEpisode(trustPresented)
	noteWithin(t, r.m, ep)

	c := r.conclusion(certificateEpisode)
	want := trustOutcome{state: trustConfirmed, presented: trustPresented, certificate: "aw-rest", previous: trustPinned}
	if c.episode != ep || c.outcome != want {
		t.Fatalf("concluded %+v for %+v, want %+v", c.outcome, c.episode, want)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPresented {
		t.Errorf("router.rest_fingerprint = %q, want the confirmed %q", pin, trustPresented)
	}
	if pins := r.clientPins(); len(pins) != 1 || pins[0] != trustPresented || r.runner() == nil {
		t.Errorf("REST clients built with pins %q, runner %p; want the pollers relaunched on the new pin", pins, r.runner())
	}
	if n := r.queries(); n != 1 {
		t.Errorf("the secure shell was asked %d times, want once", n)
	}
	if pws := r.fetches(); len(pws) != 2 || pws[0] != "" || pws[1] != "" {
		t.Errorf("Fetches carried passwords %q, want two, with none", pws)
	}
	r.mu.Lock()
	free, taken := r.lockFree, r.lockTaken
	r.mu.Unlock()
	if free != 1 || taken != 0 {
		t.Errorf("the secure shell answered %d times with connectMu held, %d with it free; want it never held", taken, free)
	}
}

// TestTheCheckConcludesEachOutcome is M5c §3.3's table, one row per way a
// check that does not confirm can end, through the real sign-in and the real
// question. None of them writes a pin or relaunches anything.
func TestTheCheckConcludesEachOutcome(t *testing.T) {
	upper := strings.ToUpper(trustPinned)
	unreadable := func(status int) func(r *trustRig) {
		return func(r *trustRig) {
			r.answer.Store(func() (string, int) { return "no such item (/certificate/get; line 1)\n", status })
		}
	}
	for _, tc := range []struct {
		name  string
		ep    *trustEpisode // nil: the mismatch a REST call sees
		setup func(r *trustRig)
		want  trustOutcome
		log   []string
	}{
		{"the router presents the pinned certificate again", nil,
			func(r *trustRig) { r.presented.Store(trustPinned) },
			trustOutcome{state: trustMatches, presented: trustPinned}, nil},
		{"the router presents the pinned certificate again, pinned in capitals",
			&trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: upper, presented: trustPresented},
			func(r *trustRig) {
				storeTrustRouter(r.t, r.st, trustRigHost, upper)
				r.presented.Store(trustPinned)
			},
			trustOutcome{state: trustMatches, presented: trustPinned}, nil},
		{"the router's shell names another certificate", nil,
			func(r *trustRig) { r.vouch(strings.Repeat("c", 64)) },
			trustOutcome{state: trustUnconfirmed, cause: causeDisagrees, presented: trustPresented, certificate: "aw-rest"}, nil},
		{"the shell presents another host key", nil,
			func(r *trustRig) { storeTrustSSH(r.t, r.st, strings.Repeat("0", 64)) },
			trustOutcome{state: trustUnconfirmed, cause: causeHostKeyChanged, presented: trustPresented},
			[]string{`class="host key changed"`}},
		{"the shell refuses Amberwall's key", nil,
			func(r *trustRig) { r.srv.RejectKeys = true },
			trustOutcome{state: trustUnconfirmed, cause: causeAuthRefused, presented: trustPresented},
			[]string{`class="sign-in refused"`}},
		{"nothing answers", nil,
			func(r *trustRig) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					r.t.Fatal(err)
				}
				r.sshAddr.Store(ln.Addr().String())
				_ = ln.Close()
			},
			trustOutcome{state: trustUnconfirmed, cause: causeSSHUnreachable, presented: trustPresented},
			[]string{"class=unreachable"}},
		{"the sign-in stalls past its bound", nil,
			func(r *trustRig) {
				addr, _ := stallSSH(r.t)
				r.sshAddr.Store(addr)
				r.m.trustBound = 500 * time.Millisecond
			},
			trustOutcome{state: trustUnconfirmed, cause: causeSSHUnreachable, presented: trustPresented},
			[]string{"class=unreachable"}},
		{"the stored key does not parse", nil,
			func(r *trustRig) {
				if err := r.st.Settings.SetSecret(context.Background(), "router.ssh_key", "not a key"); err != nil {
					r.t.Fatal(err)
				}
			},
			trustOutcome{state: trustUnconfirmed, cause: causeSSHUnreachable, presented: trustPresented},
			[]string{"class=other", "parse private key"}},
		{"the connection drops during the question", nil,
			func(r *trustRig) {
				p := startCutProxy(r.t, r.srv.Addr)
				r.sshAddr.Store(p.addr)
				r.onQuery.Store(p.cut)
			},
			trustOutcome{state: trustUnconfirmed, cause: causeSSHUnreachable, presented: trustPresented},
			[]string{"could not read the router's answer", "cause=ssh_unreachable"}},
		{"the question outlasts its bound", nil,
			func(r *trustRig) {
				stall := make(chan struct{})
				r.t.Cleanup(func() { close(stall) })
				r.onQuery.Store(func() { <-stall })
				r.m.trustBound = 2 * time.Second
			},
			trustOutcome{state: trustUnconfirmed, cause: causeSSHUnreachable, presented: trustPresented},
			[]string{"cause=ssh_unreachable", "context deadline exceeded"}},
		{"a console error ending with exit status 0", nil, unreadable(0),
			trustOutcome{state: trustUnconfirmed, cause: causeAnswerUnreadable, presented: trustPresented},
			[]string{"cause=answer_unreadable"}},
		{"a console error ending with exit status 1", nil, unreadable(1),
			trustOutcome{state: trustUnconfirmed, cause: causeAnswerUnreadable, presented: trustPresented},
			[]string{"cause=answer_unreadable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			log := captureTrustLog(t)
			r.start()
			r.connect()
			tc.setup(r)
			ep := rigCertEpisode(trustPresented)
			if tc.ep != nil {
				ep = *tc.ep
			}
			pinBefore := r.setting("router.rest_fingerprint")
			noteWithin(t, r.m, ep)
			c := r.conclusion(certificateEpisode)
			if c.episode != ep || c.outcome != tc.want {
				t.Errorf("concluded %+v for %+v, want %+v", c.outcome, c.episode, tc.want)
			}
			if pin := r.setting("router.rest_fingerprint"); pin != pinBefore {
				t.Errorf("router.rest_fingerprint = %q, want it left at %q", pin, pinBefore)
			}
			if pins := r.clientPins(); len(pins) != 0 {
				t.Errorf("REST clients built with pins %q, want no relaunch", pins)
			}
			for _, want := range tc.log {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log = %q, want %q in it", log.String(), want)
				}
			}
		})
	}
}

// TestACertificateThatMovesOnceIsCheckedAgainAfterTenSeconds is M5c §3.2: the
// two Fetches differ, so the certificate moved mid-check. Nothing is
// concluded, and the whole check runs once more about 10 s later. Until then
// a certificate mismatch starts nothing. The second time, the router has
// settled on the new certificate and vouches for it.
func TestACertificateThatMovesOnceIsCheckedAgainAfterTenSeconds(t *testing.T) {
	next := strings.Repeat("c", 64)
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.fetchSeq <- trustPresented
	r.fetchSeq <- next
	ep := rigCertEpisode(trustPresented)
	noteWithin(t, r.m, ep)
	r.timers.waitArmed(t, trustMovedAfter, 1)

	// While the recheck waits, a certificate mismatch starts nothing, and a
	// host key's is checked as ever.
	noteWithin(t, r.m, ep)
	r.settle()
	noteWithin(t, r.m, rigCertEpisode(next))
	r.settle()
	noteWithin(t, r.m, trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: r.srv.HostKeyFingerprint, presented: "k2"})
	if c := r.conclusion(hostKeyEpisode); c.outcome.state != trustMatches {
		t.Errorf("the host key's episode concluded %+v while the move waited, want matches", c.outcome)
	}
	if n := len(r.fetches()); n != 2 {
		t.Errorf("%d Fetches before the recheck, want the first check's 2", n)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Fatalf("a check whose certificate moved concluded %+v, want nothing yet", c)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Fatalf("router.rest_fingerprint = %q before the recheck, want it unchanged", pin)
	}

	r.presented.Store(next)
	r.vouch(next)
	r.timers.fire(t, trustMovedAfter)
	c := r.conclusion(certificateEpisode)
	want := trustOutcome{state: trustConfirmed, presented: next, certificate: "aw-rest", previous: trustPinned}
	if c.episode != ep || c.outcome != want {
		t.Fatalf("concluded %+v for %+v, want %+v", c.outcome, c.episode, want)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != next {
		t.Errorf("router.rest_fingerprint = %q, want %q", pin, next)
	}
	if n := r.queries(); n != 2 {
		t.Errorf("the secure shell was asked %d times, want once per check", n)
	}

	// The move is over: the next certificate mismatch is checked as ever.
	later := trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: next, presented: strings.Repeat("d", 64)}
	noteWithin(t, r.m, later)
	waitForCond(t, 5*time.Second, "the next mismatch's check", func() bool {
		c, _ := r.m.lastTrust(certificateEpisode)
		return c.episode == later
	})
}

// TestACertificateThatKeepsMovingDisagrees: the recheck 10 s later sees the
// two Fetches differ again. The outcome is disagrees, though the router's
// shell names the first certificate each time (M5c §3.2, §3.3).
func TestACertificateThatKeepsMovingDisagrees(t *testing.T) {
	next := strings.Repeat("c", 64)
	r := newTrustRig(t)
	r.start()
	r.connect()
	for _, fp := range []string{trustPresented, next, trustPresented, next} {
		r.fetchSeq <- fp
	}
	ep := rigCertEpisode(trustPresented)
	noteWithin(t, r.m, ep)
	r.timers.waitArmed(t, trustMovedAfter, 1)
	r.timers.fire(t, trustMovedAfter)

	c := r.conclusion(certificateEpisode)
	want := trustOutcome{state: trustUnconfirmed, cause: causeDisagrees, presented: next, certificate: "aw-rest"}
	if c.episode != ep || c.outcome != want {
		t.Fatalf("concluded %+v for %+v, want %+v", c.outcome, c.episode, want)
	}
	if n := r.timers.count(trustMovedAfter); n != 1 {
		t.Errorf("%d rechecks armed, want one", n)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Errorf("router.rest_fingerprint = %q, want it unchanged", pin)
	}
	if pins := r.clientPins(); len(pins) != 0 {
		t.Errorf("REST clients built with pins %q, want no relaunch", pins)
	}
}

// TestATakenConnectMuLeavesTheEpisodeUnchecked is M5c §3.2 step 8: connectMu
// is taken with TryLock, never waited for. While a Connect or a Disconnect
// holds it, a confirmed check writes nothing and concludes nothing, and the
// next mismatch starts the check again.
func TestATakenConnectMuLeavesTheEpisodeUnchecked(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.m.connectMu.Lock()
	ep := rigCertEpisode(trustPresented)
	noteWithin(t, r.m, ep)
	waitForCond(t, 5*time.Second, "the check's second Fetch", func() bool { return len(r.fetches()) == 2 })
	r.settle()
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Fatalf("a check that could not take connectMu concluded %+v", c)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Fatalf("router.rest_fingerprint = %q, want it unchanged while connectMu was taken", pin)
	}
	r.m.connectMu.Unlock()

	noteWithin(t, r.m, ep)
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("the next mismatch concluded %+v, want confirmed", c.outcome)
	}
	if n := r.queries(); n != 2 {
		t.Errorf("the secure shell was asked %d times, want once per check", n)
	}
}

// TestAnApplyThatStartsDuringTheCheckLeavesItUnchecked: an apply that starts
// while the router's shell answers is still running at step 8. The check
// writes nothing and relaunches nothing, and the next mismatch after the
// apply starts it again (M5c §3.2 steps 1 and 8).
func TestAnApplyThatStartsDuringTheCheckLeavesItUnchecked(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.onQuery.Store(func() { r.busy.Store(true) })
	ep := rigCertEpisode(trustPresented)
	noteWithin(t, r.m, ep)
	waitForCond(t, 5*time.Second, "the check's second Fetch", func() bool { return len(r.fetches()) == 2 })
	r.settle()
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Fatalf("a check that reached step 8 during an apply concluded %+v", c)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Fatalf("router.rest_fingerprint = %q, want it unchanged during the apply", pin)
	}
	if pins := r.clientPins(); len(pins) != 0 {
		t.Fatalf("REST clients built with pins %q during the apply, want no relaunch", pins)
	}

	r.onQuery.Store(func() {})
	r.busy.Store(false)
	noteWithin(t, r.m, ep)
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("the next mismatch after the apply concluded %+v, want confirmed", c.outcome)
	}
}

// TestADisconnectDuringTheCheckWritesNoPin is M5c §3.5's first race: a
// Disconnect while the router's shell answers. The check's compare-and-swap
// fails, and it writes no pin and launches nothing. The Disconnect is not
// refused: no SSH I/O happens under connectMu. It holds too when the
// environment names the same router with the same pin, which never confirms.
func TestADisconnectDuringTheCheckWritesNoPin(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  bool
	}{{"a router from the store", false}, {"the environment names the same router", true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			r.start()
			r.connect()
			if tc.env {
				t.Setenv("AW_ROUTER_HOST", trustRigHost)
				t.Setenv("AW_ROUTER_FINGERPRINT", trustPinned)
				t.Setenv("AW_ROUTER_PASSWORD", "pw")
			}
			asking, answer := make(chan struct{}), make(chan struct{})
			r.onQuery.Store(func() {
				close(asking)
				<-answer
			})
			noteWithin(t, r.m, rigCertEpisode(trustPresented))
			select {
			case <-asking:
			case <-time.After(5 * time.Second):
				t.Fatal("the check never asked the router's shell")
			}
			if err := r.m.Disconnect(context.Background()); err != nil {
				close(answer)
				t.Fatalf("Disconnect during the check = %v, want nil: the check held connectMu over SSH", err)
			}
			close(answer)
			waitForCond(t, 5*time.Second, "the check's second Fetch", func() bool { return len(r.fetches()) == 2 })
			r.settle()
			if pin, ok, _ := r.st.Settings.Get(context.Background(), "router.rest_fingerprint"); ok {
				t.Errorf("router.rest_fingerprint = %q after the Disconnect, want nothing written", pin)
			}
			if pins := r.clientPins(); len(pins) != 0 || r.runner() != nil {
				t.Errorf("REST clients built with pins %q, runner %p; want nothing launched", pins, r.runner())
			}
			if c, ok := r.m.lastTrust(certificateEpisode); ok {
				t.Errorf("a check the Disconnect made stale concluded %+v", c)
			}
		})
	}
}

// TestAConnectDuringTheCheckMakesTheEpisodeStale is M5c §3.5's second race:
// a Connect to another router, or a take-over that pinned the same router
// afresh, writes the router's settings while the check asks. The compare-and-
// swap sees each, and neither a pin nor a launch follows.
func TestAConnectDuringTheCheckMakesTheEpisodeStale(t *testing.T) {
	for _, tc := range []struct {
		name, key, value string
	}{
		{"a Connect to another router", "router.host", "192.0.2.2"},
		{"a take-over that pinned the same router afresh", "router.rest_fingerprint", strings.Repeat("d", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			r.start()
			r.connect()
			r.onQuery.Store(func() {
				if err := r.st.Settings.Set(context.Background(), tc.key, tc.value); err != nil {
					t.Error(err)
				}
			})
			noteWithin(t, r.m, rigCertEpisode(trustPresented))
			waitForCond(t, 5*time.Second, "the check's second Fetch", func() bool { return len(r.fetches()) == 2 })
			r.settle()
			want := trustPinned
			if tc.key == "router.rest_fingerprint" {
				want = tc.value
			}
			if pin := r.setting("router.rest_fingerprint"); pin != want {
				t.Errorf("router.rest_fingerprint = %q, want %q: the check wrote over the newer settings", pin, want)
			}
			if pins := r.clientPins(); len(pins) != 0 {
				t.Errorf("REST clients built with pins %q, want nothing launched", pins)
			}
			if c, ok := r.m.lastTrust(certificateEpisode); ok {
				t.Errorf("a stale episode concluded %+v", c)
			}
		})
	}
}

// TestAStaleEpisodeIsDroppedFirst is ruling PW-12: §3.2 step 2 runs before
// anything else for every episode, a router set from the environment
// included. A host or a pin that changed drops the episode, with no Fetch and
// nothing concluded. A stored pin that differs only in case has not changed:
// the typed errors lower-case the pin they report.
func TestAStaleEpisodeIsDroppedFirst(t *testing.T) {
	upper := strings.ToUpper(trustPinned)
	other := strings.Repeat("e", 64)
	for _, tc := range []struct {
		name   string
		stored string // the pin in the store; empty for a router from the environment
		env    string // AW_ROUTER_FINGERPRINT, for a router from the environment
		ep     trustEpisode
		want   *trustOutcome // nil: dropped
	}{
		{"the host changed", trustPinned, "",
			trustEpisode{kind: certificateEpisode, host: "192.0.2.9", pinned: trustPinned, presented: trustPresented}, nil},
		{"the pin changed", trustPinned, "",
			trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: other, presented: trustPresented}, nil},
		{"the stored pin is in capitals", upper, "", rigCertEpisode(trustPresented),
			&trustOutcome{state: trustConfirmed, presented: trustPresented, certificate: "aw-rest", previous: upper}},
		{"the environment's pin changed", "", trustPinned,
			trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: other, presented: trustPresented}, nil},
		{"the environment's pin is in capitals", "", upper, rigCertEpisode(trustPresented),
			&trustOutcome{state: trustUnconfirmed, cause: causeEnvConfigured}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			r.start()
			if tc.stored != "" {
				storeTrustRouter(t, r.st, trustRigHost, tc.stored)
				storeTrustSSH(t, r.st, r.srv.HostKeyFingerprint)
			} else {
				t.Setenv("AW_ROUTER_HOST", trustRigHost)
				t.Setenv("AW_ROUTER_FINGERPRINT", tc.env)
				t.Setenv("AW_ROUTER_PASSWORD", "pw")
			}
			noteWithin(t, r.m, tc.ep)
			if tc.want != nil {
				c := r.conclusion(certificateEpisode)
				if c.episode != tc.ep || c.outcome != *tc.want {
					t.Fatalf("concluded %+v for %+v, want %+v", c.outcome, c.episode, *tc.want)
				}
				return
			}
			r.settle()
			if c, ok := r.m.lastTrust(certificateEpisode); ok {
				t.Errorf("a stale episode concluded %+v", c)
			}
			if n := len(r.fetches()); n != 0 {
				t.Errorf("%d Fetches for a stale episode, want none", n)
			}
		})
	}
}

// TestLaunchKeepsThePausedStateOfTheRunnerItReplaces is M5c §3.2 step 8's
// launch: a relaunch in the middle of an apply keeps the pollers paused, and
// the apply's own resume reaches the new runner. A runner that was not
// paused is replaced by one that is not.
func TestLaunchKeepsThePausedStateOfTheRunnerItReplaces(t *testing.T) {
	r := newTrustRig(t)
	r.connect()
	r.presented.Store(trustPinned)
	r.start()
	first := r.runner()
	if first == nil {
		t.Fatal("start launched no runner")
	}
	r.m.pausePollers()
	conn, err := r.m.load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r.m.launch(conn)
	second := r.runner()
	if second == first || !second.Paused() {
		t.Fatalf("the runner that replaced a paused one: %p (was %p), paused %v; want a new one, paused", second, first, second.Paused())
	}
	r.m.resumePollers()
	if second.Paused() {
		t.Fatal("resumePollers did not reach the new runner")
	}
	r.m.launch(conn)
	if third := r.runner(); third == second || third.Paused() {
		t.Errorf("the runner that replaced an unpaused one: %p (was %p), paused %v; want a new one, not paused", third, second, third.Paused())
	}
}

// TestAHostKeyEpisodeIsNeverRepinned is M5c §3.2's host-key episode: steps 1,
// 2 and 4 only, so no Fetch and no question, and the host key is never
// re-pinned. It concludes hostkey_changed, the 30-minute recheck looks again,
// and once the router presents the pinned host key again the episode ends:
// nothing more is armed.
func TestAHostKeyEpisodeIsNeverRepinned(t *testing.T) {
	r := newTrustRig(t)
	pinned := sshtest.Start(t, "unused") // the router's secure shell as it was
	r.start()
	r.connect()
	storeTrustSSH(t, r.st, pinned.HostKeyFingerprint)
	ep := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: pinned.HostKeyFingerprint, presented: r.srv.HostKeyFingerprint}
	noteWithin(t, r.m, ep)

	c := r.conclusion(hostKeyEpisode)
	want := trustOutcome{state: trustUnconfirmed, cause: causeHostKeyChanged, presented: r.srv.HostKeyFingerprint}
	if c.episode != ep || c.outcome != want {
		t.Fatalf("concluded %+v for %+v, want %+v", c.outcome, c.episode, want)
	}
	if fp := r.setting("router.ssh_fingerprint"); fp != pinned.HostKeyFingerprint {
		t.Errorf("router.ssh_fingerprint = %q, want the pin kept: host keys are never re-pinned", fp)
	}
	if n, q := len(r.fetches()), r.queries(); n != 0 || q != 0 {
		t.Errorf("a host-key episode made %d Fetches and asked %d questions, want neither", n, q)
	}

	r.timers.waitArmed(t, trustRecheckEvery, 1)
	r.sshAddr.Store(pinned.Addr)
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the recheck to find the pinned host key", func() bool {
		c, _ := r.m.lastTrust(hostKeyEpisode)
		return c.outcome.state == trustMatches
	})
	r.settle()
	if n := r.timers.count(trustRecheckEvery); n != 1 {
		t.Errorf("%d 30-minute rechecks armed, want none after the episode ended", n-1)
	}
	if fp := r.setting("router.ssh_fingerprint"); fp != pinned.HostKeyFingerprint {
		t.Errorf("router.ssh_fingerprint = %q after the episode ended, want it unchanged", fp)
	}
}

// scriptedCheck stands in for the check with an outcome per episode, which a
// test changes as it goes, and counts the checks each episode got.
type scriptedCheck struct {
	mu       sync.Mutex
	outcomes map[trustEpisode]trustOutcome
	calls    map[trustEpisode]int
}

func newScriptedCheck() *scriptedCheck {
	return &scriptedCheck{outcomes: map[trustEpisode]trustOutcome{}, calls: map[trustEpisode]int{}}
}

func (s *scriptedCheck) check(_ context.Context, ep trustEpisode, _ routerConn) trustOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[ep]++
	return s.outcomes[ep]
}

func (s *scriptedCheck) set(ep trustEpisode, out trustOutcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outcomes[ep] = out
}

func (s *scriptedCheck) count(ep trustEpisode) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[ep]
}

// TestAnUnconfirmedEpisodeIsCheckedAgainEveryThirtyMinutes is M5c §3.5: every
// 30 minutes while an episode is unconfirmed, and never once it has ended.
// The recheck looks only at a kind still unconfirmed.
func TestAnUnconfirmedEpisodeIsCheckedAgainEveryThirtyMinutes(t *testing.T) {
	r := newTrustRig(t)
	sc := newScriptedCheck()
	r.m.check = sc.check
	r.start()
	r.connect()
	storeTrustSSH(t, r.st, "k1")
	cert := rigCertEpisode(trustPresented)
	key := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: "k1", presented: "k2"}
	sc.set(cert, sshUnreachableOutcome)
	sc.set(key, trustOutcome{state: trustMatches})

	noteWithin(t, r.m, cert)
	r.timers.waitArmed(t, trustRecheckEvery, 1)
	noteWithin(t, r.m, key)
	waitForCond(t, 5*time.Second, "the host key's check", func() bool { return sc.count(key) == 1 })

	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the certificate's recheck", func() bool { return sc.count(cert) == 2 })
	r.timers.waitArmed(t, trustRecheckEvery, 2)

	sc.set(cert, trustOutcome{state: trustMatches})
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the certificate's second recheck", func() bool { return sc.count(cert) == 3 })
	r.settle()
	if n := r.timers.count(trustRecheckEvery); n != 2 {
		t.Errorf("%d 30-minute rechecks armed, want 2: none once the episode ended", n)
	}
	if n := sc.count(key); n != 1 {
		t.Errorf("the host key's ended episode was checked %d times, want once", n)
	}
}

// TestARecheckDuringAnApplyLeavesItForTheNextMismatch: a 30-minute recheck
// that finds an apply running checks nothing (M5c §3.5, "never during an
// apply or a take-over"), and, as §3.2 step 1 says, the next mismatch after
// it starts the check, even for an episode already unconfirmed.
func TestARecheckDuringAnApplyLeavesItForTheNextMismatch(t *testing.T) {
	r := newTrustRig(t)
	sc := newScriptedCheck()
	r.m.check = sc.check
	r.start()
	r.connect()
	cert := rigCertEpisode(trustPresented)
	sc.set(cert, sshUnreachableOutcome)
	noteWithin(t, r.m, cert)
	r.timers.waitArmed(t, trustRecheckEvery, 1)

	r.busy.Store(true)
	asked := r.asked.Load()
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the recheck to ask whether the router is busy", func() bool { return r.asked.Load() > asked })
	r.settle()
	if n := sc.count(cert); n != 1 {
		t.Fatalf("the episode was checked %d times while an apply ran, want only its first check", n)
	}
	r.busy.Store(false)
	noteWithin(t, r.m, cert)
	waitForCond(t, 5*time.Second, "the next mismatch after the apply to start the check", func() bool { return sc.count(cert) == 2 })
	// It concluded unconfirmed again: the mismatch after that starts nothing.
	r.settle()
	noteWithin(t, r.m, cert)
	r.settle()
	if n := sc.count(cert); n != 2 {
		t.Fatalf("the episode was checked %d times, want 2: a mismatch after it concluded again starts nothing", n)
	}

	// Another episode left unchecked by an apply is no reason to look at
	// this one again.
	r.busy.Store(true)
	noteWithin(t, r.m, rigCertEpisode(strings.Repeat("c", 64)))
	r.settle()
	r.busy.Store(false)
	noteWithin(t, r.m, cert)
	r.settle()
	if n := sc.count(cert); n != 2 {
		t.Errorf("the episode was checked %d times, want 2: only its own unchecked look is retried", n)
	}
}

// TestAnUnconfirmedEpisodeEndsWhenTheRouterMovesPastIt is M5c §3.3, "When an
// unconfirmed episode ends": here a take-over pins the router afresh. The
// next recheck finds the episode stale and forgets it, and nothing more is
// armed. A stale episode concludes nothing (ruling PW-12).
func TestAnUnconfirmedEpisodeEndsWhenTheRouterMovesPastIt(t *testing.T) {
	r := newTrustRig(t)
	log := captureTrustLog(t)
	sc := newScriptedCheck()
	r.m.check = sc.check
	r.start()
	r.connect()
	cert := rigCertEpisode(trustPresented)
	sc.set(cert, sshUnreachableOutcome)
	noteWithin(t, r.m, cert)
	r.timers.waitArmed(t, trustRecheckEvery, 1)
	// A stale mismatch for another router leaves this episode alone.
	noteWithin(t, r.m, trustEpisode{kind: certificateEpisode, host: "192.0.2.9", pinned: trustPinned, presented: trustPresented})
	r.settle()
	if _, ok := r.m.lastTrust(certificateEpisode); !ok {
		t.Fatal("a stale mismatch for another router ended this router's unconfirmed episode")
	}

	if err := r.st.Settings.Set(context.Background(), "router.rest_fingerprint", strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the recheck to forget the episode", func() bool {
		_, ok := r.m.lastTrust(certificateEpisode)
		return !ok
	})
	r.settle()
	if n := r.timers.count(trustRecheckEvery); n != 1 {
		t.Errorf("%d 30-minute rechecks armed, want none after the episode ended", n-1)
	}
	if n := sc.count(cert); n != 1 {
		t.Errorf("the episode was checked %d times, want once: the recheck found it stale", n)
	}
	if n := strings.Count(log.String(), `msg="a router trust check concluded"`); n != 1 {
		t.Errorf("%d conclusions, want the first check's one", n)
	}
}

// TestARecheckLeavesAMovedCertificateToItsOwnRecheck: a 30-minute recheck
// that comes while the recheck 10 s after a move waits does not check the
// certificate; the one after the move does, once. The host key's unconfirmed
// episode is rechecked all the same.
func TestARecheckLeavesAMovedCertificateToItsOwnRecheck(t *testing.T) {
	r := newTrustRig(t)
	sc := newScriptedCheck()
	r.m.check = sc.check
	r.start()
	r.connect()
	storeTrustSSH(t, r.st, "k1")
	cert := rigCertEpisode(trustPresented)
	key := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: "k1", presented: "k2"}
	sc.set(cert, sshUnreachableOutcome)
	sc.set(key, sshUnreachableOutcome)
	noteWithin(t, r.m, cert)
	r.timers.waitArmed(t, trustRecheckEvery, 1)
	noteWithin(t, r.m, key)
	waitForCond(t, 5*time.Second, "the host key's check", func() bool { return sc.count(key) == 1 })

	sc.set(cert, trustOutcome{state: trustMoved, presented: strings.Repeat("c", 64)})
	r.timers.fire(t, trustRecheckEvery)
	r.timers.waitArmed(t, trustMovedAfter, 1)
	r.timers.waitArmed(t, trustRecheckEvery, 2)
	r.timers.fire(t, trustRecheckEvery)
	r.settle()
	if n := sc.count(cert); n != 2 {
		t.Fatalf("the certificate was checked %d times, want 2: the 30-minute recheck came while a move waited", n)
	}
	if n := sc.count(key); n != 3 {
		t.Fatalf("the host key was checked %d times, want 3: a certificate's move does not hold up its recheck", n)
	}
	if n := r.timers.count(trustMovedAfter); n != 1 {
		t.Fatalf("%d rechecks after a move armed, want one", n)
	}
	r.timers.fire(t, trustMovedAfter)
	waitForCond(t, 5*time.Second, "the recheck after the move", func() bool {
		c, _ := r.m.lastTrust(certificateEpisode)
		return c.outcome.cause == causeDisagrees
	})
	if n := sc.count(cert); n != 3 {
		t.Errorf("the certificate was checked %d times, want 3", n)
	}
}

// TestAFetchThatFailsLeavesTheEpisodeUnchecked: a Fetch that fails, here by
// outlasting its bound, gives the check nothing to compare. The episode
// stays unchecked, with a warning in the log, and the next mismatch starts
// the check again.
func TestAFetchThatFailsLeavesTheEpisodeUnchecked(t *testing.T) {
	r := newTrustRig(t)
	log := captureTrustLog(t)
	r.m.trustBound = time.Second
	r.start()
	r.connect()
	r.fetchWait.Store(make(chan struct{}, 1))
	ep := rigCertEpisode(trustPresented)
	noteWithin(t, r.m, ep)
	waitForCond(t, 5*time.Second, "the Fetch's warning", func() bool {
		return strings.Contains(log.String(), "could not see the router's web certificate")
	})
	r.settle()
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Fatalf("a check with no Fetch concluded %+v", c)
	}
	if n := r.queries(); n != 0 {
		t.Fatalf("the secure shell was asked %d times, want never", n)
	}

	r.fetchWait.Store(chan struct{}(nil))
	noteWithin(t, r.m, ep)
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("the next mismatch concluded %+v, want confirmed", c.outcome)
	}
}

// TestTheTrustTimingIsTheSpecs: the check's numbers are M5c's (each network
// step bounded at 15 s, §3.2 step 4; the recheck after a move about 10 s
// later, §3.2; the recheck every 30 minutes, §3.5), and a new manager runs
// them on real timers.
func TestTheTrustTimingIsTheSpecs(t *testing.T) {
	if trustStepBound != 15*time.Second || trustMovedAfter != 10*time.Second || trustRecheckEvery != 30*time.Minute {
		t.Errorf("bound %v, after a move %v, recheck %v; want 15s, 10s, 30m", trustStepBound, trustMovedAfter, trustRecheckEvery)
	}
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	if m.trustBound != trustStepBound {
		t.Errorf("a new manager bounds each step at %v, want %v", m.trustBound, trustStepBound)
	}
	if m.trustAfter == nil {
		t.Fatal("a new manager has no timer for its rechecks")
	}
	select {
	case <-m.trustAfter(time.Millisecond):
	case <-time.After(5 * time.Second):
		t.Error("a new manager's recheck timer never fired")
	}
}

// TestShutdownDuringTheCheckConcludesNothing: runCtx ends while a check waits
// on the router, at each of its network steps. The step ends then, not at
// its bound; nothing is concluded; and nothing is logged as the router's
// failure (M5c §3.5, "Shutdown obeys runCtx").
func TestShutdownDuringTheCheckConcludesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  trustEpisodeKind
		stall func(r *trustRig) <-chan struct{} // makes the step wait; receives once it does
		quiet string                            // the warning the step must not log
	}{
		{"a Fetch", certificateEpisode, func(r *trustRig) <-chan struct{} {
			c := make(chan struct{}, 1)
			r.fetchWait.Store(c)
			return c
		}, "could not see the router's web certificate"},
		{"the sign-in", certificateEpisode, func(r *trustRig) <-chan struct{} {
			addr, accepted := stallSSH(r.t)
			r.sshAddr.Store(addr)
			return accepted
		}, "could not sign in"},
		{"the question", certificateEpisode, func(r *trustRig) <-chan struct{} {
			asking, stall := make(chan struct{}, 1), make(chan struct{})
			r.t.Cleanup(func() { close(stall) })
			r.onQuery.Store(func() {
				asking <- struct{}{}
				<-stall
			})
			return asking
		}, "could not read the router's answer"},
		{"a host key's sign-in", hostKeyEpisode, func(r *trustRig) <-chan struct{} {
			addr, accepted := stallSSH(r.t)
			r.sshAddr.Store(addr)
			return accepted
		}, "could not sign in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			log := captureTrustLog(t)
			r.m.trustBound = time.Minute
			r.start()
			r.connect()
			waiting := tc.stall(r)
			ep := rigCertEpisode(trustPresented)
			if tc.kind == hostKeyEpisode {
				ep = trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: r.srv.HostKeyFingerprint, presented: "k2"}
			}
			noteWithin(t, r.m, ep)
			select {
			case <-waiting:
			case <-time.After(5 * time.Second):
				t.Fatal("the check never reached the step")
			}
			r.stop() // fails the test if the step waits for its bound
			if c, ok := r.m.lastTrust(tc.kind); ok {
				t.Errorf("a check cut short by shutdown concluded %+v", c)
			}
			if strings.Contains(log.String(), tc.quiet) {
				t.Errorf("log = %q, want no %q: the failure was shutdown's", log.String(), tc.quiet)
			}
		})
	}
}

// TestACertificateThatChangesDuringAnApplyIsCheckedOnceAfterIt is the review
// focus of M5c's plan: the router's certificate changes while an apply runs.
// The apply's call fails on the pin, the check waits for the apply to
// finish, then runs once and concludes once, and nothing is left busy:
// connectMu is free and the relaunched pollers are not paused. The apply's
// state is the real reconcile.Manager's, read through routerBusy as serve
// reads it; the apply itself is a HoldApply and one call through the client
// reconcile is handed.
func TestACertificateThatChangesDuringAnApplyIsCheckedOnceAfterIt(t *testing.T) {
	t.Setenv("AW_DEV_FAST_POLL", "1")
	r := newTrustRig(t)
	log := captureTrustLog(t)
	rec := reconcile.NewManager(reconcile.ManagerConfig{Store: r.st, Client: r.m.currentClient,
		SSH: r.m.dialSSH, Pause: r.m.pausePollers, Resume: r.m.resumePollers})
	r.m.busy = routerBusy(func() bool { return rec.ApplyState().Running }, r.st.Takeover.Active)
	r.connect()
	r.presented.Store(trustPinned)
	r.start()

	// The apply starts, and pauses the pollers as runApply does.
	release, err := rec.HoldApply("a change to the router")
	if err != nil {
		t.Fatal(err)
	}
	r.m.pausePollers()
	// The certificate changes, and the apply's next call fails on the pin.
	r.presented.Store(trustPresented)
	c, err := r.m.currentClient()
	if err != nil {
		t.Fatal(err)
	}
	opErr := c.Set(context.Background(), "ip/dns", "*1", map[string]string{"servers": "192.0.2.53"})
	var mismatch *routeros.CertificateMismatchError
	if !errors.As(opErr, &mismatch) {
		t.Fatalf("the apply's call = %v, want it refused on the pin", opErr)
	}
	r.settle()
	if n := len(r.fetches()); n != 0 {
		t.Fatalf("%d Fetches while the apply ran, want the check to wait for it", n)
	}
	// The apply finishes, failed, and resumes the pollers.
	release(reconcile.Result{Error: opErr.Error()})
	r.m.resumePollers()

	got := r.conclusion(certificateEpisode)
	if got.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", got.outcome)
	}
	waitForCond(t, 5*time.Second, "the pollers relaunched on the new pin", func() bool {
		pins := r.clientPins()
		return pins[len(pins)-1] == trustPresented
	})
	r.settle()
	if n := r.queries(); n != 1 {
		t.Errorf("the secure shell was asked %d times, want once", n)
	}
	if n := strings.Count(log.String(), `msg="a router trust check concluded" episode=certificate`); n != 1 {
		t.Errorf("%d certificate conclusions, want one: %s", n, log.String())
	}
	if !r.m.connectMu.TryLock() {
		t.Error("connectMu is still held after the check")
	} else {
		r.m.connectMu.Unlock()
	}
	if runner := r.runner(); runner == nil || runner.Paused() {
		t.Errorf("the relaunched runner %p is paused or missing, want it polling", runner)
	}
	if rec.ApplyState().Running {
		t.Error("the apply still reads as running")
	}
}

// adoptionRig is the trust rig with router.managed and render.cert_name
// stored as given ("" leaves one unset). asked receives, for each drift check
// the router check asks for, the pins of the REST clients built by then.
func adoptionRig(t *testing.T, managed, certName string) (r *trustRig, asked chan []string) {
	t.Helper()
	r = newTrustRig(t)
	for k, v := range map[string]string{reconcile.SettingManaged: managed, reconcile.SettingCertName: certName} {
		if v == "" {
			continue
		}
		if err := r.st.Settings.Set(context.Background(), k, v); err != nil {
			t.Fatal(err)
		}
	}
	asked = make(chan []string, 4)
	r.m.driftSoon = func() { asked <- r.clientPins() }
	r.start()
	r.connect()
	return r, asked
}

// TestAConfirmedCertificateIsAdopted: once the router's secure shell vouches
// for a certificate someone pointed www-ssl at by hand, render.cert_name
// names it, so the next apply leaves www-ssl alone, and a drift check is
// asked for on the new pin.
func TestAConfirmedCertificateIsAdopted(t *testing.T) {
	r, asked := adoptionRig(t, "1", "")
	r.vouchNamed(trustPresented, "home-cert")
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	c := r.conclusion(certificateEpisode)
	want := trustOutcome{state: trustConfirmed, presented: trustPresented, certificate: "home-cert", previous: trustPinned}
	if c.outcome != want {
		t.Fatalf("concluded %+v, want %+v", c.outcome, want)
	}
	if got := r.setting(reconcile.SettingCertName); got != "home-cert" {
		t.Errorf("render.cert_name = %q, want home-cert", got)
	}
	if got := r.setting(reconcile.SettingPrevCertName); got != "aw-rest" {
		t.Errorf("render.prev_cert_name = %q, want aw-rest", got)
	}
	if len(asked) != 1 {
		t.Fatalf("a drift check was asked for %d times, want once", len(asked))
	}
	if pins := <-asked; len(pins) != 1 || pins[0] != trustPresented {
		t.Errorf("the drift check was asked for with REST clients pinned to %q, want it after the relaunch on %q",
			pins, trustPresented)
	}
}

// TestAConfirmedCertificateOnAReadOnlyRouterIsNotAdopted: the pin follows the
// router, but render.* belongs to the router Amberwall manages.
func TestAConfirmedCertificateOnAReadOnlyRouterIsNotAdopted(t *testing.T) {
	r, asked := adoptionRig(t, "0", "")
	r.vouchNamed(trustPresented, "home-cert")
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", c.outcome)
	}
	for _, k := range []string{reconcile.SettingCertName, reconcile.SettingPrevCertName} {
		if got := r.setting(k); got != "" {
			t.Errorf("%s = %q, want it left unset", k, got)
		}
	}
	if len(asked) != 0 {
		t.Errorf("a drift check was asked for %d times, want none", len(asked))
	}
}

// TestAConfirmedDefaultCertificateOnAnOlderStoreWritesNothing: a router set up
// by an older build has no render.cert_name, and is rendered with aw-rest.
// Vouching for aw-rest changes nothing: no name is written, and no drift
// check is asked for.
func TestAConfirmedDefaultCertificateOnAnOlderStoreWritesNothing(t *testing.T) {
	r, asked := adoptionRig(t, "1", "")
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed || c.outcome.certificate != "aw-rest" {
		t.Fatalf("concluded %+v, want aw-rest confirmed", c.outcome)
	}
	for _, k := range []string{reconcile.SettingCertName, reconcile.SettingPrevCertName} {
		if got := r.setting(k); got != "" {
			t.Errorf("%s = %q, want it left unset", k, got)
		}
	}
	if len(asked) != 0 {
		t.Errorf("a drift check was asked for %d times, want none", len(asked))
	}
}

// TestASwapThatCannotAdoptKeepsThePin: a name that can't be stored concludes
// nothing and keeps the old pin, so a new pin never stands beside an old name.
func TestASwapThatCannotAdoptKeepsThePin(t *testing.T) {
	old := adoptCertName
	t.Cleanup(func() { adoptCertName = old })
	adoptCertName = func(context.Context, *store.Store, string) (bool, error) {
		return false, errors.New("the disk is full")
	}
	r, asked := adoptionRig(t, "1", "")
	r.m.connectMu.Lock()
	out := r.m.swapPin(context.Background(), rigCertEpisode(trustPresented), trustPresented, "home-cert")
	r.m.connectMu.Unlock()
	if out != (trustOutcome{}) {
		t.Errorf("swapPin = %+v, want nothing concluded", out)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Errorf("router.rest_fingerprint = %q, want %q kept", pin, trustPinned)
	}
	if pins := r.clientPins(); len(pins) != 0 {
		t.Errorf("REST clients built with pins %q, want none", pins)
	}
	if len(asked) != 0 {
		t.Errorf("a drift check was asked for %d times, want none", len(asked))
	}
}

// TestAnAdoptionNeedsNoDriftHook: driftSoon is nil until serve wires it, and a
// confirmation that adopts a name still concludes.
func TestAnAdoptionNeedsNoDriftHook(t *testing.T) {
	r, _ := adoptionRig(t, "1", "")
	r.m.driftSoon = nil // as before serve wires it; the worker reads it only after the note below
	r.vouchNamed(trustPresented, "home-cert")
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", c.outcome)
	}
	if got := r.setting(reconcile.SettingCertName); got != "home-cert" {
		t.Errorf("render.cert_name = %q, want home-cert", got)
	}
}

// call is one REST call through the watched client, as reconcile makes one.
func (r *trustRig) call() error {
	c, err := r.m.currentClient()
	if err != nil {
		return err
	}
	_, err = c.Print(context.Background(), "system/identity", nil)
	return err
}

// waitREST is restWait's: with a channel stored, a REST client's Print
// signals it and waits for its context.
func (r *trustRig) waitREST(ctx context.Context) error {
	c, ok := r.restWait.Load().(chan struct{})
	if !ok || c == nil {
		return nil
	}
	select {
	case c <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

// refusedEpisode is the episode a refused REST call starts on the rig's
// router: its pinned host key's, marked refused.
func (r *trustRig) refusedEpisode() trustEpisode {
	return trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: r.srv.HostKeyFingerprint, refused: true}
}

// holdSignIn holds every key sign-in at the rig's secure shell until the
// release it returns is called. The test's end calls it too.
func (r *trustRig) holdSignIn() (release func()) {
	hold := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	r.t.Cleanup(release)
	r.srv.KeyStall = hold
	return release
}

// TestARefusedPasswordWithARefusedKeyIsAuthRefused: the router refuses
// Amberwall's password and its key, as one whose amberwall account has newer
// details than Amberwall holds does. A REST call's refusal starts the check,
// whose sign-in with the key is refused: auth_refused, a cause the Router
// screen offers Set up again for. A refused key asks the web service nothing
// more.
func TestARefusedPasswordWithARefusedKeyIsAuthRefused(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.presented.Store(trustPinned)
	r.password.Store("changed-on-the-router")
	r.srv.RejectKeys = true
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call = %v, want the router's 401", err)
	}
	c := r.conclusion(hostKeyEpisode)
	if want := (trustOutcome{state: trustUnconfirmed, cause: causeAuthRefused}); c.episode != r.refusedEpisode() || c.outcome != want {
		t.Errorf("concluded %+v for %+v, want %+v for %+v", c.outcome, c.episode, want, r.refusedEpisode())
	}
	if info := r.m.trustInfo(); info.State != api.TrustUnconfirmed || info.Cause != "auth_refused" {
		t.Errorf("trust = %+v, want unconfirmed, auth_refused", info)
	}
	if pins := r.clientPins(); len(pins) != 1 {
		t.Errorf("REST clients built with pins %q, want only the refused call's: a refused key asks the web service nothing", pins)
	}
}

// TestARefusedPasswordWithAWorkingKeyIsPasswordRefused: someone changed the
// amberwall account's password on the router, and its key still signs in.
// The check asks the web service once more, over a client of its own with
// the stored password and pin, and the router refuses it: password_refused.
// Nothing puts the password back over the secure shell.
func TestARefusedPasswordWithAWorkingKeyIsPasswordRefused(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.presented.Store(trustPinned)
	r.password.Store("changed-on-the-router")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call = %v, want the router's 401", err)
	}
	c := r.conclusion(hostKeyEpisode)
	if want := (trustOutcome{state: trustUnconfirmed, cause: causePasswordRefused}); c.episode != r.refusedEpisode() || c.outcome != want {
		t.Errorf("concluded %+v for %+v, want %+v for %+v", c.outcome, c.episode, want, r.refusedEpisode())
	}
	if info := r.m.trustInfo(); info.State != api.TrustUnconfirmed || info.Cause != "password_refused" {
		t.Errorf("trust = %+v, want unconfirmed, password_refused", info)
	}
	if pins := r.clientPins(); !slices.Equal(pins, []string{trustPinned, trustPinned}) {
		t.Errorf("REST clients built with pins %q, want the refused call's and the check's own, both on the stored pin", pins)
	}
	if cmds := r.srv.Commands(); len(cmds) != 0 {
		t.Errorf("the router's shell ran %q, want nothing: the password is not put back", cmds)
	}
}

// TestARefusedPasswordThatWorksAgainMatches: the password the router refused
// works again by the time the check asks, so the episode ends: the router's
// identity is ok, and the next refusal is checked afresh.
func TestARefusedPasswordThatWorksAgainMatches(t *testing.T) {
	r := newTrustRig(t)
	r.start()
	r.connect()
	r.presented.Store(trustPinned)
	release := r.holdSignIn()
	r.password.Store("changed-on-the-router")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call = %v, want the router's 401", err)
	}
	r.password.Store("pw") // put back while the check signs in
	release()
	c := r.conclusion(hostKeyEpisode)
	if want := (trustOutcome{state: trustMatches}); c.episode != r.refusedEpisode() || c.outcome != want {
		t.Errorf("concluded %+v for %+v, want %+v for %+v", c.outcome, c.episode, want, r.refusedEpisode())
	}
	if info := r.m.trustInfo(); info.State != api.TrustOK {
		t.Errorf("trust = %+v, want ok", info)
	}
	r.password.Store("changed-again")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call = %v, want the router's 401", err)
	}
	waitForCond(t, 5*time.Second, "the next refusal's check", func() bool {
		c, _ := r.m.lastTrust(hostKeyEpisode)
		return c.outcome.cause == causePasswordRefused
	})
}

// TestTheRefusedPasswordsQuestionIsNotWatched: the check asks the web
// service over a client no watch sees. A certificate the router presents in
// place of the pinned one by then concludes nothing, and the engine is not
// told of it: the next watched call sees it.
func TestTheRefusedPasswordsQuestionIsNotWatched(t *testing.T) {
	r := newTrustRig(t)
	log := captureTrustLog(t)
	r.start()
	r.connect()
	r.presented.Store(trustPinned)
	release := r.holdSignIn()
	r.password.Store("changed-on-the-router")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call = %v, want the router's 401", err)
	}
	r.presented.Store(trustPresented)
	release()
	r.settle()
	if c, ok := r.m.lastTrust(hostKeyEpisode); ok {
		t.Errorf("the check concluded %+v, want nothing", c)
	}
	r.m.reportsMu.Lock()
	kind := r.m.restFailure
	r.m.reportsMu.Unlock()
	if kind != restFailureRefused {
		t.Errorf("the latest failure the engine was told of is kind %d, want the watched call's refusal (%d)", kind, restFailureRefused)
	}
	if pin := r.setting("router.rest_fingerprint"); pin != trustPinned {
		t.Errorf("router.rest_fingerprint = %q, want it left at %q", pin, trustPinned)
	}
	if !strings.Contains(log.String(), "could not ask the router's web service") {
		t.Errorf("log = %q, want the failed question in it", log.String())
	}
}

// TestTheRefusedPasswordsQuestionIsBounded: the router's web service takes
// the check's question and never answers. The question gives up at its
// bound, as every network step of a check does, and concludes nothing: the
// next refusal brings the episode back.
func TestTheRefusedPasswordsQuestionIsBounded(t *testing.T) {
	r := newTrustRig(t)
	log := captureTrustLog(t)
	r.m.trustBound = 2 * time.Second
	r.start()
	r.connect()
	asking := make(chan struct{}, 1)
	r.restWait.Store(asking)
	noteWithin(t, r.m, r.refusedEpisode())
	select {
	case <-asking:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never asked the router's web service")
	}
	r.settle() // fails the test if the question waits past its bound
	if c, ok := r.m.lastTrust(hostKeyEpisode); ok {
		t.Errorf("a question that outlasted its bound concluded %+v", c)
	}
	if s := log.String(); !strings.Contains(s, "could not ask the router's web service") ||
		!strings.Contains(s, "context deadline exceeded") {
		t.Errorf("log = %q, want the question's failure at its bound", s)
	}
}

// TestShutdownDuringTheRefusedPasswordsQuestionConcludesNothing: runCtx ends
// while the check of a refused password waits on the router's web service.
// The question ends then, not at its bound; nothing is concluded; and
// nothing is logged as the router's failure.
func TestShutdownDuringTheRefusedPasswordsQuestionConcludesNothing(t *testing.T) {
	r := newTrustRig(t)
	log := captureTrustLog(t)
	r.m.trustBound = time.Minute
	r.start()
	r.connect()
	asking := make(chan struct{}, 1)
	r.restWait.Store(asking)
	noteWithin(t, r.m, r.refusedEpisode())
	select {
	case <-asking:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never asked the router's web service")
	}
	r.stop() // fails the test if the question waits for its bound
	if c, ok := r.m.lastTrust(hostKeyEpisode); ok {
		t.Errorf("a check cut short by shutdown concluded %+v", c)
	}
	if strings.Contains(log.String(), "could not ask the router's web service") {
		t.Errorf("log = %q, want no warning: the failure was shutdown's", log.String())
	}
}
