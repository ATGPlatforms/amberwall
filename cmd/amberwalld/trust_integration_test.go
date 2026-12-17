//go:build integration

// The router trust watch against a real RouterOS CHR (M5c spec §6.4): the
// check (§3.2) signs in to the CHR's own secure shell and asks it which
// certificate its web service serves, and each outcome the router can give is
// followed end to end, from a REST call the watch sees fail to the pin the
// manager keeps and the alarm the engine raises.
//
// They are `make integration`'s, on a CHR nothing has taken over. Each
// connects as a household does, with Connect and the admin's password: a
// router set from AW_ROUTER_* never confirms (§3.10), so the environment path
// could prove nothing here. The check's own sign-in reaches the CHR's SSH
// port through AW_ROUTER_SSH_ADDR, the dev-only address §3.10 gives the rig.
//
// The CHR is set up the way a router Amberwall manages is in the one respect
// the check can see: reverse-proxy is off, as every configuration the renderer
// writes has it (render.AlwaysDisabledServices). RouterOS 7.24.1 then lists
// each open connection to a service in /ip/service as a dynamic row with the
// service's name, and the check asks about the www-ssl row while Amberwall's
// own pollers hold connections to it (measured on this rig).
//
// Each test puts back what it changed: www-ssl serves aw-rest again,
// reverse-proxy is on again, and its certificates are taken away. Not put
// back: the SSH host key TestIntegrationAChangedHostKeyCannotConfirm
// regenerates, which nothing later pins, and the connection rows, which
// RouterOS goes on listing until it next boots and nothing later reads.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// ── the rig ────────────────────────────────────────────────────────────────

// chrMux is one address that answers for the CHR's secure shell and its web
// service both, as a household's router does at its one host. The rig
// forwards the two to separate host ports, and Connect, like the router.host
// it stores, names one address. The first byte a client sends says which it
// wants: a TLS handshake begins with 0x16, and an SSH client begins with its
// "SSH-" version line. A web connection goes to web: the CHR's REST port, or
// a stand-in while one answers in the router's place.
type chrMux struct {
	ln  net.Listener
	ssh string
	wg  sync.WaitGroup

	mu    sync.Mutex
	web   string
	conns map[net.Conn]bool // every open connection; true for a web one
}

// startCHRMux listens on a free local port until the test ends.
func startCHRMux(t *testing.T, ssh, web string) *chrMux {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	x := &chrMux{ln: ln, ssh: ssh, web: web, conns: map[net.Conn]bool{}}
	x.wg.Add(1)
	go x.serve()
	t.Cleanup(x.close)
	return x
}

func (x *chrMux) addr() string { return x.ln.Addr().String() }

func (x *chrMux) serve() {
	defer x.wg.Done()
	for {
		c, err := x.ln.Accept()
		if err != nil {
			return
		}
		x.wg.Add(1)
		go func() {
			defer x.wg.Done()
			x.forward(c)
		}()
	}
}

// forward reads the first byte c sends, and joins c to the port it names.
func (x *chrMux) forward(c net.Conn) {
	defer c.Close()
	first := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, first); err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	web := first[0] == 0x16
	x.mu.Lock()
	to := x.ssh
	if web {
		to = x.web
	}
	x.conns[c] = web
	x.mu.Unlock()
	defer func() {
		x.mu.Lock()
		delete(x.conns, c)
		x.mu.Unlock()
	}()
	up, err := net.DialTimeout("tcp", to, 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(first); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
	_ = c.Close()
	_ = up.Close()
	<-done
}

// setWeb sends every web connection from now on to addr, and ends the open
// ones: something that takes over the router's address breaks the
// connections it did not make, and the router's own come back only as new
// ones.
func (x *chrMux) setWeb(addr string) {
	x.mu.Lock()
	x.web = addr
	x.mu.Unlock()
	x.endWeb()
}

// endWeb ends the open web connections, as RouterOS ends one that has been
// idle for about 30 seconds (measured on this rig). Every client's next call
// comes on a new connection, and meets the certificate www-ssl serves now.
func (x *chrMux) endWeb() {
	x.mu.Lock()
	defer x.mu.Unlock()
	for c, web := range x.conns {
		if web {
			_ = c.Close()
		}
	}
}

func (x *chrMux) close() {
	_ = x.ln.Close()
	x.mu.Lock()
	for c := range x.conns {
		_ = c.Close()
	}
	x.mu.Unlock()
	x.wg.Wait()
}

// standIn is a web service that answers in the router's place, with a
// certificate of its own: httptest's.
type standIn struct{ addr, fp string }

func startStandIn(t *testing.T) standIn {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return standIn{addr: srv.Listener.Addr().String(), fp: routeros.Fingerprint(srv.Certificate())}
}

// chrTrust is the CHR as these tests reach it: a routerManager started as
// runServe starts it, with a real store and a real engine, behind chrMux, and
// the admin's own SSH session, which changes the router the way a household
// (or an attacker) could.
type chrTrust struct {
	t        *testing.T
	ctx      context.Context
	m        *routerManager
	st       *store.Store
	mux      *chrMux
	admin    *routeros.SSH
	ssh      string // the CHR's SSH port
	rest     string // the CHR's REST port, never behind the mux
	password string // the admin's
	busy     atomic.Bool
	made     []string // the certificates this test made
}

// newCHRTrust starts the rig. Nothing is connected yet.
func newCHRTrust(t *testing.T) *chrTrust {
	t.Helper()
	r := &chrTrust{t: t, ssh: chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
		rest: chrEnv("AW_CHR_HOST", "127.0.0.1:8443"), password: chrEnv("AW_CHR_PASSWORD", "chr-ci-password")}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	r.ctx = ctx
	// The check signs in at the CHR's SSH port (M5c §3.10). The environment
	// must name no router of its own: a router set from AW_ROUTER_* never
	// confirms.
	t.Setenv("AW_ROUTER_SSH_ADDR", r.ssh)
	t.Setenv("AW_ROUTER_HOST", "")
	admin, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: r.ssh, User: "admin", Password: r.password})
	if err != nil {
		t.Fatalf("ssh to the CHR as admin: %v", err)
	}
	r.admin = admin
	t.Cleanup(func() { _ = admin.Close() })
	t.Cleanup(r.putBack)
	r.run("/ip/service set reverse-proxy disabled=yes")
	r.mux = startCHRMux(t, r.ssh, r.rest)
	st, eng := openTestStore(t)
	r.st = st
	r.m = newRouterManager(st, eng)
	// Busy as routerBusy is while an apply runs (serve.go).
	r.m.busy = func(context.Context) error {
		if r.busy.Load() {
			return api.ErrRouterBusy
		}
		return nil
	}
	out := make(chan collect.Observation, 64)
	runCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go feedEngine(runCtx, eng, out, done)
	r.m.start(runCtx, out)
	t.Cleanup(func() {
		stop()
		r.m.shutdown()
		<-done
	})
	return r
}

// feedEngine hands the watch's reports to the engine, as runServe's consumer
// does. The pollers' observations are dropped: nothing here reads them.
func feedEngine(ctx context.Context, eng *engine.Engine, out <-chan collect.Observation, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-out:
			if o.Kind != collect.KindRouterTrust && o.Kind != collect.KindRESTFailure {
				continue
			}
			if err := eng.Process(ctx, o); err != nil {
				slog.Warn("the engine could not take a trust report", "err", err)
			}
		}
	}
}

// connect is the household's Connect, at the mux's one address, confirmed
// past "this router was not set up by Amberwall": nothing has set this CHR
// up.
func (r *chrTrust) connect() api.RouterInfo {
	r.t.Helper()
	info, err := r.m.Connect(r.ctx, api.ConnectRequest{Host: r.mux.addr(), User: "admin", Password: r.password, ConfirmNotSetUp: true})
	if err != nil {
		r.t.Fatalf("Connect: %v", err)
	}
	return info
}

// run runs cmd in the admin's session. Any error fails the test, a console
// error included.
func (r *chrTrust) run(cmd string) string {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
	defer cancel()
	out, err := r.admin.Exec(ctx, cmd)
	if err != nil {
		r.t.Fatalf("%s: %v", cmd, err)
	}
	return out
}

// newCertificate makes a signed certificate on the CHR, the way Bootstrap
// makes aw-rest, and returns its fingerprint. The test takes it away again.
func (r *chrTrust) newCertificate(name string) string {
	r.t.Helper()
	r.made = append(r.made, name)
	r.run(fmt.Sprintf("/certificate add name=%s common-name=%s days-valid=3650 key-size=2048 "+
		"key-usage=key-cert-sign,digital-signature,key-encipherment,tls-server; /certificate sign %s", name, name, name))
	fp := strings.TrimSpace(r.run(fmt.Sprintf(":put [/certificate get [find name=%s] fingerprint]", name)))
	if len(fp) != 64 {
		r.t.Fatalf("the certificate %s has no fingerprint yet: %q", name, fp)
	}
	return fp
}

// serve points www-ssl at the certificate name. RouterOS 7.24.1 keeps an
// established TLS session open when www-ssl moves (measured on this rig), so
// the connections the pollers hold go on reaching the certificate they met
// first, and a new connection meets the new one.
func (r *chrTrust) serve(name string) {
	r.t.Helper()
	r.run("/ip/service set www-ssl certificate=" + name)
}

// putBack serves aw-rest again, turns reverse-proxy back on, and takes away
// every certificate the test made, so the phase's later tests find the
// services as Bootstrap left them.
func (r *chrTrust) putBack() {
	cmd := "/ip/service set www-ssl certificate=aw-rest; /ip/service set reverse-proxy disabled=no"
	for _, name := range r.made {
		cmd += fmt.Sprintf("; /certificate remove [find name=%s]", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := r.admin.Exec(ctx, cmd); err != nil {
		r.t.Errorf("putting www-ssl back on aw-rest: %v", err)
	}
}

// call is one REST call through the watched client, as reconcile makes one.
func (r *chrTrust) call() error {
	c, err := r.m.currentClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	_, err = c.Print(ctx, "system/resource", nil)
	return err
}

// refused is call, which must fail on the certificate presented.
func (r *chrTrust) refused(presented string) {
	r.t.Helper()
	err := r.call()
	var mismatch *routeros.CertificateMismatchError
	if !errors.As(err, &mismatch) || mismatch.Presented != presented {
		r.t.Fatalf("a REST call = %v; want the pin to refuse the certificate %s", err, presented)
	}
}

func (r *chrTrust) setting(key string) string {
	r.t.Helper()
	v, _, err := r.st.Settings.Get(r.ctx, key)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

func (r *chrTrust) pin() string { return r.setting("router.rest_fingerprint") }

func (r *chrTrust) info() api.RouterInfo {
	r.t.Helper()
	info, err := r.m.Info(r.ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	return info
}

// unconfirmed waits for the check to conclude that the router could not
// confirm, and returns where the router's identity stands.
func (r *chrTrust) unconfirmed() api.TrustInfo {
	r.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for r.info().Trust.State != api.TrustUnconfirmed {
		if time.Now().After(deadline) {
			r.t.Fatalf("the check did not conclude unconfirmed within 1m0s: trust = %+v, and the pin is %s", r.info().Trust, r.pin())
		}
		time.Sleep(25 * time.Millisecond)
	}
	return r.info().Trust
}

// served is the router's own word, over the admin's session, for the
// certificate www-ssl serves.
func (r *chrTrust) served() (name, fp string) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	name, fp, err := routeros.WWWSSLCertificate(ctx, r.admin)
	if err != nil {
		r.t.Fatalf("asking the CHR which certificate www-ssl serves: %v", err)
	}
	return name, fp
}

// presented is the certificate the CHR's own REST port presents.
func (r *chrTrust) presented() string {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 15*time.Second)
	defer cancel()
	fp, err := defaultFetchRESTFingerprint(ctx, r.rest, "amberwall", "")
	if err != nil {
		r.t.Fatalf("fetching the CHR's web certificate: %v", err)
	}
	return fp
}

// hostKeyNow is the SSH host key the CHR presents now, to a new session.
func (r *chrTrust) hostKeyNow() string {
	r.t.Helper()
	s, err := signInWaitingOutRefusals(r.t, routeros.SSHConfig{Host: r.ssh, User: "admin", Password: r.password})
	if err != nil {
		r.t.Fatalf("ssh to the CHR as admin: %v", err)
	}
	defer func() { _ = s.Close() }()
	return s.HostKeyFingerprint()
}

// polledSince says whether a poller has read the router since at.
func (r *chrTrust) polledSince(at time.Time) bool {
	for _, p := range r.info().Collectors {
		if p.LastSuccess.After(at) {
			return true
		}
	}
	return false
}

// ── Connect's first pin ────────────────────────────────────────────────────

// TestIntegrationConnectPinsOnlyACertificateTheRouterVouchesFor is Connect's
// first pin on the real router (M5c spec §3.8). While a stand-in answers for
// the router's web service, the router's own shell names another
// certificate, and Connect refuses with the interception error and keeps
// nothing. At the router's own web service, Connect pins the certificate the
// router names, and the watched client reaches the router with it.
func TestIntegrationConnectPinsOnlyACertificateTheRouterVouchesFor(t *testing.T) {
	r := newCHRTrust(t)
	other := startStandIn(t)
	r.mux.setWeb(other.addr)
	if _, err := r.m.Connect(r.ctx, api.ConnectRequest{Host: r.mux.addr(), User: "admin", Password: r.password, ConfirmNotSetUp: true}); !errors.Is(err, api.ErrCertificateNotVouched) {
		t.Fatalf("Connect while a stand-in answers = %v, want api.ErrCertificateNotVouched", err)
	}
	for _, key := range []string{"router.host", "router.user", "router.rest_fingerprint", "router.ssh_fingerprint"} {
		if v := r.setting(key); v != "" {
			t.Errorf("a refused Connect kept %s = %q", key, v)
		}
	}
	for _, key := range []string{"router.password", "router.ssh_key"} {
		if _, ok, err := r.st.Settings.GetSecret(r.ctx, key); err != nil || ok {
			t.Errorf("a refused Connect kept %s (%v)", key, err)
		}
	}

	r.mux.setWeb(r.rest)
	info := r.connect()
	name, fp := r.served()
	if name != "aw-rest" {
		t.Errorf("www-ssl serves %q, want aw-rest, the certificate Bootstrap made", name)
	}
	if info.RESTFingerprint != fp || r.pin() != fp {
		t.Errorf("Connect pinned %s (stored %s), but the router names %s", info.RESTFingerprint, r.pin(), fp)
	}
	if got := r.presented(); got != fp {
		t.Errorf("the CHR presents %s, and names %s", got, fp)
	}
	if got, want := r.setting("router.ssh_fingerprint"), r.admin.HostKeyFingerprint(); got != want {
		t.Errorf("Connect pinned the host key %s, and the CHR presents %s", got, want)
	}
	if err := r.call(); err != nil {
		t.Fatalf("a REST call over the pin Connect made: %v", err)
	}
}

// ── the check ──────────────────────────────────────────────────────────────

// TestIntegrationAMovedCertificateIsRepinnedOverTheSecureShell is M5c spec
// §6.4's re-pin, end to end through the SSH seam. www-ssl moves to a new
// certificate; a REST call meets it and the pin refuses it; the check signs
// in to the router's secure shell with the pinned host key and Amberwall's
// key, the router names the new certificate, and the pin moves to it. The
// change is recorded (§3.4), the engine raises router_certificate_changed,
// and REST works again: the store's pin, and the pollers the check
// relaunched on it.
func TestIntegrationAMovedCertificateIsRepinnedOverTheSecureShell(t *testing.T) {
	r := newCHRTrust(t)
	r.connect()
	was := r.pin()
	fp := r.newCertificate("aw-trust-moved")
	r.serve("aw-trust-moved")
	r.refused(fp)

	waitForCond(t, time.Minute, "the check to conclude", func() bool {
		return r.pin() == fp || r.info().Trust.State == api.TrustUnconfirmed
	})
	info := r.info()
	if r.pin() != fp {
		t.Fatalf("the pin is still %s, and trust = %+v; want the certificate the router names, %s", r.pin(), info.Trust, fp)
	}
	if info.PreviousRESTFingerprint != was || info.RESTFingerprintChangedAt == nil {
		t.Errorf("the Router screen shows the previous certificate %q, changed %v; want %s", info.PreviousRESTFingerprint,
			info.RESTFingerprintChangedAt, was)
	}
	if info.Trust.State != api.TrustOK {
		t.Errorf("trust = %+v after a confirmed change, want ok", info.Trust)
	}
	if rows := autoRepins(t, r.st); len(rows) != 1 || rows[0].Detail != was+"→"+fp+" certificate=aw-trust-moved" {
		t.Errorf("router.repin.auto rows = %+v, want one: %s→%s certificate=aw-trust-moved", rows, was, fp)
	}
	waitForCond(t, 30*time.Second, "router_certificate_changed", func() bool {
		return len(routerAlarms(t, r.st, "router_certificate_changed")) == 1
	})
	p := trustPayload(t, routerAlarms(t, r.st, "router_certificate_changed")[0])
	if p["previous"] != was || p["current"] != fp || p["certificate"] != "aw-trust-moved" || p["confirmedBy"] != "ssh" {
		t.Errorf("router_certificate_changed = %v", p)
	}

	if err := r.call(); err != nil {
		t.Fatalf("a REST call over the new pin: %v", err)
	}
	// The pollers' open connections met the old certificate, and RouterOS keeps
	// them. Once they end, only pollers launched on the new pin can read the
	// router.
	r.mux.endWeb()
	ended := time.Now()
	waitForCond(t, 30*time.Second, "a poll over the new pin", func() bool { return r.polledSince(ended) })
}

// TestIntegrationAStandInCertificateIsRefusedAsDisagrees is §6.4's stand-in:
// something else answers for the router's web service. The router's own shell
// names its own certificate, not the one presented, so the check concludes
// disagrees, writes nothing and raises router_identity_unconfirmed. Once the
// router answers again, Check again finds the pinned certificate and the
// episode ends (§3.3).
func TestIntegrationAStandInCertificateIsRefusedAsDisagrees(t *testing.T) {
	r := newCHRTrust(t)
	r.connect()
	pin := r.pin()
	other := startStandIn(t)
	r.mux.setWeb(other.addr)
	r.refused(other.fp)

	trust := r.unconfirmed()
	if trust.Cause != "disagrees" || trust.Presented != other.fp {
		t.Fatalf("trust = %+v, want disagrees about %s", trust, other.fp)
	}
	if r.pin() != pin {
		t.Errorf("the pin moved to %s; a disagreement writes nothing", r.pin())
	}
	if rows := autoRepins(t, r.st); len(rows) != 0 {
		t.Errorf("router.repin.auto rows = %+v, want none", rows)
	}
	waitForCond(t, 30*time.Second, "router_identity_unconfirmed", func() bool { return len(openIdentityAlarms(t, r.st)) == 1 })
	if a := openIdentityAlarms(t, r.st)[0]; a.DedupeKey != "disagrees:"+other.fp || trustPayload(t, a)["pinned"] != pin {
		t.Errorf("the identity alarm = %s %s", a.DedupeKey, a.Payload)
	}

	r.mux.setWeb(r.rest)
	check, err := r.m.CheckAgain(r.ctx)
	if err != nil || check.State != api.CheckMatches {
		t.Fatalf("Check again with the router answering again = %+v, %v; want matches", check, err)
	}
	if trust := r.info().Trust; trust.State != api.TrustOK {
		t.Errorf("trust = %+v after the router presented its pinned certificate again, want ok", trust)
	}
	waitForCond(t, 30*time.Second, "the identity alarm to close", func() bool { return len(openIdentityAlarms(t, r.st)) == 0 })
}

// TestIntegrationAChangedHostKeyCannotConfirm: the router presents a new SSH
// host key, and its web service a new certificate. The check's sign-in
// refuses the host key, so the certificate cannot be confirmed: the cause is
// hostkey_changed, and neither pin moves (§3.3: a host key is never trusted
// automatically).
func TestIntegrationAChangedHostKeyCannotConfirm(t *testing.T) {
	r := newCHRTrust(t)
	r.connect()
	pin, hostKey := r.pin(), r.setting("router.ssh_fingerprint")
	r.run("/ip/ssh/regenerate-host-key")
	if r.hostKeyNow() == hostKey {
		t.Fatal("the CHR still presents the pinned host key after /ip/ssh/regenerate-host-key")
	}
	fp := r.newCertificate("aw-trust-rekeyed")
	r.serve("aw-trust-rekeyed")
	r.refused(fp)

	if trust := r.unconfirmed(); trust.Cause != "hostkey_changed" {
		t.Fatalf("trust = %+v, want hostkey_changed", trust)
	}
	if r.pin() != pin {
		t.Errorf("the pin moved to %s behind a host key the check refused", r.pin())
	}
	if got := r.setting("router.ssh_fingerprint"); got != hostKey {
		t.Errorf("the host key pin moved to %s; a host key is never re-pinned", got)
	}
}

// TestIntegrationAMissingCertificateIsAnUnreadableAnswer: www-ssl points at a
// certificate that is not there, and the router's shell answers the question
// with a console error, not its one line. RouterOS then serves no TLS at all
// (measured on this rig), so a stand-in presents the certificate the check
// looks at. Removed and "none" print the same error, and its exit status
// changes from run to run, so only the cause is asserted: answer_unreadable,
// with the pin unchanged.
func TestIntegrationAMissingCertificateIsAnUnreadableAnswer(t *testing.T) {
	r := newCHRTrust(t)
	r.connect()
	pin := r.pin()
	r.newCertificate("aw-trust-gone")
	r.serve("aw-trust-gone")
	r.run("/certificate remove [find name=aw-trust-gone]")
	other := startStandIn(t)
	r.mux.setWeb(other.addr)
	r.refused(other.fp)

	if trust := r.unconfirmed(); trust.Cause != "answer_unreadable" {
		t.Fatalf("trust = %+v with www-ssl on a removed certificate, want answer_unreadable", trust)
	}
	r.run("/ip/service set www-ssl certificate=none")
	check, err := r.m.CheckAgain(r.ctx)
	if err != nil || check.State != api.CheckUnconfirmed || check.Cause != "answer_unreadable" {
		t.Fatalf("Check again with www-ssl on none = %+v, %v; want unconfirmed, answer_unreadable", check, err)
	}
	if r.pin() != pin {
		t.Errorf("the pin moved to %s on an answer nobody could read", r.pin())
	}
}

// ── the audit fix's re-pin ─────────────────────────────────────────────────

// TestIntegrationTheAuditFixRepinAsksTheRouter is Task 32's verified re-pin
// (M5c spec §3.7), called as reconcile's RepinREST hook calls it, against the
// router's own shell. The audit's certificate fix makes a certificate and
// points www-ssl at it; here the admin does. The router is busy and the
// pollers paused, as they are for the apply the fix runs in, so the worker's
// own check waits and the re-pin is the one that asks. A re-pin expecting
// another name is refused and writes nothing; the fix's own goes through, and
// its rollback's, back to the certificate the fix began with, goes through
// too, and retires the alarm the fix's own raised.
func TestIntegrationTheAuditFixRepinAsksTheRouter(t *testing.T) {
	r := newCHRTrust(t)
	r.connect()
	r.busy.Store(true)
	r.m.pausePollers()
	pin := r.pin()
	fp := r.newCertificate("aw-trust-fixed")
	r.serve("aw-trust-fixed")

	err := r.m.repinREST(r.ctx, "aw-trust-other", "")
	if err == nil || !strings.Contains(err.Error(), `"aw-trust-fixed"`) {
		t.Fatalf("a re-pin expecting another name = %v; want it refused, naming aw-trust-fixed", err)
	}
	if r.pin() != pin {
		t.Fatalf("a refused re-pin moved the pin to %s", r.pin())
	}

	if err := r.m.repinREST(r.ctx, "aw-trust-fixed", ""); err != nil {
		t.Fatalf("the fix's own re-pin: %v", err)
	}
	if r.pin() != fp {
		t.Fatalf("the pin is %s after the fix's re-pin, want %s", r.pin(), fp)
	}
	if err := r.call(); err != nil {
		t.Fatalf("a REST call over the fix's pin: %v", err)
	}
	waitForCond(t, 30*time.Second, "router_certificate_changed for the fix's certificate", func() bool {
		return len(routerAlarms(t, r.st, "router_certificate_changed")) == 1
	})

	r.serve("aw-rest")
	if err := r.m.repinREST(r.ctx, "aw-rest", pin); err != nil {
		t.Fatalf("the rollback's re-pin: %v", err)
	}
	if r.pin() != pin {
		t.Errorf("the pin is %s after the rollback's re-pin, want %s back", r.pin(), pin)
	}
	if rows := autoRepins(t, r.st); len(rows) != 2 {
		t.Errorf("router.repin.auto rows = %+v, want the fix's and the rollback's", rows)
	}
	// The rollback puts the router back on the certificate Amberwall trusted
	// before the fix (ruling PW-67): it raises nothing of its own, and it
	// retires the fix's alarm, which the history keeps, acknowledged.
	waitForCond(t, 30*time.Second, "the fix's alarm to be retired", func() bool {
		a := routerAlarms(t, r.st, "router_certificate_changed")
		return len(a) == 1 && a[0].State == "acknowledged"
	})
	if a := routerAlarms(t, r.st, "router_certificate_changed")[0]; a.DedupeKey != fp {
		t.Errorf("the router_certificate_changed alarm is for %s, want the fix's certificate, %s", a.DedupeKey, fp)
	}
}

// TestIntegrationConnectAfterDisconnectClearsTheOldKey: after a Disconnect,
// the details Amberwall printed connect it again. The amberwall account holds
// Amberwall's key, so the CHR never asks for its password over SSH: Connect
// clears the old key over the web service, pinned to the saved fingerprint,
// and signs in. The account then holds one key of Amberwall's, the new one.
func TestIntegrationConnectAfterDisconnectClearsTheOldKey(t *testing.T) {
	r := newCHRTrust(t)
	r.connect()
	password, _, err := r.st.Settings.GetSecret(r.ctx, "router.password")
	if err != nil || password == "" {
		t.Fatalf("router.password after the first Connect: %v", err)
	}
	fp := r.pin()
	if err := r.m.Disconnect(r.ctx); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if _, err := r.m.Connect(r.ctx, api.ConnectRequest{Host: r.mux.addr(), User: "amberwall", Password: password,
		Fingerprint: fp, ConfirmNotSetUp: true}); err != nil {
		t.Fatalf("Connect as amberwall with the saved details: %v", err)
	}
	if got := strings.TrimSpace(r.run(":put [:len [/user/ssh-keys find user=amberwall]]")); got != "1" {
		t.Errorf("the amberwall account holds %s keys, want one", got)
	}
	if got := strings.TrimSpace(r.run(":put [:len [/user/ssh-keys find user=amberwall info=amberwall]]")); got != "1" {
		t.Errorf("the amberwall account holds %s keys of Amberwall's, want one", got)
	}
	key, _, err := r.st.Settings.GetSecret(r.ctx, "router.ssh_key")
	if err != nil {
		t.Fatal(err)
	}
	s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: r.ssh, User: "amberwall", PrivateKey: []byte(key),
		HostKeyFingerprint: r.setting("router.ssh_fingerprint")})
	if err != nil {
		t.Fatalf("the key the second Connect stored does not sign in as amberwall: %v", err)
	}
	_ = s.Close()
}

// ── a refused sign-in ──────────────────────────────────────────────────────

// TestIntegrationAChangedAmberwallPasswordIsPasswordRefused: someone changes
// the amberwall account's password on the router. Its web service refuses
// Amberwall from then on, while the key still signs in, so the check
// concludes password_refused. This rig's engine sees no poll, so the hold on
// "Lost contact" is the unit tests' to show. Not put back: the password,
// which every Connect sets afresh.
func TestIntegrationAChangedAmberwallPasswordIsPasswordRefused(t *testing.T) {
	r := newCHRTrust(t)
	// The sign-ins this test fails on purpose would otherwise get the next test's sign-ins refused.
	t.Cleanup(func() {
		s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: r.ssh, User: "admin", Password: r.password})
		if err != nil {
			t.Errorf("waiting for the CHR to accept the admin's sign-in again: %v", err)
			return
		}
		_ = s.Close()
	})
	r.connect()
	r.run("/user set amberwall password=changed-by-hand")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call after the password changed = %v, want the router's 401", err)
	}
	if trust := r.unconfirmed(); trust.Cause != "password_refused" {
		t.Fatalf("trust = %+v, want password_refused", trust)
	}
}

// TestIntegrationARefusedKeyAndPasswordIsAuthRefused: someone also removes
// Amberwall's key from the account. The check's sign-in with the key is
// refused too, so the cause is auth_refused. Not put back: the password and
// the key, which every Connect sets afresh.
func TestIntegrationARefusedKeyAndPasswordIsAuthRefused(t *testing.T) {
	r := newCHRTrust(t)
	// The sign-ins this test fails on purpose would otherwise get the next test's sign-ins refused.
	t.Cleanup(func() {
		s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: r.ssh, User: "admin", Password: r.password})
		if err != nil {
			t.Errorf("waiting for the CHR to accept the admin's sign-in again: %v", err)
			return
		}
		_ = s.Close()
	})
	r.connect()
	r.run("/user set amberwall password=changed-by-hand; /user/ssh-keys remove [find user=amberwall]")
	if err := r.call(); !routeros.IsUnauthorized(err) {
		t.Fatalf("a REST call after the password changed = %v, want the router's 401", err)
	}
	if trust := r.unconfirmed(); trust.Cause != "auth_refused" {
		t.Fatalf("trust = %+v, want auth_refused", trust)
	}
}
