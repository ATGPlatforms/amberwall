package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	neturl "net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// captureSender records notification sends for assertions.
type captureSender struct{ ch chan notify.Message }

func (c *captureSender) Send(_ context.Context, _ string, m notify.Message) error {
	c.ch <- m
	return nil
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// freeSyslogAddr returns a loopback address free on both UDP and TCP, for any
// test that calls runServe: the syslog receiver now always runs whenever
// AW_SYSLOG_LISTEN resolves to a non-empty address (Task 19 review fix round
// 1, item 6), so every such test must point it at a private, throwaway port
// rather than the default ":1514" — binding the real, well-known syslog port
// from a test would collide with another test/CI job or with a real syslog
// collector already running on the host (fix round 2). Checking both
// protocols, not just TCP the way freePort does for the HTTP listener,
// mirrors internal/collect's own freeUDPPort: Run listens on both, and
// proving only one is free can still make the other's Listen fail
// spuriously.
func freeSyslogAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue // grabbed by someone else between the two closes: retry with a fresh port
		}
		_ = ln.Close()
		return addr
	}
	t.Fatal("could not find a port free on both udp and tcp")
	return ""
}

func waitForCond(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// safeBuffer lets a test capture runServe's log output — written from
// whichever goroutine logs at the time — while reading it from the test
// goroutine, without racing (bytes.Buffer alone is not safe for that).
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// bannerCodeRE finds the setup code in serve's banner (S1): the line after
// "enter this setup code:", indented four spaces.
var bannerCodeRE = regexp.MustCompile(`enter this setup code:\n    ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})\n`)

// bannerCode is the setup code serve's banner shows in out, as the owner
// reads it from `docker logs amberwall` (S1). With no banner, the test fails.
func bannerCode(t *testing.T, out string) string {
	t.Helper()
	m := bannerCodeRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no setup banner in serve's output:\n%s", out)
	}
	return m[1]
}

// TestRunServeWithSyslogOffCreatesNoListener covers fix round 3:
// AW_SYSLOG_LISTEN=off must mean runServe never even constructs a receiver,
// not merely that the receiver ends up accepting nothing.
func TestRunServeWithSyslogOffCreatesNoListener(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	// A free address, checked free on both protocols exactly like
	// freeSyslogAddr always is. This test cannot check the real :1514 itself
	// (fix round 2: no test may ever touch it), so this address stands in for
	// it: if runServe's "off" path incorrectly still built a receiver, it
	// would have to bind *some* address to prove it, and the log assertions
	// below catch that directly (an attempted, failed, or successful bind
	// would all show up as a "syslog receiver" log line — there is none to
	// bind here, but the point is that nothing anywhere is listening as a
	// side effect of "off").
	syslogAddr := freeSyslogAddr(t)
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_DEV_FAST_POLL", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
		if err != nil {
			done <- 2
			return
		}
		done <- runServe(ctx, cfg, &logs)
	}()
	waitForCond(t, 10*time.Second, "healthz", func() bool {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	// The address a real receiver would have used stays free: nothing bound
	// it as a side effect of "off".
	pc, err := net.ListenPacket("udp", syslogAddr)
	if err != nil {
		t.Fatalf("udp %s is not free despite AW_SYSLOG_LISTEN=off: %v", syslogAddr, err)
	}
	_ = pc.Close()
	ln, err := net.Listen("tcp", syslogAddr)
	if err != nil {
		t.Fatalf("tcp %s is not free despite AW_SYSLOG_LISTEN=off: %v", syslogAddr, err)
	}
	_ = ln.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
	out := logs.String()
	if !strings.Contains(out, "syslog receiver disabled") {
		t.Fatalf("expected a disabled log line, got:\n%s", out)
	}
	if strings.Contains(out, `msg="syslog receiver"`) || strings.Contains(out, `msg="syslog receiver starting`) {
		t.Fatalf("a receiver was built or a bind was attempted despite AW_SYSLOG_LISTEN=off:\n%s", out)
	}
}

func TestServeEndToEnd(t *testing.T) {
	// Fake router: one interface, a DHCP client on it, one bound lease.
	fake := routeros.NewFake()
	fake.Tables["interface"] = []routeros.Object{
		{".id": "*1", "name": "ether1", "rx-byte": "1000000", "tx-byte": "2000000", "running": "true", "link-downs": "0"},
	}
	fake.Tables["ip/dhcp-client"] = []routeros.Object{
		{".id": "*1", "interface": "ether1", "status": "bound", "address": "203.0.113.7/24"},
	}
	// A bound lease always carries last-seen on a real router, and the engine
	// counts a lease as a sighting only by it (D16, finding 28): a row without
	// one reads as "the device's DHCP age is unknown" and is not a sighting.
	fake.Tables["ip/dhcp-server/lease"] = []routeros.Object{
		{".id": "*1", "mac-address": "AA:BB:CC:DD:EE:01", "address": "192.168.88.253",
			"active-address": "192.168.88.253", "host-name": "ajay-laptop", "status": "bound",
			"last-seen": "30s", "dynamic": "true", "server": "defconf"},
	}
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return fake, nil }
	defer func() { newClient = oldClient }()
	sender := &captureSender{ch: make(chan notify.Message, 16)}
	oldSender := newSender
	newSender = func() notify.Sender { return sender }
	defer func() { newSender = oldSender }()

	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_ROUTER_HOST", "192.0.2.1")
	t.Setenv("AW_ROUTER_PASSWORD", "x")
	t.Setenv("AW_ROUTER_INSECURE", "1")
	t.Setenv("AW_DEV_FAST_POLL", "1")
	t.Setenv("AW_INSECURE_HTTP", "1")
	// this test never configures the router.host setting the syslog receiver
	// checks, but the receiver always runs regardless (fix round 1, item 6) —
	// point it at a private port, never the real :1514 (fix round 2).
	t.Setenv("AW_SYSLOG_LISTEN", freeSyslogAddr(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs safeBuffer // the setup banner (S1) is read from here
	done := make(chan int, 1)
	go func() {
		cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
		if err != nil {
			done <- 2
			return
		}
		done <- runServe(ctx, cfg, &logs)
	}()
	base := "http://" + addr
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	post := func(path, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest("POST", base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if u, uerr := neturl.Parse(base); uerr == nil {
			for _, ck := range jar.Cookies(u) {
				if ck.Name == "aw_csrf" {
					req.Header.Set("X-CSRF-Token", ck.Value)
				}
			}
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}
	getJSON := func(path string) (int, map[string]any) {
		t.Helper()
		resp, err := c.Get(base + path)
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	waitForCond(t, 10*time.Second, "healthz", func() bool {
		code, _ := getJSON("/healthz")
		return code == http.StatusOK
	})
	// The config wiring from tlsProvided(cfg) to api.Config.TLSProvided is
	// otherwise untested (review round 1, minor 4): deleting it breaks
	// nothing else here. AW_TLS_CERT/AW_TLS_KEY are never set above, so this
	// boot must never send HSTS.
	if resp, err := c.Get(base + "/healthz"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if got := resp.Header.Get("Strict-Transport-Security"); got != "" {
			t.Errorf("Strict-Transport-Security = %q, want none: no operator certificate was ever given", got)
		}
	}
	// First-run admin, then sign in.
	if resp := post("/api/v1/auth/setup", fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, bannerCode(t, logs.String()))); resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup = %d", resp.StatusCode)
	}
	if resp := post("/api/v1/auth/setup", `{"username":"eve","password":"whatever-else"}`); resp.StatusCode != http.StatusConflict {
		t.Fatalf("second setup = %d", resp.StatusCode)
	}
	if resp := post("/api/v1/auth/login", `{"username":"ajay","password":"a-long-password"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", resp.StatusCode)
	}
	// Pollers (fast-poll) discover the interface + the lease → device + WAN up.
	waitForCond(t, 10*time.Second, "status shows device and wan up", func() bool {
		code, body := getJSON("/api/v1/status")
		if code != http.StatusOK {
			return false
		}
		wan, _ := body["wan"].(map[string]any)
		devs, _ := body["devices"].(map[string]any)
		router, _ := body["router"].(map[string]any)
		return wan["state"] == "up" && devs["total"] == float64(1) && router["reachable"] == true
	})
	// A notification channel, then a genuinely new device joining.
	if resp := post("/api/v1/notify/channels", `{"name":"phone","url":"ntfy://ntfy.sh/aw-test"}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("channel = %d", resp.StatusCode)
	}
	if _, err := fake.Add(context.Background(), "ip/dhcp-server/lease", map[string]string{
		"mac-address": "D2:11:22:33:44:55", "address": "192.168.88.99", "active-address": "192.168.88.99",
		"host-name": "new-phone", "status": "bound", "last-seen": "1s", "dynamic": "true",
		"server": "defconf"}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-sender.ch:
		if m.AlarmType != "new_device" || !strings.Contains(m.Title, "new-phone") {
			t.Fatalf("notification = %+v", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no new_device notification")
	}
	// SSE greets with a status event.
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/api/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8192)
	n, _ := resp.Body.Read(buf)
	_ = resp.Body.Close()
	if !strings.Contains(string(buf[:n]), "event: status") {
		t.Fatalf("stream = %q", string(buf[:n]))
	}
	// Master key was generated 0600.
	fi, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("master.key: %v %v", fi, err)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exited %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// closeStreamsSpy wraps the real apiServer so srv.CloseStreams() being
// called can be observed directly, decoupled from BaseContext's own,
// separate ctx-cancellation path that ends every SSE handler on its own
// regardless (review round 1, item 2): asserting only that the stream ends,
// or that the shutdown log lines appear, still passes with the
// srv.CloseStreams() call in serve.go deleted outright — closed proves the
// call itself happened, not merely that shutdown finished.
type closeStreamsSpy struct {
	apiServer
	closed chan struct{}
}

func (s *closeStreamsSpy) CloseStreams() {
	close(s.closed)
	s.apiServer.CloseStreams()
}

// TestShutdownClosesOpenStreamsAndLogsEachStage is Task 29, item 2: a
// browser left with GET /api/v1/stream open used to make shutdown wait out
// httpSrv.Shutdown's full grace period on every exit, with nothing logged
// while it did (amberwalld took over half a minute to exit after SIGTERM,
// twice, in the field). Shutdown must now close every open stream itself —
// runServe must return promptly even with a stream deliberately left open
// and never closed by this test — and log a line for each stage so
// AW_LOG_LEVEL=info (the default) shows what it is doing.
func TestShutdownClosesOpenStreamsAndLogsEachStage(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	addr := freePort(t)
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	closeStreamsCalled := make(chan struct{})
	oldNewAPIServer := newAPIServer
	newAPIServer = func(apiCfg api.Config) apiServer {
		return &closeStreamsSpy{apiServer: oldNewAPIServer(apiCfg), closed: closeStreamsCalled}
	}
	defer func() { newAPIServer = oldNewAPIServer }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs safeBuffer
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	base := "http://" + addr
	// One client, and one jar, for every request in this test: net/http's
	// Transport can speculatively dial ahead of an idle connection becoming
	// available and leave the loser sitting unused in its pool. Such a
	// connection never gets a request, so the server never sees it leave
	// http.StateNew — and Shutdown treats a StateNew connection as idle only
	// once it has sat there for 5 full seconds (net/http's own
	// closeIdleConns), a delay indistinguishable, from this test's
	// perspective, from the open-SSE-stream bug this test exists to catch.
	// Mixing http.Get/http.Post (the default client) with a second client
	// reproduced exactly that: a stray, never-used connection, unrelated to
	// the stream this test deliberately holds open, occasionally ate the
	// same 5 s grace period on its own. A single client with keep-alives
	// still on reuses one connection for the whole sequence below and does
	// not exercise that unrelated stdlib heuristic.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar}
	waitForCond(t, 10*time.Second, "healthz", func() bool {
		resp, err := c.Get(base + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	setup, err := c.Post(base+"/api/v1/auth/setup", "application/json",
		strings.NewReader(fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, bannerCode(t, logs.String()))))
	if err != nil {
		t.Fatal(err)
	}
	setup.Body.Close()
	if setup.StatusCode != http.StatusCreated {
		t.Fatalf("setup = %d", setup.StatusCode)
	}
	// Login through the same cookie-jar client so the session cookie is
	// attached to the stream request below (GET needs no CSRF token —
	// auth.CSRF exempts it — only the session cookie).
	login, err := c.Post(base+"/api/v1/auth/login", "application/json",
		strings.NewReader(`{"username":"ajay","password":"a-long-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", login.StatusCode)
	}
	// Hold the SSE stream open — like a browser tab left in the background —
	// and never close it from this test: only shutdown's own explicit close
	// (srv.CloseStreams) may end it.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/api/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	greet := make([]byte, 4096)
	n, err := stream.Body.Read(greet)
	if err != nil || !strings.Contains(string(greet[:n]), "event: status") {
		t.Fatalf("stream greeting: %q, err = %v", string(greet[:n]), err)
	}

	cancel()
	// The effect, not just the log: srv.CloseStreams() must actually run.
	// BaseContext's own ctx cancellation ends the stream handler on its own
	// regardless, so neither the stream closing nor the log lines below
	// would catch this call being deleted — only the spy can.
	select {
	case <-closeStreamsCalled:
	case <-time.After(10 * time.Second):
		t.Fatal("srv.CloseStreams() was never called during shutdown")
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runServe = %d: %s", code, logs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown blocked on an open stream")
	}
	for _, want := range []string{"closing streams", "stopping collectors", "flushing usage", "closing the database"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q stage in the shutdown log:\n%s", want, logs.String())
		}
	}
	// P14: the usage flush must land strictly after every goroutine that
	// could still write to it has joined (wg.Wait, which "stopping
	// collectors" precedes) and strictly before the store closes — not
	// merely appear somewhere in the log.
	full := logs.String()
	collectors := strings.Index(full, "stopping collectors")
	flush := strings.Index(full, "flushing usage")
	database := strings.Index(full, "closing the database")
	if collectors == -1 || flush == -1 || database == -1 || collectors >= flush || flush >= database {
		t.Fatalf("shutdown stages out of order: stopping collectors=%d, flushing usage=%d, closing the database=%d\n%s",
			collectors, flush, database, full)
	}
}

func TestFastPollIntervals(t *testing.T) {
	if got := fastPollIntervals(); got != nil {
		t.Fatalf("fastPollIntervals() with AW_DEV_FAST_POLL unset = %v, want nil", got)
	}
	t.Setenv("AW_DEV_FAST_POLL", "1")
	got := fastPollIntervals()
	want := map[string]time.Duration{"interfaces": 50 * time.Millisecond, "leases": 50 * time.Millisecond,
		"resource": 50 * time.Millisecond, "arp": 50 * time.Millisecond, "wifi": 50 * time.Millisecond}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fastPollIntervals() = %v, want %v", got, want)
	}
}

// TestSyslogPortNoteNamesTheDockerMapping is D27's other half (afternoon
// finding 10): syslogPortFor silently renders 514 for a listen address of
// :1514, for a compose file that maps the router's 514 onto 1514. On
// bare metal there is no such mapping, so an operator who sets :1514 gets a
// router logging to a port nobody listens on and the only symptom is an
// audit item reading "could not check". The note is what makes the mapping
// self-evident at start-up; every other address has nothing to explain.
func TestSyslogPortNoteNamesTheDockerMapping(t *testing.T) {
	const want = "the router will be told to log to port 514, which reaches Amberwall only if this computer's port 514 is forwarded to port 1514"
	for _, tc := range []struct{ listen, want string }{
		{":1514", want},
		{"0.0.0.0:1514", want},
		{":5514", ""},
		{"", ""},
	} {
		if got := syslogPortNote(tc.listen); got != tc.want {
			t.Errorf("syslogPortNote(%q) = %q, want %q", tc.listen, got, tc.want)
		}
	}
}

// TestRunServeWarnsWhenFastPollIsSet pins fast poll's one warning: unlike
// AW_INSECURE_HTTP (serve.go:829), AW_DEV_FAST_POLL used to start no warning
// at all, even though it is exactly as unsafe to leave on against a real
// router.
func TestRunServeWarnsWhenFastPollIsSet(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	t.Setenv("AW_DEV_FAST_POLL", "1")
	dir := t.TempDir()
	addr := freePort(t)
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	waitForCond(t, 10*time.Second, "healthz", func() bool {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("runServe did not shut down")
	}
	if !strings.Contains(logs.String(), "AW_DEV_FAST_POLL=1") {
		t.Fatalf("expected a startup warning naming AW_DEV_FAST_POLL=1, got:\n%s", logs.String())
	}
}

// TestRunServeJoinsItsGoroutinesOnShutdown is the other M1 carry-forward
// (spec §12): the engine consumer, maintenance, the tick loop, the HTTP
// server, the drift loop, the syslog receiver and the collector runner all
// used to outlive st.Close() on SIGTERM, producing a few hundred milliseconds
// of "sql: database is closed" noise. AW_SYSLOG_LISTEN=off, not the brief's
// empty-string override (which loadServeConfig treats as "use the default"
// :1514 — never bindable from a test): no router is configured here either,
// so the syslog receiver would otherwise be the one thing this test cannot
// observe joining.
func TestRunServeJoinsItsGoroutinesOnShutdown(t *testing.T) {
	// A clean shutdown means nothing is still touching the store when
	// runServe returns; the observable proxy is that it returns promptly and
	// without the "database is closed" noise the M1 carry-forward describes.
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	addr := freePort(t)
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var buf bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &buf) }()
	waitForCond(t, 10*time.Second, "healthz", func() bool {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runServe = %d: %s", code, buf.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runServe did not return after its context was cancelled")
	}
	if strings.Contains(buf.String(), "database is closed") {
		t.Errorf("shutdown raced the store close:\n%s", buf.String())
	}
}

// TestRunServeReturnsPromptlyOnABindFailure is a self-review fix on top of
// the goroutine-joining above: a bind failure (the listen address is already
// taken) makes runServe return 1 through the plain "err, not
// http.ErrServerClosed" path at the bottom, with no SIGTERM and so no
// cancellation of the ctx runServe was given — nothing outside this process
// ever cancels it. Before this fix, every spawned goroutine (and the
// collector runner, had one been running) was still waiting on <-ctx.Done(),
// which would never come, so the deferred wg.Wait()/rm.wait() the shutdown
// fix added blocked forever instead of letting the process report the bind
// failure and exit. runServe now derives its own cancellable child of ctx for
// exactly this reason.
func TestRunServeReturnsPromptlyOnABindFailure(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	addr := freePort(t)
	// Hold the address so amberwalld's own bind fails, the same way a second
	// instance (or anything else already on the port) would.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- runServe(context.Background(), cfg, io.Discard) }()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("runServe = %d, want 1 for a bind failure", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runServe hung after a bind failure instead of returning — nothing ever cancels its ctx on this path")
	}
}

// withCapturedDefaultLog temporarily redirects the package-level slog
// default to a buffer, the way runServe does from its own stderr argument,
// so a small helper (probeDNSAddr) that logs through the ambient default
// logger — rather than taking one as a parameter — can still be asserted on
// directly without standing up the whole daemon.
func withCapturedDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// TestProbeDNSAddrLogsOnceWhenTheRouterAddressIsNotYetKnown is I5
// (whole-branch review): a fresh install's daemon starts before the first
// Connect, so router.host is unset — probeDNSAddr must say so, once per
// call, rather than silently and permanently report the DNS check as
// skipped with nothing in the log to explain why.
func TestProbeDNSAddrLogsOnceWhenTheRouterAddressIsNotYetKnown(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	buf := withCapturedDefaultLog(t)
	dnsAddr := probeDNSAddr(context.Background(), st)

	if got := dnsAddr(); got != "" {
		t.Fatalf("dnsAddr() = %q, want empty before any router has ever connected", got)
	}
	if !strings.Contains(buf.String(), "no router address is known") {
		t.Errorf("log = %q, want one info line naming the reason the DNS check is skipped", buf.String())
	}

	buf.Reset()
	if err := st.Settings.Set(context.Background(), "router.host", "192.168.88.1"); err != nil {
		t.Fatal(err)
	}
	if got := dnsAddr(); got != "192.168.88.1:53" {
		t.Fatalf("dnsAddr() = %q, want the now-known router address, resolved fresh rather than frozen from the first call", got)
	}
	if buf.Len() != 0 {
		t.Errorf("must not log once the address is known: %q", buf.String())
	}
}

// TestProbeDNSAddrOffStaysSilent proves AW_PROBE_DNS=off — an explicit
// operator choice (the CI rig only) — is not treated as the same "unknown
// address" gap: it must skip without logging anything.
func TestProbeDNSAddrOffStaysSilent(t *testing.T) {
	t.Setenv("AW_PROBE_DNS", "off")
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	buf := withCapturedDefaultLog(t)

	if got := probeDNSAddr(context.Background(), st)(); got != "" {
		t.Fatalf("dnsAddr() = %q, want empty when AW_PROBE_DNS=off", got)
	}
	if buf.Len() != 0 {
		t.Errorf("AW_PROBE_DNS=off must stay silent, not log a reason: %q", buf.String())
	}
}

// TestRunServeResumesATakeoverInProgress covers design decision D1's second
// half: a take-over spans a reboot and takes minutes, so a server that
// restarts in the middle of one picks it up at the step it reached rather than
// leaving a half-configured router with a row that says "running" for ever.
//
// The seeded job is past the reset and holds the credentials Review sealed, so
// startup resumes it; the configuration it was built from is one this build
// cannot read, which stops the resumed job on its first line and keeps the
// test off every network. What that proves is the wiring — startup finds the
// job, claims it and finishes it — and internal/takeover's own tests prove
// what a resumed job then does with a router.
func TestRunServeResumesATakeoverInProgress(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	ctx := context.Background()
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Takeover.Put(ctx, store.TakeoverJob{
		State: "running", Step: "wait", StartedAt: time.Now(), UpdatedAt: time.Now(),
		RouterHost: "192.0.2.1", RouterUser: "admin",
		HostIP: "10.73.31.204", Gateway: "192.168.88.1",
		RouterBackup: "aw-before-20260904-101500",
		// Sealed at Review, and the whole reason a resumed job needs no typed
		// password. Not a real key: this job never gets as far as dialling.
		Creds: store.TakeoverCreds{ServicePassword: "sealed", AdminPassword: "sealed",
			SSHPrivateKeyPEM: "sealed", SSHPublicKey: "sealed"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var logs safeBuffer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	waitForCond(t, 10*time.Second, "the take-over to be resumed", func() bool {
		return strings.Contains(logs.String(), "resuming a take-over")
	})
	// After the router manager has started, not before it. A resumed job
	// pauses the collectors through Config.Pause, and pausePollers does
	// nothing at all when no runner exists yet — so a resume spawned first
	// would leave the pollers reading a router that is mid-take-over. The
	// "no router configured" line is what rm.start writes on its way past,
	// synchronously, before the resume is spawned at all.
	//
	// One-sided on purpose: with the spawn in the right place this holds by
	// construction, and with it in the wrong place it fails only when the
	// resume goroutine wins the race it should not be in. The reason the
	// order matters is stated where the order is (serve.go); this is the
	// guard that notices if somebody moves it back.
	out := logs.String()
	started, resumed := strings.Index(out, "no router configured"), strings.Index(out, "resuming a take-over")
	if started < 0 || started > resumed {
		t.Errorf("the take-over was resumed before the collectors started:\n%s", out)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runServe = %d: %s", code, logs.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runServe did not return after its context was cancelled")
	}
	// And it finished the job rather than leaving it claimed for ever: the
	// row a browser reads back says what became of the router, and offers
	// both ways back.
	st, err = store.Open(context.Background(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	job, ok, err := st.Takeover.Latest(context.Background())
	if err != nil || !ok {
		t.Fatalf("no take-over job left in the store: %v %v", ok, err)
	}
	if job.State != "failed" || job.Classification != "partial" {
		t.Errorf("job = %s/%s, want a resumed job that could not be finished to say so", job.State, job.Classification)
	}
}

// TestShutdownWaitsForARunningApply is P4's Important item: the
// ApplyStarted/ApplyFinished pair below joins a running apply onto the same
// WaitGroup shutdown waits on, and deleting either half left this whole
// package green. runApply is started with `go` and context.WithoutCancel so
// it deliberately outlives the request that triggered it — so without that
// join a SIGTERM mid-apply lets st.Close() run while finishApply is still
// writing the version row.
//
// HoldApply is the real entry point the take-over uses and fires exactly the
// same two callbacks StartApply does, so this drives the production path
// rather than the callbacks in isolation. Delete ApplyStarted and runServe
// returns while the apply is still held; delete ApplyFinished and it never
// returns at all.
func TestShutdownWaitsForARunningApply(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	cfg, err := loadServeConfig([]string{"--data-dir", t.TempDir(), "--listen", freePort(t)}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	managers := make(chan *reconcile.Manager, 1)
	oldNew := newReconcileManager
	newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
		m := oldNew(mc)
		managers <- m
		return m
	}
	defer func() { newReconcileManager = oldNew }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs safeBuffer
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()

	var rec *reconcile.Manager
	select {
	case rec = <-managers:
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built a manager: %s", logs.String())
	}
	// An apply is now running, in the only sense shutdown can observe.
	release, err := rec.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case code := <-done:
		t.Fatalf("runServe returned %d while an apply was still running: %s", code, logs.String())
	case <-time.After(2 * time.Second):
	}
	release(reconcile.Result{OK: true})
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runServe = %d: %s", code, logs.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe did not return once the apply finished: %s", logs.String())
	}
}

// TestServeStartsAndStopsTheListsAndTheLookupLog is slice 3's own half of the
// M1 carry-forward (spec §12): the feeds service and the query log are two
// more long-lived goroutines, and they join the same WaitGroup as every other
// one, so a SIGTERM waits for the log's last flush before the store closes.
func TestServeStartsAndStopsTheListsAndTheLookupLog(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr, "--log-level", "debug"}, io.Discard)
		if err != nil {
			done <- 2
			return
		}
		done <- runServe(ctx, cfg, &logs)
	}()
	waitForCond(t, 10*time.Second, "healthz", func() bool {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	// The directory the lists live in is made at start-up, with nobody else
	// able to read it (spec §7).
	info, err := os.Stat(filepath.Join(dir, "feeds"))
	if err != nil {
		t.Fatalf("the feeds directory was not created: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("feeds directory mode = %v", info.Mode().Perm())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
	out := logs.String()
	for _, name := range []string{"name=feeds", "name=querylog"} {
		if !strings.Contains(out, name) {
			t.Fatalf("no goroutine called %s started and stopped:\n%s", name, out)
		}
	}
	// No router is managed in this test, so the scheduled cycle never runs
	// and nothing here touches the network (decision P30).
	if strings.Contains(out, "list refresh failed") || strings.Contains(out, "could not be fetched") {
		t.Fatalf("a list was fetched with no router managed:\n%s", out)
	}
}

// TestServeWiresTheListSyncSeams proves the M3b seams are connected. Every one
// of them is an optional func field, so a forgotten line is not a compile
// error and not a test failure anywhere else — it is a household whose lists
// never come back after a reboot.
func TestServeWiresTheListSyncSeams(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr, "--log-level", "debug"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	configs := make(chan reconcile.ManagerConfig, 1)
	oldNew := newReconcileManager
	newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
		configs <- mc
		return oldNew(mc)
	}
	defer func() { newReconcileManager = oldNew }()

	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()

	var mc reconcile.ManagerConfig
	select {
	case mc = <-configs:
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built a manager: %s", logs.String())
	}
	if mc.RuleCounters == nil {
		t.Error("ManagerConfig.RuleCounters is nil: every feed's routerDrops would be null for ever")
	} else if got := mc.RuleCounters(); got == nil {
		t.Error("RuleCounters answered nil rather than an empty map")
	}
	if mc.WANAddress == nil {
		t.Error("ManagerConfig.WANAddress is nil: the VPN screen's carrier-NAT verdict would never see the live WAN address")
	} else if got := mc.WANAddress(); got != "" {
		t.Errorf("WANAddress() = %q before any poll, want an empty string", got)
	}
	if mc.ApplyFinished == nil {
		t.Error("ManagerConfig.ApplyFinished is nil: a poke displaced by an apply would never be re-queued")
	}
	waitForCond(t, 10*time.Second, "healthz", func() bool {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
	// The blocked-connection log is a third long-lived goroutine and joins
	// the same WaitGroup the other two do, so a SIGTERM waits for its last
	// flush before the store closes.
	out := logs.String()
	for _, name := range []string{"name=feeds", "name=querylog", "name=hitslog"} {
		if !strings.Contains(out, name) {
			t.Fatalf("no goroutine called %s started and stopped:\n%s", name, out)
		}
	}
}

// TestServeGivesTheReviewsAWHostIP: AW_HOST_IP is Amberwall's own address as
// the operator gives it. It wins over the router's answer at every review, as
// it does at take-over (launch-safety spec T4), so serve hands it to the
// manager, trimmed as takeover.DefaultHostAddress trims it.
func TestServeGivesTheReviewsAWHostIP(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	t.Setenv("AW_HOST_IP", " 192.168.88.70 ")
	cfg, err := loadServeConfig([]string{"--data-dir", t.TempDir(), "--listen", freePort(t)}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	configs := make(chan reconcile.ManagerConfig, 1)
	oldNew := newReconcileManager
	newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
		configs <- mc
		return oldNew(mc)
	}
	defer func() { newReconcileManager = oldNew }()

	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	select {
	case mc := <-configs:
		if mc.HostIPOverride != "192.168.88.70" {
			t.Errorf("HostIPOverride = %q, want AW_HOST_IP trimmed, 192.168.88.70", mc.HostIPOverride)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built a manager: %s", logs.String())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// TestServeGivesTheReviewsAWBindAddr: under the compose file AW_LISTEN is
// the bare port ":8443" and AW_BIND_ADDR is the address the household
// chose, so serve hands the manager both readings it makes of that address
// (docs spec §6.7 N1). Each is a plain field of ManagerConfig, so a
// forgotten line is not a compile error and not a test failure anywhere
// else: it is a household told to change AW_LISTEN, which stops the
// container. The listen address is a bare port because only then does
// AW_BIND_ADDR decide anything; the test reads the config and never
// connects.
func TestServeGivesTheReviewsAWBindAddr(t *testing.T) {
	for _, tc := range []struct {
		bind                   string
		boundToLAN, unspecific bool
	}{
		{"0.0.0.0", false, true},
		{"192.168.88.20", true, false},
	} {
		t.Run(tc.bind, func(t *testing.T) {
			t.Setenv("AW_INSECURE_HTTP", "1")
			t.Setenv("AW_SYSLOG_LISTEN", "off")
			t.Setenv("AW_BIND_ADDR", tc.bind)
			_, port, err := net.SplitHostPort(freePort(t))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := loadServeConfig([]string{"--data-dir", t.TempDir(), "--listen", ":" + port}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			configs := make(chan reconcile.ManagerConfig, 1)
			oldNew := newReconcileManager
			newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
				configs <- mc
				return oldNew(mc)
			}
			defer func() { newReconcileManager = oldNew }()

			var logs safeBuffer
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan int, 1)
			go func() { done <- runServe(ctx, cfg, &logs) }()
			select {
			case mc := <-configs:
				if mc.BoundToLAN != tc.boundToLAN || mc.BindAddrUnspecific != tc.unspecific {
					t.Errorf("AW_BIND_ADDR=%q: BoundToLAN=%v BindAddrUnspecific=%v, want %v,%v",
						tc.bind, mc.BoundToLAN, mc.BindAddrUnspecific, tc.boundToLAN, tc.unspecific)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("runServe never built a manager: %s", logs.String())
			}
			cancel()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("serve did not shut down")
			}
		})
	}
}

// TestServeGivesTheLogsTargetToTheReviewsAndTheTakeOver: compose publishes
// the port for the router's log on AW_BIND_ADDR alone, so the log goes there
// when it names one IPv4 address, even one outside the router's networks. A
// wildcard, an IPv6 address, a name or no value leaves the log on Amberwall's
// own address, and so does AW_HOST_IP, which wins everywhere when it is set.
// Serve hands the one target to the manager and to the take-over alike: the
// take-over's script and the security check after it must agree.
func TestServeGivesTheLogsTargetToTheReviewsAndTheTakeOver(t *testing.T) {
	for _, tc := range []struct{ bind, hostIP, want string }{
		{"192.168.88.254", "", "192.168.88.254"},
		{"203.0.113.20", "", "203.0.113.20"},
		{"192.168.88.254", "192.168.88.252", ""},
		{"192.168.88.254", " ", "192.168.88.254"},
		{"", "", ""},
		{"0.0.0.0", "", ""},
		{"::", "", ""},
		{"[::]", "", ""},
		{"2001:db8::20", "", ""},
		{"router.lan", "", ""},
	} {
		t.Run(fmt.Sprintf("AW_BIND_ADDR=%q AW_HOST_IP=%q", tc.bind, tc.hostIP), func(t *testing.T) {
			t.Setenv("AW_INSECURE_HTTP", "1")
			t.Setenv("AW_SYSLOG_LISTEN", "off")
			t.Setenv("AW_BIND_ADDR", tc.bind)
			t.Setenv("AW_HOST_IP", tc.hostIP)
			cfg, err := loadServeConfig([]string{"--data-dir", t.TempDir(), "--listen", freePort(t)}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			managers := make(chan reconcile.ManagerConfig, 1)
			oldNew := newReconcileManager
			newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
				managers <- mc
				return oldNew(mc)
			}
			defer func() { newReconcileManager = oldNew }()
			takeovers := make(chan takeover.Config, 1)
			oldTakeover := newTakeover
			newTakeover = func(kc takeover.Config) *takeover.Job {
				takeovers <- kc
				return oldTakeover(kc)
			}
			defer func() { newTakeover = oldTakeover }()

			var logs safeBuffer
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan int, 1)
			go func() { done <- runServe(ctx, cfg, &logs) }()
			select {
			case mc := <-managers:
				if mc.SyslogTarget != tc.want {
					t.Errorf("ManagerConfig.SyslogTarget = %q, want %q", mc.SyslogTarget, tc.want)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("runServe never built a manager: %s", logs.String())
			}
			select {
			case kc := <-takeovers:
				if kc.SyslogTarget != tc.want {
					t.Errorf("takeover.Config.SyslogTarget = %q, want %q", kc.SyslogTarget, tc.want)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("runServe never built the take-over: %s", logs.String())
			}
			cancel()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("serve did not shut down")
			}
		})
	}
}

// TestServeGivesTheLogsPortToTheReviewsAndTheTakeOver: the router is told to
// send its log to the port Amberwall listens on, by the take-over's script and
// by the security check's Fix this alike. Under the compose file that is 5514;
// this test listens on a free port instead.
func TestServeGivesTheLogsPortToTheReviewsAndTheTakeOver(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	listen := freeSyslogAddr(t)
	t.Setenv("AW_SYSLOG_LISTEN", listen)
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadServeConfig([]string{"--data-dir", t.TempDir(), "--listen", freePort(t)}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	managers := make(chan reconcile.ManagerConfig, 1)
	oldNew := newReconcileManager
	newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
		managers <- mc
		return oldNew(mc)
	}
	defer func() { newReconcileManager = oldNew }()
	takeovers := make(chan takeover.Config, 1)
	oldTakeover := newTakeover
	newTakeover = func(kc takeover.Config) *takeover.Job {
		takeovers <- kc
		return oldTakeover(kc)
	}
	defer func() { newTakeover = oldTakeover }()

	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	select {
	case mc := <-managers:
		if got := fmt.Sprint(mc.SyslogPort); got != port {
			t.Errorf("ManagerConfig.SyslogPort = %s, want %s", got, port)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built a manager: %s", logs.String())
	}
	select {
	case kc := <-takeovers:
		if got := fmt.Sprint(kc.SyslogPort); got != port {
			t.Errorf("takeover.Config.SyslogPort = %s, want %s", got, port)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built the take-over: %s", logs.String())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// TestServeWiresTheResumeJob is TestServeWiresTheListSyncSeams' argument
// applied to M4a's one new hook: Config.ResumeDue is an optional func field,
// so a forgotten line is not a compile error and not a test failure anywhere
// else — it is a household whose "pause until tomorrow" never ends.
func TestServeWiresTheResumeJob(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr, "--log-level", "debug"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	configs := make(chan engine.Config, 1)
	oldNew := newEngine
	newEngine = func(st *store.Store, ec engine.Config) *engine.Engine {
		configs <- ec
		// And call it here, in runServe's own goroutine, before it has built
		// the reconcile manager at all: this is a fresh install's first tick,
		// and the pointer is provably nil. The same call after the receive
		// below races runServe's own rec.Store and would only catch a
		// nil-unsafe hook in the runs this goroutine happens to win.
		if ec.ResumeDue != nil {
			if err := ec.ResumeDue(context.Background(), time.Now()); err != nil {
				t.Errorf("ResumeDue with no router managed = %v, want nil", err)
			}
		}
		return oldNew(st, ec)
	}
	defer func() { newEngine = oldNew }()

	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()

	var ec engine.Config
	select {
	case ec = <-configs:
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built an engine: %s", logs.String())
	}
	if ec.ResumeDue == nil {
		t.Fatal("engine.Config.ResumeDue is nil: no pause deadline would ever be resumed")
	}
	// And once more from here, on the config as runServe kept it, so a hook
	// that only survives the wrapper's call above is not enough: the daemon's
	// own tick reaches this same closure.
	if err := ec.ResumeDue(context.Background(), time.Now()); err != nil {
		t.Errorf("ResumeDue on an unmanaged router = %v, want nil", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// TestServeWiresTheRouterClient is TestServeWiresTheResumeJob's argument
// applied to M4b's one new hook: engine.Config.RouterClient is an optional
// func field, so a forgotten line is not a compile error and not a test
// failure anywhere else — it is a household whose update check, once they
// switch it on, silently never asks the router anything.
func TestServeWiresTheRouterClient(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr, "--log-level", "debug"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	configs := make(chan engine.Config, 1)
	oldNew := newEngine
	newEngine = func(st *store.Store, ec engine.Config) *engine.Engine {
		configs <- ec
		// Called here, before runServe has built the routerManager: the
		// hook must fail honestly on a missing manager, never panic.
		if ec.RouterClient != nil {
			if _, err := ec.RouterClient(); err == nil {
				t.Error("RouterClient with no router manager = nil error, want an error")
			}
		}
		return oldNew(st, ec)
	}
	defer func() { newEngine = oldNew }()

	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()

	var ec engine.Config
	select {
	case ec = <-configs:
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built an engine: %s", logs.String())
	}
	if ec.RouterClient == nil {
		t.Fatal("engine.Config.RouterClient is nil: the update check could never dial the router")
	}
	// And once more from here, after runServe stored the manager: with no
	// router configured, the hook still refuses rather than dialing nothing.
	if _, err := ec.RouterClient(); err == nil {
		t.Error("RouterClient with no router configured = nil error, want an error")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// TestRouterBusyGate pins the rule serve.go wires into routerManager.busy —
// the one place Disconnect asks whether anything is running that the router it
// is about to forget is part of. Two independent things make it busy: an apply
// (reconcile's own state) and a take-over that is actually under way. One
// take-over record must NOT: a preflight the wizard stopped on a blocker is a
// look at a router Amberwall refused, with no step after it and so nothing for
// the household to wait for.
func TestRouterBusyGate(t *testing.T) {
	notRunning := func() bool { return false }
	noJob := func(context.Context) (store.TakeoverJob, bool, error) {
		return store.TakeoverJob{}, false, nil
	}
	active := func(j store.TakeoverJob) func(context.Context) (store.TakeoverJob, bool, error) {
		return func(context.Context) (store.TakeoverJob, bool, error) { return j, true, nil }
	}
	storeErr := errors.New("store: the take-over row could not be read")
	for _, tc := range []struct {
		name     string
		apply    func() bool
		active   func(context.Context) (store.TakeoverJob, bool, error)
		wantBusy bool
		wantErr  error
	}{
		{"an apply is running", func() bool { return true }, noJob, true, nil},
		{"a take-over is under way", notRunning,
			active(store.TakeoverJob{State: string(takeover.StateReviewed), Step: string(takeover.StepReset)}), true, nil},
		{"a take-over stopped on a blocker", notRunning,
			active(store.TakeoverJob{State: string(takeover.StatePreflight), Step: string(takeover.StepPreflight),
				Facts: []byte(`{"blocker":"routeros-too-old"}`)}), false, nil},
		{"nothing is running", notRunning, noJob, false, nil},
		{"the take-over lookup failed", notRunning,
			func(context.Context) (store.TakeoverJob, bool, error) {
				return store.TakeoverJob{}, false, storeErr
			}, false, storeErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := routerBusy(tc.apply, tc.active)(context.Background())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("busy = %v, want the store error returned as-is", err)
				}
				if errors.Is(err, api.ErrRouterBusy) {
					t.Fatalf("a store error must not read as busy: %v", err)
				}
				return
			}
			if tc.wantBusy {
				if !errors.Is(err, api.ErrRouterBusy) {
					t.Fatalf("busy = %v, want api.ErrRouterBusy", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("busy = %v, want nil", err)
			}
		})
	}
}

// TestServeWiresTheHitLoggingSwitch is TestServeWiresTheResumeJob's argument
// applied to M5b's one new hook: engine.Config.LogHits is an optional func
// field, and nil means on, so a forgotten line is not a compile error and not
// a test failure anywhere else — it is a household that switched "Tell me
// about hits" off and is still told about them (M5b spec §4.3).
func TestServeWiresTheHitLoggingSwitch(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	ctx := context.Background()
	// A current version whose household switched hit logging off, already
	// in the store when the daemon starts.
	data, err := os.ReadFile("../../internal/intent/testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	doc.Protect.LogHits = false
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay", Source: "network",
		State: "applied", Intent: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr, "--log-level", "debug"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	configs := make(chan engine.Config, 1)
	oldNew := newEngine
	newEngine = func(st *store.Store, ec engine.Config) *engine.Engine {
		configs <- ec
		// Called here, before runServe has built the reconcile manager: the
		// hook answers on rather than panicking on the nil pointer.
		if ec.LogHits != nil {
			if on, err := ec.LogHits(context.Background()); err != nil || !on {
				t.Errorf("LogHits before the manager exists = %v, %v; want on", on, err)
			}
		}
		return oldNew(st, ec)
	}
	defer func() { newEngine = oldNew }()

	var logs safeBuffer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()

	var ec engine.Config
	select {
	case ec = <-configs:
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built an engine: %s", logs.String())
	}
	if ec.LogHits == nil {
		t.Fatal("engine.Config.LogHits is nil: a household that switched hit logging off would still be told about hits")
	}
	// Once the manager exists, the hook answers what the current version
	// says.
	waitForCond(t, 15*time.Second, "LogHits to read the current version", func() bool {
		on, err := ec.LogHits(context.Background())
		return err == nil && !on
	})
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// TestServeLogsTheSettingsThatNeedAttentionAtStartup is spec §2.5's first
// trigger for the log line: a daemon that starts on a current version with a
// setting that needs attention says so once, before anything else changes.
// The version goes straight into the store, as one saved before M5c was.
func TestServeLogsTheSettingsThatNeedAttentionAtStartup(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	ctx := context.Background()
	data, err := os.ReadFile("../../internal/intent/testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	// A tab in a note: the strict tier's, and never rendered.
	doc.Device("old-tv").Notes = "paused\tuntil replaced"
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay", Source: "network",
		State: "applied", Intent: raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var logs safeBuffer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	const line = `msg="some settings need attention"`
	waitForCond(t, 15*time.Second, "the startup line about the settings that need attention", func() bool {
		return strings.Contains(logs.String(), line)
	})
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runServe = %d: %s", code, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
	out := logs.String()
	if n := strings.Count(out, line); n != 1 {
		t.Errorf("%d attention lines, want one at startup:\n%s", n, out)
	}
	want := `settings="devices[old-tv].notes: The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one."`
	if !strings.Contains(out, want) {
		t.Errorf("the line does not list the note by its path and its sentence, want %s in:\n%s", want, out)
	}
}

// TestServeHandsTheTrustedProxiesToTheAPI is S7's wiring: the list the
// setting names reaches api.Config, and start-up names it in the log once.
func TestServeHandsTheTrustedProxiesToTheAPI(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	t.Setenv("AW_TRUSTED_PROXIES", "")
	dir := t.TempDir()
	addr := freePort(t)
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr,
		"--trusted-proxies", "172.18.0.5, 10.0.0.0/8"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var built []string // written before the server starts, read after runServe returns
	oldNewAPIServer := newAPIServer
	newAPIServer = func(apiCfg api.Config) apiServer {
		built = append(built, fmt.Sprint(apiCfg.TrustedProxies))
		return oldNewAPIServer(apiCfg)
	}
	defer func() { newAPIServer = oldNewAPIServer }()
	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	waitForHealthz(t, http.DefaultClient, "http://"+addr+"/healthz", done, &logs)
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runServe = %d: %s", code, logs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runServe did not shut down")
	}
	if want := []string{"[172.18.0.5/32 10.0.0.0/8]"}; !reflect.DeepEqual(built, want) {
		t.Errorf("api.Config.TrustedProxies = %q, want %q", built, want)
	}
	const line = `msg="trusting X-Forwarded-For from these proxies" proxies=172.18.0.5/32,10.0.0.0/8`
	if n := strings.Count(logs.String(), line); n != 1 {
		t.Errorf("%d lines naming the trusted proxies, want 1:\n%s", n, logs.String())
	}
}

// runServeFor starts serve on a free port with dir as its data directory and
// its stderr in out, and waits until /healthz answers. It answers the base
// URL and a client for it, which accepts the generated certificate. stop
// shuts serve down and fails the test unless it exited cleanly; cleanup
// calls it too.
func runServeFor(t *testing.T, dir string, out *safeBuffer) (base string, c *http.Client, stop func()) {
	t.Helper()
	addr := freePort(t)
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, out) }()
	base = "https://" + addr
	if cfg.InsecureHTTP {
		base = "http://" + addr
	}
	c = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // the self-signed certificate serve made
	var once sync.Once
	stop = func() {
		once.Do(func() {
			c.CloseIdleConnections()
			cancel()
			select {
			case code := <-done:
				if code != 0 {
					t.Errorf("runServe = %d:\n%s", code, out.String())
				}
			case <-time.After(10 * time.Second):
				t.Error("runServe did not shut down")
			}
		})
	}
	t.Cleanup(stop)
	waitForHealthz(t, c, base+"/healthz", done, out)
	return base, c, stop
}

// waitForHealthz waits up to 10 s for url to answer 200 through c. A runServe
// that returns first fails the test at once, with its exit code and out; the
// code goes back on done, for the caller's own wait on it (final review, M8).
func waitForHealthz(t *testing.T, c *http.Client, url string, done chan int, out *safeBuffer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case code := <-done:
			done <- code
			t.Fatalf("runServe = %d before %s answered:\n%s", code, url, out.String())
		default:
		}
		if resp, err := c.Get(url); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s:\n%s", url, out.String())
}

// setUpWith creates the first account through POST /auth/setup with code,
// and answers the status.
func setUpWith(t *testing.T, c *http.Client, base, code string) int {
	t.Helper()
	resp, err := c.Post(base+"/api/v1/auth/setup", "application/json",
		strings.NewReader(fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, code)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestServePrintsTheSetupBannerAtLogLevelError is S1's banner: printed to
// stderr with fmt, not through slog, so AW_LOG_LEVEL=error cannot hide it.
// Over HTTPS it names the port and the certificate's SHA-256; in the plain
// HTTP form, behind the owner's own TLS proxy, it names neither. The code it
// shows is the one setup takes.
func TestServePrintsTheSetupBannerAtLogLevelError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plain bool
	}{{"HTTPS", false}, {"plain HTTP", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AW_LOG_LEVEL", "error")
			t.Setenv("AW_SYSLOG_LISTEN", "off")
			t.Setenv("AW_TLS_CERT", "")
			t.Setenv("AW_TLS_KEY", "")
			t.Setenv("AW_INSECURE_HTTP", "")
			if tc.plain {
				t.Setenv("AW_INSECURE_HTTP", "1")
			}
			dir := t.TempDir()
			var out safeBuffer
			base, c, _ := runServeFor(t, dir, &out)
			code := bannerCode(t, out.String())
			want := "Amberwall is ready to be set up.\n" +
				"Open Amberwall in a browser and enter this setup code:\n" +
				"    " + code + "\n" +
				"The code works once, and changes when Amberwall restarts.\n"
			if !tc.plain {
				certPEM, err := os.ReadFile(filepath.Join(dir, "tls", "cert.pem"))
				if err != nil {
					t.Fatal(err)
				}
				block, _ := pem.Decode(certPEM)
				if block == nil {
					t.Fatal("data/tls/cert.pem holds no PEM block")
				}
				sum := sha256.Sum256(block.Bytes)
				fingerprint := strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
				_, port, err := net.SplitHostPort(strings.TrimPrefix(base, "https://"))
				if err != nil {
					t.Fatal(err)
				}
				want = "Amberwall is ready to be set up.\n" +
					"Open https://<this computer's address>:" + port + " in a browser and enter this setup code:\n" +
					"    " + code + "\n" +
					"Certificate SHA-256: " + fingerprint + "\n" +
					"The code works once, and changes when Amberwall restarts.\n"
			}
			if n := strings.Count(out.String(), want); n != 1 {
				t.Errorf("%d banners reading\n%s\nwant 1, in:\n%s", n, want, out.String())
			}
			if strings.Contains(out.String(), "level=INFO") || strings.Contains(out.String(), "level=WARN") {
				t.Errorf("an Info or Warn line at AW_LOG_LEVEL=error, so the level was not applied:\n%s", out.String())
			}
			if status := setUpWith(t, c, base, code); status != http.StatusCreated {
				t.Errorf("setup with the banner's code = %d, want 201", status)
			}
		})
	}
}

// TestServePrintsTheBannerAgainWhenTheSetupPageAsks (S1): the setup page
// reads GET /auth/state when it opens, and serve prints the banner again, so
// `docker logs --tail 20 amberwall` shows it even after log rotation dropped
// the first copy; at most once a minute.
func TestServePrintsTheBannerAgainWhenTheSetupPageAsks(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	var out safeBuffer
	base, c, _ := runServeFor(t, t.TempDir(), &out)
	banners := func() int { return strings.Count(out.String(), "Amberwall is ready to be set up.\n") }
	state := func() {
		t.Helper()
		resp, err := c.Get(base + "/api/v1/auth/state")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if n := banners(); n != 1 {
		t.Fatalf("%d banners at start, want 1:\n%s", n, out.String())
	}
	state()
	if n := banners(); n != 2 {
		t.Fatalf("%d banners after the setup page asked, want 2:\n%s", n, out.String())
	}
	state()
	if n := banners(); n != 2 {
		t.Fatalf("%d banners after it asked twice in a minute, want 2:\n%s", n, out.String())
	}
}

// TestServePrintsNoBannerOnceAnAccountExists (S1): a data directory that
// already holds an account, as after setup or a restore, starts with no
// code, so no banner, then or later.
func TestServePrintsNoBannerOnceAnAccountExists(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	var first safeBuffer
	base, c, stop := runServeFor(t, dir, &first)
	if status := setUpWith(t, c, base, bannerCode(t, first.String())); status != http.StatusCreated {
		t.Fatalf("setup = %d, want 201", status)
	}
	stop()
	var second safeBuffer
	base, c, _ = runServeFor(t, dir, &second)
	resp, err := c.Get(base + "/api/v1/auth/state")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if strings.Contains(second.String(), "Amberwall is ready to be set up.") {
		t.Errorf("a setup banner with an account already there:\n%s", second.String())
	}
}

// TestServeSignsInAnAccountMadeBeforeARestart is Review Focus 2's "sign-in
// works as before" (final review, M3): an install upgraded to this version
// starts with its accounts already there, so with no setup code, and its
// owner signs in as before.
func TestServeSignsInAnAccountMadeBeforeARestart(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	var first safeBuffer
	base, c, stop := runServeFor(t, dir, &first)
	if status := setUpWith(t, c, base, bannerCode(t, first.String())); status != http.StatusCreated {
		t.Fatalf("setup = %d, want 201", status)
	}
	stop()
	var second safeBuffer
	base, c, _ = runServeFor(t, dir, &second)
	resp, err := c.Post(base+"/api/v1/auth/login", "application/json",
		strings.NewReader(`{"username":"ajay","password":"a-long-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sign-in after a restart = %d %s, want 200", resp.StatusCode, body)
	}
	var session bool
	for _, ck := range resp.Cookies() {
		session = session || ck.Name == auth.SessionCookie && ck.Value != ""
	}
	if !session {
		t.Errorf("sign-in after a restart set no %s cookie", auth.SessionCookie)
	}
}

// TestServeStopsOnACertificateFileItCannotRead (S1): the banner's certificate
// line reads the certificate, so a file that is missing or holds no
// certificate stops serve before it listens, with the reason, and before
// any banner.
func TestServeStopsOnACertificateFileItCannotRead(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	garbage, missing, key := filepath.Join(dir, "garbage.pem"), filepath.Join(dir, "missing.pem"), filepath.Join(dir, "key.pem")
	for _, f := range []string{garbage, key} {
		if err := os.WriteFile(f, []byte("not PEM\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ cert, want string }{
		{garbage, garbage + ": no certificate in it\n"},
		{missing, "open " + missing + ": no such file or directory\n"},
	} {
		cfg, err := loadServeConfig([]string{"--data-dir", t.TempDir(), "--listen", freePort(t),
			"--tls-cert", tc.cert, "--tls-key", key}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var out safeBuffer
		if code := runServe(context.Background(), cfg, &out); code != 1 {
			t.Errorf("runServe with %s = %d, want 1", tc.cert, code)
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Errorf("serve's output does not give the reason %q:\n%s", tc.want, out.String())
		}
		if strings.Contains(out.String(), "Amberwall is ready to be set up.") {
			t.Errorf("a setup banner from a serve that could not start:\n%s", out.String())
		}
	}
}

// TestServeLogsTheCertificateFingerprint is S6f's failing first test. serve
// logged the certificate's path only when it made one, and reused one
// silently, so nothing in the log told the owner what the browser should
// show for it. Every start over HTTPS logs the fingerprint now, whether the
// certificate was generated, reused or supplied: the SHA-256 of
// data/tls/cert.pem, which is the certificate the server presents.
func TestServeLogsTheCertificateFingerprint(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "")
	t.Setenv("AW_TLS_CERT", "")
	t.Setenv("AW_TLS_KEY", "")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	cert := filepath.Join(dir, "tls", "cert.pem")
	for _, tc := range []struct {
		name, dataDir string
		supplied      bool
	}{
		{"generated", dir, false},
		{"reused", dir, false},
		{"supplied", t.TempDir(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.supplied {
				t.Setenv("AW_TLS_CERT", cert)
				t.Setenv("AW_TLS_KEY", filepath.Join(dir, "tls", "key.pem"))
			}
			var out safeBuffer
			base, _, stop := runServeFor(t, tc.dataDir, &out)
			defer stop()
			certPEM, err := os.ReadFile(cert)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(certPEM)
			if block == nil {
				t.Fatal("data/tls/cert.pem holds no PEM block")
			}
			sum := sha256.Sum256(block.Bytes)
			want := strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
			addr := strings.TrimPrefix(base, "https://")
			conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) // as a browser sees it
			if err != nil {
				t.Fatal(err)
			}
			served := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
			_ = conn.Close()
			if got := strings.ReplaceAll(fmt.Sprintf("% X", served[:]), " ", ":"); got != want {
				t.Fatalf("the server presents a certificate with SHA-256 %s, and data/tls/cert.pem's is %s", got, want)
			}
			line := fmt.Sprintf(`level=INFO msg="serving HTTPS" listen=%s certificate-sha256=%s`+"\n", addr, want)
			if n := strings.Count(out.String(), line); n != 1 {
				t.Errorf("%d lines %q, want 1:\n%s", n, line, out.String())
			}
		})
	}
}

// TestHTTPServerTimeouts pins S6b's numbers on the server runServe runs: the
// headers within 10 s, the whole request within 60 s, a kept-alive
// connection idle for 120 s at most, and no WriteTimeout, which would cut the
// SSE stream and the handlers that run for minutes.
func TestHTTPServerTimeouts(t *testing.T) {
	s := newHTTPServer(context.Background(), "127.0.0.1:8443", http.NotFoundHandler())
	for _, f := range []struct {
		name      string
		got, want time.Duration
	}{
		{"ReadHeaderTimeout", s.ReadHeaderTimeout, 10 * time.Second},
		{"ReadTimeout", s.ReadTimeout, 60 * time.Second},
		{"IdleTimeout", s.IdleTimeout, 120 * time.Second},
		{"WriteTimeout", s.WriteTimeout, 0},
	} {
		if f.got != f.want {
			t.Errorf("%s = %v, want %v", f.name, f.got, f.want)
		}
	}
}

// withHTTPTimeouts makes the web server's read and idle limits small for one
// test, and puts them back after it.
func withHTTPTimeouts(t *testing.T, read, idle time.Duration) {
	t.Helper()
	oldRead, oldIdle := httpReadTimeout, httpIdleTimeout
	httpReadTimeout, httpIdleTimeout = read, idle
	t.Cleanup(func() { httpReadTimeout, httpIdleTimeout = oldRead, oldIdle })
}

// withAPIConfig has runServe build its API server from the config it wires
// after change has changed it: a test's way to swap one part.
func withAPIConfig(t *testing.T, change func(*api.Config)) {
	t.Helper()
	old := newAPIServer
	newAPIServer = func(cfg api.Config) apiServer {
		change(&cfg)
		return old(cfg)
	}
	t.Cleanup(func() { newAPIServer = old })
}

// serveOverHTTPS starts serve over HTTPS with the generated certificate and
// creates the first account, ajay, with the code in its banner. It answers
// the base URL.
func serveOverHTTPS(t *testing.T) string {
	t.Helper()
	t.Setenv("AW_INSECURE_HTTP", "")
	t.Setenv("AW_TLS_CERT", "")
	t.Setenv("AW_TLS_KEY", "")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	var out safeBuffer
	base, c, _ := runServeFor(t, t.TempDir(), &out)
	if status := setUpWith(t, c, base, bannerCode(t, out.String())); status != http.StatusCreated {
		t.Fatalf("setup = %d, want 201", status)
	}
	return base
}

// protocols are the two a browser may speak to serve: HTTP/2 is what it
// uses over TLS.
var protocols = []struct {
	name  string
	major int
}{{"HTTP/1.1", 1}, {"HTTP/2", 2}}

// signedInClient is a client for serve's self-signed certificate that
// speaks only the given HTTP major version, signed in as ajay. It has no
// overall timeout: a stream outlives any.
func signedInClient(t *testing.T, base string, major int) *http.Client {
	t.Helper()
	var p http.Protocols
	p.SetHTTP1(major == 1)
	p.SetHTTP2(major == 2)
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, Protocols: &p}
	t.Cleanup(tr.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Transport: tr}
	resp, err := c.Post(base+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"ajay","password":"a-long-password"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != major {
		t.Fatalf("login = %d over %s, want 200 over HTTP/%d", resp.StatusCode, resp.Proto, major)
	}
	return c
}

// TestServeCutsOffABodyThatTrickles is S6b's ReadTimeout: a client that
// sent its headers and then its body a byte at a time held the request, and
// the handler reading it, for as long as it liked. With the limit made 1 s,
// the request is cut off after it, over HTTP/1.1 and over HTTP/2, while the
// body is still coming.
func TestServeCutsOffABodyThatTrickles(t *testing.T) {
	withHTTPTimeouts(t, time.Second, 2*time.Second)
	base := serveOverHTTPS(t)
	addr := strings.TrimPrefix(base, "https://")
	// trickle writes white space, which the JSON decoder reads past, a byte
	// every 50 ms for 10 s, until a write fails.
	trickle := func(w io.Writer) {
		for range 200 {
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	t.Run("HTTP/1.1", func(t *testing.T) {
		start := time.Now()
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := fmt.Fprintf(conn, "POST /api/v1/auth/login HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n", addr); err != nil {
			t.Fatal(err)
		}
		go trickle(conn)
		_ = conn.SetReadDeadline(start.Add(5 * time.Second))
		_, err = io.ReadAll(conn) // to the end: the server closes the connection
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("after 5 s the server still held the connection: the body was never cut off")
		}
		if elapsed := time.Since(start); elapsed < time.Second {
			t.Errorf("the connection ended after %v (%v), before the 1 s limit: something else ended it", elapsed, err)
		}
	})
	t.Run("HTTP/2", func(t *testing.T) {
		c := signedInClient(t, base, 2)
		body, w := io.Pipe()
		defer func() { _ = w.Close() }()
		go trickle(w)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/auth/login", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		start := time.Now()
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("no answer after %v, want 400 after the 1 s limit: %v", time.Since(start).Round(time.Millisecond), err)
		}
		_ = resp.Body.Close()
		if elapsed := time.Since(start); resp.ProtoMajor != 2 || resp.StatusCode != http.StatusBadRequest || elapsed < time.Second {
			t.Errorf("%s %d after %v, want HTTP/2 400 after the 1 s limit", resp.Proto, resp.StatusCode, elapsed)
		}
	})
}

// feederWithEvents is runServe's feeds service, with the events the API
// publishes on the "protect" SSE kind coming from a test instead.
type feederWithEvents struct {
	api.Feeder
	events chan feeds.Event
}

func (f feederWithEvents) Events() <-chan feeds.Event { return f.events }

// TestServeKeepsAStreamOpenPastTheTimeouts is S6b's other half: the SSE
// stream is one GET that stays open as long as the page does, and neither
// limit may cut it. With the read limit made 1 s and the idle limit 2 s, a
// stream open for 3 s still carries the next event, over HTTP/1.1 and over
// HTTP/2.
func TestServeKeepsAStreamOpenPastTheTimeouts(t *testing.T) {
	withHTTPTimeouts(t, time.Second, 2*time.Second)
	events := make(chan feeds.Event)
	withAPIConfig(t, func(cfg *api.Config) { cfg.Feeds = feederWithEvents{Feeder: cfg.Feeds, events: events} })
	base := serveOverHTTPS(t)
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			c := signedInClient(t, base, proto.major)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.ProtoMajor != proto.major {
				t.Fatalf("stream = %d over %s", resp.StatusCode, resp.Proto)
			}
			opened := time.Now()
			lines := make(chan string, 64)
			go func() {
				defer close(lines)
				sc := bufio.NewScanner(resp.Body)
				for sc.Scan() {
					lines <- sc.Text()
				}
			}()
			awaitLine := func(want string) {
				t.Helper()
				deadline := time.After(5 * time.Second)
				for {
					select {
					case l, ok := <-lines:
						if !ok {
							t.Fatalf("the stream ended before %q came; noticed %v after it opened", want, time.Since(opened).Round(time.Millisecond))
						}
						if l == want {
							return
						}
					case <-deadline:
						t.Fatalf("no %q on the stream in 5 s", want)
					}
				}
			}
			awaitLine("event: status")  // the first event, at once
			time.Sleep(3 * time.Second) // past the read limit and the idle limit
			events <- feeds.Event{Name: "protect", Data: map[string]string{"after": "3s"}}
			awaitLine("event: protect")
			awaitLine(`data: {"after":"3s"}`)
		})
	}
}

// slowReview is runServe's take-over job with a Review that takes hold to
// answer, as the real one does while it reads the router for minutes.
type slowReview struct {
	api.Takeoverer
	hold time.Duration
}

func (s slowReview) Review(ctx context.Context, _, _ string) (takeover.ReviewResult, error) {
	select {
	case <-time.After(s.hold):
		return takeover.ReviewResult{Backup: "slow-review.backup"}, nil
	case <-ctx.Done():
		return takeover.ReviewResult{}, ctx.Err()
	}
}

// TestServeAnswersASlowHandlerPastTheReadTimeout: Connect and the take-over
// Review run for minutes before they answer, and a WriteTimeout would cut
// them. With the read limit made 1 s, a Review that takes 2 s still answers,
// over HTTP/1.1 and over HTTP/2.
func TestServeAnswersASlowHandlerPastTheReadTimeout(t *testing.T) {
	withHTTPTimeouts(t, time.Second, 2*time.Second)
	withAPIConfig(t, func(cfg *api.Config) { cfg.Takeover = slowReview{Takeoverer: cfg.Takeover, hold: 2 * time.Second} })
	base := serveOverHTTPS(t)
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			c := signedInClient(t, base, proto.major)
			req, err := http.NewRequest(http.MethodPost, base+"/api/v1/takeover/review", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			u, err := neturl.Parse(base)
			if err != nil {
				t.Fatal(err)
			}
			for _, ck := range c.Jar.Cookies(u) {
				if ck.Name == "aw_csrf" {
					req.Header.Set("X-CSRF-Token", ck.Value)
				}
			}
			start := time.Now()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("the review never answered: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("the review's answer was cut off after %v: %v", time.Since(start), err)
			}
			if resp.StatusCode != http.StatusOK || resp.ProtoMajor != proto.major || !strings.Contains(string(body), `"routerBackup":"slow-review.backup"`) {
				t.Fatalf("review = %d over %s: %s, want 200 over %s with the slow review's answer", resp.StatusCode, resp.Proto, body, proto.name)
			}
			if elapsed := time.Since(start); elapsed < 2*time.Second {
				t.Errorf("the review answered after %v, sooner than it holds: the test proves nothing", elapsed)
			}
		})
	}
}

// TestServeWiresTheDriftCheckAfterAnAdoption: routerManager.driftSoon is an
// optional func field, so a forgotten line is no compile error. Without it a
// re-pin that adopts the certificate www-ssl serves leaves the drift item the
// old name raised until the next daily check.
func TestServeWiresTheDriftCheckAfterAnAdoption(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	routers := make(chan api.RouterManager, 1)
	oldNewAPIServer := newAPIServer
	newAPIServer = func(apiCfg api.Config) apiServer {
		routers <- apiCfg.Router
		return oldNewAPIServer(apiCfg)
	}
	defer func() { newAPIServer = oldNewAPIServer }()
	var logs safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &logs) }()
	var router api.RouterManager
	select {
	case router = <-routers:
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built the API server: %s", logs.String())
	}
	rm, ok := router.(*routerManager)
	if !ok || rm.driftSoon == nil {
		t.Fatalf("api.Config.Router = %T with driftSoon unset: an adoption would ask for no drift check", router)
	}
	rm.driftSoon()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not shut down")
	}
}
