package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	neturl "net/url"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/version"
)

type fakeRouterManager struct{ info RouterInfo }

func (f *fakeRouterManager) Connect(context.Context, ConnectRequest) (RouterInfo, error) {
	return f.info, nil
}
func (f *fakeRouterManager) Info(context.Context) (RouterInfo, error) { return f.info, nil }

// CheckAgain finds the router as it was: tests that care what the route
// answers wrap this fake (router_trust_test.go's checkingRouterManager).
func (f *fakeRouterManager) CheckAgain(context.Context) (TrustCheck, error) {
	return TrustCheck{State: CheckMatches}, nil
}

// Disconnect forgets nothing: tests that care what the handler does with a
// refusal wrap this fake (router_test.go's disconnectingRouterManager).
func (f *fakeRouterManager) Disconnect(context.Context) error { return nil }

type nullSender struct{}

func (nullSender) Send(context.Context, string, notify.Message) error { return nil }

// testServerWithConfig is the one real setup every other helper below
// delegates to (review round 1, minor 5: it used to be a fifth copy of the
// same store/engine/New/httptest.Server/cookiejar boilerplate): a store, an
// engine, a Config seeded with the defaults most tests want (a configured
// fakeRouterManager, a fakeReconciler, plain HTTP so cookies drop Secure),
// then mutate to layer on whatever one test needs before New builds the
// Server. Every server built here is registered (registerServer) so
// serverOf can find it no matter which helper a test came in through.
func testServerWithConfig(t *testing.T, mutate func(*Config)) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	cfg := Config{Store: st, Auth: auth.New(st), Engine: eng, Notify: notify.NewRouter(nullSender{}),
		Router: &fakeRouterManager{info: RouterInfo{Configured: true, Host: "192.0.2.1",
			Collectors: []collect.PollerStatus{{Name: "interfaces", State: "running"}}}},
		Reconcile: &fakeReconciler{}, InsecureHTTP: true}
	mutate(&cfg)
	srv := New(cfg)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	registerServer(t, ts, srv)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return ts, &http.Client{Jar: jar}, st
}

// newTestServer is testServerWithConfig's defaults, additionally returning
// the *Server itself — most tests only need the first three values
// (testServer below wraps this), but a few (e.g. asserting on SSE hub
// publishes) need direct access to unexported Server internals from within
// this package.
func newTestServer(t *testing.T) (*httptest.Server, *http.Client, *store.Store, *Server) {
	t.Helper()
	ts, c, st := testServerWithConfig(t, func(*Config) {})
	return ts, c, st, serverOf(t, ts)
}

func testServer(t *testing.T) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	return testServerWith(t, &fakeRouterManager{info: RouterInfo{Configured: true, Host: "192.0.2.1",
		Collectors: []collect.PollerStatus{{Name: "interfaces", State: "running"}}}})
}

func testServerWith(t *testing.T, rm RouterManager) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	return testServerWithConfig(t, func(cfg *Config) { cfg.Router = rm })
}

// testServerWithReconciler is testServerWithConfig, but with control over the
// Reconciler: the reconcile-endpoint tests need to assert on what reaches the
// fake and on the responses it drives, which a fixed fakeRouterManager can't
// do. Router is also overridden, to the same bare (unconfigured)
// fakeRouterManager this helper always used, rather than testServerWithConfig's
// own "configured, one collector" default.
func testServerWithReconciler(t *testing.T, rec Reconciler) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	return testServerWithConfig(t, func(cfg *Config) {
		cfg.Router = &fakeRouterManager{}
		cfg.Reconcile = rec
	})
}

// serverByURL and its mutex back serverOf: a few tests need direct access to
// unexported Server internals (running Run's event loop alongside the
// httptest.Server) starting from just the *httptest.Server a setup helper
// returned. httptest.Server binds a fresh ephemeral port per instance, so
// ts.URL is a unique key for the life of the test binary; registerServer's
// t.Cleanup removes the entry once the test that added it is done.
var (
	serverByURLMu sync.Mutex
	serverByURL   = map[string]*Server{}
)

func registerServer(t *testing.T, ts *httptest.Server, srv *Server) {
	t.Helper()
	serverByURLMu.Lock()
	serverByURL[ts.URL] = srv
	serverByURLMu.Unlock()
	t.Cleanup(func() {
		serverByURLMu.Lock()
		delete(serverByURL, ts.URL)
		serverByURLMu.Unlock()
	})
}

// serverOf returns the *Server behind ts, registered by whichever setup
// helper built it.
func serverOf(t *testing.T, ts *httptest.Server) *Server {
	t.Helper()
	serverByURLMu.Lock()
	defer serverByURLMu.Unlock()
	srv, ok := serverByURL[ts.URL]
	if !ok {
		t.Fatalf("serverOf: no server registered for %s", ts.URL)
	}
	return srv
}

func doJSON(t *testing.T, c *http.Client, method, url string, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if u, err := neturl.Parse(url); err == nil && c.Jar != nil {
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == auth.CSRFCookie {
				req.Header.Set("X-CSRF-Token", ck.Value)
			}
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// setupCodeAt is the setup code of the server registered at base (S1): the
// first account needs it. A test that builds its own server registers it
// (registerServer), so this finds it.
func setupCodeAt(t *testing.T, base string) string {
	t.Helper()
	serverByURLMu.Lock()
	srv, ok := serverByURL[base]
	serverByURLMu.Unlock()
	if !ok {
		t.Fatalf("no server registered for %s: a test that builds its own server must call registerServer", base)
	}
	return srv.cfg.Auth.SetupCode()
}

func setupAndLogin(t *testing.T, c *http.Client, base string) {
	t.Helper()
	resp, _ := doJSON(t, c, "POST", base+"/api/v1/auth/setup",
		fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, setupCodeAt(t, base)))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "POST", base+"/api/v1/auth/login", `{"username":"ajay","password":"a-long-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", resp.StatusCode)
	}
}

func TestHealthzIsPublic(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, err := c.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %v %v", resp, err)
	}
	_ = resp.Body.Close()
}

// TestHealthzCarriesTheVersionAndCommit (docs spec DL2): the git tag is the
// one source of a version, and /healthz is where the footer (and anything
// watching the container) reads it from. The package variables are the build
// stamp's target, so the test sets them and puts them back.
func TestHealthzCarriesTheVersionAndCommit(t *testing.T) {
	oldV, oldC := version.Version, version.Commit
	version.Version, version.Commit = "0.1.0-4-g1a2b3c4", "1a2b3c4"
	t.Cleanup(func() { version.Version, version.Commit = oldV, oldC })
	ts, c, _ := testServer(t)
	resp, body := doJSON(t, c, "GET", ts.URL+"/healthz", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz = %d", resp.StatusCode)
	}
	if body["status"] != "ok" || body["version"] != "0.1.0-4-g1a2b3c4" || body["commit"] != "1a2b3c4" {
		t.Fatalf("healthz body = %v, want status ok, the version and the commit", body)
	}
}

// TestSecurityHeadersExactValues is M2.14 (whole-branch review):
// TestAuthFlowAndStatus below only substring-checks the CSP, so a
// regression in it (or a silent drop of X-Content-Type-Options,
// Referrer-Policy or X-Frame-Options) would otherwise go completely
// unnoticed. Pin every header securityHeaders sets to its exact value.
// /healthz is public, so this needs no session setup.
func TestSecurityHeadersExactValues(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, err := c.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	want := map[string]string{
		"Content-Security-Policy":   "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"X-Frame-Options":           "DENY",
		"Strict-Transport-Security": "",
	}
	for name, want := range want {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

// TestHSTSOnlyWithAnOperatorCertificate is M1's HSTS carry-forward (decision
// P15): with the generated self-signed certificate, HSTS turns the browser's
// bypassable warning into a hard lockout the operator cannot click through —
// which is why M1 deliberately never set it. Only an operator-supplied
// certificate (AW_TLS_CERT and AW_TLS_KEY both set) earns it.
func TestHSTSOnlyWithAnOperatorCertificate(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, _ := doJSON(t, c, "GET", ts.URL+"/healthz", "")
	if got := resp.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("HSTS with a self-signed certificate = %q, want none", got)
	}
	ts2, c2, _ := testServerWithConfig(t, func(cfg *Config) { cfg.TLSProvided = true })
	resp, _ = doJSON(t, c2, "GET", ts2.URL+"/healthz", "")
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Fatalf("HSTS with an operator certificate = %q", got)
	}
	// Every other header is unchanged either way.
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("%s went missing", h)
		}
	}
}

// TestEveryAPIAnswerIsNoStore is S6e's failing first test. Only the SSE
// stream and a new VPN peer's answer said Cache-Control: no-store, so the
// browser's own HTTP and back/forward caches could keep a revealed export, a
// TOTP secret or any other answer. Every /api/ answer says it now, a refusal
// included; the UI's page does not.
func TestEveryAPIAnswerIsNoStore(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{export: `/interface/wifi/security set passphrase="home-secret"`})
	resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without a session = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("a refusal (401): Cache-Control = %q, want no-store", got)
	}
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct{ name, method, path, has string }{
		{"the export, revealed", "GET", "/api/v1/router/export?reveal=1", "home-secret"},
		{"the TOTP secret", "POST", "/api/v1/auth/totp/setup", "otpauth://"},
		{"an ordinary GET", "GET", "/api/v1/auth/me", `"ajay"`},
	} {
		resp, body := doRaw(t, c, tc.method, ts.URL+tc.path)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), tc.has) {
			t.Fatalf("%s: %d %s, want 200 holding %s", tc.name, resp.StatusCode, body, tc.has)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", tc.name, got)
		}
	}
	resp, body := doRaw(t, c, "GET", ts.URL+"/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<html") {
		t.Fatalf("/ = %d %.80s, want the UI's page", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Cache-Control"); got != "" {
		t.Errorf("the UI's page: Cache-Control = %q, want none", got)
	}
}

func TestAuthFlowAndStatus(t *testing.T) {
	ts, c, _ := testServer(t)
	// Everything behind auth is 401 without a session.
	resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", resp.StatusCode)
	}
	setupAndLogin(t, c, ts.URL)
	// Security headers are on every response.
	respH, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/auth/me", "")
	if csp := respH.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("CSP = %q", csp)
	}
	// Second setup refused.
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/setup", `{"username":"eve","password":"whatever-else"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second setup = %d", resp.StatusCode)
	}
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/auth/me", "")
	if resp.StatusCode != http.StatusOK || body["name"] != "ajay" {
		t.Fatalf("me = %d %v", resp.StatusCode, body)
	}
	resp, body = doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	router := body["router"].(map[string]any)
	if router["configured"] != true {
		t.Fatalf("status.router = %v", router)
	}
	wan := body["wan"].(map[string]any)
	if wan["state"] != "unknown" {
		t.Fatalf("wan.state = %v (no polls yet)", wan["state"])
	}
	// Logout kills the session.
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/logout", "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status after logout = %d", resp.StatusCode)
	}
}

// TestAuthSetupRaceLoserGetsTheSameConflict is review round 1, minor 7:
// handleAuthSetup's own NeedsSetup pre-check answers 409 "setup is already
// complete" for the common case (a second POST after setup is done), but a
// racing request that passes that pre-check and then loses inside Setup
// itself (auth.ErrSetupComplete, from store.UsersRepo.CreateFirst's atomic
// guard — Task 28) used to fall through to a bare 400 with the sentinel's
// Go-ism attached. Both must answer the same way. Firing many concurrent
// setup requests, each its own session (an unauthenticated POST, like any
// real first setup), reproduces the race the same way
// TestSetupCannotCreateTwoAdminsUnderRacingRequests does at the Service
// layer — Argon2id hashing inside Setup, run after this handler's own
// NeedsSetup check, holds the window open long enough for all of them to
// pass that check together. Five racers, all from 127.0.0.1: setup allows
// five attempts a minute from one address (S1).
func TestAuthSetupRaceLoserGetsTheSameConflict(t *testing.T) {
	ts, _, _ := testServer(t) // each racer needs its own cookie jar, not the shared client
	code := setupCodeAt(t, ts.URL)
	const n = 5
	var wg sync.WaitGroup
	codes := make([]int, n)
	bodies := make([]map[string]any, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Error(err)
				return
			}
			racer := &http.Client{Jar: jar}
			resp, body := doJSON(t, racer, "POST", ts.URL+"/api/v1/auth/setup",
				fmt.Sprintf(`{"username":"user%d","password":"a-long-password","setupCode":%q}`, i, code))
			codes[i] = resp.StatusCode
			bodies[i] = body
		}(i)
	}
	wg.Wait()

	created, conflicts := 0, 0
	for i, code := range codes {
		switch code {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicts++
			if bodies[i]["error"] != "setup is already complete" {
				t.Fatalf("race loser %d body = %v, want the same sentence the pre-check uses", i, bodies[i])
			}
		default:
			t.Fatalf("goroutine %d: unexpected status %d, body %v", i, code, bodies[i])
		}
	}
	if created != 1 {
		t.Fatalf("created = %d, want exactly 1", created)
	}
	if conflicts != n-1 {
		t.Fatalf("conflicts = %d, want %d", conflicts, n-1)
	}
}

// TestAuthStateIsUnauthenticatedAndTracksSetup pins P16 (m1.md:277-280): the
// route answers without a session (the client below never logs in for the
// first call), and flips from false to true the moment the first admin
// exists — the same NeedsSetup predicate handleAuthSetup's own pre-check
// reads, so the two routes can never disagree.
func TestAuthStateIsUnauthenticatedAndTracksSetup(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/auth/state", "")
	if resp.StatusCode != http.StatusOK || body["setupDone"] != false {
		t.Fatalf("before setup = %d %v, want 200 {setupDone:false}", resp.StatusCode, body)
	}
	setupAndLogin(t, c, ts.URL)
	resp, body = doJSON(t, c, "GET", ts.URL+"/api/v1/auth/state", "")
	if resp.StatusCode != http.StatusOK || body["setupDone"] != true {
		t.Fatalf("after setup = %d %v, want 200 {setupDone:true}", resp.StatusCode, body)
	}
}

func TestNotifyChannelsCreateAndList(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		`{"name":"phone","url":"ntfy://ntfy.sh/aw-test"}`)
	if resp.StatusCode != http.StatusCreated || body["id"] != float64(1) {
		t.Fatalf("create = %d %v", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels", `{"name":"","url":""}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty channel = %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/notify/channels", nil)
	r2, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.NewDecoder(r2.Body).Decode(&list); err != nil || len(list) != 1 || list[0]["name"] != "phone" {
		t.Fatalf("list = %v %v", list, err)
	}
	_ = r2.Body.Close()
	// The channel list is stored encrypted, not in clear.
	raw, ok, err := st.Settings.Get(context.Background(), "notify.channels")
	if err != nil || !ok || strings.Contains(raw, "ntfy.sh") {
		t.Fatalf("channels at rest: ok=%v err=%v leak=%v", ok, err, strings.Contains(raw, "ntfy.sh"))
	}
}

func TestStreamSendsInitialStatus(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	req, err := http.NewRequest("GET", ts.URL+"/api/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := c.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type = %q", ct)
	}
	sc := bufio.NewScanner(resp.Body)
	var sawEvent, sawData bool
	for sc.Scan() {
		line := sc.Text()
		if line == "event: status" {
			sawEvent = true
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"wan"`) {
			sawData = true
			break
		}
	}
	if !sawEvent || !sawData {
		t.Fatalf("SSE stream: event=%v data=%v", sawEvent, sawData)
	}
}

func TestSkeletonPageServed(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, err := c.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("root = %v %v", resp, err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "Amberwall") {
		t.Fatal("skeleton page missing")
	}
}

func TestSPAFallbackServesIndex(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dist := fstest.MapFS{
		"index.html":  {Data: []byte("<html>amberwall app</html>")},
		"assets/x.js": {Data: []byte("js")},
	}
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: engine.New(st, engine.Config{}),
		Notify: notify.NewRouter(nullSender{}), Router: &fakeRouterManager{}, WebFS: dist, InsecureHTTP: true})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	for _, path := range []string{"/", "/devices/7", "/assets/x.js"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s = %v %v", path, resp, err)
		}
		_ = resp.Body.Close()
	}
	// An /api/ path no route claims is not the UI's to answer: it is a 404,
	// as in the skeleton build, and never index.html with a 200 (T6).
	resp, err := http.Get(ts.URL + "/api/v1/no-such-route")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /api/v1/no-such-route = %d, want 404", resp.StatusCode)
	}
}

func TestStatusCarriesTheLastDaysBlockedConnections(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ThreatHits.InsertBatch(ctx, []store.ThreatHit{
		{At: now.Add(-time.Hour), DeviceID: &dev.ID, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", Feed: "feodo"},
		{At: now.Add(-time.Hour), Kind: "threat", Direction: "in",
			Src: "203.0.113.9", Dst: "192.0.2.1", Feed: "feodo"},
		// Outside the window.
		{At: now.Add(-48 * time.Hour), DeviceID: &dev.ID, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", Feed: "feodo"},
	}); err != nil {
		t.Fatal(err)
	}
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	threats, _ := body["threats"].(map[string]any)
	if threats["blockedLastDay"].(float64) != 2 || threats["devicesLastDay"].(float64) != 1 {
		t.Fatalf("status threats = %v", threats)
	}
}
