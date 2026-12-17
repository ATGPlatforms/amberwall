package api

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// forwardedFor is a client-side RoundTripper that adds X-Forwarded-For to
// every request, as a reverse proxy in front of Amberwall does.
type forwardedFor string

func (f forwardedFor) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", string(f))
	return http.DefaultTransport.RoundTrip(r)
}

// clientFor is a client with its own cookie jar whose every request arrives
// as if a proxy had forwarded it for xff.
func clientFor(t *testing.T, xff string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Transport: forwardedFor(xff)}
}

// createAccount makes the first account straight in the store, so a test
// that counts sign-in attempts spends none of them on the way in.
func createAccount(t *testing.T, st *store.Store, name, password string) {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := st.Users.CreateFirst(context.Background(), name, hash); err != nil || !created {
		t.Fatalf("CreateFirst = %v, %v", created, err)
	}
}

// loopbackProxy trusts the test server's own peer: httptest's clients
// connect from 127.0.0.1, so every request reaches the API as if through a
// reverse proxy on the same host.
var loopbackProxy = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}

// logBuffer is a bytes.Buffer the server's goroutines can write to while a
// test reads it.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLog sends the default logger to a buffer for one test. No test in
// this package runs in parallel, so nothing else writes to it meanwhile.
func captureLog(t *testing.T) *logBuffer {
	t.Helper()
	var buf logBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

const (
	rightLogin = `{"username":"ajay","password":"a-long-password"}`
	wrongLogin = `{"username":"ajay","password":"not-the-password"}`
)

// TestBehindATrustedProxyTwoClientsGetSeparateSignInBudgets is S7's failing
// first test. Behind a reverse proxy every connection comes from the proxy,
// so while X-Forwarded-For went unread the five sign-in attempts a minute
// were one budget for the whole household: one person mistyping, or one
// attacker, locked everyone else out.
func TestBehindATrustedProxyTwoClientsGetSeparateSignInBudgets(t *testing.T) {
	ts, _, st := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	createAccount(t, st, "ajay", "a-long-password")
	a := clientFor(t, "203.0.113.1")
	for i := 1; i <= 5; i++ {
		if resp, _ := doJSON(t, a, "POST", ts.URL+"/api/v1/auth/login", wrongLogin); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("client A's wrong attempt %d = %d, want 401", i, resp.StatusCode)
		}
	}
	if resp, _ := doJSON(t, a, "POST", ts.URL+"/api/v1/auth/login", rightLogin); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("client A's sixth attempt = %d, want 429: client A has spent its budget", resp.StatusCode)
	}
	b := clientFor(t, "203.0.113.2")
	if resp, _ := doJSON(t, b, "POST", ts.URL+"/api/v1/auth/login", rightLogin); resp.StatusCode != http.StatusOK {
		t.Fatalf("client B's sign-in = %d, want 200: client A's mistakes spent client A's budget, not the proxy's", resp.StatusCode)
	}
}

// TestBehindAnUntrustedPeerAClientCannotEscapeItsBudget: X-Forwarded-For
// from a peer that is not a trusted proxy is the client's own say-so, and
// changing it must not buy a fresh budget.
func TestBehindAnUntrustedPeerAClientCannotEscapeItsBudget(t *testing.T) {
	captureLog(t) // the proxy hint fires here, and belongs to its own test
	ts, _, st := testServerWithConfig(t, func(*Config) {})
	createAccount(t, st, "ajay", "a-long-password")
	for i := 1; i <= 5; i++ {
		c := clientFor(t, fmt.Sprintf("203.0.113.%d", i))
		if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", wrongLogin); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d = %d, want 401", i, resp.StatusCode)
		}
	}
	c := clientFor(t, "203.0.113.99")
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", rightLogin); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a sixth attempt naming a new address = %d, want 429: the budget is the peer's", resp.StatusCode)
	}
}

// TestTheAuditRecordsTheClientBehindATrustedProxy: the audit's from_ip is
// the household member's address, not the proxy's.
func TestTheAuditRecordsTheClientBehindATrustedProxy(t *testing.T) {
	ts, _, st := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	createAccount(t, st, "ajay", "a-long-password")
	c := clientFor(t, "203.0.113.7")
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", rightLogin); resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/setup", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("totp setup = %d", resp.StatusCode)
	}
	rows, err := st.Audit.List(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var from []string
	for _, row := range rows {
		if row.Action == "auth.totp.setup" {
			from = append(from, row.From)
		}
	}
	if len(from) != 1 || from[0] != "203.0.113.7" {
		t.Errorf("auth.totp.setup rows came from %q, want one from 203.0.113.7", from)
	}
}

// TestClientIPWalksXForwardedFor is S7's table: which address is the client.
func TestClientIPWalksXForwardedFor(t *testing.T) {
	captureLog(t) // the untrusted rows log the proxy hint
	ten := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct {
		name    string
		peer    string   // RemoteAddr
		xff     []string // one entry per X-Forwarded-For header
		trusted []netip.Prefix
		want    string
	}{
		{"an untrusted peer is the client, whatever it sends", "198.51.100.7:5555", []string{"203.0.113.9"}, ten, "198.51.100.7"},
		{"with no proxy trusted, the peer is the client", "198.51.100.7:5555", []string{"203.0.113.9"}, nil, "198.51.100.7"},
		{"a trusted peer names the client", "10.0.0.2:5555", []string{"203.0.113.9"}, ten, "203.0.113.9"},
		{"a trusted peer with no header is the client", "10.0.0.2:5555", nil, ten, "10.0.0.2"},
		{"the walk goes from the right past trusted hops", "10.0.0.3:5555", []string{"1.1.1.1, 203.0.113.9, 10.0.0.2"}, ten, "203.0.113.9"},
		{"two headers are read in order", "10.0.0.3:5555", []string{"198.51.100.1", "203.0.113.9"}, ten, "203.0.113.9"},
		{"two headers, the client in the first", "10.0.0.3:5555", []string{"1.1.1.1, 203.0.113.9", "10.0.0.2"}, ten, "203.0.113.9"},
		{"garbage stops the walk at the last good hop", "10.0.0.3:5555", []string{"1.1.1.1, garbage, 10.0.0.2"}, ten, "10.0.0.2"},
		{"garbage on the right leaves the peer", "10.0.0.3:5555", []string{"203.0.113.9, garbage"}, ten, "10.0.0.3"},
		{"an empty entry is garbage", "10.0.0.3:5555", []string{"203.0.113.9,"}, ten, "10.0.0.3"},
		{"every hop trusted: the left-most", "10.0.0.3:5555", []string{"10.0.0.5, 10.0.0.6"}, ten, "10.0.0.5"},
		{"IPv6", "[fd00::2]:5555", []string{"2001:db8::9"}, []netip.Prefix{netip.MustParsePrefix("fd00::/8")}, "2001:db8::9"},
		{"an IPv4-mapped peer is unmapped, then trusted", "[::ffff:10.0.0.2]:5555", []string{"203.0.113.9"}, ten, "203.0.113.9"},
		{"an IPv4-mapped entry is unmapped", "10.0.0.2:5555", []string{"::ffff:203.0.113.9"}, ten, "203.0.113.9"},
		{"an IPv4-mapped untrusted peer is unmapped", "[::ffff:198.51.100.7]:5555", nil, ten, "198.51.100.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{cfg: Config{TrustedProxies: tc.trusted}}
			got := "(the handler never ran)"
			h := s.resolveClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got != tc.want {
				t.Errorf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestClientIPReadsOnlyXForwardedFor is S7's "X-Forwarded-For only"
// (decisions DS3; final review, M6): a proxy that writes only that header
// passes a client's own Forwarded, X-Real-IP, True-Client-IP or X-Client-IP
// through untouched, so behind a trusted proxy none of them names the client.
func TestClientIPReadsOnlyXForwardedFor(t *testing.T) {
	ten := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, hd := range []struct{ name, value string }{
		{"Forwarded", "for=203.0.113.9"},
		{"X-Real-IP", "203.0.113.9"},
		{"True-Client-IP", "203.0.113.9"},
		{"X-Client-IP", "203.0.113.9"},
	} {
		t.Run(hd.name, func(t *testing.T) {
			s := &Server{cfg: Config{TrustedProxies: ten}}
			got := "(the handler never ran)"
			h := s.resolveClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = "10.0.0.2:5555"
			r.Header.Set(hd.name, hd.value)
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got != "10.0.0.2" {
				t.Errorf("clientIP with only %s: %s = %q, want the peer, 10.0.0.2", hd.name, hd.value, got)
			}
		})
	}
}

// TestLimiterKeyIsTheAddressOrItsSlash64 (S7, decisions DS3): one IPv6 host
// controls a whole /64, so a limit counts the /64; IPv4 counts the address.
func TestLimiterKeyIsTheAddressOrItsSlash64(t *testing.T) {
	key := func(remote string) string {
		s := &Server{}
		got := "(the handler never ran)"
		h := s.resolveClient(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = limiterKey(r) }))
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		h.ServeHTTP(httptest.NewRecorder(), r)
		return got
	}
	if a, b := key("[2001:db8:1:2::a]:1"), key("[2001:db8:1:2:ffff::b]:2"); a != "2001:db8:1:2::/64" || b != a {
		t.Errorf("two addresses in one /64: %q and %q, want both 2001:db8:1:2::/64", a, b)
	}
	if a, b := key("[2001:db8:1:2::a]:1"), key("[2001:db8:1:3::a]:1"); a == b {
		t.Errorf("two /64s share the key %q", a)
	}
	if got := key("203.0.113.9:1"); got != "203.0.113.9" {
		t.Errorf("IPv4: %q, want the address", got)
	}
	if got := key("[::ffff:203.0.113.9]:1"); got != "203.0.113.9" {
		t.Errorf("IPv4-mapped: %q, want the IPv4 address", got)
	}
}

// TestOneIPv6Slash64SharesASignInBudget: the sign-in limit counts
// limiterKey, so a host stepping through the addresses of its /64 gets no
// fresh attempts.
func TestOneIPv6Slash64SharesASignInBudget(t *testing.T) {
	ts, _, st := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	createAccount(t, st, "ajay", "a-long-password")
	for i := 1; i <= 5; i++ {
		c := clientFor(t, fmt.Sprintf("2001:db8:1:2::%d", i))
		if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", wrongLogin); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d = %d, want 401", i, resp.StatusCode)
		}
	}
	c := clientFor(t, "2001:db8:1:2::99")
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", rightLogin); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a sixth attempt from the same /64 = %d, want 429", resp.StatusCode)
	}
}

// TestAnUntrustedProxyGetsAHintOnceAnHour is S7's hint for a mis-set proxy:
// X-Forwarded-For from a peer that is not trusted most likely comes from a
// reverse proxy nobody listed, so the log says which address to add, at most
// once an hour.
func TestAnUntrustedProxyGetsAHintOnceAnHour(t *testing.T) {
	logs := captureLog(t)
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	s.proxyHint.now = func() time.Time { return now }
	h := s.resolveClient(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	send := func(peer, xff string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	const hint = `level=WARN msg="a request came through a proxy that is not trusted (from 172.18.0.5); if that is your reverse proxy, add it to AW_TRUSTED_PROXIES"`
	send("172.18.0.5:5555", "")          // no header: nothing to hint about
	send("10.0.0.2:5555", "203.0.113.9") // a trusted proxy: nothing to hint about
	if strings.Contains(logs.String(), "not trusted") {
		t.Fatalf("a hint before any forwarded request from an untrusted peer:\n%s", logs.String())
	}
	send("172.18.0.5:5555", "203.0.113.9")
	if n := strings.Count(logs.String(), hint); n != 1 {
		t.Fatalf("%d hints after the first forwarded request, want 1:\n%s", n, logs.String())
	}
	now = now.Add(59 * time.Minute)
	send("172.18.0.5:5555", "203.0.113.9")
	if n := strings.Count(logs.String(), hint); n != 1 {
		t.Fatalf("%d hints within the hour, want 1:\n%s", n, logs.String())
	}
	now = now.Add(time.Minute)
	send("172.18.0.5:5555", "203.0.113.9")
	if n := strings.Count(logs.String(), hint); n != 2 {
		t.Fatalf("%d hints an hour later, want 2:\n%s", n, logs.String())
	}
}

// TestThrottleForgetsOnlyKeysThatHaveRunOut: the throttle drops the keys
// whose window has run out, once a window, so a caller stepping through
// addresses cannot grow it without end; a key still inside its window stays.
func TestThrottleForgetsOnlyKeysThatHaveRunOut(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	th := throttle{now: func() time.Time { return now }}
	th.allow("a", time.Hour)
	now = now.Add(30 * time.Minute)
	th.allow("b", time.Hour)
	now = now.Add(30 * time.Minute) // a has run out; b has half an hour left
	if th.allow("b", time.Hour) {
		t.Error("b was allowed again inside its hour")
	}
	if _, ok := th.last["a"]; ok || len(th.last) != 1 {
		t.Errorf("after the shed the throttle holds %v, want b alone", th.last)
	}
}
