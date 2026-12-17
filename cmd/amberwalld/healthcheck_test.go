package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// runHealthcheck drives the command the way the image's HEALTHCHECK does.
func runHealthcheck(t *testing.T) (int, string) {
	t.Helper()
	var stderr strings.Builder
	code := run([]string{"healthcheck"}, os.Stdout, &stderr)
	return code, stderr.String()
}

func healthzHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte(`{"status":"ok","version":"0.1.0","commit":"1a2b3c4"}`))
}

// TestHealthcheckPassesATLSServer is the image's own case (docs spec DL1):
// serve answers HTTPS with its self-signed certificate, the health check
// dials it on the address AW_LISTEN names and accepts the 200.
func TestHealthcheckPassesATLSServer(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(healthzHandler))
	defer ts.Close()
	t.Setenv("AW_LISTEN", strings.TrimPrefix(ts.URL, "https://"))
	code, stderr := runHealthcheck(t)
	if code != 0 {
		t.Fatalf("healthcheck on a healthy TLS server = %d, stderr: %s", code, stderr)
	}
}

// TestHealthcheckPassesAPlainServerUnderAWInsecureHTTP: with
// AW_INSECURE_HTTP set the probe speaks plain HTTP, as serve does.
func TestHealthcheckPassesAPlainServerUnderAWInsecureHTTP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(healthzHandler))
	defer ts.Close()
	t.Setenv("AW_LISTEN", strings.TrimPrefix(ts.URL, "http://"))
	t.Setenv("AW_INSECURE_HTTP", "1")
	code, stderr := runHealthcheck(t)
	if code != 0 {
		t.Fatalf("healthcheck on a healthy plain server = %d, stderr: %s", code, stderr)
	}
}

// TestHealthcheckReadsTheListenAddressFromConfigYaml: the resolution order
// is serve's own (flag, env, the data directory's config.yaml, the default),
// so a config.yaml's listen: is honoured with no env at all.
func TestHealthcheckReadsTheListenAddressFromConfigYaml(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(healthzHandler))
	defer ts.Close()
	dir := t.TempDir()
	addr := strings.TrimPrefix(ts.URL, "https://")
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("listen: "+addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AW_DATA_DIR", dir)
	t.Setenv("AW_LISTEN", "")
	code, stderr := runHealthcheck(t)
	if code != 0 {
		t.Fatalf("healthcheck with config.yaml listen = %d, stderr: %s", code, stderr)
	}
}

// TestHealthcheckFailsWhenNothingIsListening.
func TestHealthcheckFailsWhenNothingIsListening(t *testing.T) {
	// A port nothing will serve on: bind one, note it, close it.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	t.Setenv("AW_LISTEN", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	code, stderr := runHealthcheck(t)
	if code != 1 {
		t.Fatalf("healthcheck with nothing listening = %d, want 1", code)
	}
	if strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, "healthcheck: ") {
		t.Fatalf("stderr = %q, want one healthcheck line", stderr)
	}
}

// TestHealthcheckFailsOnAServerError: any answer that is not a 200 is a
// failure, reported in one line — the body here is a healthy one, so the
// status code is the only thing that can refuse it.
func TestHealthcheckFailsOnAServerError(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()
	t.Setenv("AW_LISTEN", strings.TrimPrefix(ts.URL, "https://"))
	code, stderr := runHealthcheck(t)
	if code != 1 {
		t.Fatalf("healthcheck on a 500 = %d, want 1", code)
	}
	if strings.Count(stderr, "\n") != 1 || !strings.HasPrefix(stderr, "healthcheck: ") {
		t.Fatalf("stderr = %q, want one healthcheck line", stderr)
	}
}

// TestHealthcheckFailsOnABodyThatIsNotJSON: an answer that does not parse
// is a failure too, in one line, whatever the status says.
func TestHealthcheckFailsOnABodyThatIsNotJSON(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer ts.Close()
	t.Setenv("AW_LISTEN", strings.TrimPrefix(ts.URL, "https://"))
	code, stderr := runHealthcheck(t)
	if code != 1 {
		t.Fatalf("healthcheck on a body that is not JSON = %d, want 1", code)
	}
	if strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, "not json") {
		t.Fatalf("stderr = %q, want one line carrying the answer", stderr)
	}
}

// TestHealthcheckFailsOnAnAnswerThatIsNotOk: a 200 whose body says
// anything but ok is a failure too — the probe checks what it reads, not
// only that something answered.
func TestHealthcheckFailsOnAnAnswerThatIsNotOk(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"starting"}`))
	}))
	defer ts.Close()
	t.Setenv("AW_LISTEN", strings.TrimPrefix(ts.URL, "https://"))
	code, stderr := runHealthcheck(t)
	if code != 1 {
		t.Fatalf("healthcheck on a not-ok answer = %d, want 1", code)
	}
	if !strings.Contains(stderr, "starting") {
		t.Fatalf("stderr = %q, want the answer in it", stderr)
	}
}

// TestHealthcheckDialsTheAddressGiven (Review Focus 1): when the listen
// address names a host — the household that sets AW_LISTEN (or a
// config.yaml listen:) to the computer's LAN address — the probe dials that
// host, not loopback. The server listens on 127.0.0.2 (Linux binds the
// whole 127/8), so a probe that dialled 127.0.0.1 instead would find
// nothing.
func TestHealthcheckDialsTheAddressGiven(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("this host cannot bind 127.0.0.2: %v", err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(healthzHandler))
	ts.Listener = l
	ts.StartTLS()
	defer ts.Close()
	t.Setenv("AW_LISTEN", l.Addr().String())
	code, stderr := runHealthcheck(t)
	if code != 0 {
		t.Fatalf("healthcheck dialling %s = %d, stderr: %s", l.Addr(), code, stderr)
	}
}

// TestHealthHostMapsUnspecifiedToLoopback pins each term of the mapping
// (Review Focus 1's guard): every unspecified form dialls the container's
// own loopback, and every host set on purpose is dialled as given. On Linux
// dialling 0.0.0.0 reaches loopback anyway, so only the unit test can tell
// the mapping is there for the hosts that need it.
func TestHealthHostMapsUnspecifiedToLoopback(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "127.0.0.1"},
		{"0.0.0.0", "127.0.0.1"},
		{"::", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.2", "127.0.0.2"},
		{"192.168.88.5", "192.168.88.5"},
	} {
		if got := healthHost(tc.in); got != tc.want {
			t.Errorf("healthHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestHealthcheckDialsLoopbackOnAnEmptyHost: the default listen address is
// ":8443" and compose sets ":8443" too — a host part of nothing must reach
// the server on loopback.
func TestHealthcheckDialsLoopbackOnAnEmptyHost(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(healthzHandler))
	defer ts.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AW_LISTEN", ":"+port)
	code, stderr := runHealthcheck(t)
	if code != 0 {
		t.Fatalf("healthcheck with an empty host = %d, stderr: %s", code, stderr)
	}
}

// TestHealthcheckFailsInsideItsTimeoutOnASilentListener (F10): the probe's
// 3 s timeout is what keeps a half-open router connection from hanging the
// container's HEALTHCHECK. A listener that accepts and never answers must
// draw an exit 1 within the probe's own deadline — with Timeout: 0 this test
// fails on its own 4 s deadline rather than hanging the package.
func TestHealthcheckFailsInsideItsTimeoutOnASilentListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	t.Setenv("AW_LISTEN", ln.Addr().String())
	t.Setenv("AW_INSECURE_HTTP", "1")
	var stderr bytes.Buffer
	exit := make(chan int, 1)
	go func() { exit <- run([]string{"healthcheck", "--data-dir", t.TempDir()}, os.Stdout, &stderr) }()
	select {
	case code := <-exit:
		if code != 1 {
			t.Fatalf("healthcheck against a silent listener exit = %d, want 1 (stderr %q)", code, stderr.String())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the healthcheck outlived 4 s against a silent listener: its 3 s timeout is gone")
	}
}
