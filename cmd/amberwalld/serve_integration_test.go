//go:build integration

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func chrEnv(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

const (
	// signInRetryEvery is how long a sign-in that must succeed waits between
	// attempts while the CHR refuses it; signInWaitAtMost is how long it goes
	// on for, from the first attempt.
	//
	// RouterOS 7.23.6 and later long-term, and 7.24.3 and later (7.25 among
	// them), slow every sign-in after a failed one and refuse even the right
	// credentials for a while after a few (CVE-2026-16347). Two tests in this
	// package fail sign-ins on purpose, and a refused sign-in leaves the router
	// refusing the right credentials for a while: the wait is what lets a
	// later test in this phase sign in at all.
	signInRetryEvery = 10 * time.Second
	signInWaitAtMost = 2 * time.Minute
)

// signInWaitingOutRefusals signs in to the CHR for a test that must succeed.
//
// A refusal is waited out, because the delay a failed sign-in leaves behind is
// RouterOS's and not the test's: one attempt every signInRetryEvery until
// signInWaitAtMost has passed since the first, each attempt with a timeout of
// its own so a caller's context cannot cut the wait short. Any other failure,
// and the last refusal once the wait is over, goes back to the caller, which
// owns the message.
func signInWaitingOutRefusals(t *testing.T, cfg routeros.SSHConfig) (*routeros.SSH, error) {
	t.Helper()
	first := time.Now()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s, err := routeros.DialSSH(ctx, cfg)
		cancel()
		if err == nil {
			return s, nil
		}
		if routeros.ClassifySSHError(err) != routeros.SSHFailureAuthRefused {
			return nil, err
		}
		if time.Since(first) >= signInWaitAtMost {
			return nil, err
		}
		t.Logf("the CHR refused the sign-in as %s; waiting out RouterOS's failed-login delay: %v", cfg.User, err)
		time.Sleep(signInRetryEvery)
	}
}

// TestIntegrationServeAgainstCHR: bootstrap the CHR over SSH (the only writes
// M1 makes), then run serve against it and assert the read-only pipeline
// through the API. Poll intervals are the real ones — budget accordingly.
func TestIntegrationServeAgainstCHR(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
		User: "admin", Password: chrEnv("AW_CHR_PASSWORD", "chr-ci-password")})
	if err != nil {
		t.Fatalf("ssh to CHR: %v", err)
	}
	defer func() { _ = s.Close() }()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := xssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	res, err := routeros.Bootstrap(ctx, s, routeros.BootstrapOptions{
		PublicKey: string(xssh.MarshalAuthorizedKey(signer.PublicKey()))})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Setenv("AW_ROUTER_HOST", chrEnv("AW_CHR_HOST", "127.0.0.1:8443"))
	t.Setenv("AW_ROUTER_USER", res.User)
	t.Setenv("AW_ROUTER_PASSWORD", res.Password)
	t.Setenv("AW_ROUTER_INSECURE", "1") // CHR CI rig only, as in Phase 0
	t.Setenv("AW_INSECURE_HTTP", "1")
	// AW_ROUTER_HOST is the CHR/dev-fallback path (env, not the store), so
	// router.host is never actually persisted here either — the syslog
	// receiver still always runs regardless (fix round 1, item 6), and must
	// never bind the real :1514 from a test (fix round 2).
	t.Setenv("AW_SYSLOG_LISTEN", freeSyslogAddr(t))
	addr := freePort(t)
	dir := t.TempDir()
	var logs safeBuffer // the setup banner (S1) is read from here; os.Stderr still shows everything
	done := make(chan int, 1)
	go func() {
		cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", addr}, io.Discard)
		if err != nil {
			done <- 2
			return
		}
		done <- runServe(ctx, cfg, io.MultiWriter(os.Stderr, &logs))
	}()
	base := "http://" + addr
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	waitForCond(t, 30*time.Second, "healthz", func() bool {
		resp, err := c.Get(base + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	post := func(path, body string) int {
		req, err := http.NewRequest("POST", base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("/api/v1/auth/setup", fmt.Sprintf(`{"username":"ci","password":"ci-password-long","setupCode":%q}`, bannerCode(t, logs.String()))); code != http.StatusCreated {
		t.Fatalf("setup = %d", code)
	}
	if code := post("/api/v1/auth/login", `{"username":"ci","password":"ci-password-long"}`); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
	getJSON := func(path string, out any) bool {
		resp, err := c.Get(base + path)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(out) == nil
	}
	// Real intervals: interface 5 s, lease/arp/wifi 15 s — give it 90 s.
	waitForCond(t, 90*time.Second, "live status from CHR", func() bool {
		var st map[string]any
		if !getJSON("/api/v1/status", &st) {
			return false
		}
		router, _ := st["router"].(map[string]any)
		wan, _ := st["wan"].(map[string]any)
		devs, _ := st["devices"].(map[string]any)
		// CHR's dhcp-client on ether1 (QEMU user net) makes WAN up; the QEMU
		// gateway appears in ARP, so at least one device exists.
		return router["reachable"] == true && wan["state"] == "up" && devs["total"].(float64) >= 1
	})
	// Wired-only path: the wifi poller must have self-disabled.
	waitForCond(t, 30*time.Second, "wifi poller disabled", func() bool {
		var info map[string]any
		if !getJSON("/api/v1/router", &info) {
			return false
		}
		cols, _ := info["collectors"].([]any)
		for _, ci := range cols {
			m := ci.(map[string]any)
			if m["name"] == "wifi" {
				return m["state"] == "disabled"
			}
		}
		return false
	})
	// SSE smoke against the live pipeline.
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/api/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Jar: jar}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8192)
	n, _ := resp.Body.Read(buf)
	_ = resp.Body.Close()
	if !strings.Contains(string(buf[:n]), "event: status") {
		t.Fatalf("stream = %q", string(buf[:n]))
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}
