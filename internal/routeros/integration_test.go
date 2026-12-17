//go:build integration

package routeros

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testPubKey returns a freshly generated ed25519 public key in authorized_keys form
// so RouterOS accepts the import.
func testPubKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
}

func env(name, def string) string {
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
	// credentials for a while after a few (CVE-2026-16347). In the integration
	// phase this package's tests share their CHR with cmd/amberwalld's two that
	// fail sign-ins on purpose; this package's own tests, and the managed
	// phase's, fail none, so a wait here means some other sign-in failed first.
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
func signInWaitingOutRefusals(t *testing.T, cfg SSHConfig) (*SSH, error) {
	t.Helper()
	first := time.Now()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s, err := DialSSH(ctx, cfg)
		cancel()
		if err == nil {
			return s, nil
		}
		if ClassifySSHError(err) != SSHFailureAuthRefused {
			return nil, err
		}
		if time.Since(first) >= signInWaitAtMost {
			return nil, err
		}
		t.Logf("the CHR refused the sign-in as %s; waiting out RouterOS's failed-login delay: %v", cfg.User, err)
		time.Sleep(signInRetryEvery)
	}
}

func chrSSH(t *testing.T) *SSH {
	t.Helper()
	s, err := signInWaitingOutRefusals(t, SSHConfig{Host: env("AW_CHR_SSH", "127.0.0.1:2222"), User: "admin", Password: env("AW_CHR_PASSWORD", "chr-ci-password")})
	if err != nil {
		t.Fatalf("ssh to CHR: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestIntegrationBootstrapAndFacts(t *testing.T) {
	ctx := context.Background()
	s := chrSSH(t)
	res, err := Bootstrap(ctx, s, BootstrapOptions{PublicKey: testPubKey(t)})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	rest, _ := NewREST(RESTConfig{Host: env("AW_CHR_HOST", "127.0.0.1:8443"), User: res.User, Password: res.Password})
	cert, err := rest.Fetch(ctx)
	if err != nil {
		t.Fatalf("fetch cert: %v", err)
	}
	rest, _ = NewREST(RESTConfig{Host: env("AW_CHR_HOST", "127.0.0.1:8443"), User: res.User, Password: res.Password, Fingerprint: Fingerprint(cert)})
	facts, err := GetFacts(ctx, rest)
	if err != nil {
		t.Fatalf("facts: %v", err)
	}
	// board-name is not the bare string "CHR": RouterOS 7.24.1 reports the
	// detected virtualization platform too, e.g. "CHR QEMU Ubuntu 24.04 PC v2
	// (i440FX + PIIX, arch_caps fix, 1996)" under this QEMU/KVM combination.
	if !strings.HasPrefix(facts.BoardName, "CHR") || !facts.VersionAtLeast(7, 24, 1) {
		t.Errorf("facts = %+v", facts)
	}
}

func TestIntegrationSafeModeRevertAndCommit(t *testing.T) {
	ctx := context.Background()
	s := chrSSH(t)
	res, err := Bootstrap(ctx, s, BootstrapOptions{PublicKey: testPubKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	rest, _ := NewREST(RESTConfig{Host: env("AW_CHR_HOST", "127.0.0.1:8443"), User: res.User, Password: res.Password, Insecure: true})
	count := func() int {
		objs, err := rest.Print(ctx, "ip/firewall/address-list", &PrintOptions{Query: []string{"list=aw-it"}})
		if err != nil {
			t.Fatal(err)
		}
		return len(objs)
	}
	// revert
	m, err := s.SafeMode(ctx)
	if err != nil {
		t.Fatalf("safe mode: %v", err)
	}
	if _, err := rest.Add(ctx, "ip/firewall/address-list", map[string]string{"list": "aw-it", "address": "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if count() != 1 {
		t.Fatal("entry not visible inside safe mode")
	}
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if count() != 0 {
		t.Error("entry survived safe-mode abort — RouterOS did not revert")
	}
	// commit
	s2 := chrSSH(t)
	m, err = s2.SafeMode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := rest.Add(ctx, "ip/firewall/address-list", map[string]string{"list": "aw-it", "address": "192.0.2.2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if count() != 1 {
		t.Error("entry lost after safe-mode commit")
	}
	_ = rest.Remove(ctx, "ip/firewall/address-list", id)
}
