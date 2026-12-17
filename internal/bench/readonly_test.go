package bench

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	xssh "golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// bootstrapOwned reports whether an /export line belongs to the bootstrap
// object set (M1 design acceptance: "hashes match except the bootstrap-owned
// objects"): the amberwall user + ssh key, the aw-rest certificate on
// www-ssl. Export header comments (timestamps) are excluded too.
func bootstrapOwned(line string) bool {
	l := strings.TrimSpace(line)
	return l == "" || strings.HasPrefix(l, "#") ||
		strings.Contains(l, "amberwall") || strings.Contains(l, "aw-rest") ||
		strings.Contains(l, "set www-ssl")
}

func filteredExportHash(t *testing.T, s *routeros.SSH) (string, []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// ExecRaw, not Exec: /export output legitimately contains words the
	// script-error marker scan looks for.
	out, err := s.ExecRaw(ctx, "/export terse")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var kept []string
	for _, line := range strings.Split(out, "\n") {
		if !bootstrapOwned(line) {
			kept = append(kept, line)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(kept, "\n")))
	return hex.EncodeToString(sum[:]), kept
}

// TestBenchReadOnlyProof is the M1 acceptance's read-only evidence. Soak
// defaults to 2 minutes; set AW_BENCH_SOAK=24h for the full acceptance run.
func TestBenchReadOnlyProof(t *testing.T) {
	host := os.Getenv("AW_BENCH_HOST")
	pass := os.Getenv("AW_BENCH_PASSWORD")
	if host == "" || pass == "" {
		t.Skip("bench test: set AW_BENCH_HOST and AW_BENCH_PASSWORD (spare ax3 only)")
	}
	soak := 2 * time.Minute
	if v := os.Getenv("AW_BENCH_SOAK"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("AW_BENCH_SOAK: %v", err)
		}
		soak = d
	}
	ctx := context.Background()
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	s, err := routeros.DialSSH(dctx, routeros.SSHConfig{Host: host, User: "admin", Password: pass})
	cancel()
	if err != nil {
		t.Fatalf("ssh: %v", err)
	}
	defer func() { _ = s.Close() }()

	before, beforeKept := filteredExportHash(t, s)

	// Bootstrap (idempotent; the only writes M1 ever makes). Reuse whatever
	// REST password is already known — the server's, if one is connected
	// (AW_BENCH_DATA_DIR), or AW_ROUTER_PASSWORD's — rather than letting
	// Bootstrap mint a fresh one every run: Bootstrap unconditionally resets
	// the amberwall password to whatever it is given (or a fresh random one
	// when empty), which would otherwise rotate a connected server's
	// credential out from under it on every run of this test (design
	// decision D7). An empty result here (no server, nothing in the
	// environment either) keeps today's behaviour: a freshly minted password
	// local to this one run.
	restPassword, _ := benchCreds(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := xssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	res, err := routeros.Bootstrap(ctx, s, routeros.BootstrapOptions{
		Password:  restPassword,
		PublicKey: string(xssh.MarshalAuthorizedKey(signer.PublicKey()))})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: res.User, Password: res.Password})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := rest.Fetch(ctx)
	if err != nil {
		t.Fatalf("fetch cert: %v", err)
	}
	rest, err = routeros.NewREST(routeros.RESTConfig{Host: host, User: res.User,
		Password: res.Password, Fingerprint: routeros.Fingerprint(cert)})
	if err != nil {
		t.Fatal(err)
	}

	// Soak: the full M1 poller set against the live bench, read-only.
	obs := make(chan collect.Observation, 256)
	runner := collect.NewRunner(rest, obs, collect.RunnerOptions{},
		collect.NewInterfacePoller(), collect.NewLeasePoller(), collect.NewResourcePoller(),
		collect.NewARPPoller(), collect.NewWifiPoller())
	runCtx, stop := context.WithTimeout(ctx, soak)
	go func() {
		for o := range obs { // drain; the proof is about the router, not the data
			_ = o
		}
	}()
	runner.Run(runCtx)
	stop()
	close(obs)

	// Re-dial rather than reuse s for the after-hash: a 24h soak
	// (AW_BENCH_SOAK=24h, the actual acceptance run) leaves s idle the
	// whole time with no keepalives (x/crypto/ssh sends none by default),
	// so a dropped idle connection would turn 24 hours of soak into
	// t.Fatalf("export: ...") with no result instead of an actual answer.
	adctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	s2, err := routeros.DialSSH(adctx, routeros.SSHConfig{Host: host, User: "admin", Password: pass})
	cancel()
	if err != nil {
		t.Fatalf("ssh (after): %v", err)
	}
	defer func() { _ = s2.Close() }()

	after, afterKept := filteredExportHash(t, s2)
	if before != after {
		t.Errorf("read-only proof FAILED: filtered /export hash changed\nbefore=%s\nafter=%s", before, after)
		// A hash mismatch after a long soak is the most expensive failure to
		// diagnose here, so print what actually changed (a line-level diff
		// of both filtered sides) rather than only the after side, which
		// tells you the current config but not what moved.
		t.Logf("diff (-before +after):\n%s", cmp.Diff(beforeKept, afterKept))
	}
}
