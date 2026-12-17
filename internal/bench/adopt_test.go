package bench

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestBenchAdoptIsAnEmptyDiff proves the bench ax3 — already running the Phase
// 0 rendered configuration — adopts with nothing to change. It reads only:
// no write ever reaches the router from this test.
//
// Opt in with AW_BENCH_HOST and AW_BENCH_PASSWORD, unchanged (CLAUDE.md
// convention). The REST credential actually used to reach the router comes
// from benchCreds, not from AW_BENCH_PASSWORD directly: it reads whatever a
// connected server's data directory holds (AW_BENCH_DATA_DIR), or falls back
// to AW_ROUTER_PASSWORD/AW_ROUTER_FINGERPRINT — never a file a CLI bootstrap
// wrote, which is stale the moment a server has connected (design decision
// D7). Never point this at the production router.
func TestBenchAdoptIsAnEmptyDiff(t *testing.T) {
	host, password := os.Getenv("AW_BENCH_HOST"), os.Getenv("AW_BENCH_PASSWORD")
	if host == "" || password == "" {
		t.Skip("set AW_BENCH_HOST and AW_BENCH_PASSWORD to run the bench proof (spare hAP ax3 only)")
	}
	intentPath := os.Getenv("AW_BENCH_INTENT")
	if intentPath == "" {
		t.Skip("set AW_BENCH_INTENT to the intent document the bench was taken over with")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	doc, err := os.ReadFile(intentPath)
	if err != nil {
		t.Fatal(err)
	}
	restPassword, restFingerprint := benchCreds(t)
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: "amberwall",
		Password: restPassword, Fingerprint: restFingerprint,
		Insecure: restFingerprint == ""})
	if err != nil {
		t.Fatal(err)
	}
	live, err := reconcile.ReadLive(ctx, rest, render.Managed())
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	set := renderBenchIntent(t, doc)
	plan := reconcile.Diff(live, set, reconcile.Options{})
	for _, op := range plan.Ops {
		t.Logf("would change: %s", op.Line())
	}
	for _, d := range plan.Drift {
		t.Logf("drift: %s %s %s", d.Menu, d.Kind, d.Key)
	}
	if plan.OpCount() != 0 {
		t.Fatalf("the bench does not match its own intent: %d operations", plan.OpCount())
	}
}

// renderBenchIntent parses the bench's own intent document and renders it
// with the bench's own host IP (AW_BENCH_HOST_IP — Amberwall's own address,
// the render "--host-ip" flag's value). The test assumes the bench router
// was already taken over with that host IP.
//
// The two RouterOS user passwords render.Params carries (AmberwallPassword,
// AdminPassword) never affect the diff either way: render.Managed()'s /user
// menu marks "password" both WriteOnly (RouterOS never returns it) and
// NeverSet (only the take-over script ever writes a user password, so an
// incremental apply never touches it) — so changedProps skips it outright,
// regardless of value. This reuses AW_BENCH_PASSWORD, the one password the
// test already holds, rather than asking the opt-in surface for a second,
// undocumented variable that could not change the result anyway.
func renderBenchIntent(t *testing.T, doc []byte) *render.ResourceSet {
	t.Helper()
	hostIP := os.Getenv("AW_BENCH_HOST_IP")
	if hostIP == "" {
		t.Skip("set AW_BENCH_HOST_IP to Amberwall's own address (the render --host-ip value)")
	}
	d, err := intent.Load(doc)
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	pw := os.Getenv("AW_BENCH_PASSWORD")
	set, err := render.Render(d, render.Params{
		HostIP:            hostIP,
		AmberwallPassword: pw,
		AdminPassword:     pw,
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	return set
}
