package bench

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestBenchTakenOverRouterIsClean proves, read-only, that a bench router the
// wizard took over is in the state the design says it should be in: no
// clear-text take-over script left on it, the "before Amberwall" backup still
// there as the way back, the built-in admin account switched off with
// Amberwall's own service user in the built-in full group, and the CA bundle
// imported beside Amberwall's own certificate.
//
// It never writes: every call below is a Print. The take-over itself is the
// owner's, run from the browser against a factory-reset spare — this only
// inspects what it left behind, which is why it can be pointed at a router
// nobody is sitting in front of.
//
// The other halves of the same proof are not here and cannot be: version 1 and
// the audit's counts live in the server's own database and on its screens
// (Maintain → Change history, and "Is my router secure?"), where the owner
// reads them in the browser after the take-over.
//
// Opt in with AW_BENCH_HOST and AW_BENCH_DATA_DIR (the data directory of the
// server that did the take-over). AW_BENCH_DATA_DIR is
// not optional here, unlike the other bench tests: a taken-over router has no
// enabled admin account and no CLI-written credential file that still matches
// it, so the server's own stored credential is the only one that works
// (design decision D7). Never point this at the production router.
func TestBenchTakenOverRouterIsClean(t *testing.T) {
	host := os.Getenv("AW_BENCH_HOST")
	if host == "" || os.Getenv("AW_BENCH_DATA_DIR") == "" {
		t.Skip("set AW_BENCH_HOST and AW_BENCH_DATA_DIR to run the take-over proof (spare ax3 or RB5009 only)")
	}
	password, fingerprint := benchCreds(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: "amberwall",
		Password: password, Fingerprint: fingerprint, Insecure: fingerprint == "",
		Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// 1. The router's own file store carries no take-over script.
	files := printNames(ctx, t, c, "file")
	if slices.Contains(files, "aw-takeover.rsc") {
		t.Error("aw-takeover.rsc is still on the router, in clear text, with every password in it")
	}
	// 2. The before-Amberwall backup is still there, because it is the way back.
	if !slices.ContainsFunc(files, func(n string) bool { return strings.HasPrefix(n, "aw-before-") }) {
		t.Error("no aw-before-* backup on the router")
	}
	// 3. admin is disabled and amberwall is in the built-in full group.
	users := printRows(ctx, t, c, "user", "name", "group", "disabled")
	if u := userNamed(users, "admin"); u == nil || u["disabled"] != "true" {
		t.Errorf("admin = %v, want disabled", u)
	}
	if u := userNamed(users, "amberwall"); u == nil || u["group"] != "full" {
		t.Errorf("amberwall = %v, want group=full", u)
	}
	// 4. The CA bundle imported: this is the bench half of decision P3's proof.
	certs := printRows(ctx, t, c, "certificate")
	if len(certs) < 2 {
		t.Errorf("certificates = %d, want aw-rest plus the imported bundle", len(certs))
	}
}

// printRows reads a menu with a proplist. It is the read-only half of the
// bench package's own rule: nothing here ever writes. ctx comes before t
// because revive's context-as-argument rule insists on it, and the whole
// proof shares the one deadline the test opened.
func printRows(ctx context.Context, t *testing.T, c routeros.Client, path string, props ...string) []routeros.Object {
	t.Helper()
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{PropList: props})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// printNames is printRows narrowed to the name column.
func printNames(ctx context.Context, t *testing.T, c routeros.Client, path string) []string {
	t.Helper()
	out := []string{}
	for _, r := range printRows(ctx, t, c, path, "name") {
		out = append(out, r["name"])
	}
	return out
}

// userNamed finds one row of a /user print by name, or nil. The caller prints
// whatever it found, so a missing user and a wrong one read the same way.
func userNamed(rows []routeros.Object, name string) routeros.Object {
	for _, r := range rows {
		if r["name"] == name {
			return r
		}
	}
	return nil
}
