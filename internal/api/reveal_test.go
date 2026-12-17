package api

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	neturl "net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// doRaw is doJSON for a response that is a file, not an object: same cookie
// and CSRF handling, the body returned unparsed.
func doRaw(t *testing.T, c *http.Client, method, url string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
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
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

// TestAdminPasswordRouteAnswers404 is T6 (launch-safety spec): the password
// the take-over set on the router's built-in admin account opens nothing
// while that account stays switched off, so no route serves it. It signs in
// first, so the answer comes from the missing route and not from the
// sign-in gate. It runs in both builds because the built UI answers a path
// it has no file for with index.html and a 200, and an /api/ path must get
// the 404 the skeleton page gives it.
func TestAdminPasswordRouteAnswers404(t *testing.T) {
	for _, tc := range []struct {
		name  string
		webFS fs.FS
	}{
		{"the skeleton page", nil},
		{"the built UI", fstest.MapFS{"index.html": {Data: []byte("<html>amberwall app</html>")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.WebFS = tc.webFS })
			setupAndLogin(t, c, ts.URL)
			for _, q := range []string{"", "?reveal=1"} {
				resp, body := doRaw(t, c, "GET", ts.URL+"/api/v1/router/admin-password"+q)
				if resp.StatusCode != http.StatusNotFound {
					t.Errorf("GET /api/v1/router/admin-password%s = %d %q, want 404", q, resp.StatusCode, body)
				}
			}
		})
	}
}

func TestSnapshotDownloadsAreConfirmedAndAudited(t *testing.T) {
	tk := &fakeTakeover{exportText: `/interface/wifi/security set passphrase="old-secret"`,
		backupBlob: []byte{0x00, 0x42}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	// Sampled before the masked request too (fix round 1, minor 6): without
	// this, "two reveals, two audit rows" never proved the masked export
	// wrote none.
	before, _ := st.Audit.List(context.Background(), 50)
	// Without ?reveal=1 the export is masked and no audit row is written.
	resp, body := doRaw(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/export")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "old-secret") {
		t.Fatalf("masked export = %d %q", resp.StatusCode, body)
	}
	if afterMasked, _ := st.Audit.List(context.Background(), 50); len(afterMasked) != len(before) {
		t.Fatalf("the masked export must never write an audit row: %+v", afterMasked)
	}
	resp, body = doRaw(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/export?reveal=1")
	if !strings.Contains(string(body), "old-secret") {
		t.Fatalf("revealed export = %q", body)
	}
	if got := resp.Header.Get("Content-Disposition"); !strings.Contains(got, "attachment") {
		t.Errorf("Content-Disposition = %q, want an attachment", got)
	}
	// The binary backup has nothing to mask, so it always needs the reveal.
	resp, _ = doRaw(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/backup")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("backup without reveal = %d, want 403 — a RouterOS backup cannot be masked", resp.StatusCode)
	}
	resp, body = doRaw(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/backup?reveal=1")
	if resp.StatusCode != http.StatusOK || len(body) != 2 {
		t.Fatalf("backup = %d %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("Content-Type = %q", got)
	}
	after, _ := st.Audit.List(context.Background(), 50)
	if len(after) != len(before)+2 {
		t.Fatalf("two reveals, two audit rows: %+v", after)
	}
}

func TestSnapshotIs404WithNoTakeover(t *testing.T) {
	tk := &fakeTakeover{snapshotErr: takeover.ErrNoJob}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doRaw(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/export?reveal=1"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("= %d", resp.StatusCode)
	}
}

// TestSnapshotWithAnInvalidWhichFailsClosed is fix round 1, Critical: before
// this fix, Job.Snapshot answered anything that was not exactly "backup"
// with the export, and the handler masked only when which == "export" —
// so GET .../snapshot/anything served the clear pre-Amberwall configuration
// with no ?reveal=1 and, because the reveal branch never ran, no audit row
// either. which is now validated as a closed set before the fake (or the
// real Job) is ever consulted, so this proves the failure with or without
// ?reveal=1, and proves it never reaches the audit log.
func TestSnapshotWithAnInvalidWhichFailsClosed(t *testing.T) {
	tk := &fakeTakeover{exportText: `/interface/wifi/security set passphrase="old-secret"`,
		backupBlob: []byte{0x00, 0x42}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	before, _ := st.Audit.List(context.Background(), 50)
	for _, which := range []string{"anything", "Backup", "EXPORT"} {
		for _, q := range []string{"", "?reveal=1"} {
			resp, body := doRaw(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/"+which+q)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("which=%q query=%q = %d, want 404", which, q, resp.StatusCode)
			}
			if strings.Contains(string(body), "old-secret") {
				t.Fatalf("which=%q query=%q leaked the secret: %q", which, q, body)
			}
		}
	}
	after, _ := st.Audit.List(context.Background(), 50)
	if len(after) != len(before) {
		t.Fatalf("an invalid which must never be audited, revealed or not: %+v", after)
	}
	// tk.which is set by the fake's own Snapshot method, so this also proves
	// the invalid value never reached Job.Snapshot at all — the handler's
	// own closed-set check refused it first, before ever asking.
	if tk.which != "" {
		t.Errorf("Takeover.Snapshot was called with %q, want it never called for an invalid which", tk.which)
	}
}
