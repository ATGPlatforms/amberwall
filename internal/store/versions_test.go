package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func newVersion(t *testing.T, st *Store, source, state string, intent string) Version {
	t.Helper()
	v, err := st.Versions.Create(context.Background(), NewVersion{
		At: time.Now(), User: "ajay", Source: source, State: state, Guard: "safe-mode",
		LiveHash: "hash-" + source, Summary: []string{"Change Wi-Fi network 'Home'"},
		Intent: []byte(intent), Rendered: []byte(`{"Objects":[]}`), Ops: []byte(`[]`),
		Probe: []byte(`{"ok":true}`), Export: "/interface/wifi/security set passphrase=hunter2",
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVersionsAreAppendOnlyWithOneCurrent(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	v1 := newVersion(t, st, "adopt", "applied", `{"schemaVersion":2}`)
	if err := st.Versions.SetCurrent(ctx, v1.ID); err != nil {
		t.Fatal(err)
	}
	v2 := newVersion(t, st, "network", "applied", `{"schemaVersion":2,"router":{}}`)
	if err := st.Versions.SetCurrent(ctx, v2.ID); err != nil {
		t.Fatal(err)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || cur.ID != v2.ID || !cur.Current {
		t.Fatalf("current = %+v %v %v", cur, ok, err)
	}
	got, _, err := st.Versions.Get(ctx, v1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Current {
		t.Error("only one version may be current")
	}
	if string(got.Intent) != `{"schemaVersion":2}` {
		t.Errorf("intent = %q", got.Intent)
	}
	if got.Export != "/interface/wifi/security set passphrase=hunter2" {
		t.Errorf("export = %q", got.Export)
	}
	if len(got.Summary) != 1 || got.Summary[0] != "Change Wi-Fi network 'Home'" {
		t.Errorf("summary = %v", got.Summary)
	}
	// a failed version can never become current
	bad := newVersion(t, st, "import", "failed", `{"schemaVersion":2}`)
	if err := st.Versions.SetCurrent(ctx, bad.ID); err == nil {
		t.Error("a failed version must not become current")
	}
	if cur, _, _ := st.Versions.Current(ctx); cur.ID != v2.ID {
		t.Error("a rejected SetCurrent must leave the current version alone")
	}
	// List omits the heavy payloads but keeps the display columns
	list, err := st.Versions.List(ctx, 10)
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %d %v", len(list), err)
	}
	if list[0].ID != bad.ID {
		t.Error("List must be newest first")
	}
	if len(list[0].Intent) != 0 || list[0].Export != "" {
		t.Error("List must not carry the encrypted payloads")
	}
}

// TestPredecessorOfFindsTheNewestOlderVersion is M4 (whole-branch review):
// reconcile's own predecessorOf used to scan List(ctx, 500), which silently
// stops finding a predecessor past the 500th version — a version diff then
// quietly degrades to the first-version "describe everything" path instead
// of erroring. A single MAX(id) query has no such ceiling. Every state
// (applied, failed) counts: a version diff's predecessor is "the newest
// version older than id", full stop, the same rule the old List-scanning
// implementation applied.
func TestPredecessorOfFindsTheNewestOlderVersion(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if id, err := st.Versions.PredecessorOf(ctx, 1); err != nil || id != 0 {
		t.Fatalf("predecessor of the first version = %d %v, want 0, nil", id, err)
	}
	v1 := newVersion(t, st, "adopt", "applied", `{"schemaVersion":2}`)
	v2 := newVersion(t, st, "network", "applied", `{"schemaVersion":2,"router":{}}`)
	v3 := newVersion(t, st, "import", "failed", `{"schemaVersion":2}`) // a failed version still counts

	if id, err := st.Versions.PredecessorOf(ctx, v2.ID); err != nil || id != v1.ID {
		t.Fatalf("predecessor of v2 = %d %v, want %d", id, err, v1.ID)
	}
	if id, err := st.Versions.PredecessorOf(ctx, v3.ID); err != nil || id != v2.ID {
		t.Fatalf("predecessor of v3 = %d %v, want %d", id, err, v2.ID)
	}
	if id, err := st.Versions.PredecessorOf(ctx, v1.ID); err != nil || id != 0 {
		t.Fatalf("predecessor of v1 = %d %v, want 0 (nothing older)", id, err)
	}
	// an id newer than every stored version still finds the newest one
	if id, err := st.Versions.PredecessorOf(ctx, v3.ID+1000); err != nil || id != v3.ID {
		t.Fatalf("predecessor of a not-yet-existing id = %d %v, want %d", id, err, v3.ID)
	}
}

func TestVersionSecretsAreEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	newVersion(t, st, "adopt", "applied", `{"schemaVersion":2,"secret":"hunter2"}`)
	var intentCol, exportCol string
	if err := st.db.QueryRowContext(ctx, `SELECT intent_enc, export_enc FROM versions LIMIT 1`).Scan(&intentCol, &exportCol); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(intentCol, "hunter2") || strings.Contains(exportCol, "hunter2") {
		t.Fatal("intent and export must be encrypted at rest")
	}
}

// TestVersionRenderedAndOpsAreEncryptedAtRest is fix round 1 item 1
// (CRITICAL): a rendered Object's Props and an op's Props carry the same
// secrets intent does (Wi-Fi passphrase, user passwords, WireGuard private
// keys) — only the render/describe text form masks a write-only value, the
// struct itself does not. Task 6 marshals both straight into NewVersion, so
// rendered_enc/ops_enc must round-trip through the Cipher exactly like
// intent_enc/export_enc.
func TestVersionRenderedAndOpsAreEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	const secret = "s3cr3t-passphrase-9f2c"
	rendered := []byte(`{"Objects":[{"Menu":"/interface/wifi/security","Props":{"passphrase":"` + secret + `"}}]}`)
	ops := []byte(`[{"Kind":"set","Menu":"/interface/wifi/security","Props":{"passphrase":"` + secret + `"}}]`)
	v, err := st.Versions.Create(ctx, NewVersion{
		At: time.Now(), User: "ajay", Source: "network", State: "applied", Guard: "safe-mode",
		LiveHash: "hash-network", Summary: []string{"Change Wi-Fi network 'Home'"},
		Intent: []byte(`{"schemaVersion":2}`), Rendered: rendered, Ops: ops,
		Probe: []byte(`{"ok":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	var renderedCol, opsCol string
	if err := st.db.QueryRowContext(ctx, `SELECT rendered_enc, ops_enc FROM versions WHERE id = ?`, v.ID).
		Scan(&renderedCol, &opsCol); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(renderedCol, secret) || strings.Contains(opsCol, secret) {
		t.Fatal("rendered and ops must be encrypted at rest")
	}
	got, ok, err := st.Versions.Get(ctx, v.ID)
	if err != nil || !ok {
		t.Fatalf("Get = %+v %v %v", got, ok, err)
	}
	if !strings.Contains(string(got.Rendered), secret) {
		t.Errorf("Get must return rendered intact, got %q", got.Rendered)
	}
	if !strings.Contains(string(got.Ops), secret) {
		t.Errorf("Get must return ops intact, got %q", got.Ops)
	}
}

// TestVersionCreateRejectsInvalidEnums is fix round 1 item 2 (IMPORTANT):
// Create must validate state and source against the spec §5 enums itself,
// before ever touching the database, and report which enum failed via a
// sentinel error.
func TestVersionCreateRejectsInvalidEnums(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	base := NewVersion{
		At: time.Now(), User: "ajay", Guard: "safe-mode", LiveHash: "hash",
		Summary: []string{"x"}, Intent: []byte(`{}`), Rendered: []byte(`{}`), Ops: []byte(`[]`), Probe: []byte(`{}`),
	}
	typoState := base
	typoState.Source, typoState.State = "adopt", "pending"
	if _, err := st.Versions.Create(ctx, typoState); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Create with a typo'd state = %v, want ErrInvalidState", err)
	}
	unknownSource := base
	unknownSource.Source, unknownSource.State = "manual-edit", "applied"
	if _, err := st.Versions.Create(ctx, unknownSource); !errors.Is(err, ErrInvalidSource) {
		t.Fatalf("Create with an unknown source = %v, want ErrInvalidSource", err)
	}
	// rollback:<k> is a pattern, not a fixed value, and must still be accepted.
	rollback := base
	rollback.Source, rollback.State = "rollback:3", "applied"
	if _, err := st.Versions.Create(ctx, rollback); err != nil {
		t.Fatalf("rollback:<k> source must be accepted: %v", err)
	}
}

// TestVersionsTableRejectsBadStateAtTheDatabaseLevel is fix round 1 item 2's
// defense-in-depth half: the CHECK constraint must hold even for a write
// that bypasses VersionsRepo.Create entirely.
func TestVersionsTableRejectsBadStateAtTheDatabaseLevel(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_, err = st.db.ExecContext(ctx, `
INSERT INTO versions (at, user, source, state, guard, live_hash, summary, intent_enc, rendered_enc, export_enc, ops_enc, probe)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		time.Now().Unix(), "ajay", "adopt", "pending", "safe-mode", "hash", "[]", "enc", "enc", "", "enc", "{}")
	if err == nil {
		t.Fatal("a direct INSERT with an invalid state must fail the versions CHECK constraint")
	}
}

// TestAbortedVersionCanNeverBecomeCurrent is fix round 1 item 3 (MINOR): it
// mirrors the "failed" case already covered in
// TestVersionsAreAppendOnlyWithOneCurrent for "aborted", the other
// non-applied state in the spec §5 enum.
func TestAbortedVersionCanNeverBecomeCurrent(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	v1 := newVersion(t, st, "adopt", "applied", `{"schemaVersion":2}`)
	if err := st.Versions.SetCurrent(ctx, v1.ID); err != nil {
		t.Fatal(err)
	}
	aborted := newVersion(t, st, "network", "aborted", `{"schemaVersion":2}`)
	if err := st.Versions.SetCurrent(ctx, aborted.ID); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("SetCurrent on an aborted version = %v, want ErrNotApplied", err)
	}
	if cur, _, _ := st.Versions.Current(ctx); cur.ID != v1.ID {
		t.Error("a rejected SetCurrent must leave the current version alone")
	}
}

func TestDraftIsSingleAndReplaceable(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, ok, err := st.Drafts.Get(ctx); ok || err != nil {
		t.Fatalf("empty draft = %v %v", ok, err)
	}
	for _, src := range []string{"import", "network"} {
		if err := st.Drafts.Put(ctx, Draft{At: time.Now(), User: "ajay", Source: src,
			BaseVersion: 3, Intent: []byte(`{"schemaVersion":2}`)}); err != nil {
			t.Fatal(err)
		}
	}
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok || d.Source != "network" || d.BaseVersion != 3 {
		t.Fatalf("draft = %+v %v %v", d, ok, err)
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM drafts`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("drafts rows = %d %v (at most one draft, spec §5)", n, err)
	}
	if err := st.Drafts.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Drafts.Get(ctx); ok {
		t.Error("draft survived deletion")
	}
}

// TestVersionSourcesIncludeTheOverrideRulesAndVPNPaths covers the sources
// the instant-apply path and the parked drafts write: M4a's three ('pause'
// and 'resume' are the instant-apply path's own, spec §4.2 step 5, and
// 'rules' is an applied rules draft) and M4b's 'vpn' (the parked enable and
// disable drafts, plus the instant peer applies). Each source's origin is
// copied straight from the draft row by finishApply, so validVersionSources
// and the column's own CHECK have to be widened together, or a version
// records as a warning and never becomes current.
func TestVersionSourcesIncludeTheOverrideRulesAndVPNPaths(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for _, source := range []string{"pause", "resume", "rules", "vpn"} {
		v, err := st.Versions.Create(ctx, NewVersion{
			At: time.Unix(1757500000, 0), User: "ajay", Source: source, State: "applied",
			Intent: []byte(`{"schemaVersion":2}`), Rendered: []byte(`{}`), Ops: []byte(`[]`),
		})
		if err != nil {
			t.Fatalf("a %q version: %v", source, err)
		}
		if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
			t.Fatalf("making the %q version current: %v", source, err)
		}
	}
}

// TestVersionRecordsItsInputs: the inputs a version was rendered with come
// back exactly as they went in (M5b spec §6.1), and a version recorded without
// any reads back with none, which is how the leftovers pass knows it was saved
// before M5b. They are stored in the clear: nothing in them is secret.
func TestVersionRecordsItsInputs(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	inputs := `{"hostIP":"192.168.88.10","syslogPort":514,"sshPublicKeyFile":"amberwall.pub","certName":"aw-rest","dnsCacheKiB":65536}`
	with, err := st.Versions.Create(ctx, NewVersion{At: time.Unix(1_759_000_000, 0), User: "ajay", Source: "import",
		State: "applied", Intent: []byte("{}"), Rendered: []byte("{}"), Ops: []byte("[]"), Inputs: []byte(inputs)})
	if err != nil {
		t.Fatal(err)
	}
	without, err := st.Versions.Create(ctx, NewVersion{At: time.Unix(1_759_000_100, 0), User: "ajay", Source: "import",
		State: "applied", Intent: []byte("{}"), Rendered: []byte("{}"), Ops: []byte("[]")})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := st.Versions.Get(ctx, with.ID); err != nil || string(got.Inputs) != inputs {
		t.Errorf("Get(%d).Inputs = %q (%v), want %s", with.ID, string(got.Inputs), err, inputs)
	}
	if got, _, err := st.Versions.Get(ctx, without.ID); err != nil || len(got.Inputs) != 0 {
		t.Errorf("Get(%d).Inputs = %q (%v), want none", without.ID, string(got.Inputs), err)
	}
	var raw string
	if err := st.db.QueryRowContext(ctx, `SELECT inputs FROM versions WHERE id = ?`, with.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != inputs {
		t.Errorf("the inputs column holds %q, want the JSON as written", raw)
	}
}
