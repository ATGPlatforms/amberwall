package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// TestMigration0013OverAPopulated0012Database is the migration that ships: a
// household running M4b has a version history, and 0013 rebuilds the versions
// table to add the inputs column and the 'finish' source. A rebuild that
// dropped, renumbered or un-sealed a row would take the whole history with it.
func TestMigration0013OverAPopulated0012Database(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dsn := "file:" + filepath.Join(dir, "amberwall.db") +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	seed, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	seed.SetMaxOpenConns(1)
	if _, err := seed.ExecContext(ctx,
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i := range 12 { // migrations 0001-0012 only: a v12 database
		tx, err := seed.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			t.Fatalf("seeding migration %04d: %v", i+1, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, 1)`, i+1); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// One version per source 0012 allows. The payload columns hold plain text
	// rather than sealed values on purpose: the re-encrypt sweep leaves a value
	// it cannot open exactly as it is, so this also proves the rebuild copies
	// them across untouched.
	seeded := []string{"adopt", "adopt-converge", "import", "network", "protect", "reassert", "takeover",
		"audit-fix", "pause", "resume", "rules", "vpn", "rollback:2"}
	for i, source := range seeded {
		if _, err := seed.ExecContext(ctx, `
INSERT INTO versions (id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current)
VALUES (?, ?, 'ajay', ?, 'applied', 'safe-mode', ?, '["one change"]', 'intent', 'rendered', '', 'ops', '{"ok":true}', ?)`,
			i+1, 1_758_000_000+i, source, "hash-"+source, boolInt(i == 3)); err != nil {
			t.Fatalf("seeding a %q version: %v", source, err)
		}
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v12 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	// Every seeded row survives with its id, source, live hash, probe and
	// current flag, and records no inputs: it was saved before M5b.
	vs, err := st.Versions.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != len(seeded) {
		t.Fatalf("versions after the rebuild = %d, want %d", len(vs), len(seeded))
	}
	for _, v := range vs {
		want := seeded[v.ID-1]
		if v.Source != want || v.User != "ajay" || v.LiveHash != "hash-"+want || string(v.Probe) != `{"ok":true}` {
			t.Errorf("version %d = %+v, want source %q", v.ID, v, want)
		}
		if v.Current != (v.ID == 4) {
			t.Errorf("version %d current = %v", v.ID, v.Current)
		}
		if len(v.Inputs) != 0 {
			t.Errorf("version %d records inputs %s; a version saved before M5b has none", v.ID, v.Inputs)
		}
	}
	var intent, rendered string
	if err := st.db.QueryRowContext(ctx, `SELECT intent_enc, rendered_enc FROM versions WHERE id = 1`).
		Scan(&intent, &rendered); err != nil {
		t.Fatal(err)
	}
	if intent != "intent" || rendered != "rendered" {
		t.Errorf("sealed columns after the rebuild = %q, %q", intent, rendered)
	}
	// The unique "exactly one current version" index has to come back with the
	// table, or a rollback could leave two.
	if _, err := st.db.ExecContext(ctx, `UPDATE versions SET is_current = 1 WHERE id = 2`); err == nil {
		t.Error("the rebuilt versions table lost its one-current-version index")
	}
	// The CHECK is still a list: the rebuild widened it, it did not drop it.
	if _, err := st.db.ExecContext(ctx, `
INSERT INTO versions (at, source, state, intent_enc, rendered_enc, ops_enc)
VALUES (1, 'finnish', 'applied', 'i', 'r', 'o')`); err == nil {
		t.Error("the rebuilt versions table accepted a source outside its CHECK")
	}
	// And what the migration is for: a Finish apply records its version, with
	// the inputs it was rendered with, and it can become current.
	inputs := `{"hostIP":"192.168.88.10","syslogPort":514,"sshPublicKeyFile":"amberwall.pub","certName":"aw-rest","dnsCacheKiB":0}`
	v, err := st.Versions.Create(ctx, NewVersion{At: time.Unix(1_759_000_000, 0), User: "ajay", Source: "finish",
		State: "applied", Intent: []byte("{}"), Rendered: []byte("{}"), Ops: []byte("[]"), Inputs: []byte(inputs)})
	if err != nil {
		t.Fatalf("a finish version on a migrated database: %v", err)
	}
	if v.ID <= int64(len(seeded)) {
		t.Errorf("the new version reused id %d; the rebuild lost the id sequence", v.ID)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatalf("making the finish version current: %v", err)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || cur.ID != v.ID || string(cur.Inputs) != inputs {
		t.Fatalf("current = %d %v %v, inputs %q; want version %d with %s", cur.ID, ok, err, string(cur.Inputs), v.ID, inputs)
	}
}
