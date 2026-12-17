package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
)

// TestMigration0008OverAPopulated0007Database is the migration that ships: a
// household that restarts the daemon mid-take-over has a live takeover_jobs
// row, and 0008 must add the progress column to it without touching anything
// else in it (P11).
func TestMigration0008OverAPopulated0007Database(t *testing.T) {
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
	for i := range 7 { // migrations 0001-0007 only: a v7 database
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
	// A take-over the upgrade caught in the middle: past the reset, still active.
	if _, err := seed.ExecContext(ctx, `
INSERT INTO takeover_jobs (state, step, started_at, updated_at, profile, router_host, router_user, host_ip, gateway, user)
VALUES ('running', 'wait', 1757500000, 1757500100, 'hap-ax3', '192.168.88.1', 'admin', '192.168.88.20', '192.168.88.1', 'ajay')`); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v7 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	job, ok, err := st.Takeover.Active(ctx)
	if err != nil || !ok {
		t.Fatalf("the running job after the migration = %v %v", ok, err)
	}
	if job.Step != "wait" || job.User != "ajay" || job.RouterHost != "192.168.88.1" {
		t.Fatalf("the migration changed the row: %+v", job)
	}
	// A row written before the column reads as an empty array, never as NULL.
	if string(job.Messages) != "[]" {
		t.Fatalf("messages on a pre-0008 row = %q, want an empty JSON array", job.Messages)
	}

	// What the migration is for: two appends, in order, landing in the row.
	if _, err := st.Takeover.AppendMessage(ctx, job.ID,
		json.RawMessage(`{"jobId":1,"step":"wait","status":"running"}`)); err != nil {
		t.Fatalf("appending progress on a migrated database: %v", err)
	}
	raw, err := st.Takeover.AppendMessage(ctx, job.ID,
		json.RawMessage(`{"jobId":1,"step":"verify","status":"ok"}`))
	if err != nil {
		t.Fatal(err)
	}
	const both = `[{"jobId":1,"step":"wait","status":"running"},{"jobId":1,"step":"verify","status":"ok"}]`
	if string(raw) != both {
		t.Fatalf("the list the append returned = %s", raw)
	}
	again, _, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || string(again.Messages) != both {
		t.Fatalf("the row's own list = %s (%v)", again.Messages, err)
	}
	// Put writes every other column and must leave this one alone: a caller
	// holding a row read before a step landed would otherwise put the older
	// list back.
	again.Messages = nil
	again.Error = "the router did not come back"
	if _, err := st.Takeover.Put(ctx, again); err != nil {
		t.Fatal(err)
	}
	kept, _, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || string(kept.Messages) != both || kept.Error != "the router did not come back" {
		t.Fatalf("after a Put carrying an empty list = %s / %q (%v)", kept.Messages, kept.Error, err)
	}
	// The one caller that really does start the history again.
	if err := st.Takeover.ResetMessages(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	cleared, _, err := st.Takeover.Get(ctx, job.ID)
	if err != nil || string(cleared.Messages) != "[]" {
		t.Fatalf("after ResetMessages = %s (%v)", cleared.Messages, err)
	}
	if _, err := st.Takeover.AppendMessage(ctx, 9999, json.RawMessage(`{}`)); err == nil {
		t.Error("appending to a job that does not exist must fail")
	}
}
