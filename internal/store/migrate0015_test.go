package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

// TestMigration0015AddsThePreviousSetAndClosed is the migration that ships. A
// set-up part-way through when the household upgrades reads back as the older
// build wrote it, with no previous set. A done one on a router since
// disconnected (no router.managed left) is closed, and only a done one.
func TestMigration0015AddsThePreviousSetAndClosed(t *testing.T) {
	ctx := context.Background()
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	creds := TakeoverCreds{ServicePassword: "the-service-password", SSHPrivateKeyPEM: "the-key", BackupPassword: "the-backup-password"}
	raw, err := json.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	row := func(id int64, state, step string, active int) string {
		enc, err := c.SealAs("takeover:creds_enc:"+itoa64(id), string(raw))
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`INSERT INTO takeover_jobs (id, state, step, started_at, updated_at, creds_enc, router_host,
    user, active) VALUES (%d, '%s', '%s', 1757500000, 1757500100, '%s', '192.168.88.1', 'ajay', %d)`, id, state, step, enc, active)
	}
	// Job 1 is done; job 2 failed after the reset and waits for Try again;
	// job 3 is a review that passed, holding the set its script carries.
	// router.managed is one setting for the whole store, so the done job
	// whose router is still managed needs a second store.
	gone, managed := t.TempDir(), t.TempDir()
	seedDatabase(t, gone, 14, row(1, "done", "audit", 0), row(2, "failed", "wait", 0), row(3, "reviewed", "render", 1))
	seedDatabase(t, managed, 14, `INSERT INTO settings (key, value) VALUES ('router.managed', '1')`, row(1, "done", "audit", 0))
	st, err := Open(ctx, gone, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v14 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil ||
		version != len(migrations) || version < 15 {
		t.Fatalf("schema version after Open = %d, want %d, at least 15 (%v)", version, len(migrations), err)
	}
	for _, want := range []struct {
		id     int64
		closed bool
		why    string
	}{
		{1, true, "a done job on a store with no router.managed must be closed: its router was disconnected"},
		{2, false, "a failed job must stay open, or its Try again would be hidden"},
		{3, false, "an unfinished job is never closed"},
	} {
		job, ok, err := st.Takeover.Get(ctx, want.id)
		if err != nil || !ok || job.Closed != want.closed {
			t.Errorf("job %d: %s (closed = %v, %v %v)", want.id, want.why, job.Closed, ok, err)
		}
		enc, host := previousColumns(t, st, want.id)
		if job.Creds != creds || job.RouterHost != "192.168.88.1" || job.User != "ajay" {
			t.Errorf("job %d: the migration changed the row (%s, %s)", want.id, job.RouterHost, job.User)
		}
		if !job.Previous.Empty() || job.PreviousHost != "" || enc != "" || host != "" {
			t.Errorf("job %d: a row from before the migration holds a previous set (host %q)", want.id, job.PreviousHost)
		}
	}
	// On a store whose router is still managed, the household never
	// disconnected: the same done job stays open.
	kept, err := Open(ctx, managed, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a managed v14 database: %v", err)
	}
	t.Cleanup(func() { _ = kept.Close() })
	if job, ok, err := kept.Takeover.Get(ctx, 1); err != nil || !ok || job.Closed {
		t.Errorf("a done job on a store whose router is still managed must stay open (%v %v)", ok, err)
	}
}
