package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMigration0009AddsThePausesTable(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	var n int
	if err := st.db.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'pauses'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("table pauses is missing")
	}
	// kind and key together are the identity, so one subject can never hold
	// two deadlines.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO pauses (kind, key, until, at) VALUES ('device', 'kids-ipad', 10, 1), ('device', 'kids-ipad', 20, 2)`); err == nil {
		t.Error("pauses accepted two rows for one subject")
	}
	// until is nullable — that is what "until I say" is — and at is not.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO pauses (kind, key, until, at) VALUES ('rule', 'no-telnet', NULL, 1)`); err != nil {
		t.Errorf("an open-ended pause must be storable: %v", err)
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO pauses (kind, key, until, at) VALUES ('rule', 'no-tiktok', 5, NULL)`); err == nil {
		t.Error("pauses accepted a row with no start time")
	}
}

// TestMigration0009OverAPopulated0008Database is the migration that ships: a
// household running M3d has a device inventory, and 0009 must add a table
// beside it without touching what is in it.
func TestMigration0009OverAPopulated0008Database(t *testing.T) {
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
	for i := range 8 { // migrations 0001-0008 only: a v8 database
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
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO devices (mac, name, first_seen, last_seen) VALUES ('AA:BB:CC:00:00:01', 'Kids iPad', 100, 200)`); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v8 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	dev, ok, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:00:00:01")
	if err != nil || !ok || dev.Name != "Kids iPad" {
		t.Fatalf("the migration changed the inventory: %+v %v %v", dev, ok, err)
	}
	// What the migration is for: the table is there, on a database that
	// already carried eight.
	var n int
	if err := st.db.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'pauses'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("the pauses table is missing after the migration")
	}

	// And the repository works on it.
	at := time.Unix(1_757_500_000, 0).UTC()
	until := at.Add(time.Hour)
	if err := st.Pauses.Set(ctx, Pause{Kind: "device", Key: "kids-ipad", Until: &until, At: at}); err != nil {
		t.Fatalf("a pause row on a migrated database: %v", err)
	}
	due, err := st.Pauses.Due(ctx, until)
	if err != nil || len(due) != 1 || due[0].Key != "kids-ipad" {
		t.Fatalf("Due on a migrated database = %+v (%v)", due, err)
	}
}
