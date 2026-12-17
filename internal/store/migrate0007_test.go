package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMigration0007AddsTheUsageTablesAndTheStreakColumns(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	for _, table := range []string{"usage_1m", "usage_1h", "usage_1d", "dest_1h", "wan_1m", "rollup_state"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %s is missing", table)
		}
	}
	for _, index := range []string{"usage_1m_ts", "usage_1h_ts", "usage_1d_ts", "dest_1h_ts"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("index %s is missing", index)
		}
	}
	// The two streak columns, with their defaults.
	cols := map[string]bool{}
	rows, err := st.db.QueryContext(ctx, `PRAGMA table_info(router_lists)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		cols[name] = true
	}
	if !cols["failures"] || !cols["failing_since"] {
		t.Fatalf("router_lists columns = %v, want failures and failing_since", cols)
	}
	// The primary keys are what the additive upserts conflict on.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO usage_1m (device_id, ts, up, down) VALUES (1, 60, 1, 1), (1, 60, 2, 2)`); err == nil {
		t.Error("usage_1m accepted two rows for one device and minute")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO dest_1h (device_id, ts, dst_ip, dst_port, proto, up, down, conns) VALUES (1, 0, '203.0.113.9', 443, 'tcp', 1, 1, 1), (1, 0, '203.0.113.9', 443, 'tcp', 1, 1, 1)`); err == nil {
		t.Error("dest_1h accepted two rows for one destination key")
	}
	// name defaults to the empty string, never NULL (the grouping relies on it).
	// The rejected insert above left the table empty, so this one is the row
	// the read below sees: a tuple without a name is what the answer cache
	// stores when it has no label yet.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO dest_1h (device_id, ts, dst_ip, dst_port, proto, up, down, conns) VALUES (2, 0, '198.51.100.9', 443, 'tcp', 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	var name string
	if err := st.db.QueryRowContext(ctx, `SELECT name FROM dest_1h LIMIT 1`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name != "" {
		t.Fatalf("dest_1h.name default = %q, want empty", name)
	}
}

// TestMigration0007OverAPopulated0006Database is the migration that ships: a
// household running M3b has list rows and blocked connections, and 0007 must
// add columns to a live table without touching what is in it.
func TestMigration0007OverAPopulated0006Database(t *testing.T) {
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
	for i := range 6 { // migrations 0001-0006 only: a v6 database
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
	if _, err := seed.ExecContext(ctx, `
INSERT INTO router_lists (menu, list, wanted, present, last_sync, last_ok, method, error)
VALUES ('/ip/firewall/address-list', 'aw-threat-feodo', 5, 5, 200, 200, 'rest', ''),
       ('/ip/firewall/address-list', 'aw-threat-dshield', 20, 0, 210, NULL, 'none', 'the router could not be reached')`); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO threat_hits (at, kind, direction, src, dst) VALUES (5, 'threat', 'out', '192.168.88.20', '203.0.113.9')`); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v6 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	rows, err := st.RouterLists.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("router_lists after the migration = %d %v", len(rows), err)
	}
	for _, row := range rows {
		// An existing row starts with no streak, whatever its error says:
		// the streak counts syncs from here on.
		if row.Failures != 0 || !row.FailingSince.IsZero() {
			t.Errorf("%s: failures = %d, since = %v, want a fresh streak", row.List, row.Failures, row.FailingSince)
		}
		if row.List == "aw-threat-dshield" && row.Error == "" {
			t.Errorf("the failing row lost its error in the migration")
		}
	}
	// What the migration is for.
	if err := st.Usage.AddBatch(ctx, []UsageMinute{{DeviceID: 1, TS: time.Unix(60, 0), Up: 1, Down: 2}}, nil, nil); err != nil {
		t.Fatalf("a usage row on a migrated database: %v", err)
	}
}
