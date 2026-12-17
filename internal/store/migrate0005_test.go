package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// A version row with every source 0004 allowed, then one with the source
// M3a adds. It goes through the real repo rather than raw SQL on purpose:
// that is the only way it crosses BOTH gates — Create's own
// validVersionSources check and the column's CHECK — so forgetting either
// one fails here rather than on somebody's router.
func TestMigration0005KeepsVersionsAndAllowsProtect(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	for _, source := range []string{"adopt", "network", "takeover", "audit-fix", "rollback:3", "protect"} {
		if _, err := st.Versions.Create(ctx, NewVersion{At: time.Now(), User: "ajay", Source: source,
			State: "applied", Intent: []byte("{}"), Rendered: []byte("{}"), Ops: []byte("[]")}); err != nil {
			t.Fatalf("version with source %q: %v", source, err)
		}
	}
	vs, err := st.Versions.List(ctx, 10)
	if err != nil || len(vs) != 6 {
		t.Fatalf("versions = %d %v", len(vs), err)
	}
}

func TestMigration0005AddsTheThreeTables(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	for _, table := range []string{"feeds", "dns_queries", "dns_1h"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %s is missing", table)
		}
	}
	// dns_1h_ts serves PruneRollups, which would otherwise scan the whole
	// rollup table every hour; device_ips_ip_from serves OwnerOfIPAt, whose
	// (valid_to IS NULL OR valid_to >= ?) predicate the partial device_ips_open
	// index cannot answer — and device_ips is never pruned, so that scan grows
	// for the life of the install. Both belong in 0005, which has not shipped.
	for _, index := range []string{"dns_queries_at", "dns_queries_device_at", "dns_1h_ts", "device_ips_ip_from"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("index %s is missing", index)
		}
	}
	// The CHECKs are the schema's own documentation; a row outside them must
	// be refused by the database rather than by whoever remembers to look.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO feeds (key, kind, url) VALUES ('x', 'not-a-kind', 'https://e.example')`); err == nil {
		t.Error("feeds.kind accepted a value outside the three kinds")
	}
	// A CHECK says nothing about NULL — "NULL IN (…)" is NULL, which SQLite
	// does not treat as a failed constraint — so only the NOT NULL stops a row
	// with no kind at all, and a feed of no kind is one the fetcher cannot act
	// on.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO feeds (key, kind, url) VALUES ('x', NULL, 'https://e.example')`); err == nil {
		t.Error("feeds.kind accepted NULL")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO dns_queries (at, client_ip, name, qtype, verdict) VALUES (1, '10.0.0.1', 'a', 'A', 'maybe')`); err == nil {
		t.Error("dns_queries.verdict accepted a value outside the four verdicts")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO dns_queries (at, client_ip, name, qtype, verdict, outcome) VALUES (1, '10.0.0.1', 'a', 'A', 'allowed', 'shrug')`); err == nil {
		t.Error("dns_queries.outcome accepted a value outside the three outcomes")
	}
}

// TestMigration0005OverAPopulated0004Database is the migration that actually
// ships: a household's database already has rows in it, and 0005 rebuilds
// versions to widen one CHECK. A rebuild that dropped, renumbered or
// un-sealed a row would take the whole history with it, so this builds a real
// 0004 database by applying only migrations[0:4], fills it with the rows a v4
// install has, and opens it through the ordinary Open path — the same shape
// TestStoreOpenMigratesAV2DatabaseForward uses, so it keeps working unchanged
// as 0006 and later are appended.
func TestMigration0005OverAPopulated0004Database(t *testing.T) {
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
	for i := 0; i < 4; i++ { // migrations 0001-0004 only: a v4 database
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
	// One version per source 0004 allowed. The payload columns hold plain text
	// rather than sealed values on purpose: the re-encrypt sweep leaves a value
	// it cannot open exactly as it is, so this also proves the rebuild copies
	// them across untouched.
	seeded := []string{"adopt", "adopt-converge", "import", "network", "reassert", "takeover", "audit-fix", "rollback:2"}
	for i, source := range seeded {
		if _, err := seed.ExecContext(ctx, `
INSERT INTO versions (id, at, user, source, state, guard, live_hash, summary,
    intent_enc, rendered_enc, export_enc, ops_enc, probe, is_current)
VALUES (?, ?, 'ajay', ?, 'applied', 'safe-mode', ?, '["one change"]', 'intent', 'rendered', '', 'ops', '{}', ?)`,
			i+1, 1_756_000_000+i, source, "hash-"+source, boolInt(i == 0)); err != nil {
			t.Fatalf("seeding a %q version: %v", source, err)
		}
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO devices (id, mac, first_seen, last_seen, name) VALUES (7, 'AA:BB:CC:00:00:01', 1, 2, 'phone')`); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO device_ips (device_id, ip, valid_from, valid_to) VALUES (7, '192.168.88.20', 100, NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v4 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	for _, table := range []string{"feeds", "dns_queries", "dns_1h"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %s is missing after migrating a populated database", table)
		}
	}
	// Every seeded row survives the rebuild with its id, its source and its
	// live hash, and the one current version is still the current one.
	vs, err := st.Versions.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != len(seeded) {
		t.Fatalf("versions after the rebuild = %d, want %d", len(vs), len(seeded))
	}
	for _, v := range vs {
		want := seeded[v.ID-1]
		if v.Source != want || v.User != "ajay" || v.LiveHash != "hash-"+want {
			t.Errorf("version %d = %+v, want source %q", v.ID, v, want)
		}
		if v.Current != (v.ID == 1) {
			t.Errorf("version %d current = %v", v.ID, v.Current)
		}
	}
	var intent string
	if err := st.db.QueryRowContext(ctx, `SELECT intent_enc FROM versions WHERE id = 1`).Scan(&intent); err != nil {
		t.Fatal(err)
	}
	if intent != "intent" {
		t.Errorf("intent_enc after the rebuild = %q", intent)
	}
	// The unique "exactly one current version" index has to come back with the
	// table, or a rollback could leave two.
	if _, err := st.db.ExecContext(ctx, `UPDATE versions SET is_current = 1 WHERE id = 2`); err == nil {
		t.Error("the rebuilt versions table lost its one-current-version index")
	}
	// The device and its open IP claim are untouched — Task 4b attributes
	// query-log rows through exactly this table.
	d, ok, err := st.Devices.Get(ctx, 7)
	if err != nil || !ok || d.Name != "phone" {
		t.Fatalf("device after the migration = %+v %v %v", d, ok, err)
	}
	ips, err := st.Devices.IPs(ctx, 7)
	if err != nil || len(ips) != 1 || ips[0].IP != "192.168.88.20" || ips[0].ValidTo != nil {
		t.Fatalf("device_ips after the migration = %+v %v", ips, err)
	}
	// And what the migration is for: a Protect apply can record its version.
	v, err := st.Versions.Create(ctx, NewVersion{At: time.Unix(1_757_000_000, 0), User: "ajay", Source: "protect",
		State: "applied", Intent: []byte("{}"), Rendered: []byte("{}"), Ops: []byte("[]")})
	if err != nil {
		t.Fatalf("a protect version on a migrated database: %v", err)
	}
	if v.ID <= int64(len(seeded)) {
		t.Errorf("the new version reused id %d; the rebuild lost the id sequence", v.ID)
	}
}
