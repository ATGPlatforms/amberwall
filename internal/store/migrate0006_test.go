package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestMigration0006AddsTheTwoTablesAndTheThreatKind(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	for _, table := range []string{"router_lists", "threat_hits"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %s is missing", table)
		}
	}
	for _, index := range []string{"threat_hits_at", "threat_hits_device_at"} {
		var n int
		if err := st.db.QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("index %s is missing", index)
		}
	}
	// What the rebuild is for.
	if err := st.Feeds.Upsert(ctx, Feed{Key: "feodo", Kind: "threat",
		URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"}); err != nil {
		t.Fatalf("a threat feed row: %v", err)
	}
	// And what the rebuild must still refuse.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO feeds (key, kind, url) VALUES ('x', 'not-a-kind', 'https://e.example')`); err == nil {
		t.Error("feeds.kind accepted a value outside the four kinds")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO feeds (key, kind, url) VALUES ('x', NULL, 'https://e.example')`); err == nil {
		t.Error("feeds.kind accepted NULL")
	}
	// The two new tables' own CHECKs.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO router_lists (menu, list, method) VALUES ('/ip/firewall/address-list', 'aw-threat-feodo', 'magic')`); err == nil {
		t.Error("router_lists.method accepted a value outside the three methods")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO threat_hits (at, kind, direction, src, dst) VALUES (1, 'shrug', 'out', 'a', 'b')`); err == nil {
		t.Error("threat_hits.kind accepted a value outside the three kinds")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO threat_hits (at, kind, direction, src, dst) VALUES (1, 'threat', 'sideways', 'a', 'b')`); err == nil {
		t.Error("threat_hits.direction accepted a value outside the two directions")
	}
}

// TestMigration0006OverAPopulated0005Database is the migration that actually
// ships: a household running M3a already has feed rows and a query log, and
// 0006 rebuilds feeds to widen one CHECK. A rebuild that lost a validator or
// a count would make every list fetch itself again on the next cycle and
// report "Not fetched yet" until it did.
func TestMigration0006OverAPopulated0005Database(t *testing.T) {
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
	for i := range 5 { // migrations 0001-0005 only: a v5 database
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
INSERT INTO feeds (key, kind, url, last_fetch, last_ok, etag, last_modified, entries, error)
VALUES ('hagezi-light', 'adlist', 'https://lists.example/h.txt', 100, 100, 'W/"abc"', 'Mon, 08 Sep 2026 10:00:00 GMT', 79491, ''),
       ('doh-resolvers-v4', 'resolvers-v4', 'https://lists.example/v4.txt', 90, 80, '', '', 250, 'that address could not be reached')`); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO dns_queries (at, client_ip, name, qtype, verdict) VALUES (5, '192.168.88.20', 'ads.example', 'A', 'blocked')`); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a populated v5 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var version int
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	rows, err := st.Feeds.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("feeds after the rebuild = %d %v", len(rows), err)
	}
	byKey := map[string]Feed{}
	for _, f := range rows {
		byKey[f.Key] = f
	}
	h := byKey["hagezi-light"]
	if h.Entries != 79491 || h.ETag != `W/"abc"` || h.LastModified == "" || h.LastOK.Unix() != 100 {
		t.Errorf("the adlist row lost something in the rebuild: %+v", h)
	}
	if e := byKey["doh-resolvers-v4"].Error; e != "that address could not be reached" {
		t.Errorf("the failing row's reason did not survive: %q", e)
	}
	// The query log is untouched.
	log, _, err := st.DNS.List(ctx, DNSFilter{})
	if err != nil || len(log) != 1 {
		t.Fatalf("dns_queries after the migration = %d %v", len(log), err)
	}
	// And what the migration is for.
	if err := st.Feeds.Upsert(ctx, Feed{Key: "feodo", Kind: "threat", URL: "https://e.example/f.txt"}); err != nil {
		t.Fatalf("a threat feed row on a migrated database: %v", err)
	}
	if err := st.RouterLists.Upsert(ctx, RouterListRow{Menu: "/ip/firewall/address-list",
		List: "aw-threat-feodo", Wanted: 5, Present: 5, LastSync: time.Unix(200, 0),
		LastOK: time.Unix(200, 0), Method: "rest"}); err != nil {
		t.Fatalf("a router_lists row on a migrated database: %v", err)
	}
}
