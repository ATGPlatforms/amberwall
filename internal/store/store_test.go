package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/version"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	key := make([]byte, 32)
	copy(key, "0123456789abcdef0123456789abcdef")
	s, err := Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreOpenIsIdempotent(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	dir := t.TempDir()
	s1, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, dir, key) // migrations must not re-run
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	_ = s2.Close()
}

// TestStoreOpenMigratesAV2DatabaseForward is fix round 1 item 3 (MINOR), made
// permanent: a v2-schema database — the shape M1 shipped, before migration
// 0003 existed — must migrate cleanly to v3 through the normal Open path,
// keeping every pre-existing row, and end up with the new M2a tables in
// place. It builds the v2 database by hand (applying only migrations[0] and
// migrations[1]) rather than reusing a fixture, so it keeps working
// unchanged as later migrations are appended.
func TestStoreOpenMigratesAV2DatabaseForward(t *testing.T) {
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
	for i := 0; i < 2; i++ { // apply only migrations 0001, 0002 — a v2 database
		tx, err := seed.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			t.Fatal(err)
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
		`INSERT INTO devices (mac, first_seen, last_seen) VALUES ('AA:BB:CC:DD:EE:01', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES ('router.host', '192.168.88.1')`); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	// Open through the real path: schema_migrations says "2", so every
	// migration from 0003 on must run.
	s, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a v2 database: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after Open = %d, want %d", version, len(migrations))
	}
	var mac string
	if err := s.db.QueryRowContext(ctx, `SELECT mac FROM devices LIMIT 1`).Scan(&mac); err != nil || mac != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("pre-migration device row lost or corrupted: mac=%q err=%v", mac, err)
	}
	host, ok, err := s.Settings.Get(ctx, "router.host")
	if err != nil || !ok || host != "192.168.88.1" {
		t.Fatalf("pre-migration setting lost: %q %v %v", host, ok, err)
	}
	var newTables int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN
		('versions','drafts','drift_items','drift_state','drift_ignores','syslog_raw')`).Scan(&newTables); err != nil {
		t.Fatal(err)
	}
	if newTables != 6 {
		t.Fatalf("new M2a tables after migration = %d, want 6", newTables)
	}
}

func TestStoreSettingsPlainAndSecret(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	if _, ok, err := s.Settings.Get(ctx, "missing"); err != nil || ok {
		t.Fatalf("missing key: ok=%v err=%v", ok, err)
	}
	if err := s.Settings.Set(ctx, "router.host", "192.168.88.1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Settings.Set(ctx, "router.host", "192.168.88.2"); err != nil {
		t.Fatal(err) // upsert
	}
	v, ok, err := s.Settings.Get(ctx, "router.host")
	if err != nil || !ok || v != "192.168.88.2" {
		t.Fatalf("Get = %q %v %v", v, ok, err)
	}
	if err := s.Settings.SetSecret(ctx, "router.password", "hunter2"); err != nil {
		t.Fatal(err)
	}
	raw, _, err := s.Settings.Get(ctx, "router.password")
	if err != nil || raw == "hunter2" {
		t.Fatalf("secret stored in clear: %q (err %v)", raw, err)
	}
	sec, ok, err := s.Settings.GetSecret(ctx, "router.password")
	if err != nil || !ok || sec != "hunter2" {
		t.Fatalf("GetSecret = %q %v %v", sec, ok, err)
	}
}

func TestStoreUsersAndSessions(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	if n, err := s.Users.Count(ctx); err != nil || n != 0 {
		t.Fatalf("Count = %d %v", n, err)
	}
	u, err := s.Users.Create(ctx, "ajay", "hash1")
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == 0 || u.Role != "admin" || u.TOTPEnabled {
		t.Fatalf("Create = %+v", u)
	}
	got, ok, err := s.Users.GetByName(ctx, "ajay")
	if err != nil || !ok || got.PasswordHash != "hash1" {
		t.Fatalf("GetByName = %+v %v %v", got, ok, err)
	}
	tok, err := s.Sessions.Create(ctx, u.ID, time.Hour)
	if err != nil || len(tok) != 64 {
		t.Fatalf("session Create = %q %v", tok, err)
	}
	sess, ok, err := s.Sessions.Get(ctx, tok)
	if err != nil || !ok || sess.UserID != u.ID {
		t.Fatalf("session Get = %+v %v %v", sess, ok, err)
	}
	expired, err := s.Sessions.Create(ctx, u.ID, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Sessions.Get(ctx, expired); ok {
		t.Fatal("expired session must not resolve")
	}
	if err := s.Sessions.Delete(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Sessions.Get(ctx, tok); ok {
		t.Fatal("deleted session must not resolve")
	}
	// TOTP secret round-trips encrypted.
	if err := s.Users.SetTOTPSecret(ctx, u.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	sec, ok, err := s.Users.TOTPSecret(ctx, u.ID)
	if err != nil || !ok || sec != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("TOTPSecret = %q %v %v", sec, ok, err)
	}
	got, _, _ = s.Users.GetByName(ctx, "ajay")
	if !got.TOTPEnabled {
		t.Fatal("TOTPEnabled must be true once a secret is set")
	}
	if err := s.Users.ClearTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Users.TOTPSecret(ctx, u.ID); ok {
		t.Fatal("cleared TOTP secret must be gone")
	}
}

// TestStoreSessionsDeleteForUser exercises the delete-all-for-user
// primitives added for password-change session invalidation (Task 9 review,
// Task 10 controller addition): DeleteForUserExcept keeps one session alive
// while killing the rest, and DeleteForUser is the full-invalidation
// fallback — neither touches another user's sessions.
func TestStoreSessionsDeleteForUser(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	u, err := s.Users.Create(ctx, "ajay", "hash1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Users.Create(ctx, "sam", "hash2")
	if err != nil {
		t.Fatal(err)
	}
	keep, err := s.Sessions.Create(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	doomed, err := s.Sessions.Create(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	untouched, err := s.Sessions.Create(ctx, other.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.Sessions.DeleteForUserExcept(ctx, u.ID, keep)
	if err != nil || n != 1 {
		t.Fatalf("DeleteForUserExcept = %d %v", n, err)
	}
	if _, ok, _ := s.Sessions.Get(ctx, keep); !ok {
		t.Fatal("the kept session must still resolve")
	}
	if _, ok, _ := s.Sessions.Get(ctx, doomed); ok {
		t.Fatal("the other session for the same user must be gone")
	}
	if _, ok, _ := s.Sessions.Get(ctx, untouched); !ok {
		t.Fatal("a different user's session must be untouched")
	}
	if err := s.Sessions.DeleteForUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Sessions.Get(ctx, keep); ok {
		t.Fatal("DeleteForUser must remove every session for the user, including the survivor above")
	}
	if _, ok, _ := s.Sessions.Get(ctx, untouched); !ok {
		t.Fatal("DeleteForUser must not touch a different user's sessions")
	}
}

func TestStoreDevicesUpsert(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	d1, created, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:01", Hostname: "phone", Vendor: "Apple, Inc.", At: t0})
	if err != nil || !created || d1.ID == 0 {
		t.Fatalf("first upsert = %+v %v %v", d1, created, err)
	}
	d2, created, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:01", At: t0.Add(time.Minute)})
	if err != nil || created {
		t.Fatalf("second upsert created=%v err=%v", created, err)
	}
	if d2.ID != d1.ID || !d2.LastSeen.Equal(t0.Add(time.Minute)) || d2.Hostname != "phone" {
		t.Fatalf("second upsert = %+v (hostname must stick when the new observation has none)", d2)
	}
	if err := s.Devices.Rename(ctx, d1.ID, "Ajay's phone"); err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.SetOnline(ctx, d1.ID, true); err != nil {
		t.Fatal(err)
	}
	online, total, err := s.Devices.Counts(ctx)
	if err != nil || online != 1 || total != 1 {
		t.Fatalf("Counts = %d/%d %v", online, total, err)
	}
	yes := true
	list, err := s.Devices.List(ctx, DeviceFilter{Online: &yes})
	if err != nil || len(list) != 1 || list[0].Name != "Ajay's phone" {
		t.Fatalf("List = %+v %v", list, err)
	}
	no := false
	if list, _ := s.Devices.List(ctx, DeviceFilter{Online: &no}); len(list) != 0 {
		t.Fatalf("offline filter = %+v", list)
	}
}

func TestStoreAlarmDedupe(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	at := time.Unix(1_756_000_000, 0)
	a1, raised, err := s.Alarms.Raise(ctx, NewAlarm{Type: "wan_down", DedupeKey: "wan", At: at, Payload: map[string]string{"interface": "ether1"}})
	if err != nil || !raised || a1.ID == 0 || a1.State != "new" {
		t.Fatalf("first raise = %+v %v %v", a1, raised, err)
	}
	if _, raised, err = s.Alarms.Raise(ctx, NewAlarm{Type: "wan_down", DedupeKey: "wan", At: at.Add(time.Minute)}); err != nil || raised {
		t.Fatalf("duplicate open alarm must be suppressed: raised=%v err=%v", raised, err)
	}
	acked, err := s.Alarms.Ack(ctx, a1.ID)
	if err != nil || acked.State != "acknowledged" {
		t.Fatalf("Ack = %+v %v", acked, err)
	}
	if _, raised, err = s.Alarms.Raise(ctx, NewAlarm{Type: "wan_down", DedupeKey: "wan", At: at.Add(2 * time.Minute)}); err != nil || !raised {
		t.Fatalf("raise after ack must fire: raised=%v err=%v", raised, err)
	}
	if n, err := s.Alarms.CountNew(ctx); err != nil || n != 1 {
		t.Fatalf("CountNew = %d %v", n, err)
	}
	list, err := s.Alarms.List(ctx, AlarmFilter{State: "new"})
	if err != nil || len(list) != 1 {
		t.Fatalf("List new = %+v %v", list, err)
	}
}

// TestStoreAlarmAckOpen pins AckOpen's primitive: it acknowledges only the
// row matching (type, dedupe_key, state='new'), leaving a different type or
// a different key untouched, and is a no-op once nothing is left "new" (the
// engine calls it unconditionally before raising a paired alarm's
// counterpart, so it must tolerate "nothing to close").
func TestStoreAlarmAckOpen(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	at := time.Unix(1_756_000_000, 0)
	a1, raised, err := s.Alarms.Raise(ctx, NewAlarm{Type: "device_offline", DedupeKey: "AA:BB+offline", At: at})
	if err != nil || !raised {
		t.Fatalf("raise = %+v %v", raised, err)
	}
	if n, err := s.Alarms.AckOpen(ctx, "device_offline", "other+offline"); err != nil || n != 0 {
		t.Fatalf("AckOpen wrong dedupe key = %d %v, want 0 rows", n, err)
	}
	if n, err := s.Alarms.AckOpen(ctx, "device_online", "AA:BB+offline"); err != nil || n != 0 {
		t.Fatalf("AckOpen wrong type = %d %v, want 0 rows", n, err)
	}
	n, err := s.Alarms.AckOpen(ctx, "device_offline", "AA:BB+offline")
	if err != nil || n != 1 {
		t.Fatalf("AckOpen = %d %v, want 1 row acknowledged", n, err)
	}
	a, ok, err := s.Alarms.Get(ctx, a1.ID)
	if err != nil || !ok || a.State != "acknowledged" {
		t.Fatalf("alarm after AckOpen = %+v %v %v, want state=acknowledged", a, ok, err)
	}
	if n, err := s.Alarms.AckOpen(ctx, "device_offline", "AA:BB+offline"); err != nil || n != 0 {
		t.Fatalf("second AckOpen = %d %v, want 0 (nothing left new)", n, err)
	}
}

// TestStoreAlarmAckUnknownIDIsErrNotFound pins P19: Ack on an id that was
// never raised returns an error satisfying errors.Is(err, store.ErrNotFound)
// — the sentinel internal/api's handleAlarmAck switches on — not a bare
// Go-ism a caller would have to string-match.
func TestStoreAlarmAckUnknownIDIsErrNotFound(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	if _, err := s.Alarms.Ack(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Ack unknown id error = %v, want errors.Is(err, ErrNotFound)", err)
	}
}

func TestStoreEventsAndIfaceMetrics(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	if err := s.Events.Append(ctx, "poll_error", map[string]string{"source": "leases"}); err != nil {
		t.Fatal(err)
	}
	evs, err := s.Events.List(ctx, 10, 0)
	if err != nil || len(evs) != 1 || evs[0].Type != "poll_error" {
		t.Fatalf("events = %+v %v", evs, err)
	}
	t0 := time.Unix(1_756_000_000, 0)
	if err := s.Metrics.InsertIfaceRates(ctx, t0, "ether1", 1000, 2000); err != nil {
		t.Fatal(err)
	}
	if err := s.Metrics.InsertIfaceRates(ctx, t0.Add(5*time.Second), "ether1", 1500, 2500); err != nil {
		t.Fatal(err)
	}
	pts, err := s.Metrics.IfaceSeries(ctx, "ether1", t0)
	if err != nil || len(pts) != 2 || pts[1].RxBps != 1500 {
		t.Fatalf("series = %+v %v", pts, err)
	}
}

// seedDatabase writes dir/amberwall.db at schema version n, applying
// migrations[:n] as migrate0013_test.go does, then runs extra. Nothing else
// is written: no store.cipher_version and no store.binary_version, so an Open
// that writes anything at all changes the file.
func seedDatabase(t *testing.T, dir string, n int, extra ...string) {
	t.Helper()
	ctx := context.Background()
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
	for i := range n {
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
	for _, q := range extra {
		if _, err := seed.ExecContext(ctx, q); err != nil {
			t.Fatalf("seeding %q: %v", q, err)
		}
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
}

// newerDatabase is seedDatabase's extra for a database that a newer Amberwall,
// 0.2.0, has migrated two versions past this binary.
func newerDatabase() []string {
	return []string{
		fmt.Sprintf(`INSERT INTO schema_migrations (version, applied_at) VALUES (%d, 1), (%d, 1)`,
			len(migrations)+1, len(migrations)+2),
		`INSERT INTO settings (key, value) VALUES ('store.binary_version', '0.2.0')`,
	}
}

// fileHash is the SHA-256 of the file at path.
func fileHash(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// pinBackupClock pins the clock that names the daily backups and the copies
// made before a migration.
func pinBackupClock(t *testing.T, at time.Time) {
	t.Helper()
	old := backupClock
	backupClock = func() time.Time { return at }
	t.Cleanup(func() { backupClock = old })
}

// backupNames lists dir/backups, sorted by name.
func backupNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// TestANewerDatabaseIsRefusedAndItsFileIsUnchanged is O7's failing first test
// (launch-safety spec). migrate ran from the database's version up to the
// binary's, so a database that a newer Amberwall had migrated skipped the
// loop, and this binary went on to run on a schema it does not know. The
// seeded database has no store.cipher_version row, so an Open that went on
// would write one, and the file's hash would change.
func TestANewerDatabaseIsRefusedAndItsFileIsUnchanged(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	seedDatabase(t, dir, len(migrations), newerDatabase()...)
	db := filepath.Join(dir, "amberwall.db")
	before := fileHash(t, db)
	st, err := Open(ctx, dir, make([]byte, 32))
	if err == nil {
		_ = st.Close()
		t.Errorf("Open opened a database at version %d, newer than the %d this binary knows",
			len(migrations)+2, len(migrations))
	}
	if after := fileHash(t, db); after != before {
		t.Errorf("the database file changed: SHA-256 %s before Open, %s after", before, after)
	}
}

// TestAnOlderDatabaseIsCopiedBeforeItIsMigrated is O7: Open copies a database
// with migrations pending into backups/ before it migrates it, as
// amberwall-v<have>-before-v<know>-<UTC>.db at mode 0600, with no .tmp file
// left. The copy is a whole database at the old version, holding the
// household's data.
func TestAnOlderDatabaseIsCopiedBeforeItIsMigrated(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	seedDatabase(t, dir, 12, `INSERT INTO settings (key, value) VALUES ('marker', 'before the upgrade')`)
	pinBackupClock(t, time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC))
	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatalf("Open on a v12 database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	path := filepath.Join(dir, "backups", fmt.Sprintf("amberwall-v0012-before-v%04d-20261002-090000.db", len(migrations)))
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("no copy before migrating: %v; backups/ holds %v", err, backupNames(t, dir))
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("the copy's mode = %v, want 0600", fi.Mode().Perm())
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the copy's .tmp file is still there (stat: %v)", err)
	}
	cp, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cp.Close() }()
	var have int
	if err := cp.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&have); err != nil {
		t.Fatalf("the copy does not open as a database: %v", err)
	}
	if have != 12 {
		t.Errorf("the copy's schema version = %d, want 12, the version before the migration", have)
	}
	var marker string
	if err := cp.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'marker'`).Scan(&marker); err != nil || marker != "before the upgrade" {
		t.Errorf("the copy's marker = %q (%v), want the seeded value", marker, err)
	}
}

// TestNoCopyIsMadeOfAFreshOrUpToDateDatabase is O7's AND, one row per term: a
// database is copied only when it has a version, so it is not new, and that
// version is older than the binary's.
func TestNoCopyIsMadeOfAFreshOrUpToDateDatabase(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(t *testing.T, dir string)
	}{
		{"a fresh database", func(*testing.T, string) {}},
		{"an up-to-date database", func(t *testing.T, dir string) { seedDatabase(t, dir, len(migrations)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.seed(t, dir)
			st, err := Open(context.Background(), dir, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			_ = st.Close()
			if names := backupNames(t, dir); len(names) != 0 {
				t.Errorf("backups/ = %v, want no copy", names)
			}
		})
	}
}

// TestAFailedCopyRefusesTheMigrationAndChangesNothing is O7: when the copy
// cannot be written, here into a backups/ directory that takes no new file,
// Open refuses, migrates nothing, and leaves the database as it was.
func TestAFailedCopyRefusesTheMigrationAndChangesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write into a read-only directory")
	}
	ctx := context.Background()
	dir := t.TempDir()
	seedDatabase(t, dir, 12)
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(backups, 0o700) })
	db := filepath.Join(dir, "amberwall.db")
	before := fileHash(t, db)
	st, err := Open(ctx, dir, make([]byte, 32))
	if err == nil {
		_ = st.Close()
		t.Error("Open migrated a database it could not copy first")
	}
	if after := fileHash(t, db); after != before {
		t.Errorf("the database file changed: SHA-256 %s before Open, %s after", before, after)
	}
}

// TestTheNewestThreeCopiesBeforeMigratingAreKept is O7's rotation: Open keeps
// the newest 3 copies made before a migration, newest by the time in the
// name, and leaves the daily backups alone. The oldest copy has the highest
// version, so its name sorts last: a rotation by name would keep it.
func TestTheNewestThreeCopiesBeforeMigratingAreKept(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	seedDatabase(t, dir, 12)
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	know := len(migrations)
	oldest := fmt.Sprintf("amberwall-v0013-before-v%04d-20260801-000000.db", know)
	earlier := []string{
		fmt.Sprintf("amberwall-v0011-before-v%04d-20260902-000000.db", know),
		fmt.Sprintf("amberwall-v0012-before-v%04d-20260903-000000.db", know),
		"amberwall-20260701-000000.db", // a daily backup, older than every copy
	}
	for _, name := range append([]string{oldest}, earlier...) {
		if err := os.WriteFile(filepath.Join(backups, name), []byte("an earlier copy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pinBackupClock(t, time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC))
	st, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	want := append(slices.Clone(earlier), fmt.Sprintf("amberwall-v0012-before-v%04d-20261002-090000.db", know))
	slices.Sort(want)
	if got := backupNames(t, dir); !slices.Equal(got, want) {
		t.Errorf("backups/ = %v, want %v", got, want)
	}
}

// TestOpenRecordsTheBinaryVersion is O7: a successful Open records the
// release of Amberwall that opened the database, so a later, older release's
// refusal can name it.
func TestOpenRecordsTheBinaryVersion(t *testing.T) {
	old := version.Version
	version.Version = "0.1.0-test"
	t.Cleanup(func() { version.Version = old })
	st := testStore(t)
	got, ok, err := st.Settings.Get(context.Background(), "store.binary_version")
	if err != nil || !ok || got != "0.1.0-test" {
		t.Errorf("store.binary_version = %q (found %v, %v), want %q", got, ok, err, "0.1.0-test")
	}
}

// TestANewerDatabaseErrorCarriesTheVersions is O7: the refusal of a newer
// database carries its version, the binary's, and the release that last
// opened it, or none when no release recorded itself.
func TestANewerDatabaseErrorCarriesTheVersions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		extra  []string
		binary string
	}{
		{"a release recorded itself", newerDatabase(), "0.2.0"},
		{"no release recorded itself", newerDatabase()[:1], ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			seedDatabase(t, dir, len(migrations), tc.extra...)
			st, err := Open(context.Background(), dir, make([]byte, 32))
			if err == nil {
				_ = st.Close()
			}
			var newer *NewerDatabaseError
			if !errors.As(err, &newer) {
				t.Fatalf("Open = %v, want a *NewerDatabaseError", err)
			}
			want := NewerDatabaseError{Have: len(migrations) + 2, Know: len(migrations), Binary: tc.binary}
			if *newer != want {
				t.Errorf("the refusal = %+v, want %+v", *newer, want)
			}
		})
	}
}

// TestAFailedCopyIsAPreMigrationCopyErrorWithTheSystemsReason is O7: the
// refusal to migrate carries why the copy failed, in the system's own terms,
// so serve's sentence can give the reason.
func TestAFailedCopyIsAPreMigrationCopyErrorWithTheSystemsReason(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write into a read-only directory")
	}
	dir := t.TempDir()
	seedDatabase(t, dir, 12)
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(backups, 0o700) })
	st, err := Open(context.Background(), dir, make([]byte, 32))
	if err == nil {
		_ = st.Close()
	}
	var failed *PreMigrationCopyError
	if !errors.As(err, &failed) {
		t.Fatalf("Open = %v, want a *PreMigrationCopyError", err)
	}
	if !errors.Is(failed.Err, fs.ErrPermission) {
		t.Errorf("the copy failed with %v, want the system's permission error", failed.Err)
	}
}

// TestReadOnlyOpensOnlyAnUpToDateDatabaseAndWritesNothing is O7's ReadOnly: it
// migrates nothing, so it refuses a database with migrations pending, and a
// newer one as Open does; it opens an up-to-date one; and in every case the
// file is as it was and no copy is made. The databases have no
// store.cipher_version and no store.binary_version, so any of Open's own
// writes would change them.
func TestReadOnlyOpensOnlyAnUpToDateDatabaseAndWritesNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		extra   []string
		check   func(t *testing.T, err error)
	}{
		{"migrations pending", 12, nil, func(t *testing.T, err error) {
			if !errors.Is(err, ErrMigrationsPending) {
				t.Errorf("Open = %v, want ErrMigrationsPending", err)
			}
		}},
		{"a newer database", len(migrations), newerDatabase(), func(t *testing.T, err error) {
			var newer *NewerDatabaseError
			if !errors.As(err, &newer) {
				t.Errorf("Open = %v, want a *NewerDatabaseError", err)
			}
		}},
		{"an up-to-date database", len(migrations), nil, func(t *testing.T, err error) {
			if err != nil {
				t.Errorf("Open = %v, want the store", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			seedDatabase(t, dir, tc.version, tc.extra...)
			db := filepath.Join(dir, "amberwall.db")
			before := fileHash(t, db)
			st, err := Open(context.Background(), dir, make([]byte, 32), ReadOnly())
			tc.check(t, err)
			if err == nil {
				_ = st.Close()
			}
			if after := fileHash(t, db); after != before {
				t.Errorf("the database file changed: SHA-256 %s before Open, %s after", before, after)
			}
			if names := backupNames(t, dir); len(names) != 0 {
				t.Errorf("backups/ = %v, want no copy", names)
			}
		})
	}
}

// TestReadOnlyMakesNoDatabaseWhereThereIsNone is O7's ReadOnly in a data
// directory with no database: it refuses, and leaves no file behind that a
// later start would take for the household's database.
func TestReadOnlyMakesNoDatabaseWhereThereIsNone(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(context.Background(), dir, make([]byte, 32), ReadOnly())
	if err == nil {
		_ = st.Close()
		t.Fatal("ReadOnly opened a database that does not exist")
	}
	if want := "store: there is no database in " + dir; err.Error() != want {
		t.Errorf("Open = %q, want %q", err, want)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("ReadOnly left %s in a directory with no database", e.Name())
	}
}

// TestAReadOnlyStoreTakesNoWrite is O7's ReadOnly as SQLite enforces it: a
// store opened read-only refuses a write, so nothing that runs beside a
// running server can change its database by mistake.
func TestAReadOnlyStoreTakesNoWrite(t *testing.T) {
	dir := t.TempDir()
	seedDatabase(t, dir, len(migrations))
	st, err := Open(context.Background(), dir, make([]byte, 32), ReadOnly())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Settings.Set(context.Background(), "marker", "written"); err == nil {
		t.Error("a store opened read-only took a write")
	}
}

// TestPreMigrationCopyIsTheNewestCopyOfThatVersion pins the copy that the
// command putting one back will use (docs spec §6.8: no message names it
// now): the newest copy Open saved of a database at the given version, by
// the time in its name, and never a copy of another version, a daily backup
// or a copy still being written.
func TestPreMigrationCopyIsTheNewestCopyOfThatVersion(t *testing.T) {
	dir := t.TempDir()
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"amberwall-v0014-before-v0016-20261101-090000.db", // the newest copy of version 14
		"amberwall-v0014-before-v0015-20261001-090000.db",
		"amberwall-v0014-before-v0016-20261201-090000.db.tmp",
		"amberwall-v0015-before-v0016-20261215-090000.db",
		"amberwall-20261231-090000.db",
	} {
		if err := os.WriteFile(filepath.Join(backups, name), []byte("a copy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := filepath.Join(backups, "amberwall-v0014-before-v0016-20261101-090000.db")
	if got := PreMigrationCopy(dir, 14); got != want {
		t.Errorf("PreMigrationCopy(dir, 14) = %q, want %q", got, want)
	}
	if got := PreMigrationCopy(dir, 13); got != "" {
		t.Errorf("PreMigrationCopy(dir, 13) = %q, want none", got)
	}
}
