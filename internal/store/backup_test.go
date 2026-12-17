package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBackupCreatesAndRotates(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	dir := t.TempDir()
	s, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Settings.Set(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := s.Backup(ctx, 2); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond) // distinct timestamped names
	}
	backupsDir := filepath.Join(dir, "backups")
	entries, err := os.ReadDir(backupsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("backups = %d, want 2 (rotation keep=2)", len(entries))
	}
	var newest string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("a successful Backup left a .tmp file behind: %s", e.Name())
		}
		if e.Name() > newest {
			newest = e.Name()
		}
	}
	// The newest rotated file is itself a complete, readable SQLite database
	// — opened read-only, independently of the live store (the previous
	// version of this test reopened the *original* database at dir, never a
	// file under dir/backups, so it never actually exercised a backup file).
	backupPath := filepath.Join(backupsDir, newest)
	bdb, err := sql.Open("sqlite", "file:"+backupPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bdb.Close() }()
	var check string
	if err := bdb.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil {
		t.Fatalf("integrity_check: %v", err)
	}
	if check != "ok" {
		t.Fatalf("integrity_check = %q, want ok", check)
	}
	var v string
	if err := bdb.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'k'`).Scan(&v); err != nil || v != "v" {
		t.Fatalf("backup content: value = %q, err = %v", v, err)
	}
	// A backup is itself a readable database.
	b, err := Open(ctx, dir, key) // sanity: original still opens
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
}

// TestBackupIntoADataDirectoryWhosePathHoldsAQuote is owner's-list 4: the
// daily backup built VACUUM INTO with Sprintf, so one quote in the data
// directory's path broke it every day, though the bound form works: Snapshot
// below and the pre-migration copy (premigration.go) already use it.
func TestBackupIntoADataDirectoryWhosePathHoldsAQuote(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	dir := filepath.Join(t.TempDir(), "ajay's data")
	st, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatalf("opening a store in a directory whose path holds a quote = %v: a bigger finding than this task — stop and report, no workaround", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Settings.Set(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := st.Backup(ctx, 3); err != nil {
		t.Fatalf("the daily backup = %v, want it to survive a quote in the data directory's path", err)
	}
	// The snapshot the quote path produced opens read-only and holds the data.
	entries, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	var snaps []string
	for _, e := range entries {
		if _, _, ok := backupTimestamp(e.Name()); ok {
			snaps = append(snaps, e.Name())
		}
	}
	if len(snaps) != 1 {
		t.Fatalf("backups = %v, want the one Backup just wrote", snaps)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "backups", snaps[0])+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var v string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'k'`).Scan(&v); err != nil {
		t.Fatalf("reading the snapshot back = %v", err)
	}
	if v != "v" {
		t.Errorf("the snapshot holds settings value %q, want the written row", v)
	}
}

// TestSnapshotIntoAPathHoldingAQuote is the review-focus pin: the CLI
// backup's VACUUM INTO is already bound (backup.go:144); a future cleanup
// must not revert it for symmetry with the old comment.
func TestSnapshotIntoAPathHoldingAQuote(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	st, err := Open(ctx, t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Settings.Set(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ajay's snapshot.db")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st.Snapshot(ctx, path); err != nil {
		t.Fatalf("Snapshot = %v, want the bound form to take a quoted path", err)
	}
}

// TestBackupIgnoresStrayTmpFiles plants a stray .tmp file — the kind of thing
// a crash between VACUUM INTO and the rename into place could leave behind —
// and checks the rotation sweep leaves it alone entirely: not counted toward
// keep-N, and never deleted. Backup does not opportunistically sweep stale
// .tmp files (that part of the fix is optional per the brief; we chose not
// to add it — see backup.go); it only ever counts/removes files matching the
// final amberwall-*.db pattern.
func TestBackupIgnoresStrayTmpFiles(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	dir := t.TempDir()
	s, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	backupsDir := filepath.Join(dir, "backups")
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(backupsDir, "amberwall-000.db.tmp")
	if err := os.WriteFile(stray, []byte("not a real backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := s.Backup(ctx, 1); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond) // distinct timestamped names
	}

	if _, err := os.Stat(stray); err != nil {
		t.Fatalf("stray .tmp file was touched by rotation: %v", err)
	}
	entries, err := os.ReadDir(backupsDir)
	if err != nil {
		t.Fatal(err)
	}
	var finals, tmps int
	for _, e := range entries {
		switch {
		case strings.HasSuffix(e.Name(), ".tmp"):
			tmps++
		case strings.HasSuffix(e.Name(), ".db"):
			finals++
		default:
			t.Fatalf("unexpected entry in backups/: %s", e.Name())
		}
	}
	if finals != 1 {
		t.Fatalf("final backups = %d, want 1 (keep=1 must apply only to final-named files)", finals)
	}
	if tmps != 1 {
		t.Fatalf(".tmp files in backups/ = %d, want 1 (the stray must not be counted or removed)", tmps)
	}
}

// TestBackupAppendsACounterWhenTheTargetExists is the M1 carry-forward
// (Task 28): backup filenames resolve to one-second granularity, so two
// backups requested within the same second used to collide. VACUUM INTO's
// own target (the .tmp path) was never the problem — it is renamed away
// each time — the collision lands on os.Rename's destination, and rename()
// replaces an existing file on POSIX without error, so the second backup
// silently clobbered the first rather than failing loudly. backupClock is
// pinned here so two real, sequential calls are guaranteed to land in the
// same second, rather than depending on the test happening to run fast
// enough for that to be true by luck.
func TestBackupAppendsACounterWhenTheTargetExists(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	dir := t.TempDir()
	s, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	fixed := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	oldClock := backupClock
	backupClock = func() time.Time { return fixed }
	defer func() { backupClock = oldClock }()

	if err := s.Backup(ctx, 14); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(ctx, 14); err != nil {
		t.Fatal(err)
	}

	backupsDir := filepath.Join(dir, "backups")
	entries, err := os.ReadDir(backupsDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 {
		t.Fatalf("two backups requested at the identical second must both survive as distinct files, got %v", names)
	}
	want, wantCounter := "amberwall-20260906-120000.db", "amberwall-20260906-120000-1.db"
	var haveWant, haveCounter bool
	for _, n := range names {
		haveWant = haveWant || n == want
		haveCounter = haveCounter || n == wantCounter
	}
	if !haveWant || !haveCounter {
		t.Fatalf("names = %v, want %q and %q", names, want, wantCounter)
	}
}

// TestBackupRotationOrdersByParsedTimestampNotString pins the boundary case
// from the gap (m2b.md:540): a plain string sort ranks "…-1.db" before
// "….db" ('-' is 0x2D, '.' is 0x2E), so the base file backupFilename writes
// first reads as newer than the "-1" sibling it writes microseconds later
// once it finds the base name already taken. backupClock is pinned twice,
// one second apart, to build that exact pair on purpose.
func TestBackupRotationOrdersByParsedTimestampNotString(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	dir := t.TempDir()
	s, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	oldClock := backupClock
	defer func() { backupClock = oldClock }()

	older := time.Date(2026, 9, 6, 11, 59, 59, 0, time.UTC)
	backupClock = func() time.Time { return older }
	if err := s.Backup(ctx, 3); err != nil { // amberwall-20260906-115959.db
		t.Fatal(err)
	}

	boundary := time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)
	backupClock = func() time.Time { return boundary }
	if err := s.Backup(ctx, 3); err != nil { // amberwall-20260906-120000.db
		t.Fatal(err)
	}
	// Same second again: the base name is taken, so this one is the "-1"
	// sibling — written after the base, so it is the true newest of the
	// three. Dropping keep to 1 forces the rotation boundary between it and
	// the other two.
	if err := s.Backup(ctx, 1); err != nil { // amberwall-20260906-120000-1.db, then rotate
		t.Fatal(err)
	}

	entries, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("after keep=1, backups/ = %v, want exactly one file", names)
	}
	if got := entries[0].Name(); got != "amberwall-20260906-120000-1.db" {
		t.Fatalf("kept %q, want the \"-1\" sibling (the true newest), not the base file a string sort favours", got)
	}
}

// TestTheDailyRotationNeverDeletesACopyMadeBeforeMigrating is O7: the copy
// Open makes before a migration is named outside backupNameRE, so the daily
// rotation neither counts it nor deletes it, however few dailies it keeps.
func TestTheDailyRotationNeverDeletesACopyMadeBeforeMigrating(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	seedDatabase(t, dir, 12)
	pinBackupClock(t, time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC))
	s, err := Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for _, day := range []int{3, 4} {
		pinBackupClock(t, time.Date(2026, 10, day, 9, 0, 0, 0, time.UTC))
		if err := s.Backup(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"amberwall-20261004-090000.db",
		fmt.Sprintf("amberwall-v0012-before-v%04d-20261002-090000.db", len(migrations))}
	if got := backupNames(t, dir); !slices.Equal(got, want) {
		t.Errorf("backups/ = %v, want %v: the newest daily and the copy made before migrating", got, want)
	}
}
