package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// backupClock is Backup's wall clock; overridden in tests so two calls can
// be pinned to the same second deterministically; rather than depending on
// two real calls happening to land in the same second by luck.
var backupClock = func() time.Time { return time.Now().UTC() }

// backupFilename returns a name based on now that does not already exist in
// dir, appending "-N" (N = 1, 2, ...) when the plain timestamp is already
// taken. Two backups requested within the same second used to collide:
// VACUUM INTO's own target (a .tmp path) was never the problem — it is
// renamed away on every success — but os.Rename's destination was, since
// rename() replaces an existing file on POSIX without error, so the second
// backup silently clobbered the first rather than failing loudly (M1
// carry-forward, Task 28).
func backupFilename(dir string, now time.Time) (string, error) {
	base := "amberwall-" + now.Format("20060102-150405")
	name := base + ".db"
	for n := 1; ; n++ {
		_, err := os.Stat(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return name, nil
		}
		if err != nil {
			return "", err
		}
		name = fmt.Sprintf("%s-%d.db", base, n)
	}
}

// backupNameRE matches a rotation-eligible name (P15): amberwall-<UTC
// timestamp>[-<counter>].db. Anything that does not match — a stray .tmp
// file included — never becomes a rotation candidate.
var backupNameRE = regexp.MustCompile(`^amberwall-(\d{8}-\d{6})(?:-(\d+))?\.db$`)

// backupTimestamp parses a backup file's sort key from its name: the instant
// baked into it, and — for the rare same-second collision — the counter
// suffix backupFilename appends, as the tiebreaker between two backups a
// one-second name cannot otherwise tell apart. ok is false for a name
// rotation must never delete: it does not match the shape above, or its
// timestamp half does not parse (P15).
func backupTimestamp(name string) (t time.Time, counter int, ok bool) {
	m := backupNameRE.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, 0, false
	}
	t, err := time.Parse("20060102-150405", m[1])
	if err != nil {
		return time.Time{}, 0, false
	}
	if m[2] != "" {
		n, err := strconv.Atoi(m[2])
		if err != nil {
			return time.Time{}, 0, false
		}
		counter = n
	}
	return t, counter, true
}

// Backup writes an online snapshot (VACUUM INTO) to <dir>/backups and keeps
// only the newest `keep` files (master §14: nightly backup, 14 kept).
//
// VACUUM INTO targets a temporary name first and is renamed into place only
// once it has fully succeeded (review, Task 3 F1): a partial failure (disk
// full, process killed mid-write) then never leaves a corrupt file under the
// final amberwall-<timestamp>.db name, where the rotation sweep below would
// count it as a real backup and could evict a good one to make room. Stray
// .tmp files are simply left alone by that sweep — it only ever matches the
// final ".db" suffix — rather than opportunistically cleaned up here; that
// sweep is optional per the fix and out of scope for this method.
func (s *Store) Backup(ctx context.Context, keep int) error {
	dir := filepath.Join(s.dir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name, err := backupFilename(dir, backupClock())
	if err != nil {
		return err
	}
	final := filepath.Join(dir, name)
	tmp := final + ".tmp"
	// VACUUM INTO takes its target as a bound parameter, as Snapshot below
	// and the pre-migration copy (premigration.go) already do, so a data
	// directory whose path holds a quote is no error.
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp) // best-effort: VACUUM INTO may have written a partial file
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type backupFile struct {
		name    string
		t       time.Time
		counter int
	}
	var backups []backupFile
	for _, e := range entries {
		t, counter, ok := backupTimestamp(e.Name())
		if !ok {
			continue // not a rotation candidate: rotation never touches it (P15)
		}
		backups = append(backups, backupFile{name: e.Name(), t: t, counter: counter})
	}
	sort.Slice(backups, func(i, j int) bool {
		if !backups[i].t.Equal(backups[j].t) {
			return backups[i].t.After(backups[j].t) // newest first
		}
		return backups[i].counter > backups[j].counter // same second: the higher counter was written later
	})
	for i, b := range backups {
		if i >= keep {
			if err := os.Remove(filepath.Join(dir, b.name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Snapshot writes a consistent copy of the database into path, an empty file
// the caller has made with the mode it wants: VACUUM INTO writes into an
// empty file and leaves its mode alone. A store opened ReadOnly takes one
// beside a running server; the copy holds every transaction committed when it
// began, those still in the -wal file too (launch-safety spec O8).
func (s *Store) Snapshot(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// SchemaVersion is the database's schema version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	return schemaVersion(ctx, s.db)
}
