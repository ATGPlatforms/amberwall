package store

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// preMigrationKeep is how many copies made before a migration are kept
// (launch-safety spec O7, decisions DS2).
const preMigrationKeep = 3

// preMigrationNameRE matches a copy Open made before a migration:
// amberwall-v<from>-before-v<to>-<UTC timestamp>.db. backupNameRE never
// matches one, so the daily rotation never deletes it.
var preMigrationNameRE = regexp.MustCompile(`^amberwall-v(\d{4})-before-v(\d{4})-(\d{8}-\d{6})\.db$`)

// parseCopyName reads a copy's name: the schema version it was copied from
// and the time it was made. ok is false for any other name.
func parseCopyName(name string) (from int, at time.Time, ok bool) {
	m := preMigrationNameRE.FindStringSubmatch(name)
	if m == nil {
		return 0, time.Time{}, false
	}
	at, err := time.Parse("20060102-150405", m[3])
	if err != nil {
		return 0, time.Time{}, false
	}
	from, err = strconv.Atoi(m[1])
	if err != nil {
		return 0, time.Time{}, false
	}
	return from, at, true
}

// copyBeforeMigrating writes a consistent copy of the database, at schema
// version from, into dir/backups before migrate takes it to version to, and
// keeps the newest preMigrationKeep copies (launch-safety spec O7). The copy's
// file is made first, at mode 0600, so nobody else can read it while it is
// written, and a directory that takes no new file fails here with the
// system's own reason.
func copyBeforeMigrating(ctx context.Context, db *sql.DB, dir string, from, to int) error {
	backups := filepath.Join(dir, "backups")
	if err := os.MkdirAll(backups, 0o700); err != nil {
		return err
	}
	final := filepath.Join(backups, fmt.Sprintf("amberwall-v%04d-before-v%04d-%s.db",
		from, to, backupClock().Format("20060102-150405")))
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// VACUUM INTO writes a consistent snapshot into an empty file. Its target
	// is a bound parameter, so no path needs quoting.
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := rotatePreMigrationCopies(backups); err != nil {
		slog.Warn("could not remove an old copy made before a migration", "err", err)
	}
	return nil
}

// rotatePreMigrationCopies deletes all but the newest preMigrationKeep copies
// in backups, newest by the time in the name. Of two copies made in the same
// second, the one from the higher version was made later.
func rotatePreMigrationCopies(backups string) error {
	entries, err := os.ReadDir(backups)
	if err != nil {
		return err
	}
	type copyFile struct {
		name string
		from int
		at   time.Time
	}
	var copies []copyFile
	for _, e := range entries {
		if from, at, ok := parseCopyName(e.Name()); ok {
			copies = append(copies, copyFile{name: e.Name(), from: from, at: at})
		}
	}
	sort.Slice(copies, func(i, j int) bool {
		if !copies[i].at.Equal(copies[j].at) {
			return copies[i].at.After(copies[j].at)
		}
		return copies[i].from > copies[j].from
	})
	for i, c := range copies {
		if i >= preMigrationKeep {
			if err := os.Remove(filepath.Join(backups, c.name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// PreMigrationCopy is the path of the newest copy that Open saved in
// dir/backups of a database at schema version from, before migrating it, or
// "" when there is none. Nothing names it yet: the command that puts a
// copy back ships with the first migration after 0.1.0 (docs spec §6.8).
func PreMigrationCopy(dir string, from int) string {
	backups := filepath.Join(dir, "backups")
	entries, err := os.ReadDir(backups)
	if err != nil {
		return ""
	}
	var newest string
	var newestAt time.Time
	for _, e := range entries {
		v, at, ok := parseCopyName(e.Name())
		if ok && v == from && (newest == "" || at.After(newestAt)) {
			newest, newestAt = e.Name(), at
		}
	}
	if newest == "" {
		return ""
	}
	return filepath.Join(backups, newest)
}
