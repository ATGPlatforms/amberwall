//go:build unix

package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/version"
)

// tarEntry is one member of a backup made by hand.
type tarEntry struct {
	name     string
	body     []byte
	typeflag byte // tar.TypeReg when 0
	linkname string
}

// tarOf writes entries as a tar.
func tarOf(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.body)), Typeflag: e.typeflag,
			Linkname: e.linkname, ModTime: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// snapshotOf is the database in dir as a backup holds it: a copy made with
// VACUUM INTO, which SQLite writes as one file.
func snapshotOf(t *testing.T, dir string) []byte {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "amberwall.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if _, err := db.Exec(`VACUUM INTO ?`, path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// specManifest is the manifest of the spec's example: a backup made on
// 2026-10-01 by Amberwall 0.1.0, of the router at 192.168.88.1, under
// fixtureKey.
func specManifest() backupManifest {
	sum := sha256.Sum256(fixtureKey)
	return backupManifest{Created: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC), AmberwallVersion: "0.1.0",
		RouterHost: "192.168.88.1", KeySHA256: hex.EncodeToString(sum[:])}
}

// backupOf is the backup of the data directory dir, made by hand as
// `amberwalld backup` makes one (launch-safety spec O8): MANIFEST.json, which
// is m with the database's schema version, a copy of the database, and
// master.key, config.yaml and tls/ when dir holds them.
func backupOf(t *testing.T, dir string, m backupManifest) []tarEntry {
	t.Helper()
	m.SchemaVersion = schemaOf(t, dir)
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	entries := []tarEntry{{name: "MANIFEST.json", body: manifest}, {name: "amberwall.db", body: snapshotOf(t, dir)}}
	for _, name := range []string{"master.key", "config.yaml", "tls/cert.pem", "tls/key.pem"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, tarEntry{name: name, body: b})
	}
	return entries
}

// restoreBackup runs `amberwalld restore` on dir with input on standard input,
// and returns what it said on standard output and standard error, and its
// exit status.
func restoreBackup(t *testing.T, dir string, input []byte) (stdout, stderr string, code int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "amberwall-backup.tar")
	if err := os.WriteFile(path, input, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return restoreFrom(dir, f)
}

// restoreFrom runs `amberwalld restore` on dir with f as standard input.
func restoreFrom(dir string, f *os.File) (stdout, stderr string, code int) {
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	var out, errOut bytes.Buffer
	code = run([]string{"restore", "--data-dir", dir}, &out, &errOut)
	return out.String(), errOut.String(), code
}

// TestRestoreRefusesAndLeavesTheDirectoryAsItWas is O8's restore refusals,
// one row each, in the spec's words: a terminal; the lock held; a data
// directory with anything in it; a name a backup doesn't hold, which takes in
// every path out of the data directory and every kind of member but a file;
// a newer schema, in O7's words; a key that doesn't open the database; and no
// key at all. Each leaves the data directory, and the one around it, as they
// were.
func TestRestoreRefusesAndLeavesTheDirectoryAsItWas(t *testing.T) {
	old := version.Version
	version.Version = "0.1.0"
	t.Cleanup(func() { version.Version = old })
	know := schemaOf(t, backupFixture(t, true))
	const (
		notABackup = "This file isn't an Amberwall backup, so nothing was restored.\n"
		notEmpty   = "Restore only writes into an empty data directory, and <dir> has files in it. Move them somewhere safe, then run restore again.\n"
		mismatch   = "This master key doesn't match the backup's database, so nothing was restored.\n"
	)
	good := func(t *testing.T) []tarEntry { return backupOf(t, backupFixture(t, true), specManifest()) }
	// with is good with each entry's body put in place of the one of the
	// same name, and an entry of a new name added.
	with := func(t *testing.T, changes ...tarEntry) []byte {
		entries := good(t)
		for _, c := range changes {
			i := slices.IndexFunc(entries, func(e tarEntry) bool { return e.name == c.name })
			if i < 0 {
				entries = append(entries, c)
				continue
			}
			entries[i] = c
		}
		return tarOf(t, entries)
	}
	without := func(t *testing.T, name string) []byte {
		return tarOf(t, slices.DeleteFunc(good(t), func(e tarEntry) bool { return e.name == name }))
	}
	for _, tc := range []struct {
		name     string
		env      string                         // AW_MASTER_KEY
		setUp    func(t *testing.T, dir string) // the data directory as the row has it
		input    func(t *testing.T) []byte
		terminal bool
		want     string
	}{
		{name: "standard input is a terminal", terminal: true,
			want: "Amberwall reads the backup from standard input. Send it the backup file, for example: docker compose run --rm -T amberwall restore < amberwall-backup-2026-10-01-092000.tar\n"},
		{name: "the lock held", setUp: func(t *testing.T, dir string) {
			release, err := acquireDataLock(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(release)
		}, input: func(t *testing.T) []byte { return with(t) }, want: "Amberwall is running. Stop it first.\n"},
		{name: "a data directory with a file in it", setUp: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("the owner's notes\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, input: func(t *testing.T) []byte { return with(t) }, want: notEmpty},
		{name: "a data directory with a directory in it", setUp: func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "feeds"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, input: func(t *testing.T) []byte { return with(t) }, want: notEmpty},
		{name: "a name a backup doesn't hold", input: func(t *testing.T) []byte {
			return with(t, tarEntry{name: "notes.txt", body: []byte("notes\n")})
		}, want: notABackup},
		{name: "a path out of the data directory", input: func(t *testing.T) []byte {
			return with(t, tarEntry{name: "../escaped", body: []byte("out\n")})
		}, want: notABackup},
		{name: "a path out of tls/", input: func(t *testing.T) []byte {
			return with(t, tarEntry{name: "tls/../../escaped", body: []byte("out\n")})
		}, want: notABackup},
		{name: "a link in place of master.key", input: func(t *testing.T) []byte {
			return with(t, tarEntry{name: "master.key", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"})
		}, want: notABackup},
		{name: "a name twice", input: func(t *testing.T) []byte {
			entries := good(t)
			return tarOf(t, append(entries, tarEntry{name: "config.yaml", body: []byte("logLevel: debug\n")}))
		}, want: notABackup},
		{name: "no manifest", input: func(t *testing.T) []byte { return without(t, "MANIFEST.json") }, want: notABackup},
		{name: "no database", input: func(t *testing.T) []byte { return without(t, "amberwall.db") }, want: notABackup},
		{name: "a manifest that isn't JSON", input: func(t *testing.T) []byte {
			return with(t, tarEntry{name: "MANIFEST.json", body: []byte("a manifest\n")})
		}, want: notABackup},
		{name: "a file that isn't a tar", input: func(_ *testing.T) []byte {
			return []byte(strings.Repeat("This is a letter, not a backup.\n", 32))
		}, want: notABackup},
		{name: "a backup cut short", input: func(t *testing.T) []byte {
			full := with(t)
			return full[:len(full)/2]
		}, want: notABackup},
		{name: "a backup a newer Amberwall made", input: func(t *testing.T) []byte {
			src := t.TempDir()
			makeNewerDatabase(t, src)
			if err := os.WriteFile(filepath.Join(src, "master.key"), []byte(strings.Repeat("00", 32)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return tarOf(t, backupOf(t, src, specManifest()))
		}, want: fmt.Sprintf(`This database was last used by a newer Amberwall (0.2.0, database version %d). This Amberwall (0.1.0) understands up to version %d, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`+"\n",
			know+2, know)},
		{name: "a master.key that doesn't open the backup's database", input: func(t *testing.T) []byte {
			return with(t, tarEntry{name: "master.key", body: []byte(strings.Repeat("ab", 32) + "\n")})
		}, want: mismatch},
		{name: "an AW_MASTER_KEY that doesn't open it, beside the right master.key", env: strings.Repeat("ab", 32),
			input: func(t *testing.T) []byte { return with(t) }, want: mismatch},
		{name: "no key at all", input: func(t *testing.T) []byte { return without(t, "master.key") },
			want: "This backup was made with AW_MASTER_KEY, so it holds no key. Set AW_MASTER_KEY to the same value, then run restore again.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AW_MASTER_KEY", tc.env)
			parent := t.TempDir()
			dir := filepath.Join(parent, "data")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.setUp != nil {
				tc.setUp(t, dir)
			}
			var stdin *os.File
			if tc.terminal {
				stdin = openTerminal(t)
			} else {
				path := filepath.Join(t.TempDir(), "amberwall-backup.tar")
				if err := os.WriteFile(path, tc.input(t), 0o600); err != nil {
					t.Fatal(err)
				}
				f, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				stdin = f
			}
			before := dirState(t, parent)
			out, stderr, code := restoreFrom(dir, stdin)
			if code != 1 {
				t.Errorf("restore = %d, want 1", code)
			}
			if want := strings.ReplaceAll(tc.want, "<dir>", dir); stderr != want {
				t.Errorf("standard error = %q, want %q", stderr, want)
			}
			if out != "" {
				t.Errorf("standard output = %q, want nothing", out)
			}
			if after := dirState(t, parent); after != before {
				t.Errorf("the directories changed:\n%s\nwere:\n%s", after, before)
			}
		})
	}
}

// TestRestoreIsRefusedWhileServeRuns is O8's lock: restore takes the lock
// serve holds, so while serve runs on a data directory restore stops, in the
// spec's words.
func TestRestoreIsRefusedWhileServeRuns(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	t.Setenv("AW_MASTER_KEY", "")
	input := tarOf(t, backupOf(t, backupFixture(t, true), specManifest()))
	dir := t.TempDir()
	var first safeBuffer
	_, _, stop := runServeFor(t, dir, &first)
	defer stop()
	out, stderr, code := restoreBackup(t, dir, input)
	if code != 1 || stderr != "Amberwall is running. Stop it first.\n" || out != "" {
		t.Errorf("restore = %d, standard output %q, standard error %q; want 1 and the spec's words", code, out, stderr)
	}
}

// TestRestoreTakesADirectoryHoldingOnlyTheLockAndLostFound is O8's empty
// data directory: amberwall.lock and lost+found, which a new volume can hold,
// don't count. The sentence is the spec's.
func TestRestoreTakesADirectoryHoldingOnlyTheLockAndLostFound(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	input := tarOf(t, backupOf(t, backupFixture(t, true), specManifest()))
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "lost+found"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "amberwall.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, code := restoreBackup(t, dir, input)
	if code != 0 {
		t.Fatalf("restore = %d:\n%s", code, stderr)
	}
	if want := "Restored the backup from 2026-10-01 (Amberwall 0.1.0, router 192.168.88.1). Start Amberwall.\n"; out != want {
		t.Errorf("restore said %q, want %q", out, want)
	}
	for _, name := range []string{"lost+found", "amberwall.db", "master.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("no %s after the restore: %v", name, err)
		}
	}
}

// TestARestoreOfABackupWithNoRouterNamesNone is O8's sentence for a backup
// made before a router was connected: it names no router.
func TestARestoreOfABackupWithNoRouterNamesNone(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	m := specManifest()
	m.RouterHost = ""
	out, stderr, code := restoreBackup(t, t.TempDir(), tarOf(t, backupOf(t, backupFixture(t, true), m)))
	if code != 0 {
		t.Fatalf("restore = %d:\n%s", code, stderr)
	}
	if want := "Restored the backup from 2026-10-01 (Amberwall 0.1.0). Start Amberwall.\n"; out != want {
		t.Errorf("restore said %q, want %q", out, want)
	}
}

// TestRestoreTakesABackupWithMigrationsPending is O8's restore of a backup an
// older Amberwall made: a database this binary would still migrate is put in
// place as it is, byte for byte, and serve migrates it on its next start,
// copying it first (O7).
func TestRestoreTakesABackupWithMigrationsPending(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	src := backupFixture(t, true)
	db, err := sql.Open("sqlite", filepath.Join(src, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	entries := backupOf(t, src, specManifest())
	dir := t.TempDir()
	if _, stderr, code := restoreBackup(t, dir, tarOf(t, entries)); code != 0 {
		t.Fatalf("restore = %d:\n%s", code, stderr)
	}
	got, err := os.ReadFile(filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, entries[1].body) {
		t.Error("restore changed the backup's database")
	}
}
