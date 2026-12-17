//go:build unix

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/version"
)

// fixtureKey is the master key every backup fixture is made with.
var fixtureKey = bytes.Repeat([]byte{0x5a}, 32)

// backupFixture is a data directory as serve leaves it once a router is
// connected: the database, holding a plain setting, a sealed one and a
// version; master.key unless keyFile is false; tls/; and config.yaml. The
// store is closed.
func backupFixture(t *testing.T, keyFile bool) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(ctx, dir, fixtureKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.Set(ctx, "router.host", "192.168.88.1"); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-router-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "owner",
		Source: "takeover", State: "applied", Guard: "reset", LiveHash: "abc",
		Summary: []string{"Set the router up from scratch"}, Intent: []byte("schemaVersion: 2\n")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"config.yaml": "logLevel: info\n", "tls/cert.pem": "a certificate\n", "tls/key.pem": "a TLS key\n"}
	if keyFile {
		files["master.key"] = hex.EncodeToString(fixtureKey) + "\n"
	}
	if err := os.Mkdir(filepath.Join(dir, "tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// takeBackup runs `amberwalld backup` on dir, and returns the tar, what it
// said on standard error, and its exit status.
func takeBackup(t *testing.T, dir string) (tarball []byte, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run([]string{"backup", "--data-dir", dir}, &out, &errOut)
	return out.Bytes(), errOut.String(), code
}

// tarFiles reads a tar: its members' names, in order, and their bytes.
func tarFiles(t *testing.T, b []byte) (names []string, files map[string][]byte) {
	t.Helper()
	files = map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, files
		}
		if err != nil {
			t.Fatalf("the backup is not a tar: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
		files[hdr.Name] = body
	}
}

// backupManifest is MANIFEST.json as the tests read and write it.
type backupManifest struct {
	Created          time.Time `json:"created"`
	AmberwallVersion string    `json:"amberwallVersion"`
	SchemaVersion    int       `json:"schemaVersion"`
	RouterHost       string    `json:"routerHost"`
	RouterID         string    `json:"routerId"`
	KeySHA256        string    `json:"keySha256"`
	KeyFromEnv       bool      `json:"keyFromEnv"`
}

// manifestOf is the backup's MANIFEST.json.
func manifestOf(t *testing.T, tarball []byte) backupManifest {
	t.Helper()
	_, files := tarFiles(t, tarball)
	var m backupManifest
	if err := json.Unmarshal(files["MANIFEST.json"], &m); err != nil {
		t.Fatalf("MANIFEST.json = %q: %v", files["MANIFEST.json"], err)
	}
	return m
}

// schemaOf is the schema version of the database in dir, read with SQL.
func schemaOf(t *testing.T, dir string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "amberwall.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var v int
	if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// dirState is every name under dir, with its mode and, for a file, its
// SHA-256: what a refusal must leave as it was. It leaves out amberwall.lock,
// which restore makes when it takes the lock, as serve does. It leaves out
// amberwall.db-wal and amberwall.db-shm too: SQLite makes them for any reader
// of a database in WAL mode, a read-only one included, and leaves them behind,
// and once the database is closed neither holds anything of its own.
func dirState(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		switch filepath.Base(rel) {
		case "amberwall.lock", "amberwall.db-wal", "amberwall.db-shm":
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		line := rel + " " + info.Mode().String()
		if d.Type().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			line += " " + hex.EncodeToString(sum[:])
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// openTerminal is a terminal, as a person's shell gives a command one: the
// master side of a new pseudo-terminal. Nothing is at the other side, so a
// command that wrongly wrote a backup to it, or read one from it, would wait
// for ever; the deadline ends that wait after 5 seconds with an error.
func openTerminal(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("no terminal to test with: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := f.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return f
}

// sortedDump is every row of the store in dir, opened with key, one line a
// column, sorted.
func sortedDump(t *testing.T, dir string, key []byte) []string {
	t.Helper()
	st, err := store.Open(context.Background(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	dump, err := st.RawDumpForTest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(dump, "\n")
	sort.Strings(lines)
	return lines
}

// The two sentences a backup can end with (launch-safety spec O8).
const (
	backupEnvKeyWords  = "This Amberwall uses AW_MASTER_KEY, so the backup holds no key. Keep that value with the backup: without it, the backup can't be read.\n"
	backupWarningWords = "This backup is not encrypted. It holds the passwords and key Amberwall uses to sign in to your router. Keep it somewhere only you can read, away from this computer, and treat it like a password.\n"
)

// TestABackupRestoresIntoAnEmptyDirectory is O8's failing first test of the
// commands (launch-safety spec): a backup, then a restore into an empty
// directory, then store.Open gives the same settings and versions, the key
// opens the sealed ones, and master.key, tls/ and config.yaml come back byte
// for byte, every file 0600 and every directory 0700. The sentence names the
// backup's day, the release that made it and the router. There was no backup
// and no restore.
func TestABackupRestoresIntoAnEmptyDirectory(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	src := backupFixture(t, true)
	// Release 0.1.0 backs up a database an earlier release last opened, so an
	// Open that wrote store.binary_version would change the file.
	version.Version = "0.1.0"
	before := dirState(t, src)
	tarball, stderr, code := takeBackup(t, src)
	if code != 0 {
		t.Fatalf("backup = %d:\n%s", code, stderr)
	}
	if after := dirState(t, src); after != before {
		t.Errorf("the backup changed the data directory:\n%s\nwas:\n%s", after, before)
	}
	// A later release restores it, under umask 022, as most hosts leave it,
	// into a directory left open: restore makes the modes itself.
	version.Version = "0.1.1"
	umask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(umask) })
	dst := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	out, stderr, code := restoreBackup(t, dst, tarball)
	if code != 0 {
		t.Fatalf("restore = %d:\n%s", code, stderr)
	}
	want := "Restored the backup from " + manifestOf(t, tarball).Created.Format("2006-01-02") +
		" (Amberwall 0.1.0, router 192.168.88.1). Start Amberwall.\n"
	if out != want {
		t.Errorf("restore said %q, want %q", out, want)
	}
	for _, name := range []string{"master.key", "config.yaml", "tls/cert.pem", "tls/key.pem"} {
		a, errA := os.ReadFile(filepath.Join(src, name))
		b, errB := os.ReadFile(filepath.Join(dst, name))
		if errA != nil || errB != nil || !bytes.Equal(a, b) {
			t.Errorf("%s did not come back as it was: %q (%v), restored %q (%v)", name, a, errA, b, errB)
		}
	}
	var names []string
	err := filepath.WalkDir(dst, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dst, path)
		names = append(names, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %#o, want %#o", path, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".", "amberwall.db", "amberwall.lock", "config.yaml", "master.key", "tls", "tls/cert.pem", "tls/key.pem"}; !slices.Equal(names, want) {
		t.Errorf("the data directory holds %v, want %v", names, want)
	}
	if a, b := sortedDump(t, src, fixtureKey), sortedDump(t, dst, fixtureKey); !slices.Equal(a, b) {
		t.Errorf("the restored database differs from the one backed up:\n%s\nrestored:\n%s",
			strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
	key, err := ensureMasterKey(dst)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), dst, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if pw, _, err := st.Settings.GetSecret(context.Background(), "router.password"); err != nil || pw != "the-router-password" {
		t.Errorf("router.password = %q, %v; want the one backed up", pw, err)
	}
}

// TestABackupBesideARunningServerHoldsOnlyWhatARestoreNeeds is O8's backup
// while serve runs: it takes no lock, so it runs while serve holds one, and
// its copy of the database holds the account serve has just written. Its tar
// holds MANIFEST.json, the database, master.key, config.yaml and tls/, and no
// -wal or -shm file, no backups/, no feeds/ and no lock, though all of them
// are there. The warning goes to standard error and never into the tar, and
// the key is in the tar once, in master.key, and never on standard error. The
// temporary copy is gone.
func TestABackupBesideARunningServerHoldsOnlyWhatARestoreNeeds(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	for name, body := range map[string]string{"config.yaml": "logLevel: info\n",
		"feeds/a-feed.txt": "a feed\n", "backups/amberwall-20261001-000000.db": "an older backup\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var first safeBuffer
	base, c, stop := runServeFor(t, dir, &first)
	defer stop()
	if status := setUpWith(t, c, base, bannerCode(t, first.String())); status != http.StatusCreated {
		t.Fatalf("setup = %d, want 201", status)
	}
	for _, name := range []string{"amberwall.db-wal", "amberwall.db-shm", "amberwall.lock"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("serve left no %s for the backup to leave out: %v", name, err)
		}
	}
	tarball, stderr, code := takeBackup(t, dir)
	if code != 0 {
		t.Fatalf("backup = %d while serve runs:\n%s", code, stderr)
	}
	names, files := tarFiles(t, tarball)
	if want := []string{"MANIFEST.json", "amberwall.db", "master.key", "config.yaml", "tls/cert.pem", "tls/key.pem"}; !slices.Equal(names, want) {
		t.Errorf("the backup holds %v, want %v", names, want)
	}
	if stderr != backupWarningWords {
		t.Errorf("standard error = %q, want the warning alone, %q", stderr, backupWarningWords)
	}
	if bytes.Contains(tarball, []byte("This backup is not encrypted")) {
		t.Error("the warning went into the tar")
	}
	keyFile, err := os.ReadFile(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(tarball, bytes.TrimSpace(keyFile)); n != 1 {
		t.Errorf("the key is in the tar %d times, want once", n)
	}
	if !bytes.Equal(files["master.key"], keyFile) {
		t.Errorf("master.key in the tar = %q, want the file", files["master.key"])
	}
	if strings.Contains(stderr, string(bytes.TrimSpace(keyFile))) {
		t.Error("the key is on standard error")
	}
	copyPath := filepath.Join(t.TempDir(), "amberwall.db")
	if err := os.WriteFile(copyPath, files["amberwall.db"], 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+copyPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var account string
	if err := db.QueryRow(`SELECT name FROM users`).Scan(&account); err != nil || account != "ajay" {
		t.Errorf("the backup's database holds the account %q (%v), want ajay", account, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".backup-") {
			t.Errorf("the temporary copy %s is still in the data directory", e.Name())
		}
	}
}

// TestABackupWritesItsManifest is O8's MANIFEST.json: the time, the Amberwall
// version, the schema version, the router's host and ID, a SHA-256 of the
// key, and whether the key came from AW_MASTER_KEY. The router's ID is the
// setting render.router_id, empty until a router has one.
func TestABackupWritesItsManifest(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	old := version.Version
	version.Version = "0.1.0"
	t.Cleanup(func() { version.Version = old })
	sum := sha256.Sum256(fixtureKey)
	for _, tc := range []struct {
		name, routerID string
	}{
		{"no router ID yet", ""},
		{"a router ID", "an-id-from-o1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := backupFixture(t, true)
			if tc.routerID != "" {
				st, err := store.Open(context.Background(), src, fixtureKey)
				if err != nil {
					t.Fatal(err)
				}
				if err := st.Settings.Set(context.Background(), "render.router_id", tc.routerID); err != nil {
					t.Fatal(err)
				}
				_ = st.Close()
			}
			before := time.Now().UTC().Truncate(time.Second)
			tarball, stderr, code := takeBackup(t, src)
			after := time.Now().UTC()
			if code != 0 {
				t.Fatalf("backup = %d:\n%s", code, stderr)
			}
			m := manifestOf(t, tarball)
			if m.Created.Before(before) || m.Created.After(after) {
				t.Errorf("created = %v, want a time from %v to %v", m.Created, before, after)
			}
			want := backupManifest{Created: m.Created, AmberwallVersion: "0.1.0", SchemaVersion: schemaOf(t, src),
				RouterHost: "192.168.88.1", RouterID: tc.routerID, KeySHA256: hex.EncodeToString(sum[:])}
			if m != want {
				t.Errorf("MANIFEST.json = %+v, want %+v", m, want)
			}
		})
	}
}

// TestABackupWithAWMasterKeyHoldsNoKey is O8's backup of an Amberwall whose
// key is AW_MASTER_KEY: there is no master.key to hold, and standard error
// says so before the warning. A restore with the same AW_MASTER_KEY brings it
// back.
func TestABackupWithAWMasterKeyHoldsNoKey(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", hex.EncodeToString(fixtureKey))
	src := backupFixture(t, false)
	tarball, stderr, code := takeBackup(t, src)
	if code != 0 {
		t.Fatalf("backup = %d:\n%s", code, stderr)
	}
	names, _ := tarFiles(t, tarball)
	if want := []string{"MANIFEST.json", "amberwall.db", "config.yaml", "tls/cert.pem", "tls/key.pem"}; !slices.Equal(names, want) {
		t.Errorf("the backup holds %v, want %v", names, want)
	}
	if want := backupEnvKeyWords + backupWarningWords; stderr != want {
		t.Errorf("standard error = %q, want %q", stderr, want)
	}
	sum := sha256.Sum256(fixtureKey)
	if m := manifestOf(t, tarball); !m.KeyFromEnv || m.KeySHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("MANIFEST.json says keyFromEnv %v, keySha256 %s; want true and the key's", m.KeyFromEnv, m.KeySHA256)
	}
	dst := t.TempDir()
	if _, stderr, code := restoreBackup(t, dst, tarball); code != 0 {
		t.Fatalf("restore with the same AW_MASTER_KEY = %d:\n%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dst, "master.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("restore made a master.key (stat: %v)", err)
	}
	if a, b := sortedDump(t, src, fixtureKey), sortedDump(t, dst, fixtureKey); !slices.Equal(a, b) {
		t.Error("the restored database differs from the one backed up")
	}
}

// TestABackupHoldsTLSAndConfigOnlyWhenPresent is O8's "tls/ and
// config.yaml, when present": a data directory without them backs up without
// them, and restores.
func TestABackupHoldsTLSAndConfigOnlyWhenPresent(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	src := backupFixture(t, true)
	for _, name := range []string{"config.yaml", "tls/cert.pem", "tls/key.pem", "tls"} {
		if err := os.Remove(filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	tarball, stderr, code := takeBackup(t, src)
	if code != 0 {
		t.Fatalf("backup = %d:\n%s", code, stderr)
	}
	names, _ := tarFiles(t, tarball)
	if want := []string{"MANIFEST.json", "amberwall.db", "master.key"}; !slices.Equal(names, want) {
		t.Errorf("the backup holds %v, want %v", names, want)
	}
	dst := t.TempDir()
	if _, stderr, code := restoreBackup(t, dst, tarball); code != 0 {
		t.Fatalf("restore = %d:\n%s", code, stderr)
	}
	for _, name := range []string{"config.yaml", "tls"} {
		if _, err := os.Stat(filepath.Join(dst, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("restore made %s (stat: %v)", name, err)
		}
	}
}

// TestBackupAndRestoreFindTheDataDirectoryAsServeDoes is O8's commands as the
// spec writes them, with no --data-dir: the data directory is AW_DATA_DIR, as
// the image sets it, and data otherwise.
func TestBackupAndRestoreFindTheDataDirectoryAsServeDoes(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	t.Setenv("AW_DATA_DIR", backupFixture(t, true))
	var tarball, errOut bytes.Buffer
	if code := run([]string{"backup"}, &tarball, &errOut); code != 0 {
		t.Fatalf("backup with AW_DATA_DIR = %d:\n%s", code, errOut.String())
	}
	t.Setenv("AW_DATA_DIR", "")
	work := t.TempDir()
	t.Chdir(work)
	path := filepath.Join(t.TempDir(), "amberwall-backup.tar")
	if err := os.WriteFile(path, tarball.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	var out bytes.Buffer
	errOut.Reset()
	if code := run([]string{"restore"}, &out, &errOut); code != 0 {
		t.Fatalf("restore with neither = %d:\n%s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(work, "data", "amberwall.db")); err != nil {
		t.Errorf("restore with neither did not restore into ./data: %v", err)
	}
}

// TestBackupRefuses is O8's backup refusals: a terminal, in the spec's
// words; a data directory with no database, where it makes nothing, not even
// a key; and a database it may not read, in O7's words. Each leaves the
// directory as it was, and says nothing of a backup it did not write.
func TestBackupRefuses(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	old := version.Version
	version.Version = "0.1.0"
	t.Cleanup(func() { version.Version = old })
	for _, tc := range []struct {
		name     string
		dir      func(t *testing.T) (dir, want string)
		terminal bool
	}{
		{"standard output is a terminal", func(t *testing.T) (string, string) {
			return backupFixture(t, true), "Amberwall writes the backup to standard output. Send it to a file: docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar\n"
		}, true},
		{"a data directory with no database", func(t *testing.T) (string, string) {
			dir := t.TempDir()
			return dir, "There is no Amberwall database in " + dir + ", so there is nothing to back up.\n"
		}, false},
		{"a database a newer Amberwall has used", func(t *testing.T) (string, string) {
			dir := t.TempDir()
			know := makeNewerDatabase(t, dir)
			if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte(strings.Repeat("00", 32)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return dir, fmt.Sprintf(`This database was last used by a newer Amberwall (0.2.0, database version %d). This Amberwall (0.1.0) understands up to version %d, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`+"\n",
				know+2, know)
		}, false},
		{"an AW_MASTER_KEY that doesn't open the database, beside the right master.key", func(t *testing.T) (string, string) {
			t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
			return backupFixture(t, true), "This master key doesn't match the database. Nothing was changed.\n"
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, want := tc.dir(t)
			before := dirState(t, dir)
			var stdout io.Writer = &bytes.Buffer{}
			if tc.terminal {
				stdout = openTerminal(t)
			}
			var stderr bytes.Buffer
			if code := run([]string{"backup", "--data-dir", dir}, stdout, &stderr); code != 1 {
				t.Errorf("backup = %d, want 1", code)
			}
			if stderr.String() != want {
				t.Errorf("standard error = %q, want %q", stderr.String(), want)
			}
			if after := dirState(t, dir); after != before {
				t.Errorf("the data directory changed:\n%s\nwas:\n%s", after, before)
			}
		})
	}
}

// failingWriter takes the first n bytes, then fails, as a full disk does.
type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		took := w.n
		w.n = 0
		return took, errors.New("no space left on the backup disk")
	}
	w.n -= len(p)
	return len(p), nil
}

// TestABackupThatFailsPartwayStillEndsWithTheWarning is O8's "always ends
// with a warning": a backup whose output fails partway has written some of
// the data already, so it says why it stopped, then warns. Its temporary copy
// of the database is removed all the same.
func TestABackupThatFailsPartwayStillEndsWithTheWarning(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	dir := backupFixture(t, true)
	before := dirState(t, dir)
	var stderr bytes.Buffer
	if code := run([]string{"backup", "--data-dir", dir}, &failingWriter{n: 2048}, &stderr); code != 1 {
		t.Errorf("backup = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "no space left on the backup disk") || !strings.HasSuffix(stderr.String(), backupWarningWords) {
		t.Errorf("standard error = %q, want the reason, then the warning", stderr.String())
	}
	if after := dirState(t, dir); after != before {
		t.Errorf("the data directory changed:\n%s\nwas:\n%s", after, before)
	}
}
