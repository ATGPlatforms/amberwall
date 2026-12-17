package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnsureMasterKeyEnvAndFile(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	key, err := ensureMasterKey(t.TempDir())
	if err != nil || len(key) != 32 {
		t.Fatalf("env key = %d bytes, %v", len(key), err)
	}
	t.Setenv("AW_MASTER_KEY", "short")
	if _, err := ensureMasterKey(t.TempDir()); err == nil {
		t.Fatal("bad AW_MASTER_KEY must error")
	}
	t.Setenv("AW_MASTER_KEY", "")
	dir := t.TempDir()
	k1, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("master.key perms: %v %v", fi, err)
	}
	k2, err := ensureMasterKey(dir) // stable across restarts
	if err != nil || string(k1) != string(k2) {
		t.Fatal("generated master key must be stable")
	}
}

// TestServeTightensADataDirectoryLeftOpen is S6a's failing first test.
// SQLite made amberwall.db and its -wal and -shm files at 0644 less the
// umask, a backup came out the same way, and nothing ever changed them: every
// user on the host could read the password hashes, the devices, the DNS
// history and the audit log. At start, serve makes the directory 0700 and
// those files 0600.
func TestServeTightensADataDirectoryLeftOpen(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "") // over HTTPS, with the key serve makes
	t.Setenv("AW_TLS_CERT", "")
	t.Setenv("AW_TLS_KEY", "")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	var out safeBuffer
	_, _, stop := runServeFor(t, dir, &out) // makes the database, the master key and the TLS key
	stop()
	// A backup, and the -wal and -shm files a crash leaves behind (a clean
	// stop removes them; SQLite resets a WAL whose header it cannot read).
	backup := filepath.Join("backups", "amberwall-20260930-030000.db")
	if err := os.MkdirAll(filepath.Join(dir, "backups"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{backup, "amberwall.db-wal", "amberwall.db-shm"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("left behind"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Open to every user, as an older release left them.
	files := []string{"amberwall.db", "amberwall.db-wal", "amberwall.db-shm", "master.key", filepath.Join("tls", "key.pem"), backup}
	for _, f := range files {
		if err := os.Chmod(filepath.Join(dir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, _, stop = runServeFor(t, dir, &out)
	defer stop()
	if got := permOf(t, dir); got != 0o700 {
		t.Errorf("the data directory's mode = %#o, want 0700", got)
	}
	for _, f := range files {
		if got := permOf(t, filepath.Join(dir, f)); got != 0o600 {
			t.Errorf("%s's mode = %#o, want 0600", f, got)
		}
	}
}

// TestServeStartsWhenItCannotTightenTheDataDirectory: some bind mounts and
// NAS shares refuse chmod. A refused chmod is one Warn for its path, which
// says whether it was the data folder or a file in it, and serve starts all
// the same: runServeFor waits for /healthz to answer.
func TestServeStartsWhenItCannotTightenTheDataDirectory(t *testing.T) {
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	old := chmodDataFile
	chmodDataFile = func(path string, _ os.FileMode) error {
		if _, err := os.Stat(path); err != nil {
			return err // a file that is not there is no failure, as with os.Chmod
		}
		return &fs.PathError{Op: "chmod", Path: path, Err: errors.New("operation not permitted")}
	}
	defer func() { chmodDataFile = old }()
	dir := t.TempDir() // a fresh install: at start only the directory and the master key exist
	var out safeBuffer
	_, _, stop := runServeFor(t, dir, &out)
	defer stop()
	for _, w := range []struct{ path, msg string }{
		{dir, "could not tighten the data folder's permissions"},
		{filepath.Join(dir, "master.key"), "could not tighten a data file's permissions"},
	} {
		want := fmt.Sprintf(`level=WARN msg="%s" path=%s err="chmod %s: operation not permitted"`, w.msg, w.path, w.path)
		if n := strings.Count(out.String(), want); n != 1 {
			t.Errorf("%d lines %s, want 1:\n%s", n, want, out.String())
		}
	}
	if n := strings.Count(out.String(), "could not tighten"); n != 2 {
		t.Errorf("%d Warns about permissions, want 2: one for the directory, one for the master key", n)
	}
}

// permOf is path's permission bits.
func permOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// TestAMissingKeyBesideAnExistingDatabaseIsRefused is O8's failing first test
// (launch-safety spec). ensureMasterKey made a new key whenever master.key was
// missing, even beside a database made with another key, and Amberwall then
// started "fine" with every sealed value unreadable. Beside a database it now
// refuses, in the spec's words, and makes no key. With neither, a key is made
// as before.
func TestAMissingKeyBesideAnExistingDatabaseIsRefused(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", "")
	t.Run("beside a database", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "amberwall.db"), []byte("a database"), 0o600); err != nil {
			t.Fatal(err)
		}
		key, err := ensureMasterKey(dir)
		const want = "master.key is missing, but Amberwall's database is here. The database can't be read without the key it was made with, so Amberwall has stopped instead of making a new one. Put master.key back from your backup, or set AW_MASTER_KEY."
		if err == nil || err.Error() != want {
			t.Errorf("ensureMasterKey = %d bytes, %v; want the refusal %q", len(key), err, want)
		}
		if _, err := os.Stat(filepath.Join(dir, "master.key")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a master.key was made beside the database (stat: %v)", err)
		}
	})
	t.Run("with neither", func(t *testing.T) {
		dir := t.TempDir()
		key, err := ensureMasterKey(dir)
		if err != nil || len(key) != 32 {
			t.Fatalf("ensureMasterKey = %d bytes, %v; want a new key", len(key), err)
		}
		if _, err := os.Stat(filepath.Join(dir, "master.key")); err != nil {
			t.Errorf("no master.key was made: %v", err)
		}
	})
}

// serveRefusal runs serve on dir and returns what it printed, once it has
// stopped with exit status 1. A serve still running after 10 seconds has
// started, and the test fails.
func serveRefusal(t *testing.T, dir string) string {
	t.Helper()
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", freePort(t)}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var out safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, &out) }()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("runServe = %d, want 1:\n%s", code, out.String())
		}
	case <-time.After(10 * time.Second):
		cancel()
		<-done
		t.Fatalf("serve started, and should have refused:\n%s", out.String())
	}
	return out.String()
}

// TestServeRefusesAWrongKeyInTheSpecsWords is O8's key check in serve: a
// master key the database was not made with stops serve in the spec's words.
// Before it, serve started with every sealed value unreadable.
func TestServeRefusesAWrongKeyInTheSpecsWords(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	t.Setenv("AW_MASTER_KEY", strings.Repeat("00", 32))
	dir := t.TempDir()
	var first safeBuffer
	_, _, stop := runServeFor(t, dir, &first) // makes the database under the first key
	stop()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	const want = "This master key doesn't match the database. Nothing was changed.\n"
	if got := serveRefusal(t, dir); !strings.Contains(got, want) {
		t.Errorf("serve's output does not refuse in the spec's words:\n%s\nwant the line\n%s", got, want)
	}
}
