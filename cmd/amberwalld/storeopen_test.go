package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/version"
)

// TestOpenFailureSpeaksTheSpecsWords is O7's two sentences, word for word: a
// newer database's, with and without a saved copy and a recorded release, and
// a failed copy's, with the system's reason. A read-only open's refusal of
// pending migrations has its own sentence, and so has O8's wrong key. Any
// other error is printed as it is.
func TestOpenFailureSpeaksTheSpecsWords(t *testing.T) {
	old := version.Version
	version.Version = "0.1.0"
	t.Cleanup(func() { version.Version = old })
	dir, empty := t.TempDir(), t.TempDir()
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	// Copies are still made and kept (O7); the message no longer names
	// them (docs spec §6.8), so the seeds only prove their presence changes
	// nothing about the refusal's words.
	for _, name := range []string{
		"amberwall-v0014-before-v0016-20261101-090000.db",
		"amberwall-v0014-before-v0015-20261001-090000.db",
		"amberwall-v0013-before-v0016-20261201-090000.db",
	} {
		if err := os.WriteFile(filepath.Join(backups, name), []byte("a copy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, dir string
		err       error
		want      string
	}{
		{"a newer database, with a copy", dir, &store.NewerDatabaseError{Have: 16, Know: 14, Binary: "0.2.0"},
			`This database was last used by a newer Amberwall (0.2.0, database version 16). This Amberwall (0.1.0) understands up to version 14, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`},
		{"a newer database, with no copy of this version", dir, &store.NewerDatabaseError{Have: 16, Know: 12, Binary: "0.2.0"},
			`This database was last used by a newer Amberwall (0.2.0, database version 16). This Amberwall (0.1.0) understands up to version 12, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`},
		{"a newer database, with no release recorded", empty, &store.NewerDatabaseError{Have: 16, Know: 14},
			`This database was last used by a newer Amberwall (database version 16). This Amberwall (0.1.0) understands up to version 14, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`},
		{"a failed copy", "/data", fmt.Errorf("opening: %w", &store.PreMigrationCopyError{
			Err: &fs.PathError{Op: "open", Path: "/data/backups/x.db.tmp", Err: syscall.ENOSPC}}),
			"Amberwall needs to upgrade its database, and saves a copy first. The copy failed (no space left on device), so nothing was changed. Free some space in /data, then start Amberwall again."},
		{"a read-only open with migrations pending", dir, store.ErrMigrationsPending,
			"Start the server once to upgrade the database."},
		{"a wrong key", dir, store.ErrKeyMismatch,
			"This master key doesn't match the database. Nothing was changed."},
		{"any other error", dir, errors.New("store: something else"), "store: something else"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := openFailure(tc.err, tc.dir); got != tc.want {
				t.Errorf("openFailure =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// makeNewerDatabase leaves dir holding a database that a newer Amberwall,
// 0.2.0, has migrated two versions past this binary, under the all-zero key,
// and returns the newest version this binary knows.
func makeNewerDatabase(t *testing.T, dir string) (know int) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&know); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		fmt.Sprintf(`INSERT INTO schema_migrations (version, applied_at) VALUES (%d, 1), (%d, 1)`, know+1, know+2),
		`UPDATE settings SET value = '0.2.0' WHERE key = 'store.binary_version'`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	return know
}

// TestServeRefusesANewerDatabaseInTheSpecsWords is O7 in serve: a database
// newer than this binary stops it with the spec's sentence, not the store's
// error.
func TestServeRefusesANewerDatabaseInTheSpecsWords(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	t.Setenv("AW_MASTER_KEY", strings.Repeat("00", 32))
	dir := t.TempDir()
	know := makeNewerDatabase(t, dir)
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
			t.Fatalf("runServe = %d, want 1", code)
		}
	case <-time.After(10 * time.Second):
		cancel()
		<-done
		t.Fatalf("serve started on a database newer than this binary:\n%s", out.String())
	}
	want := fmt.Sprintf(`This database was last used by a newer Amberwall (0.2.0, database version %d). This Amberwall (%s) understands up to version %d, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`+"\n",
		know+2, version.Version, know)
	if !strings.Contains(out.String(), want) {
		t.Errorf("serve's output does not refuse in the spec's words:\n%s\nwant the line\n%s", out.String(), want)
	}
}

// TestRouterCredentialsRefusesANewerDatabaseInTheSpecsWords is O7 in `router
// credentials`, which opens the store read-only: a newer database is refused
// as serve refuses it.
func TestRouterCredentialsRefusesANewerDatabaseInTheSpecsWords(t *testing.T) {
	t.Setenv("AW_MASTER_KEY", strings.Repeat("00", 32))
	dir := t.TempDir()
	know := makeNewerDatabase(t, dir)
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials", "--data-dir", dir}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1; stderr = %s", code, errOut.String())
	}
	want := fmt.Sprintf(`This database was last used by a newer Amberwall (0.2.0, database version %d). This Amberwall (%s) understands up to version %d, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's "Going back to an older version" shows how.`+"\n",
		know+2, version.Version, know)
	if errOut.String() != want {
		t.Errorf("stderr =\n%s\nwant\n%s", errOut.String(), want)
	}
}

// TestRouterCredentialsWritesNothing is O7: `router credentials` opens the
// store read-only, because it is meant to run beside a running server. The
// database has no store.binary_version, which a read-write Open writes.
func TestRouterCredentialsWritesNothing(t *testing.T) {
	ctx := context.Background()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("00", 32))
	dir := t.TempDir()
	st, err := store.Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"router.host": "192.168.88.1", "router.user": "amberwall"} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-real-one"); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.Delete(ctx, "store.binary_version"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	path := filepath.Join(dir, "amberwall.db")
	hash := func() string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	before := hash()
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials", "--data-dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "AW_ROUTER_PASSWORD=the-real-one\n") {
		t.Errorf("stdout = %q, want the credentials", out.String())
	}
	if after := hash(); after != before {
		t.Errorf("the database file changed: SHA-256 %s before, %s after", before, after)
	}
}
