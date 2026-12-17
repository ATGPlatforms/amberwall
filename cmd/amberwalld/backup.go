package main

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/version"
)

// The sentences of `amberwalld backup` (launch-safety spec O8).
const (
	backupToTerminal = "Amberwall writes the backup to standard output. Send it to a file: docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar"
	backupEnvKey     = "This Amberwall uses AW_MASTER_KEY, so the backup holds no key. Keep that value with the backup: without it, the backup can't be read."
	backupWarning    = "This backup is not encrypted. It holds the passwords and key Amberwall uses to sign in to your router. Keep it somewhere only you can read, away from this computer, and treat it like a password."
)

// manifest is a backup's MANIFEST.json (launch-safety spec O8).
type manifest struct {
	Created          time.Time `json:"created"`
	AmberwallVersion string    `json:"amberwallVersion"`
	SchemaVersion    int       `json:"schemaVersion"`
	RouterHost       string    `json:"routerHost"`
	RouterID         string    `json:"routerId"`
	KeySHA256        string    `json:"keySha256"`
	KeyFromEnv       bool      `json:"keyFromEnv"`
}

// backupCmd is `amberwalld backup`.
func backupCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory (AW_DATA_DIR)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return runBackup(dataDirFrom(*dataDir), stdout, stderr)
}

// dataDirFrom is the data directory backup and restore work on: --data-dir,
// then AW_DATA_DIR, then data.
func dataDirFrom(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if v := os.Getenv("AW_DATA_DIR"); v != "" {
		return v
	}
	return "data"
}

// isTerminal tells whether v is a character device, as the terminal a
// person's shell hands a command is. /dev/null is one too.
func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// runBackup writes a backup of the data directory dir to stdout, as a tar.
// It runs beside a running server: it takes no lock, and opens the store
// ReadOnly (launch-safety spec O8).
func runBackup(dir string, stdout, stderr io.Writer) int {
	setUmask()
	if isTerminal(stdout) {
		// Fprintf, not Fprintln: go vet reads the date format's %F, in a
		// constant handed to a print call, as a formatting directive.
		fmt.Fprintf(stderr, "%s\n", backupToTerminal)
		return 1
	}
	// Before ensureMasterKey, which would make a key where there is nothing
	// to back up.
	if _, err := os.Stat(filepath.Join(dir, "amberwall.db")); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stderr, "There is no Amberwall database in %s, so there is nothing to back up.\n", dir)
		return 1
	}
	key, err := ensureMasterKey(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx := context.Background()
	// A ReadOnly open checks no key, and a key from AW_MASTER_KEY leaves
	// master.key out of the backup: refuse one that does not open the
	// database before writing a backup nothing can read. CheckKey writes
	// nothing.
	if err := store.CheckKey(ctx, dir, key); err != nil {
		fmt.Fprintln(stderr, openFailure(err, dir))
		return 1
	}
	st, err := store.Open(ctx, dir, key, store.ReadOnly())
	if err != nil {
		fmt.Fprintln(stderr, openFailure(err, dir))
		return 1
	}
	defer func() { _ = st.Close() }()
	fromEnv := strings.TrimSpace(os.Getenv("AW_MASTER_KEY")) != ""
	code := 0
	if err := writeBackup(ctx, st, dir, key, fromEnv, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		code = 1
	} else if fromEnv {
		fmt.Fprintln(stderr, backupEnvKey)
	}
	// Even a backup that failed may have written the key out already.
	fmt.Fprintln(stderr, backupWarning)
	return code
}

// writeBackup writes the tar: MANIFEST.json; a copy of the database, made
// with VACUUM INTO a temporary 0600 file in the data directory, which is
// removed afterwards; master.key, unless the key is AW_MASTER_KEY;
// config.yaml when present; and the files in tls/. It leaves out backups/,
// feeds/, the -wal and -shm files and the lock (launch-safety spec O8).
func writeBackup(ctx context.Context, st *store.Store, dir string, key []byte, fromEnv bool, w io.Writer) error {
	tmp, err := os.CreateTemp(dir, ".backup-*.db")
	if err != nil {
		return err
	}
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := st.Snapshot(ctx, tmp.Name()); err != nil {
		return err
	}
	m, err := newManifest(ctx, st, key, fromEnv)
	if err != nil {
		return err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(w)
	if err := tw.WriteHeader(tarHeader("MANIFEST.json", int64(len(body)), m.Created)); err != nil {
		return err
	}
	if _, err := tw.Write(body); err != nil {
		return err
	}
	if err := addTarFile(tw, "amberwall.db", tmp.Name(), m.Created); err != nil {
		return err
	}
	if !fromEnv {
		if err := addTarFile(tw, "master.key", filepath.Join(dir, "master.key"), m.Created); err != nil {
			return err
		}
	}
	if err := addTarFile(tw, "config.yaml", filepath.Join(dir, "config.yaml"), m.Created); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tlsFiles, err := os.ReadDir(filepath.Join(dir, "tls"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range tlsFiles {
		if err := addTarFile(tw, "tls/"+e.Name(), filepath.Join(dir, "tls", e.Name()), m.Created); err != nil {
			return err
		}
	}
	return tw.Close()
}

// newManifest is the manifest of a backup of st made now. The router's ID is
// the setting render.router_id, which O1 writes; it is empty until then.
func newManifest(ctx context.Context, st *store.Store, key []byte, fromEnv bool) (manifest, error) {
	schema, err := st.SchemaVersion(ctx)
	if err != nil {
		return manifest{}, err
	}
	host, _, err := st.Settings.Get(ctx, "router.host")
	if err != nil {
		return manifest{}, err
	}
	routerID, _, err := st.Settings.Get(ctx, "render.router_id")
	if err != nil {
		return manifest{}, err
	}
	sum := sha256.Sum256(key)
	return manifest{
		Created:          time.Now().UTC().Truncate(time.Second),
		AmberwallVersion: version.Version,
		SchemaVersion:    schema,
		RouterHost:       host,
		RouterID:         routerID,
		KeySHA256:        hex.EncodeToString(sum[:]),
		KeyFromEnv:       fromEnv,
	}, nil
}

// tarHeader is a backup member's header: a file, at 0600.
func tarHeader(name string, size int64, at time.Time) *tar.Header {
	return &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: size, ModTime: at}
}

// addTarFile adds the file at path to tw as name. A file that is not there
// adds nothing, and the error says so.
func addTarFile(tw *tar.Writer, name, path string, at time.Time) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(tarHeader(name, info.Size(), at)); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, info.Size())
	return err
}
