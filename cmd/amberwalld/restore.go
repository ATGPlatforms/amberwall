package main

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The sentences of `amberwalld restore` (launch-safety spec O8).
const (
	restoreFromTerminal = "Amberwall reads the backup from standard input. Send it the backup file, for example: docker compose run --rm -T amberwall restore < amberwall-backup-2026-10-01-092000.tar"
	restoreRunning      = "Amberwall is running. Stop it first."
	restoreNotEmpty     = "Restore only writes into an empty data directory, and %s has files in it. Move them somewhere safe, then run restore again."
	restoreNotABackup   = "This file isn't an Amberwall backup, so nothing was restored."
	restoreKeyMismatch  = "This master key doesn't match the backup's database, so nothing was restored."
	restoreNoKey        = "This backup was made with AW_MASTER_KEY, so it holds no key. Set AW_MASTER_KEY to the same value, then run restore again."
)

// errNotABackup is extractBackup's refusal of a file that is not a backup.
var errNotABackup = errors.New("not an Amberwall backup")

// restoreCmd is `amberwalld restore`.
func restoreCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory (AW_DATA_DIR)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return runRestore(dataDirFrom(*dataDir), os.Stdin, stdout, stderr)
}

// runRestore restores the backup read from stdin into the data directory
// dir, which must be empty, with the daemon stopped (launch-safety spec O8).
// A refusal leaves dir as it was, with one exception: taking the lock first
// creates dir and its amberwall.lock, so a refusal may leave those behind —
// emptyDataDir tolerates the lock file, so the next run accepts the directory
// all the same.
func runRestore(dir string, stdin *os.File, stdout, stderr io.Writer) int {
	setUmask()
	if isTerminal(stdin) {
		fmt.Fprintln(stderr, restoreFromTerminal)
		return 1
	}
	release, err := acquireDataLock(dir)
	if errors.Is(err, errDataDirInUse) {
		fmt.Fprintln(stderr, restoreRunning)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer release()
	empty, err := emptyDataDir(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !empty {
		fmt.Fprintf(stderr, restoreNotEmpty+"\n", dir)
		return 1
	}
	tmp, err := os.MkdirTemp(dir, ".restore-")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	m, err := extractBackup(stdin, tmp)
	if errors.Is(err, errNotABackup) {
		fmt.Fprintln(stderr, restoreNotABackup)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// AW_MASTER_KEY, else the backup's master.key. The backup holds a
	// database, so with neither ensureMasterKey refuses rather than make one.
	key, err := ensureMasterKey(tmp)
	if errors.Is(err, errKeyMissing) {
		fmt.Fprintln(stderr, restoreNoKey)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	err = store.CheckKey(context.Background(), tmp, key)
	if errors.Is(err, store.ErrKeyMismatch) {
		fmt.Fprintln(stderr, restoreKeyMismatch)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, openFailure(err, dir))
		return 1
	}
	// The database first: should a later rename fail, serve refuses a
	// database without its key rather than starting afresh beside it.
	for _, name := range []string{"amberwall.db", "master.key", "tls", "config.yaml"} {
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	tightenDataDir(dir)
	fmt.Fprintln(stdout, restoredWords(m))
	return 0
}

// emptyDataDir tells whether dir holds nothing but amberwall.lock, which
// restore has just taken, and lost+found, which a new volume can hold.
func emptyDataDir(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if e.Name() != "amberwall.lock" && e.Name() != "lost+found" {
			return false, nil
		}
	}
	return true, nil
}

// extractBackup writes the backup read from r into the directory tmp, each
// file at 0600 and tls/ at 0700, and returns its manifest. It takes only the
// names a backup holds, each once and each a plain file, so no member can
// reach outside tmp. Anything else, and a backup without MANIFEST.json or
// amberwall.db, is errNotABackup (launch-safety spec O8).
func extractBackup(r io.Reader, tmp string) (manifest, error) {
	var m manifest
	seen := map[string]bool{}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, errNotABackup
		}
		if hdr.Typeflag != tar.TypeReg || !backupName(hdr.Name) || seen[hdr.Name] {
			return m, errNotABackup
		}
		seen[hdr.Name] = true
		if hdr.Name == "MANIFEST.json" {
			body, err := io.ReadAll(tr)
			if err != nil || json.Unmarshal(body, &m) != nil {
				return m, errNotABackup
			}
			continue
		}
		if err := extractFile(tr, filepath.Join(tmp, filepath.FromSlash(hdr.Name))); err != nil {
			return m, err
		}
	}
	if !seen["MANIFEST.json"] || !seen["amberwall.db"] {
		return m, errNotABackup
	}
	return m, nil
}

// backupName tells whether name is one a backup holds: MANIFEST.json,
// amberwall.db, master.key, config.yaml, or a file directly in tls/.
func backupName(name string) bool {
	switch name {
	case "MANIFEST.json", "amberwall.db", "master.key", "config.yaml":
		return true
	}
	file, ok := strings.CutPrefix(name, "tls/")
	return ok && file != "" && file != "." && file != ".." && !strings.Contains(file, "/")
}

// extractFile writes what r holds to a new file at path, at 0600, making its
// directory at 0700 first.
func extractFile(r io.Reader, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errNotABackup // the file ends partway through a member
	}
	return err
}

// restoredWords is restore's last line: the backup's day, the release that
// made it, and its router, when it had one.
func restoredWords(m manifest) string {
	about := "Amberwall " + m.AmberwallVersion
	if m.RouterHost != "" {
		about += ", router " + m.RouterHost
	}
	return fmt.Sprintf("Restored the backup from %s (%s). Start Amberwall.", m.Created.Format("2006-01-02"), about)
}
