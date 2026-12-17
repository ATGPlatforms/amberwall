package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// ensureMasterKey lives here rather than in serve.go because `router
// credentials` needs it too: it reads the same data directory the server
// writes, which is the only way to get a bench credential without rotating
// the one the server is using (design decision D7).
//
// It loads AW_MASTER_KEY (64 hex chars) or reads/creates data/master.key
// mode 0600 (master §12). It makes no key beside an existing database
// (launch-safety spec O8).
func ensureMasterKey(dataDir string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("AW_MASTER_KEY")); v != "" {
		key, err := hex.DecodeString(v)
		if err != nil || len(key) != 32 {
			return nil, errors.New("AW_MASTER_KEY must be 64 hex characters (32 bytes)")
		}
		return key, nil
	}
	path := filepath.Join(dataDir, "master.key")
	if b, err := os.ReadFile(path); err == nil {
		key, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("%s is corrupt (want 64 hex characters)", path)
		}
		return key, nil
	}
	// The database here was made with a key. A new one could not read it, and
	// Amberwall would start with every sealed value unreadable.
	if _, err := os.Stat(filepath.Join(dataDir, "amberwall.db")); err == nil {
		return nil, errKeyMissing
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	slog.Info("generated master key", "path", path)
	return key, nil
}

// dataDirRefusal is a refusal about the data directory, in the owner's
// words. A type, as checkAgainError is, since an error string may not begin
// with a capital or end with a full stop.
type dataDirRefusal string

func (e dataDirRefusal) Error() string { return string(e) }

// errKeyMissing: master.key is gone, and the database made with it is here
// (launch-safety spec O8).
const errKeyMissing dataDirRefusal = "master.key is missing, but Amberwall's database is here. The database can't be read without the key it was made with, so Amberwall has stopped instead of making a new one. Put master.key back from your backup, or set AW_MASTER_KEY."

// errDataDirInUse is acquireDataLock's refusal while another process holds
// the data directory's lock. serve and restore each say it in their own
// words (launch-safety spec O8).
var errDataDirInUse = errors.New("the data directory is locked by another process")

// chmodDataFile is os.Chmod: a variable so a test can make it fail, as some
// bind mounts and NAS shares do.
var chmodDataFile = os.Chmod

// tightenDataDir makes the data directory private to the user Amberwall runs
// as (launch-safety spec S6a): the directory 0700, and the database with its
// -wal and -shm files, every backup, the master key and the TLS key 0600.
// SQLite made the database files at 0644 less the umask and nothing changed
// them, so an older install left the password hashes, the devices, the DNS
// history and the audit log readable by every user on the host. A file that
// is not there is skipped. A chmod that fails logs a Warn, and the start
// carries on.
func tightenDataDir(dir string) {
	files := []string{filepath.Join(dir, "master.key"), filepath.Join(dir, "tls", "key.pem")}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "amberwall.db") {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "backups")); err == nil {
		for _, e := range entries {
			files = append(files, filepath.Join(dir, "backups", e.Name()))
		}
	}
	tighten(dir, 0o700, "could not tighten the data folder's permissions")
	for _, f := range files {
		tighten(f, 0o600, "could not tighten a data file's permissions")
	}
}

// tighten sets path's mode, and logs msg as a Warn when it cannot. The caller
// says what path is, so the line never calls the folder a file.
func tighten(path string, mode os.FileMode, msg string) {
	if err := chmodDataFile(path, mode); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn(msg, "path", path, "err", err)
	}
}
