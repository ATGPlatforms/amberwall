//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// acquireDataLock takes an exclusive flock on <dir>/amberwall.lock, so that
// one Amberwall at a time writes to a data directory (launch-safety spec O8).
// The kernel drops the lock when the process ends, however it ends, and on
// Linux it holds across containers that share a local volume. While another
// process holds it, acquireDataLock returns errDataDirInUse. release gives the
// lock up; the file stays.
func acquireDataLock(dir string) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "amberwall.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errDataDirInUse
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
