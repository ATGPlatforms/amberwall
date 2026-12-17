//go:build !unix

package main

import "os"

// acquireDataLock takes no lock where there is no flock. datalock_unix.go has
// the real one (launch-safety spec O8).
func acquireDataLock(dir string) (release func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return func() {}, nil
}
