//go:build !unix

package main

// setUmask does nothing where there is no umask. umask_unix.go has the real
// one (launch-safety spec S6a).
func setUmask() {}
