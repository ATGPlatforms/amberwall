//go:build !unix

package main

import "testing"

// withUmask does nothing where there is no umask. umask_unix_test.go has the
// real one.
func withUmask(*testing.T, int) {}
