//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

// TestServeMakesTheFilesItCreatesPrivate is S6a's umask. serve sets it to 077
// first thing, so a file it creates is 0600 whatever mode the code asks for.
// The self-signed certificate shows it: ensureTLS writes it with 0644 and
// tightenDataDir leaves it alone, so only the umask makes it 0600. The test
// sets its own process's umask to 022 meanwhile, as most hosts leave it.
func TestServeMakesTheFilesItCreatesPrivate(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	t.Setenv("AW_INSECURE_HTTP", "") // over HTTPS, with the certificate serve makes
	t.Setenv("AW_TLS_CERT", "")
	t.Setenv("AW_TLS_KEY", "")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	var out safeBuffer
	_, _, stop := runServeFor(t, dir, &out)
	defer stop()
	if got := permOf(t, filepath.Join(dir, "tls", "cert.pem")); got != 0o600 {
		t.Errorf("tls/cert.pem's mode = %#o, want 0600", got)
	}
}

// withUmask sets the test binary's umask to mask until t ends. runServe sets
// 077 and leaves it, so a test that reads a file's mode sets its own (final
// review, M7). umask_other_test.go has the twin that does nothing.
func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}
