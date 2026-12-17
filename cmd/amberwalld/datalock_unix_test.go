//go:build unix

package main

import (
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestASecondServeOnTheSameDataDirectoryIsRefused is O8's lock: while one
// serve runs on a data directory, a second serve on it stops at once, in the
// spec's words, and the first goes on answering. Before it, two daemons could
// open one data directory.
func TestASecondServeOnTheSameDataDirectoryIsRefused(t *testing.T) {
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", "off")
	dir := t.TempDir()
	var first safeBuffer
	base, c, stop := runServeFor(t, dir, &first)
	defer stop()
	want := "Another Amberwall is already using " + dir + ". Stop it first.\n"
	if got := serveRefusal(t, dir); !strings.Contains(got, want) {
		t.Errorf("the second serve's output does not refuse in the spec's words:\n%s\nwant the line\n%s", got, want)
	}
	resp, err := c.Get(base + "/healthz")
	if err != nil {
		t.Fatalf("the first serve stopped answering: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("the first serve's /healthz = %d, want 200", resp.StatusCode)
	}
}

// TestTheDataLockIsExclusive is acquireDataLock: while one holder has the
// lock, a second is refused with errDataDirInUse, and once the first releases
// it the next one gets it. The lock file is 0600 even under umask 022, as
// most hosts leave it.
func TestTheDataLockIsExclusive(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := t.TempDir()
	release, err := acquireDataLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := permOf(t, filepath.Join(dir, "amberwall.lock")); got != 0o600 {
		t.Errorf("amberwall.lock's mode = %#o, want 0600", got)
	}
	second, err := acquireDataLock(dir)
	if err == nil {
		second()
	}
	if !errors.Is(err, errDataDirInUse) {
		t.Errorf("a second acquireDataLock = %v, want errDataDirInUse", err)
	}
	release()
	next, err := acquireDataLock(dir)
	if err != nil {
		t.Fatalf("acquireDataLock after the release = %v", err)
	}
	next()
}
