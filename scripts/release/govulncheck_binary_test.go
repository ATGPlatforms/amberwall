package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fakeGovulncheck puts a fake govulncheck on a PATH of its own: it exits with
// code and prints output, exactly as the real one would. The real one's exit
// codes are 0 (clean), 3 (findings) and 1/2 (a failure to run) — and `go
// run` collapses all of them to 1, which is why the script runs the binary.
func fakeGovulncheck(t *testing.T, code int, output string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "amberwalld"), []byte("pretend binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncat <<'EOF'\n" + output + "\nEOF\nexit " + strconv.Itoa(code) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "govulncheck"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, bin
}

// runBinaryScript runs the script the way the workflow does: PATH holding
// only the fake govulncheck (and the essentials), the binary as its argument.
func runBinaryScript(t *testing.T, dir, bin string) (int, string) {
	t.Helper()
	script, err := filepath.Abs("govulncheck-binary.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script, filepath.Join(dir, "amberwalld"))
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + dir}
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

const output5932 = `=== Symbol Results ===

Vulnerability #1: GO-2026-5932
    The golang.org/x/crypto/openpgp package is unmaintained, unsafe by design
    Module: golang.org/x/crypto
      Found in: golang.org/x/crypto@v0.57.0
      Fixed in: N/A

Your code is affected by 1 vulnerability from 1 module.`

// TestGovulncheckBinaryPassesClean: exit 0 is a pass.
func TestGovulncheckBinaryPassesClean(t *testing.T) {
	dir, bin := fakeGovulncheck(t, 0, "No vulnerabilities found.")
	code, out := runBinaryScript(t, dir, bin)
	if code != 0 || !strings.Contains(out, "No vulnerabilities found.") {
		t.Fatalf("clean run = %d, out: %s", code, out)
	}
}

// TestGovulncheckBinaryRefuses5932: GO-2026-5932 was tolerated until x/crypto
// v0.59.0 fixed it; now it fails like any other reported id, named.
func TestGovulncheckBinaryRefuses5932(t *testing.T) {
	dir, bin := fakeGovulncheck(t, 3, output5932)
	code, out := runBinaryScript(t, dir, bin)
	if code != 1 || !strings.Contains(out, "GO-2026-5932") || strings.Contains(out, "tolerated") {
		t.Fatalf("5932-only run = %d, out: %s", code, out)
	}
}

// TestGovulncheckBinaryRefusesAnotherId: any other id fails, named.
func TestGovulncheckBinaryRefusesAnotherId(t *testing.T) {
	dir, bin := fakeGovulncheck(t, 3, output5932+"\nVulnerability #2: GO-2025-1111\n    Something else.")
	code, out := runBinaryScript(t, dir, bin)
	if code != 1 || !strings.Contains(out, "GO-2025-1111") {
		t.Fatalf("extra id = %d, out: %s", code, out)
	}
}

// TestGovulncheckBinaryRefusesARunFailure: exit 1 (or 2) is a failure to
// run, not a clean result — the step must fail closed on it, even when the
// output it printed before failing names a vulnerability id.
func TestGovulncheckBinaryRefusesARunFailure(t *testing.T) {
	dir, bin := fakeGovulncheck(t, 1, output5932+"\ngovulncheck: loading DB: connection refused")
	code, out := runBinaryScript(t, dir, bin)
	if code != 1 || !strings.Contains(out, "govulncheck exited 1") {
		t.Fatalf("run failure = %d, out: %s", code, out)
	}
}

// TestGovulncheckBinaryRefusesFindingsWithoutIds: exit 3 with no parsable id
// is not a tolerance case either.
func TestGovulncheckBinaryRefusesFindingsWithoutIds(t *testing.T) {
	dir, bin := fakeGovulncheck(t, 3, "something odd happened")
	code, out := runBinaryScript(t, dir, bin)
	if code != 1 {
		t.Fatalf("ids-less exit 3 = %d, out: %s", code, out)
	}
}

// TestGovulncheckBinaryRefusesAMissingTool: no govulncheck on PATH fails.
func TestGovulncheckBinaryRefusesAMissingTool(t *testing.T) {
	dir, _ := fakeGovulncheck(t, 0, "")
	cmdPath := filepath.Join(dir, "empty-bin")
	if err := os.MkdirAll(cmdPath, 0o755); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("govulncheck-binary.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script, filepath.Join(dir, "amberwalld"))
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + cmdPath + ":/usr/bin:/bin", "HOME=" + dir}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a missing govulncheck passed:\n%s", out)
	}
	if !strings.Contains(string(out), "govulncheck is not on PATH") {
		t.Fatalf("out = %q, want the PATH refusal", out)
	}
}
