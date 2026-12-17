package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"render", "--intent", "../../internal/intent/testdata/hap-ax3-home.yaml", "--host-ip", "192.168.88.10",
		"--amberwall-password", "pw1", "--admin-password", "pw2"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "/interface/bridge add name=bridge disabled=no comment=aw:net:bridge") || !strings.HasPrefix(out.String(), "# amberwall take-over script") {
		t.Errorf("unexpected output: %.200s", out.String())
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "takeover.rsc")
	out.Reset()
	if code := run([]string{"render", "--intent", "../../internal/intent/testdata/hap-ax3-home.yaml", "--host-ip", "192.168.88.10",
		"--amberwall-password", "pw1", "--admin-password", "pw2", "--out", file}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if data, err := os.ReadFile(file); err != nil || !strings.Contains(string(data), "/ip/dns set") {
		t.Errorf("file not written: %v", err)
	}
}

func TestRenderCommandReportsProblems(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("schemaVersion: 1\nrouter: {profile: hap-ax3, identity: x}\nwan: {interface: ether1, type: dhcp}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"render", "--intent", bad, "--host-ip", "192.168.88.10", "--amberwall-password", "a", "--admin-password", "b"}, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "networks: There must be exactly one main network") {
		t.Errorf("stderr = %q", errOut.String())
	}
}
