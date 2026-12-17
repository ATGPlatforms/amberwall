package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func TestSSHFlagsReadsKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("fake-key-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg, keyFile := sshFlags(fs)
	if err := fs.Parse([]string{"--ssh-host", "10.0.0.1", "--ssh-user", "amberwall", "--ssh-key", keyPath}); err != nil {
		t.Fatal(err)
	}
	if err := loadSSHKey(cfg, *keyFile); err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "10.0.0.1" || cfg.User != "amberwall" {
		t.Errorf("cfg host/user = %q/%q", cfg.Host, cfg.User)
	}
	if string(cfg.PrivateKey) != "fake-key-bytes" {
		t.Errorf("PrivateKey = %q, want %q", cfg.PrivateKey, "fake-key-bytes")
	}
}

func TestSSHFlagsKeyDefaultsFromEnv(t *testing.T) {
	t.Setenv("AW_ROUTER_SSH_KEY", "/some/configured/path")
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	_, keyFile := sshFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if *keyFile != "/some/configured/path" {
		t.Errorf("keyFile default = %q", *keyFile)
	}
}

func TestLoadSSHKeyBlankIsNoop(t *testing.T) {
	cfg := &routeros.SSHConfig{}
	if err := loadSSHKey(cfg, ""); err != nil {
		t.Fatal(err)
	}
	if cfg.PrivateKey != nil {
		t.Errorf("PrivateKey = %v, want nil", cfg.PrivateKey)
	}
}

func TestLoadSSHKeyMissingFileErrors(t *testing.T) {
	cfg := &routeros.SSHConfig{}
	if err := loadSSHKey(cfg, filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("expected an error for a missing key file")
	}
}

// The Phase 0 take-over spike is gone. The real take-over replaced it, and it
// left the router's old settings on the router, its export with every
// password in plain text.
func TestSpikeTakeoverIsNoLongerACommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := spikeCmd([]string{"takeover"}, &stdout, &stderr); code != 2 {
		t.Fatalf("spike takeover exited %d, want 2 (an unknown spike); stderr: %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), `unknown spike "takeover"`) {
		t.Errorf("stderr = %q, want it to name the unknown spike", stderr.String())
	}
	stderr.Reset()
	if code := spikeCmd(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("spike with no arguments exited %d, want 2", code)
	}
	if strings.Contains(stderr.String(), "takeover") {
		t.Errorf("the usage line still offers takeover: %q", stderr.String())
	}
}
