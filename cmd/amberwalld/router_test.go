package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestRouterFactsUsesInjectedClient(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["system/resource"] = []routeros.Object{{"board-name": "hAP ax^3", "version": "7.24.1 (stable)", "architecture-name": "arm64", "cpu-count": "4", "total-memory": "1073741824", "free-memory": "5", "uptime": "1h"}}
	f.Tables["system/routerboard"] = []routeros.Object{{"model": "C53UiG+5HPaxD2HPaxD", "serial-number": "X"}}
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "home"}}
	f.Tables["system/package"] = []routeros.Object{{"name": "routeros"}, {"name": "wifi-qcom"}}
	f.Tables["interface"] = []routeros.Object{{"name": "ether1", "type": "ether", "running": "true"}}
	f.Tables["interface/wifi/radio"] = []routeros.Object{{"name": "wifi1", "interface": "wifi1", "bands": "5ghz-ax"}}
	newClient = func(_ routeros.RESTConfig) (routeros.Client, error) { return f, nil }
	defer func() { newClient = defaultNewClient }()
	var out, errOut bytes.Buffer
	if code := run([]string{"router", "facts", "--host", "192.0.2.1", "--user", "amberwall", "--password", "x", "--insecure"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{"model: C53UiG+5HPaxD2HPaxD", "version: 7.24.1 (stable)", "device-mode: home", "wifi-driver: wifi-qcom", "ether1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := run([]string{"router", "facts", "--host", "192.0.2.1", "--user", "u", "--password", "x", "--insecure", "--json"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), `"Model":"C53UiG+5HPaxD2HPaxD"`) {
		t.Errorf("json output: %s", out.String())
	}
	_ = context.Background
}

// TestRouterSubcommandsRequireTheirFlags is the router dispatcher's shared
// flag-validation table: each subcommand's required-flag check must return
// exit code 2 without touching a router or a store.
func TestRouterSubcommandsRequireTheirFlags(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		wantCode      int
		wantErrSubstr string
	}{
		{"facts without a pin", []string{"facts", "--host", "192.0.2.1", "--user", "u", "--password", "x"}, 2, "--fingerprint"},
		{"upload without a file", []string{"upload", "--host", "192.0.2.1", "--password", "x"}, 2, "--file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := routerCmd(tt.args, &out, &errOut); code != tt.wantCode {
				t.Errorf("exit = %d, want %d; stderr = %s", code, tt.wantCode, errOut.String())
			}
			if tt.wantErrSubstr != "" && !strings.Contains(errOut.String(), tt.wantErrSubstr) {
				t.Errorf("stderr = %q, want substring %q", errOut.String(), tt.wantErrSubstr)
			}
		})
	}
}

// TestRouterCredentialsPrintsWhatTheServerHolds proves `router credentials`
// reads exactly what a connected server's own data directory holds — the
// same store, the same settings keys serve_router.go's Connect flow writes —
// and prints them in router bootstrap's AW_ROUTER_* shape, rotating nothing.
func TestRouterCredentialsPrintsWhatTheServerHolds(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	ctx := context.Background()
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"router.host": "10.73.31.114", "router.user": "amberwall",
		"router.rest_fingerprint": "aa11", "router.ssh_fingerprint": "bb22",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-real-one"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials", "--data-dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	want := "AW_ROUTER_HOST=10.73.31.114\nAW_ROUTER_USER=amberwall\n" +
		"AW_ROUTER_PASSWORD=the-real-one\nAW_ROUTER_FINGERPRINT=aa11\nAW_ROUTER_SSH_FINGERPRINT=bb22\n"
	if out.String() != want {
		t.Errorf("stdout =\n%q\nwant\n%q", out.String(), want)
	}
}

// TestRouterCredentialsRefusesWhenNoRouterIsConnected proves the command
// never prints a blank or partial credential: a real, freshly-opened store
// that has never had a Connect flow write to it refuses plainly instead. The
// test opens that store itself: the command opens it read-only and makes no
// database (launch-safety spec O7).
func TestRouterCredentialsRefusesWhenNoRouterIsConnected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("cd", 32))
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), dir, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials", "--data-dir", dir}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "no router is connected") {
		t.Errorf("stderr = %q, want a plain explanation", errOut.String())
	}
	if out.Len() != 0 {
		t.Errorf("nothing may be printed on stdout: %q", out.String())
	}
}

// TestCredentialsAndBootstrapAgreeOnTheEnvBlock keeps the two printers in
// step: a bench runbook that `set -a; .`s one must work with the other.
func TestCredentialsAndBootstrapAgreeOnTheEnvBlock(t *testing.T) {
	src, err := os.ReadFile("router.go")
	if err != nil {
		t.Fatal(err)
	}
	const line = `"AW_ROUTER_HOST=%s\nAW_ROUTER_USER=%s\nAW_ROUTER_PASSWORD=%s\nAW_ROUTER_FINGERPRINT=%s\nAW_ROUTER_SSH_FINGERPRINT=%s\n"`
	if n := strings.Count(string(src), line); n != 2 {
		t.Fatalf("the AW_ROUTER_* block appears %d times, want exactly 2 (bootstrap and credentials)", n)
	}
}

// TestRouterCredentialsPrintsTheBackupPasswordWhenThereIsOne is launch-safety
// spec T12: once a take-over has locked the before-Amberwall backup it left on
// the router, its password is a sixth line after the five. A server holding
// none prints the five alone, which TestRouterCredentialsPrintsWhatTheServerHolds
// pins.
func TestRouterCredentialsPrintsTheBackupPasswordWhenThereIsOne(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	ctx := context.Background()
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"router.host": "10.73.31.114", "router.user": "amberwall",
		"router.rest_fingerprint": "aa11", "router.ssh_fingerprint": "bb22",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{"router.password": "the-real-one", "render.backup_password": "the-backup-one"} {
		if err := st.Settings.SetSecret(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()

	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials", "--data-dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	want := "AW_ROUTER_HOST=10.73.31.114\nAW_ROUTER_USER=amberwall\n" +
		"AW_ROUTER_PASSWORD=the-real-one\nAW_ROUTER_FINGERPRINT=aa11\nAW_ROUTER_SSH_FINGERPRINT=bb22\n" +
		"AW_ROUTER_BACKUP_PASSWORD=the-backup-one\n"
	if out.String() != want {
		t.Errorf("stdout =\n%q\nwant\n%q", out.String(), want)
	}
}

// TestRouterCredentialsReadsAWDataDir (docs spec §6.7 N2): under Docker the
// image sets AW_DATA_DIR=/data and no --data-dir is passed, so a bare
// `router credentials` has to find the data directory the way backup and
// restore do. At the base this failed with "router credentials: --data-dir
// is required", exit 2 — which is exactly the failure the wizard's and the
// Router screen's bare command produced in the container.
func TestRouterCredentialsReadsAWDataDir(t *testing.T) {
	dir := seedRouterDataDir(t)
	t.Setenv("AW_DATA_DIR", dir)
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "AW_ROUTER_HOST=10.73.31.114\nAW_ROUTER_USER=amberwall\n") {
		t.Errorf("output = %q, want the router's host and user", out.String())
	}
}

// TestRouterCredentialsDataDirFlagBeatsAWDataDir pins the order (docs spec
// §6.7 N2): --data-dir names a directory with a router in it, AW_DATA_DIR
// names an empty one, and the flag wins.
func TestRouterCredentialsDataDirFlagBeatsAWDataDir(t *testing.T) {
	empty := t.TempDir()
	t.Setenv("AW_DATA_DIR", empty)
	seeded := seedRouterDataDir(t)
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials", "--data-dir", seeded}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "AW_ROUTER_HOST=10.73.31.114\n") {
		t.Errorf("output = %q, want the flagged directory's router", out.String())
	}
}

// seedRouterDataDir makes a data directory holding one connected router, for
// the tests that resolve it.
func seedRouterDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	ctx := context.Background()
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"router.host": "10.73.31.114", "router.user": "amberwall",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-real-one"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	return dir
}

// TestRouterCredentialsFallsBackToData pins the spec's third leg (docs spec
// §6.7 N2): --data-dir, then AW_DATA_DIR, then a folder named data in the
// folder the command runs from. Without this, credentials using only the
// first two passes every test here, because os.Stat("") exits 1 as readily
// as a missing data folder.
func TestRouterCredentialsFallsBackToData(t *testing.T) {
	t.Setenv("AW_DATA_DIR", "")
	work := t.TempDir()
	if err := os.Rename(seedRouterDataDir(t), filepath.Join(work, "data")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "AW_ROUTER_HOST=10.73.31.114\n") {
		t.Errorf("output = %q, want the router in ./data", out.String())
	}
}

// TestRouterCredentialsWithNoDataDirectoryIsTheStatOfData names which exit 1
// the bare command gets with nothing set: the stat of a folder named data
// that is not there — never a silent, environment-dependent pass.
func TestRouterCredentialsWithNoDataDirectoryIsTheStatOfData(t *testing.T) {
	t.Setenv("AW_DATA_DIR", "")
	t.Chdir(t.TempDir())
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials"}, &out, &errOut); code != 1 {
		t.Errorf("exit = %d, want 1; stderr = %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "stat data:") {
		t.Errorf("stderr = %q, want the stat of data", errOut.String())
	}
}

// TestRouterCredentialsMakesNoKeyWithoutADatabase: with nothing set, the bare
// command reaches a folder named data, which may not be Amberwall's. It
// refuses before ensureMasterKey, which would otherwise write data/master.key
// into a folder that holds no database, and a command that reads and rotates
// nothing writes nothing.
func TestRouterCredentialsMakesNoKeyWithoutADatabase(t *testing.T) {
	t.Setenv("AW_DATA_DIR", "")
	t.Setenv("AW_MASTER_KEY", "")
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials"}, &out, &errOut); code != 1 {
		t.Errorf("exit = %d, want 1; stderr = %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "there is no database in data") {
		t.Errorf("stderr = %q, want the no-database refusal", errOut.String())
	}
	if _, err := os.Stat(filepath.Join(work, "data", "master.key")); !os.IsNotExist(err) {
		t.Errorf("data/master.key: stat err = %v, want it never made", err)
	}
}

// TestRouterCredentialsReadsTheKeyInAWDataDir: a default compose install
// leaves AW_MASTER_KEY empty, so the key is master.key in the data directory,
// and the bare command must read it from the directory it resolved, not from
// the empty --data-dir.
func TestRouterCredentialsReadsTheKeyInAWDataDir(t *testing.T) {
	dir := seedRouterDataDir(t)
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AW_MASTER_KEY", "")
	t.Setenv("AW_DATA_DIR", dir)
	var out, errOut bytes.Buffer
	if code := routerCmd([]string{"credentials"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "AW_ROUTER_HOST=10.73.31.114\n") {
		t.Errorf("output = %q, want the router, read with the key in AW_DATA_DIR", out.String())
	}
}
