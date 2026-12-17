package routeros

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func loadFixture(t *testing.T, name string) []Object {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "facts", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := decodeObjects(data)
	if err != nil {
		t.Fatal(err)
	}
	return objs
}

func fakeFromFixtures(t *testing.T) *Fake {
	f := NewFake()
	for path, file := range map[string]string{
		"system/resource": "system-resource", "system/routerboard": "system-routerboard",
		"system/device-mode": "system-device-mode", "system/package": "system-package",
		"interface": "interface", "interface/wifi/radio": "interface-wifi-radio",
	} {
		f.Tables[path] = loadFixture(t, file)
	}
	return f
}

// TestGetFacts runs against sanitised real REST bodies captured from the bench hAP
// ax3 (RouterOS 7.24.1, Task 19 spike S1: `curl` against each menu with the pinned
// fingerprint, serial and MACs replaced). Two real values differ from what the
// fixtures originally assumed, both confirmed directly against the live router:
//   - device-mode reports "advanced", not "home" - this particular (previously used)
//     unit is not locked down; spike S8 covers what a factory-fresh unit ships with.
//   - /interface/wifi/radio rows have no "name" property at all on real hardware
//     (Facts.Radios[].Name is always "") and "bands" entries carry a ":<width>"
//     suffix (e.g. "2ghz-g:20mhz", not bare "2ghz-g"). Neither is parsed by anything
//     outside the CLI's diagnostic "router facts" printout in Phase 0.
func TestGetFacts(t *testing.T) {
	f := fakeFromFixtures(t)
	facts, err := GetFacts(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if facts.BoardName != "hAP ax^3" || facts.Model != "C53UiG+5HPaxD2HPaxD" || facts.Version != "7.24.1" || facts.Channel != "stable" {
		t.Errorf("identity = %+v", facts)
	}
	if facts.CPUCount != 4 || facts.TotalMemory != 1073741824 || facts.Architecture != "arm64" {
		t.Errorf("resources = %+v", facts)
	}
	if facts.DeviceMode != "advanced" || facts.DeviceModeFlagged {
		t.Errorf("device mode = %q flagged=%v", facts.DeviceMode, facts.DeviceModeFlagged)
	}
	if facts.WifiDriver() != "wifi-qcom" {
		t.Errorf("driver = %q", facts.WifiDriver())
	}
	if len(facts.Interfaces) != 9 || facts.Interfaces[0].Name != "ether1" || !facts.Interfaces[0].Running || facts.Interfaces[7].Name != "wifi1" || facts.Interfaces[7].Type != "wifi" {
		t.Errorf("interfaces = %+v", facts.Interfaces)
	}
	if facts.Interfaces[0].DefaultName != "ether1" || facts.Interfaces[7].DefaultName != "wifi1" {
		t.Errorf("default names = %+v", facts.Interfaces)
	}
	if len(facts.Radios) != 2 || facts.Radios[1].Interface != "wifi2" || facts.Radios[1].Bands[0] != "2ghz-g:20mhz" {
		t.Errorf("radios = %+v", facts.Radios)
	}
	if !facts.VersionAtLeast(7, 20, 1) || facts.VersionAtLeast(7, 25, 0) {
		t.Error("VersionAtLeast comparison wrong")
	}

	// None of the bench's real interfaces happen to be administratively disabled at
	// capture time, so the disabled=true parsing path above has no real-data example;
	// confirm it directly against a minimal synthetic row instead.
	fd := NewFake()
	fd.Tables["system/resource"] = []Object{{"cpu-count": "1", "total-memory": "1", "version": "7.20.1"}}
	fd.Tables["system/package"] = []Object{{"name": "routeros"}}
	fd.Tables["interface"] = []Object{{"name": "x", "disabled": "true"}}
	fdFacts, err := GetFacts(context.Background(), fd)
	if err != nil {
		t.Fatal(err)
	}
	if len(fdFacts.Interfaces) != 1 || !fdFacts.Interfaces[0].Disabled {
		t.Errorf("disabled=true did not parse: %+v", fdFacts.Interfaces)
	}
}

// TestRadiosAreReadWhenWirelessComesBeforeWifiQcomAc is D4's failing-first
// test: WifiDriver answers the first Wi-Fi package in the list, so a router
// whose packages list wireless before wifi-qcom-ac read no radios at all
// (Any MikroTik spec D4). NewWifi is true whenever either newer package is
// installed, in any order.
func TestRadiosAreReadWhenWirelessComesBeforeWifiQcomAc(t *testing.T) {
	f := fakeFromFixtures(t)
	// The bench order, reversed: wireless first, wifi-qcom-ac after.
	f.Tables["system/package"] = []Object{
		{"name": "routeros"}, {"name": "wireless"}, {"name": "wifi-qcom-ac"},
	}
	facts, err := GetFacts(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Radios) != 2 {
		t.Fatalf("radios = %+v, want the two the fixture lists", facts.Radios)
	}
	if facts.WifiDriver() != "wireless" {
		t.Errorf("WifiDriver = %q, unchanged: it stays for the CLI's print", facts.WifiDriver())
	}
	if !facts.NewWifi() {
		t.Error("NewWifi must be true: wifi-qcom-ac is installed")
	}
}

func TestGetFactsWithoutWifiRadioMenu(t *testing.T) {
	f := fakeFromFixtures(t)
	delete(f.Tables, "interface/wifi/radio") // RB5009: menu absent → 404
	facts, err := GetFacts(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	// system/package still reports wifi-qcom (the fixture is untouched), so the
	// driver is genuinely detected; it is the radio *menu* that is absent here.
	if len(facts.Radios) != 0 || facts.WifiDriver() != "wifi-qcom" {
		t.Errorf("expected no radios, got %+v driver=%q", facts.Radios, facts.WifiDriver())
	}
}

func TestGetFactsToleratesMissingOptionalMenus(t *testing.T) {
	f := fakeFromFixtures(t)
	// CHR-style: no routerboard identity, no device-mode menu, and (despite
	// wifi-qcom staying installed per system/package) no radio menu either.
	delete(f.Tables, "system/routerboard")
	delete(f.Tables, "system/device-mode")
	delete(f.Tables, "interface/wifi/radio")
	facts, err := GetFacts(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Model != "" || facts.Serial != "" {
		t.Errorf("expected no routerboard identity, got Model=%q Serial=%q", facts.Model, facts.Serial)
	}
	if facts.DeviceMode != "" {
		t.Errorf("expected no device mode, got %q", facts.DeviceMode)
	}
	if len(facts.Radios) != 0 {
		t.Errorf("expected no radios, got %+v", facts.Radios)
	}
	wantCall := "print interface/wifi/radio"
	found := false
	for _, c := range f.Calls {
		if c == wantCall {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected GetFacts to have attempted %q, calls = %v", wantCall, f.Calls)
	}
}

func TestIsNotFound(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"404", &Error{Status: 404, Message: "Not Found", Detail: "no such command or directory (routerboard)"}, true},
		// Confirmed against RouterOS 7.24.1 CHR: system/routerboard (no physical
		// routerboard on a VM) answers 400, not 404, with this exact detail.
		{"CHR routerboard 400", &Error{Status: 400, Message: "Bad Request", Detail: "no such command or directory (routerboard)"}, true},
		{"unrelated 400", &Error{Status: 400, Message: "Bad Request", Detail: "invalid value for id"}, false},
		{"other status", &Error{Status: 500, Message: "Internal Server Error"}, false},
		{"non-routeros error", errors.New("boom"), false},
	}
	for _, c := range cases {
		if got := isNotFound(c.err); got != c.want {
			t.Errorf("%s: isNotFound(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}

func TestVersionParsing(t *testing.T) {
	for in, want := range map[string][2]string{
		"7.24.1 (stable)":    {"7.24.1", "stable"},
		"7.21.5 (long-term)": {"7.21.5", "long-term"},
		"7.25rc1 (testing)":  {"7.25rc1", "testing"},
		"7.16":               {"7.16", ""},
	} {
		v, ch := splitVersion(in)
		if v != want[0] || ch != want[1] {
			t.Errorf("splitVersion(%q) = %q,%q", in, v, ch)
		}
	}
	var f Facts
	f.Version = "7.16"
	if f.VersionAtLeast(7, 16, 0) != true || f.VersionAtLeast(7, 16, 1) != false {
		t.Error("two-part version compare wrong")
	}

	rc := Facts{Version: "7.25rc1"}
	if !rc.VersionAtLeast(7, 20, 0) {
		t.Error("VersionAtLeast(7, 20, 0) on Version 7.25rc1 should be true")
	}
	if !rc.VersionAtLeast(7, 25, 0) {
		t.Error("VersionAtLeast(7, 25, 0) on Version 7.25rc1 should be true")
	}
	if rc.VersionAtLeast(7, 26, 0) {
		t.Error("VersionAtLeast(7, 26, 0) on Version 7.25rc1 should be false")
	}
	_ = json.Marshal
}

// TestIsUnauthorized: only the web service's 401 is a refused user name and
// password.
func TestIsUnauthorized(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"401", &Error{Status: 401, Message: "Unauthorized"}, true},
		{"401, under a caller's words", fmt.Errorf("print user/ssh-keys: %w", &Error{Status: 401, Message: "Unauthorized"}), true},
		{"403", &Error{Status: 403, Message: "Forbidden"}, false},
		{"404", &Error{Status: 404, Message: "Not Found"}, false},
		{"a network error", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, false},
	}
	for _, c := range cases {
		if got := IsUnauthorized(c.err); got != c.want {
			t.Errorf("%s: IsUnauthorized(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}
