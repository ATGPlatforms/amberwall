package routeros

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// consoleFixture is one directory of captured console output: the six print
// commands GetFactsSSH runs, one file each, named after the command with "/"
// and " " turned into "-".
func consoleFixture(t *testing.T, device string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, cmd := range []string{
		resourcePrintCmd, routerboardPrintCmd, deviceModePrintCmd,
		packagePrintCmd, interfacePrintCmd, radioPrintCmd,
	} {
		name := ConsoleName(cmd) + ".txt"
		body, err := os.ReadFile(filepath.Join("testdata", "facts-ssh", device, name))
		if err != nil {
			t.Fatal(err)
		}
		out[cmd] = string(body)
	}
	return out
}

// factsOverSSH runs GetFactsSSH against a console that answers from a fixture
// directory. missing names commands the fake device does not have.
func factsOverSSH(t *testing.T, device string, missing ...string) (*Facts, []string, error) {
	t.Helper()
	answers := consoleFixture(t, device)
	for _, cmd := range missing {
		answers[cmd] = ""
	}
	return factsFromConsole(t, answers)
}

// factsFromConsole runs GetFactsSSH against a console that answers each command
// with the text in answers, over the real SSH client and the real ExecRaw —
// CRLF normalising included, which is why the fixtures keep the router's own
// line endings. An empty answer is the router saying it has no such menu.
func factsFromConsole(t *testing.T, answers map[string]string) (*Facts, []string, error) {
	t.Helper()
	srv := sshtest.Start(t, "pw")
	// The server answers on its own goroutine, so the record of what it was
	// asked is kept under a lock, as sshtest's other callers do.
	var mu sync.Mutex
	var ran []string
	srv.Exec = func(cmd string) (string, int) {
		mu.Lock()
		ran = append(ran, cmd)
		mu.Unlock()
		out, ok := answers[cmd]
		if !ok {
			t.Errorf("unexpected command %q", cmd)
			return "", 1
		}
		if out == "" {
			// What RouterOS 7.24.1 prints for a menu the device does not
			// have, verbatim from the CHR capture: on stdout, with a zero
			// exit status, and no CR.
			return "syntax error (line 1 column 20)\n", 0
		}
		return out, 0
	}
	s, err := DialSSH(context.Background(), SSHConfig{
		Host: srv.Addr, User: "admin", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	f, err := GetFactsSSH(context.Background(), s)
	mu.Lock()
	defer mu.Unlock()
	return f, append([]string(nil), ran...), err
}

// TestGetFactsSSHReadsTheBenchAx3 runs against the bench hAP ax3's own console
// output, captured read-only on 2026-09-05 (RouterOS 7.24.1) with the serial
// number replaced by REDACTED and every MAC rewritten to the anonymised value
// internal/routeros/testdata/facts/interface.json already uses for the same
// interface.
func TestGetFactsSSHReadsTheBenchAx3(t *testing.T) {
	f, _, err := factsOverSSH(t, "hap-ax3")
	if err != nil {
		t.Fatal(err)
	}
	if f.BoardName != "hAP ax^3" || f.Model != "C53UiG+5HPaxD2HPaxD" || f.Version != "7.24.1" || f.Channel != "stable" {
		t.Errorf("identity = %+v", f)
	}
	if f.Serial != "REDACTED" {
		t.Errorf("serial = %q, want the fixture's redaction read back whole", f.Serial)
	}
	if f.Architecture != "arm64" || f.CPUCount != 4 || f.Uptime != "4d15h41m7s" {
		t.Errorf("resources = %+v", f)
	}
	// The console prints memory with a binary unit where REST answers a plain
	// byte count; 1024.0MiB is the same 1073741824 the REST fixture carries.
	if f.TotalMemory != 1073741824 || f.FreeMemory != 655*1024*1024 {
		t.Errorf("memory = %d total, %d free", f.TotalMemory, f.FreeMemory)
	}
	// The console says "no" where REST says "false".
	if f.DeviceMode != "advanced" || f.DeviceModeFlagged {
		t.Errorf("device mode = %q flagged=%v", f.DeviceMode, f.DeviceModeFlagged)
	}
	if strings.Join(f.Packages, ",") != "wifi-qcom,routeros" || f.WifiDriver() != "wifi-qcom" {
		t.Errorf("packages = %v driver = %q", f.Packages, f.WifiDriver())
	}
	if !f.VersionAtLeast(7, 20, 1) || f.VersionAtLeast(7, 25, 0) {
		t.Error("VersionAtLeast comparison wrong")
	}

	// Running and Disabled come from the flag column: terse output carries no
	// running= or disabled= property at all. ether1 is up (R), ether2 is a
	// bridge port and not running (S), and nothing here is disabled.
	byName := map[string]Interface{}
	for _, i := range f.Interfaces {
		byName[i.Name] = i
	}
	if len(f.Interfaces) != 13 {
		t.Errorf("interfaces = %d rows, want the capture's 13", len(f.Interfaces))
	}
	for _, want := range []Interface{
		{Name: "ether1", Type: "ether", MAC: "AA:BB:CC:00:00:01", Running: true, DefaultName: "ether1"},
		{Name: "ether2", Type: "ether", MAC: "AA:BB:CC:00:00:02", DefaultName: "ether2"},
		{Name: "bridge", Type: "bridge", MAC: "AA:BB:CC:00:00:02", Running: true},
		{Name: "lo", Type: "loopback", MAC: "00:00:00:00:00:00", Running: true},
		{Name: "wifi1", Type: "wifi", MAC: "AA:BB:CC:00:00:07", DefaultName: "wifi1"},
		{Name: "wireguard1", Type: "wg", Running: true},
	} {
		if got := byName[want.Name]; got != want {
			t.Errorf("interface %s = %+v, want %+v", want.Name, got, want)
		}
	}
	// A row whose comment sits before its name still yields the name: the
	// pairs are read by key, not by position.
	if _, ok := byName["vlan-guest"]; !ok {
		t.Errorf("the row with a leading comment= was not parsed: %+v", f.Interfaces)
	}

	// Radios carry no name on either channel, and each band keeps the widths
	// the router suffixes it with — takeover.preflightFrom strips those.
	if len(f.Radios) != 2 {
		t.Fatalf("radios = %+v", f.Radios)
	}
	if f.Radios[0].Interface != "wifi1" || f.Radios[0].Name != "" {
		t.Errorf("radio 0 = %+v", f.Radios[0])
	}
	if f.Radios[1].Interface != "wifi2" || f.Radios[1].Bands[0] != "2ghz-g:20mhz" {
		t.Errorf("radio 1 = %+v", f.Radios[1])
	}
}

// TestGetFactsSSHAgreesWithGetFacts is the point of the whole file: the two
// readers describe the same router the same way. The captures are not
// simultaneous — the REST bodies were taken in Task 19 from a router Amberwall
// had not configured, the console output in Task 14b from the same unit under
// management — so the fields that agree are the ones that describe the
// hardware and the firmware, and every field that cannot agree is named here
// with the reason.
func TestGetFactsSSHAgreesWithGetFacts(t *testing.T) {
	rest, err := GetFacts(context.Background(), fakeFromFixtures(t))
	if err != nil {
		t.Fatal(err)
	}
	ssh, _, err := factsOverSSH(t, "hap-ax3")
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct{ field, rest, ssh string }{
		{"BoardName", rest.BoardName, ssh.BoardName},
		{"Model", rest.Model, ssh.Model},
		{"Version", rest.Version, ssh.Version},
		{"Channel", rest.Channel, ssh.Channel},
		{"Architecture", rest.Architecture, ssh.Architecture},
		{"DeviceMode", rest.DeviceMode, ssh.DeviceMode},
		{"WifiDriver", rest.WifiDriver(), ssh.WifiDriver()},
		{"Packages", strings.Join(rest.Packages, ","), strings.Join(ssh.Packages, ",")},
	} {
		if c.rest != c.ssh {
			t.Errorf("%s: REST says %q, the console says %q", c.field, c.rest, c.ssh)
		}
	}
	if rest.CPUCount != ssh.CPUCount || rest.TotalMemory != ssh.TotalMemory {
		t.Errorf("resources: REST says %d cpus / %d bytes, the console says %d / %d",
			rest.CPUCount, rest.TotalMemory, ssh.CPUCount, ssh.TotalMemory)
	}
	if rest.DeviceModeFlagged != ssh.DeviceModeFlagged {
		t.Errorf("DeviceModeFlagged: REST says %v, the console says %v", rest.DeviceModeFlagged, ssh.DeviceModeFlagged)
	}

	// Radios: the same interfaces, the same bands, and no name on either side
	// — neither channel sends one, so Radio.Name is empty for both readers.
	if len(rest.Radios) != len(ssh.Radios) {
		t.Fatalf("radios: REST %d, console %d", len(rest.Radios), len(ssh.Radios))
	}
	for i := range rest.Radios {
		if rest.Radios[i].Interface != ssh.Radios[i].Interface ||
			strings.Join(rest.Radios[i].Bands, ",") != strings.Join(ssh.Radios[i].Bands, ",") {
			t.Errorf("radio %d: REST %+v, console %+v", i, rest.Radios[i], ssh.Radios[i])
		}
		if rest.Radios[i].Name != "" || ssh.Radios[i].Name != "" {
			t.Errorf("radio %d: neither channel sends a name; got REST %q, console %q",
				i, rest.Radios[i].Name, ssh.Radios[i].Name)
		}
	}

	// Interfaces: every row the REST capture has, the console capture has too,
	// with the same type, MAC, running and disabled state. The console capture
	// has more rows because it was taken from the same router later, once
	// Amberwall had added a bridge VLAN, the guest Wi-Fi and a WireGuard
	// interface — so this is a subset check, not an equality one. DefaultName
	// compares too: both readers fill it, and both captures spell none for
	// bridge and lo, which the router gives no default name.
	consoleIfs := map[string]Interface{}
	for _, i := range ssh.Interfaces {
		consoleIfs[i.Name] = i
	}
	for _, want := range rest.Interfaces {
		got, ok := consoleIfs[want.Name]
		if !ok {
			t.Errorf("interface %s is in the REST capture and not in the console one", want.Name)
			continue
		}
		if got != want {
			t.Errorf("interface %s: REST %+v, console %+v", want.Name, want, got)
		}
	}
	if len(ssh.Interfaces) <= len(rest.Interfaces) {
		t.Errorf("the console capture is the later one and should carry more rows: %d vs %d",
			len(ssh.Interfaces), len(rest.Interfaces))
	}

	// The three fields that cannot agree, asserted rather than skipped:
	//   Serial     both fixtures are redacted, with different placeholders, and
	//              each one is pinned here: a capture that stopped being
	//              redacted would fail this, where "they differ" would not.
	//   Uptime     a live counter, and the two captures are days apart.
	//   FreeMemory a live counter too, and the console rounds it to 0.1 MiB.
	if ssh.Serial != "REDACTED" {
		t.Error("the console capture's serial must read back as the redaction placeholder")
	}
	if rest.Serial != "TESTSERIAL013" {
		t.Error("the REST capture's serial must read back as its own redaction placeholder")
	}
	if rest.Uptime == "" || ssh.Uptime == "" || rest.Uptime == ssh.Uptime {
		t.Errorf("uptime is a live counter read at two different moments: REST %q, console %q", rest.Uptime, ssh.Uptime)
	}
	if rest.FreeMemory == 0 || ssh.FreeMemory == 0 || rest.FreeMemory > rest.TotalMemory || ssh.FreeMemory > ssh.TotalMemory {
		t.Errorf("free memory must be read on both channels and fit in total: REST %d, console %d", rest.FreeMemory, ssh.FreeMemory)
	}
}

// TestGetFactsSSHToleratesMissingOptionalMenus mirrors the REST reader's own
// TestGetFactsToleratesMissingOptionalMenus: a CHR has no routerboard, and a
// device without the wifi package has no /interface/wifi/radio. The console
// says so with a line of its own and a zero exit status, and that is an
// answer, not a failure. The wording the fake sends here is the one the rig's
// CHR really sent for its missing routerboard — "syntax error (line 1 column
// 20)", see factsFromConsole; TestIsMissingMenu covers the other four.
func TestGetFactsSSHToleratesMissingOptionalMenus(t *testing.T) {
	f, ran, err := factsOverSSH(t, "hap-ax3", routerboardPrintCmd, deviceModePrintCmd, radioPrintCmd)
	if err != nil {
		t.Fatal(err)
	}
	if f.Model != "" || f.Serial != "" {
		t.Errorf("expected no routerboard identity, got Model=%q Serial=%q", f.Model, f.Serial)
	}
	if f.DeviceMode != "" || f.DeviceModeFlagged {
		t.Errorf("expected no device mode, got %q flagged=%v", f.DeviceMode, f.DeviceModeFlagged)
	}
	if len(f.Radios) != 0 {
		t.Errorf("expected no radios, got %+v", f.Radios)
	}
	// The board and the version still have to come back: they are what the
	// preflight's blockers are decided on.
	if f.BoardName != "hAP ax^3" || f.Version != "7.24.1" {
		t.Errorf("facts = %+v", f)
	}
	if !contains(ran, radioPrintCmd) {
		t.Errorf("expected the radio menu to have been tried, ran = %v", ran)
	}
}

// TestGetFactsSSHFailsWhenTheRouterAnswersNothing keeps the tolerance above
// from swallowing a router that is not answering at all: /system/resource is
// where the board name and the version come from, and a preflight that
// silently reported an empty board would blame the user's hardware for a
// broken connection.
func TestGetFactsSSHFailsWhenTheRouterAnswersNothing(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(string) (string, int) { return "no such command prefix\r\n", 0 }
	s, err := DialSSH(context.Background(), SSHConfig{
		Host: srv.Addr, User: "admin", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := GetFactsSSH(context.Background(), s); err == nil {
		t.Fatal("a router with no /system/resource menu must be an error, not empty facts")
	}
}

// TestGetFactsSSHReadsTheFlagColumn covers the one thing neither capture has an
// example of: none of the bench's interfaces was administratively disabled when
// it was read, and neither is any of the CHR's. TestGetFacts fills the same gap
// on the REST side with a synthetic row, and this is that row over the console
// — where "disabled" is not a property at all, only an X in the flag column.
func TestGetFactsSSHReadsTheFlagColumn(t *testing.T) {
	answers := consoleFixture(t, "hap-ax3")
	answers[interfacePrintCmd] = " 0 X  name=off type=ether mac-address=AA:BB:CC:00:00:01\n" +
		" 1 R  name=up type=ether mac-address=AA:BB:CC:00:00:02\n" +
		" 2 XS name=off-and-slave type=ether mac-address=AA:BB:CC:00:00:03\n" +
		" 3  S name=slave type=ether mac-address=AA:BB:CC:00:00:04\n"
	f, _, err := factsFromConsole(t, answers)
	if err != nil {
		t.Fatal(err)
	}
	want := []Interface{
		{Name: "off", Type: "ether", MAC: "AA:BB:CC:00:00:01", Disabled: true},
		{Name: "up", Type: "ether", MAC: "AA:BB:CC:00:00:02", Running: true},
		{Name: "off-and-slave", Type: "ether", MAC: "AA:BB:CC:00:00:03", Disabled: true},
		{Name: "slave", Type: "ether", MAC: "AA:BB:CC:00:00:04"},
	}
	if len(f.Interfaces) != len(want) {
		t.Fatalf("interfaces = %+v", f.Interfaces)
	}
	for i := range want {
		if f.Interfaces[i] != want[i] {
			t.Errorf("interface %d = %+v, want %+v", i, f.Interfaces[i], want[i])
		}
	}
}

// TestGetFactsSSHReadsTheDefaultName covers what neither capture has an
// example of: a port someone renamed. The console prints the router's own
// name for it beside the new one, and that is the name the take-over's
// script uses, since a reset gives every port its own name back.
func TestGetFactsSSHReadsTheDefaultName(t *testing.T) {
	answers := consoleFixture(t, "hap-ax3")
	answers[interfacePrintCmd] = " 0 R  name=internet default-name=ether1 type=ether mac-address=AA:BB:CC:00:00:01\n" +
		" 1  S name=tv default-name=ether2 type=ether mac-address=AA:BB:CC:00:00:02\n" +
		" 2 R  name=bridge type=bridge mac-address=AA:BB:CC:00:00:02\n"
	f, _, err := factsFromConsole(t, answers)
	if err != nil {
		t.Fatal(err)
	}
	want := []Interface{
		{Name: "internet", Type: "ether", MAC: "AA:BB:CC:00:00:01", Running: true, DefaultName: "ether1"},
		{Name: "tv", Type: "ether", MAC: "AA:BB:CC:00:00:02", DefaultName: "ether2"},
		{Name: "bridge", Type: "bridge", MAC: "AA:BB:CC:00:00:02", Running: true},
	}
	if len(f.Interfaces) != len(want) {
		t.Fatalf("interfaces = %+v", f.Interfaces)
	}
	for i := range want {
		if f.Interfaces[i] != want[i] {
			t.Errorf("interface %d = %+v, want %+v", i, f.Interfaces[i], want[i])
		}
	}
}

func TestParseTerse(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []map[string]string
	}{
		{
			name: "no flag column at all",
			in:   "0 name=wifi-qcom version=7.24.1 build-time=2026-08-21 13:06:38 scheduled= size=11.0MiB\n",
			want: []map[string]string{{
				TerseFlags: "", "name": "wifi-qcom", "version": "7.24.1",
				// A value with a space is taken whole, up to the next key.
				"build-time": "2026-08-21 13:06:38", "scheduled": "", "size": "11.0MiB",
			}},
		},
		{
			name: "flags, and a two-digit index",
			in: " 0 R  name=ether1 type=ether\n" +
				" 1  S name=ether2 type=ether\n" +
				"12 XS name=ether3 type=ether\n",
			want: []map[string]string{
				{TerseFlags: "R", "name": "ether1", "type": "ether"},
				{TerseFlags: "S", "name": "ether2", "type": "ether"},
				{TerseFlags: "XS", "name": "ether3", "type": "ether"},
			},
		},
		{
			name: "a value with a space in the middle of a long row",
			in:   "0 L countries=all current-country=United Kingdom interface=wifi1\n",
			want: []map[string]string{{
				TerseFlags: "L", "countries": "all", "current-country": "United Kingdom", "interface": "wifi1",
			}},
		},
		{
			name: "a key that starts with a digit, and one whose value holds a colon",
			in:   "0 2g-channels=2412,2417 mac-address=AA:BB:CC:00:00:01 comment=aw:net:bridge name=bridge\n",
			want: []map[string]string{{
				TerseFlags: "", "2g-channels": "2412,2417", "mac-address": "AA:BB:CC:00:00:01",
				"comment": "aw:net:bridge", "name": "bridge",
			}},
		},
		{
			name: "nothing at all, and lines that are not rows",
			in:   "\nFlags: X - disabled, R - running\n\n",
			want: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseTerse(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("ParseTerse(%q) = %v rows, want %v", tc.in, len(got), len(tc.want))
			}
			for i := range tc.want {
				if len(got[i]) != len(tc.want[i]) {
					t.Errorf("row %d = %v, want %v", i, got[i], tc.want[i])
					continue
				}
				for k, v := range tc.want[i] {
					if got[i][k] != v {
						t.Errorf("row %d key %q = %q, want %q (row %v)", i, k, got[i][k], v, got[i])
					}
				}
			}
		})
	}
}

// TestParseTerseReadsTheCHRsCaptures reads RC-1's four captures from a fresh
// CHR 7.24.1 (launch-safety spec §7), byte for byte as the router printed
// them: the take-over's host read and admin read are written against these.
// Terse output writes a disabled user's X in the flag column, a dynamic
// address's D and an ARP entry's DC, and a value with spaces runs to the
// next key. The route read is RC-37's (Task 12): /ip route print terse
// prints its rows with no leading index at all, and the finder's read is
// written against exactly what the router printed.
func TestParseTerseReadsTheCHRsCaptures(t *testing.T) {
	for _, tc := range []struct {
		file string
		want map[string]string
	}{
		{"chr/ip-address-print-terse.txt", map[string]string{
			TerseFlags: "D", "address": "10.0.2.15/24", "network": "10.0.2.0",
			"interface": "ether1", "actual-interface": "ether1", "vrf": "main"}},
		{"chr/ip-arp-print-terse-where-address=10.0.2.2.txt", map[string]string{
			TerseFlags: "DC", "address": "10.0.2.2", "mac-address": "52:55:0A:00:02:02",
			"interface": "ether1", "published": "no", "status": "reachable", "vrf": "main"}},
		{"chr/user-print-terse-where-name=admin.txt", map[string]string{
			TerseFlags: "", "comment": "system default user", "name": "admin", "group": "full",
			"inactivity-timeout": "10m", "inactivity-policy": "none", "address": "",
			"last-logged-in": "2026-10-02 04:16:25"}},
		{"chr-managed/user-print-terse-where-name=admin.txt", map[string]string{
			TerseFlags: "X", "comment": "system default user", "name": "admin", "group": "full",
			"inactivity-timeout": "10m", "inactivity-policy": "none", "address": ""}},
		{"chr/ip-route-print-terse-where-dst-address=0.0.0.0-0.txt", map[string]string{
			TerseFlags: "DAd", "dst-address": "0.0.0.0/0", "routing-table": "main",
			"gateway": "10.0.2.2", "immediate-gw": "10.0.2.2%ether1", "distance": "1",
			"scope": "30", "target-scope": "10", "vrf-interface": "ether1"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", "facts-ssh", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			got := ParseTerse(string(body))
			if len(got) != 1 {
				t.Fatalf("ParseTerse read %d rows, want 1: %v", len(got), got)
			}
			if len(got[0]) != len(tc.want) {
				t.Errorf("row = %v, want %v", got[0], tc.want)
			}
			for k, v := range tc.want {
				if got[0][k] != v {
					t.Errorf("key %q = %q, want %q (row %v)", k, got[0][k], v, got[0])
				}
			}
		})
	}
}

// TestParseTerseReadsTheCHRsTwoRouteRows reads RC-37's two-route capture, in
// the state where a second DHCP client on a bridge asked for a default route
// at distance 5 beside ether1's own at distance 1. The router flags only the
// distance-1 row active — A in the flag column — and the distance-5 row
// carries D d and no A, however it is spaced; the finder takes the row the
// router itself marked active.
func TestParseTerseReadsTheCHRsTwoRouteRows(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "facts-ssh",
		"chr-two-routes", "ip-route-print-terse-where-dst-address=0.0.0.0-0.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got := ParseTerse(string(body))
	if len(got) != 2 {
		t.Fatalf("ParseTerse read %d rows, want 2: %v", len(got), got)
	}
	if got[0][TerseFlags] != "DAd" || got[0]["immediate-gw"] != "10.0.2.2%ether1" || got[0]["distance"] != "1" {
		t.Errorf("row 0 = %v, want the active distance-1 route over ether1", got[0])
	}
	if strings.Contains(got[1][TerseFlags], "A") || got[1]["immediate-gw"] != "10.0.3.2%rc37b" || got[1]["distance"] != "5" {
		t.Errorf("row 1 = %v, want the inactive distance-5 route over rc37b", got[1])
	}
}

func TestParseDetail(t *testing.T) {
	got := parseDetail("                   uptime: 4d15h41m7s         \n" +
		"                  version: 7.24.1 (stable)    \n" +
		"               build-time: 2026-08-21 13:06:38\n" +
		"                  flagged: no                 \n" +
		"\n")
	want := map[string]string{
		"uptime": "4d15h41m7s", "version": "7.24.1 (stable)",
		"build-time": "2026-08-21 13:06:38", "flagged": "no",
	}
	if len(got) != len(want) {
		t.Fatalf("parseDetail = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q = %q, want %q", k, got[k], v)
		}
	}
	// The identity menu is the same shape, and takeover.identityOf reads it
	// out of exactly this — the capture is here so that stays true.
	body, err := os.ReadFile(filepath.Join("testdata", "facts-ssh", "hap-ax3", "system-identity-print.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if name := parseDetail(strings.ReplaceAll(string(body), "\r\n", "\n"))["name"]; name != "home-router" {
		t.Errorf("identity = %q", name)
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{
		"1024.0MiB": 1073741824,
		"655.0MiB":  686817280,
		"128.0MiB":  134217728,
		"91.4MiB":   95839846,
		"2.0GiB":    2147483648,
		"512.0KiB":  524288,
		"4096":      4096,
		"":          0,
		"lots":      0,
	} {
		if got := parseSize(in); got != want {
			t.Errorf("parseSize(%q) = %d, want %d", in, got, want)
		}
	}
}

// TestGetFactsSSHReadsTheCHR runs against the CI rig's own CHR, captured from
// a freshly booted RouterOS 7.24.1 guest under QEMU on 2026-09-05, as admin,
// before any take-over touched it — the exact router the take-over's step 1
// now has to be able to read. The one exception is
// system-resource-print.txt: RC-37's own capture (Task 12, 2026-10-08), from
// the CHR after its move to 1 GiB of memory, replacing the 512 MiB original
// the memory gate's test keeps at chr-512/.
//
// The CHR is the shape the tolerant paths exist for: no routerboard, one
// package, no wifi driver and therefore no radio read at all. The empty
// interface-wifi-radio-print-terse.txt in that directory is the router's real
// answer, kept so the capture is complete; nothing asks for it.
func TestGetFactsSSHReadsTheCHR(t *testing.T) {
	f, ran, err := factsOverSSH(t, "chr")
	if err != nil {
		t.Fatal(err)
	}
	// RouterOS reports the detected virtualisation platform after "CHR", so
	// the board name is a long string with spaces and brackets in it.
	if !strings.HasPrefix(f.BoardName, "CHR QEMU") || f.Version != "7.24.1" || f.Channel != "stable" {
		t.Errorf("identity = board %q, version %q, channel %q", f.BoardName, f.Version, f.Channel)
	}
	// And the whole of it: the value runs past several spaces, a comma and a
	// bracketed tail, and parseDetail must not stop at any of them.
	if !strings.HasSuffix(f.BoardName, ")") || !strings.Contains(f.BoardName, "i440FX + PIIX") {
		t.Errorf("the board name was truncated: %q", f.BoardName)
	}
	if f.Architecture != "x86_64" || f.CPUCount != 2 || f.TotalMemory != 1<<30 {
		t.Errorf("resources = %+v", f)
	}
	// A CHR has no routerboard: the console answers "syntax error", which is
	// how RouterOS 7.24.1 says "no such menu" for a menu below /system.
	if f.Model != "" || f.Serial != "" {
		t.Errorf("a CHR has no routerboard identity: Model=%q Serial=%q", f.Model, f.Serial)
	}
	if f.DeviceMode != "advanced" || f.DeviceModeFlagged {
		t.Errorf("device mode = %q flagged=%v", f.DeviceMode, f.DeviceModeFlagged)
	}
	if strings.Join(f.Packages, ",") != "routeros" || f.WifiDriver() != "" {
		t.Errorf("packages = %v driver = %q", f.Packages, f.WifiDriver())
	}
	if len(f.Interfaces) != 3 || f.Interfaces[0] != (Interface{Name: "ether1", Type: "ether", MAC: "52:54:00:12:34:56", Running: true, DefaultName: "ether1"}) {
		t.Errorf("interfaces = %+v", f.Interfaces)
	}
	if f.Interfaces[2].Name != "lo" || f.Interfaces[2].Type != "loopback" {
		t.Errorf("interfaces = %+v", f.Interfaces)
	}
	// No wifi package, so the radio menu is never asked for — the same gate
	// GetFacts applies over REST.
	if len(f.Radios) != 0 || contains(ran, radioPrintCmd) {
		t.Errorf("radios = %+v, ran = %v", f.Radios, ran)
	}
}

// TestIsMissingMenu pins the vocabulary RouterOS uses to say "this device has
// no such menu", which is the whole of what makes a CHR readable. Every string
// here was printed by a real router, to stdout, with a zero exit status.
func TestIsMissingMenu(t *testing.T) {
	for _, out := range []string{
		// RouterOS 7.24.1 CHR, /system/routerboard/print: column 20 is where
		// "routerboard" starts. Captured 2026-09-05 into testdata/facts-ssh/chr.
		"syntax error (line 1 column 20)\n",
		"bad command name wifi (line 1 column 12)\n",
		"no such command prefix\n",
		"no such command or directory (routerboard)\n",
		"expected end of command\n",
	} {
		if !isMissingMenu(out) {
			t.Errorf("isMissingMenu(%q) = false; the router is saying it has no such menu", out)
		}
	}
	for _, out := range []string{
		"", "  name: home-router\n", "0 name=routeros version=7.24.1\n",
		// The hazard scriptError in ssh.go is hardened against, and the reason
		// every marker here has to sit at the *start* of a trimmed line: a
		// dump can carry any of these phrases inside a value the user chose,
		// and reading one as a refusal would fail a preflight on a router that
		// answered perfectly.
		" 0 R  comment=bad command name name=ether1 type=ether\n" +
			" 1  S comment=\"syntax error, see ticket 12\" name=ether2 type=ether\n",
		"  name: expected end of command\n",
	} {
		if isMissingMenu(out) {
			t.Errorf("isMissingMenu(%q) = true; that is a perfectly good answer", out)
		}
	}
}

// TestGetFactsSSHReadsADumpThatQuotesAConsoleError is the same hazard one level
// up: an interface named or commented with a console-error phrase is a router
// answering, not a router refusing, and the preflight has to see its interfaces.
func TestGetFactsSSHReadsADumpThatQuotesAConsoleError(t *testing.T) {
	answers := consoleFixture(t, "hap-ax3")
	answers[interfacePrintCmd] = " 0 R  comment=bad command name name=ether1 type=ether mac-address=AA:BB:CC:00:00:01\n" +
		" 1  S name=syntax error type=ether mac-address=AA:BB:CC:00:00:02\n"
	f, _, err := factsFromConsole(t, answers)
	if err != nil {
		t.Fatalf("a dump that quotes a console error is an answer, not a refusal: %v", err)
	}
	if len(f.Interfaces) != 2 || f.Interfaces[0].Name != "ether1" || !f.Interfaces[0].Running {
		t.Errorf("interfaces = %+v", f.Interfaces)
	}
}

// TestGetFactsSSHFailsWhenARequiredListIsNotAMenu is why the vocabulary above
// matters for the terse menus too: a row-less answer and a refusal look alike
// once parsed, so a router that will not list its interfaces has to be an
// error rather than a router with no interfaces.
func TestGetFactsSSHFailsWhenARequiredListIsNotAMenu(t *testing.T) {
	_, _, err := factsOverSSH(t, "hap-ax3", interfacePrintCmd)
	if err == nil {
		t.Fatal("a router that has no /interface menu must be an error, not a router with no interfaces")
	}
	if !strings.Contains(err.Error(), interfacePrintCmd) {
		t.Errorf("the error must name the menu it could not read: %v", err)
	}
}
