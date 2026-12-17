package takeover

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// refusedLine is a line RouterOS reads without complaint and refuses to run.
// The CHR has no ether5 (QEMU gives it ether1 and ether2), so the bridge port
// names an interface the router does not have: the dry-run prints
// DryRunSuccessText, and the run stops at this line with "input does not
// match any value of interface" (CHR 7.24.1). The CHR take-over test adds it
// to a reviewed script in place of chr-broken.yaml, whose one wrong port the
// take-over now refuses before anything reaches the router (M5c spec §2.6).
const refusedLine = "/interface/bridge/port add bridge=bridge interface=ether5"

// withRefusedLine returns script with refusedLine straight after the WAN
// connection, and the refused line's number, counted from 1 as RouterOS
// counts the lines of a file it imports.
//
// After the WAN connection (M5c spec §2.6, launch-safety spec T2), so the
// router's citation of the line shows it ran the steps the take-over puts
// first: the service user, the LAN core, the early guard and the WAN. The WAN
// connection's line is the first that carries comment=aw:wan:, the DHCP
// client on chr-ci.yaml's WAN. The WAN port's list member is no anchor any
// more: it is in the LAN core, before the early guard.
//
// The CHR take-over test cannot hold the line there by itself. A CHR adds its
// own DHCP client on ether1 at every boot (render/network.go), so a script
// that stops before the WAN still leaves a router the rig reaches, and the
// take-over still ends "partial": measured on CHR 7.24.1, with the line
// straight after the main network's port. The test below holds it.
func withRefusedLine(script string) (string, int, error) {
	lines := strings.SplitAfter(script, "\n")
	for i, line := range lines {
		if strings.Contains(line, "comment=aw:wan:") {
			lines = slices.Insert(lines, i+1, refusedLine+"\n")
			return strings.Join(lines, ""), i + 2, nil
		}
	}
	return "", 0, errors.New("the script has no WAN connection to put the refused line after")
}

// withRefusedLineBeforeTheWAN returns script with refusedLine straight after
// the early guard, before the WAN connection, and the refused line's number,
// counted as withRefusedLine counts it. It is RC-2's second placement
// (launch-safety spec T2). The early guard's last line is neighbour
// discovery's limit, /ip/neighbor/discovery-settings set; the WAN's tidy-up
// comes next.
//
// A router the line stops there has the early guard and none of the script's
// WAN. The CHR still has an address on its WAN port, from the DHCP client it
// adds there at every boot (render/network.go), so the rig still reaches it,
// through fw:in:mgmt-wan.
func withRefusedLineBeforeTheWAN(script string) (string, int, error) {
	lines := strings.SplitAfter(script, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "/ip/neighbor/discovery-settings set ") {
			lines = slices.Insert(lines, i+1, refusedLine+"\n")
			return strings.Join(lines, ""), i + 2, nil
		}
	}
	return "", 0, errors.New("the script has no early guard to put the refused line after")
}

// withRefusedLineBeforeAdminOff returns script with refusedLine straight
// before the line that switches the router's admin user off, the script's
// last, and the refused line's number, counted as withRefusedLine counts it.
//
// A router the line stops there has run everything else, its web service
// included, so it answers every question the wait and step 6's later checks
// ask. Only its admin user, still on, and its log say the script stopped.
func withRefusedLineBeforeAdminOff(script string) (string, int, error) {
	lines := strings.SplitAfter(script, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "/user set admin disabled=yes") {
			lines = slices.Insert(lines, i, refusedLine+"\n")
			return strings.Join(lines, ""), i + 1, nil
		}
	}
	return "", 0, errors.New("the script has no line that switches admin off to put the refused line before")
}

// TestTheRefusedLineGoesStraightAfterTheWAN holds the CHR take-over test's
// seam to M5c spec §2.6 and launch-safety spec T2, on the script Review
// renders for chr-ci.yaml: one line added, straight after the WAN connection,
// and nothing else moved. The service user, the LAN core, the early guard and
// the WAN run before it; what would answer over REST runs after it.
func TestTheRefusedLineGoesStraightAfterTheWAN(t *testing.T) {
	data, err := os.ReadFile("../intent/testdata/chr-ci.yaml")
	if err != nil {
		t.Fatal(err)
	}
	creds := renderedCreds{ServicePassword: "aw-test-password", AdminPassword: "admin-test-password"}
	_, _, script, err := New(Config{}).renderFor(&store.TakeoverJob{Intent: data, HostIP: "10.0.2.2"}, creds)
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := withRefusedLine(script)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(got, "\n")
	if n < 2 || n > len(lines) || lines[n-1] != refusedLine {
		t.Fatalf("the refused line is not line %d of the %d-line script the seam returned", n, strings.Count(got, "\n"))
	}
	if strings.Join(slices.Delete(slices.Clone(lines), n-1, n), "\n") != script {
		t.Error("the seam changed more of the script than the one line it adds")
	}
	if !strings.HasSuffix(lines[n-2], "comment=aw:wan:dhcp-client") {
		t.Errorf("line %d, straight before the refused line, is %q; want the WAN connection's line", n-1, lines[n-2])
	}
	before, after := strings.Join(lines[:n-1], "\n"), strings.Join(lines[n:], "\n")
	for _, want := range []string{
		"/user add name=amberwall ",           // the service user the classifier looks for
		"/user/ssh-keys import ",              // and the key the job signs in with
		"comment=aw:net:main:address",         // the LAN core: the main network's address
		"/ip/dhcp-server add ",                // and the server that leases it out
		"comment=aw:net:member:wan:ether1",    // and the WAN port's list member
		"comment=aw:fw:in:mgmt-wan",           // the early guard: the way in from the WAN side
		"comment=aw:fw:in:drop",               // and the input chain's last line
		"/ip/neighbor/discovery-settings set", // and its last line
	} {
		if !strings.Contains(before, want) {
			t.Errorf("%q must run before the refused line, which goes after the service user, the LAN core, the early guard and the WAN", want)
		}
	}
	if !strings.Contains(after, "/ip/service set www-ssl ") {
		t.Error("www-ssl must come after the refused line, so the router it leaves answers over SSH and not over REST (design §7.7's own row)")
	}
}

// TestTheRefusedLineGoesStraightAfterTheEarlyGuard holds RC-2's second
// placement (launch-safety spec T2), on the script Review renders for
// chr-ci.yaml: one line added, straight after the early guard and before the
// WAN's tidy-up, and nothing else moved. The early guard's way in from the
// WAN side and its input drop run before it; the script's WAN runs after it.
func TestTheRefusedLineGoesStraightAfterTheEarlyGuard(t *testing.T) {
	data, err := os.ReadFile("../intent/testdata/chr-ci.yaml")
	if err != nil {
		t.Fatal(err)
	}
	creds := renderedCreds{ServicePassword: "aw-test-password", AdminPassword: "admin-test-password"}
	_, _, script, err := New(Config{}).renderFor(&store.TakeoverJob{Intent: data, HostIP: "10.0.2.2"}, creds)
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := withRefusedLineBeforeTheWAN(script)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(got, "\n")
	if n < 2 || n >= len(lines) || lines[n-1] != refusedLine {
		t.Fatalf("the refused line is not line %d of the %d-line script the seam returned", n, strings.Count(got, "\n"))
	}
	if strings.Join(slices.Delete(slices.Clone(lines), n-1, n), "\n") != script {
		t.Error("the seam changed more of the script than the one line it adds")
	}
	if !strings.HasPrefix(lines[n-2], "/ip/neighbor/discovery-settings set ") {
		t.Errorf("line %d, straight before the refused line, is %q; want the early guard's last line", n-1, lines[n-2])
	}
	if lines[n] != "/ip/dhcp-client remove [find interface=ether1]" {
		t.Errorf("line %d, straight after the refused line, is %q; want the WAN's tidy-up", n+1, lines[n])
	}
	before, after := strings.Join(lines[:n-1], "\n"), strings.Join(lines[n:], "\n")
	for _, want := range []string{
		"comment=aw:fw:mgmt:host",               // the early guard: Amberwall's own address
		"comment=aw:fw:mgmt:source:10.0.2.0/24", // and the rig's network, which holds the computer
		"comment=aw:fw:in:mgmt-wan",             // the way in from the WAN side
		"comment=aw:fw:in:drop",                 // and the input chain's last line
	} {
		if !strings.Contains(before, want) {
			t.Errorf("%q must run before the refused line, which goes straight after the early guard", want)
		}
	}
	if !strings.Contains(after, "comment=aw:wan:dhcp-client") {
		t.Error("the script's own DHCP client must come after the refused line, so the router it leaves has the early guard and none of the script's WAN")
	}
}

// TestTheRefusedLineGoesStraightBeforeAdminIsSwitchedOff holds the third
// placement on the script Review renders for chr-ci.yaml: one line added,
// straight before the line that switches admin off, which stays the script's
// last, and nothing else moved. Everything else runs before it, the web
// service the wait signs in to among it.
func TestTheRefusedLineGoesStraightBeforeAdminIsSwitchedOff(t *testing.T) {
	data, err := os.ReadFile("../intent/testdata/chr-ci.yaml")
	if err != nil {
		t.Fatal(err)
	}
	creds := renderedCreds{ServicePassword: "aw-test-password", AdminPassword: "admin-test-password"}
	_, _, script, err := New(Config{}).renderFor(&store.TakeoverJob{Intent: data, HostIP: "10.0.2.2"}, creds)
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := withRefusedLineBeforeAdminOff(script)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if n < 2 || n >= len(lines) || lines[n-1] != refusedLine {
		t.Fatalf("the refused line is not line %d of the %d-line script the seam returned", n, len(lines))
	}
	if strings.Join(slices.Delete(slices.Clone(lines), n-1, n), "\n") != strings.TrimSuffix(script, "\n") {
		t.Error("the seam changed more of the script than the one line it adds")
	}
	if !strings.HasPrefix(lines[n], "/user set admin disabled=yes") {
		t.Errorf("line %d, straight after the refused line, does not switch admin off", n+1)
	}
	if n+1 != len(lines) {
		t.Errorf("the refused line is line %d of %d; want it straight before the script's last line", n, len(lines))
	}
	before := strings.Join(lines[:n-1], "\n")
	for _, want := range []string{
		"/user add name=amberwall ",            // the service user
		"comment=aw:fw:in:drop",                // the early guard
		"comment=aw:wan:dhcp-client",           // the WAN
		"/ip/service set www-ssl ",             // the web service the wait signs in to
		"/system/logging add action=awremote ", // and the log forwarding near the end
	} {
		if !strings.Contains(before, want) {
			t.Errorf("%q must run before the refused line, which goes straight before admin is switched off", want)
		}
	}
}
