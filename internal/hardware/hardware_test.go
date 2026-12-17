package hardware

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// factsOverSSH reads the Facts off a fixture directory, the way
// routeros's own tests do (facts_ssh_test.go's factsFromConsole): the six
// print commands GetFactsSSH runs, one file each, named after the command.
func factsOverSSH(t *testing.T, dir string) *routeros.Facts {
	t.Helper()
	answers := map[string]string{}
	for _, cmd := range []string{
		"/system/resource/print", "/system/routerboard/print", "/system/device-mode/print",
		"/system/package/print terse", "/interface/print terse", "/interface/wifi/radio/print terse",
	} {
		name := strings.NewReplacer("/", "-", " ", "-").Replace(strings.TrimPrefix(cmd, "/")) + ".txt"
		body, err := os.ReadFile(filepath.Join("..", "routeros", "testdata", "facts-ssh", dir, name))
		if err != nil {
			t.Fatal(err)
		}
		answers[cmd] = string(body)
	}
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(cmd string) (string, int) {
		out, ok := answers[cmd]
		if !ok {
			t.Errorf("unexpected command %q", cmd)
			return "", 1
		}
		return out, 0
	}
	s, err := routeros.DialSSH(context.Background(), routeros.SSHConfig{
		Host: srv.Addr, User: "admin", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	f, err := routeros.GetFactsSSH(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// radioFixtureFacts is the ax3's interfaces and resource answers with one
// radio answer swapped in: the synthetic radios ride on the ax3's own
// interface list, so the default-name mapping is real. The synthetic rows
// under ../routeros/testdata/facts-ssh/synthetic spell their fields the way
// the bench ax3's own radio capture does
// (../routeros/testdata/facts-ssh/hap-ax3/interface-wifi-radio-print-terse.txt):
// radio-mac=, countries=all, interface=, and bands= with ":<width>" suffixes
// and the widths lists as entries of their own — no name=, which neither
// channel sends for a radio.
func radioFixtureFacts(t *testing.T, radioFile string) *routeros.Facts {
	t.Helper()
	f := factsOverSSH(t, "hap-ax3")
	body, err := os.ReadFile(filepath.Join("..", "routeros", "testdata", "facts-ssh", "synthetic", radioFile))
	if err != nil {
		t.Fatal(err)
	}
	f.Radios = nil
	for _, row := range routeros.ParseTerse(string(body)) {
		f.Radios = append(f.Radios, routeros.Radio{
			Name: row["name"], Interface: row["interface"], Bands: strings.Split(row["bands"], ",")})
	}
	return f
}

// TestFromFactsGivesTheAx3ItsTableRow: the bench capture reads back as
// today's hand-kept table row — the same ports, the same radio interfaces,
// ax bands — plus the board the router named (Any MikroTik spec D1's proof,
// read side).
func TestFromFactsGivesTheAx3ItsTableRow(t *testing.T) {
	hw, notes := FromFacts(factsOverSSH(t, "hap-ax3"))
	want := intent.Hardware{Board: "hAP ax^3",
		Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
		Radios: map[string]intent.HardwareRadio{
			"2g": {Interface: "wifi2", Band: "2ghz-ax"},
			"5g": {Interface: "wifi1", Band: "5ghz-ax"},
		}}
	if hw.Board != want.Board || strings.Join(hw.Ports, ",") != strings.Join(want.Ports, ",") {
		t.Errorf("hw = %+v, want %+v", hw, want)
	}
	if hw.Radios["2g"] != want.Radios["2g"] || hw.Radios["5g"] != want.Radios["5g"] || len(hw.Radios) != 2 {
		t.Errorf("radios = %+v, want %+v", hw.Radios, want.Radios)
	}
	if len(notes) != 0 {
		t.Errorf("notes = %q, want none", notes)
	}
}

// TestFromFactsLeavesAloneWhatItCannotSetUp: a second radio for a key, a
// 6 GHz radio, and a radio with no ax, ac or n band, each with its note
// (spec D4's exact sentences).
func TestFromFactsLeavesAloneWhatItCannotSetUp(t *testing.T) {
	for _, tc := range []struct {
		name, radioFile, note string
	}{
		{"a second 5 GHz radio", "radio-second-5g.txt",
			"wifi3, a second 5 GHz radio, is left as it is."},
		{"a 6 GHz radio", "radio-6g.txt",
			"wifi3 is a 6 GHz radio. Amberwall sets up 2.4 and 5 GHz only, so it is left as it is."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hw, notes := FromFacts(radioFixtureFacts(t, tc.radioFile))
			if len(notes) != 1 || notes[0] != tc.note {
				t.Errorf("notes = %q, want [%q]", notes, tc.note)
			}
			if _, ok := hw.Radios["5g"]; !ok || hw.Radios["5g"].Interface != "wifi1" {
				t.Errorf("the first 5 GHz radio must be the one used: %+v", hw.Radios)
			}
			if len(hw.Radios) != 1 {
				t.Errorf("radios = %+v, want 5g alone — the synthetic captures carry no 2.4 GHz radio", hw.Radios)
			}
		})
	}
	// A radio with no ax, ac or n band: the ac pair's 5 GHz radio stripped
	// to a and n is still n; strip it to a alone and it is left alone.
	f := radioFixtureFacts(t, "radio-ac-pair.txt")
	f.Radios[0].Bands = []string{"5ghz-a:20mhz"}
	hw, notes := FromFacts(f)
	if _, ok := hw.Radios["5g"]; ok {
		t.Errorf("a radio with no band Amberwall sets up must not be used: %+v", hw.Radios)
	}
	if len(notes) != 1 || notes[0] != "wifi1 offers no band Amberwall sets up, so it is left as it is." {
		t.Errorf("notes = %q", notes)
	}
}

// TestFromFactsGivesAnAcPairTheAcBands: an ac radio gets 5ghz-ac, and its
// 2.4 GHz partner 2ghz-n (spec D4).
func TestFromFactsGivesAnAcPairTheAcBands(t *testing.T) {
	hw, notes := FromFacts(radioFixtureFacts(t, "radio-ac-pair.txt"))
	if hw.Radios["5g"] != (intent.HardwareRadio{Interface: "wifi1", Band: "5ghz-ac"}) {
		t.Errorf("5g = %+v", hw.Radios["5g"])
	}
	if hw.Radios["2g"] != (intent.HardwareRadio{Interface: "wifi2", Band: "2ghz-n"}) {
		t.Errorf("2g = %+v", hw.Radios["2g"])
	}
	if len(notes) != 0 {
		t.Errorf("notes = %q, want none", notes)
	}
}

// TestFromFactsUsesTheRadiosDefaultName: a renamed radio gives the default
// name back — the script runs after a reset, which renames everything back
// (spec D1; Preflight.Ports already did this for ports).
func TestFromFactsUsesTheRadiosDefaultName(t *testing.T) {
	f := radioFixtureFacts(t, "radio-ac-pair.txt")
	for i := range f.Interfaces {
		if f.Interfaces[i].Name == "wifi1" {
			f.Interfaces[i].Name, f.Interfaces[i].DefaultName = "my-radio", "wifi1"
		}
	}
	// The radio row still names the interface as the router names it now.
	f.Radios[0].Interface = "my-radio"
	hw, _ := FromFacts(f)
	if hw.Radios["5g"].Interface != "wifi1" {
		t.Errorf("5g = %+v, want the default name wifi1", hw.Radios["5g"])
	}
}

// TestFromFactsWithoutRadios: a wired router's part has no radios and no
// notes.
func TestFromFactsWithoutRadios(t *testing.T) {
	f := factsOverSSH(t, "chr")
	hw, notes := FromFacts(f)
	if len(hw.Radios) != 0 || len(notes) != 0 {
		t.Errorf("hw = %+v notes = %q, want neither", hw, notes)
	}
	if strings.Join(hw.Ports, ",") != "ether1,ether2" || hw.Board == "" {
		t.Errorf("hw = %+v, want the CHR's own ports and board", hw)
	}
}

func TestBestBand(t *testing.T) {
	for _, tc := range []struct {
		bands []string
		want  string
	}{
		{[]string{"5ghz-a:20mhz", "5ghz-n:20mhz", "20/40mhz", "5ghz-ac:20mhz"}, "5ghz-ac"},
		{[]string{"5ghz-a:20mhz", "5ghz-ax:20mhz", "20/40/80mhz"}, "5ghz-ax"},
		{[]string{"2ghz-b:20mhz", "2ghz-g:20mhz", "2ghz-n:20mhz"}, "2ghz-n"},
		{[]string{"5ghz-a:20mhz"}, ""},
		{nil, ""},
	} {
		if got := BestBand(tc.bands); got != tc.want {
			t.Errorf("BestBand(%v) = %q, want %q", tc.bands, got, tc.want)
		}
	}
}

func TestTestedMatchesTheBoardsPrefix(t *testing.T) {
	if !Tested("hAP ax^3") || !Tested("hAP ax^3 ") {
		t.Error("the ax3 is tested")
	}
	if Tested("RB5009") || Tested("RB5009UG+S+") || Tested("CHR QEMU Ubuntu 24.04") || Tested("") {
		t.Error("only the ax3 is tested until RC-26 passes")
	}
}
