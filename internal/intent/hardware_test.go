package intent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// schema2Fixture is one of the three intent fixtures as schema 2 wrote it
// (profile, no hardware), frozen under testdata/schema2 the day the live
// fixtures moved to schema 3.
func schema2Fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "schema2", name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestTheUpgradeGivesEachFixtureItsHardwareRow is the upgrade's own test: each
// of today's three fixtures, frozen at schema 2, loads with exactly its table
// row — the same board, ports and radios the hand-kept tables hold today — and
// at schema 3 (Any MikroTik spec D1).
func TestTheUpgradeGivesEachFixtureItsHardwareRow(t *testing.T) {
	for _, tc := range []struct {
		name string
		want Hardware
	}{
		{"hap-ax3-home", Hardware{Board: "hAP ax^3",
			Ports:  []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
			Radios: map[string]HardwareRadio{"2g": {Interface: "wifi2", Band: "2ghz-ax"}, "5g": {Interface: "wifi1", Band: "5ghz-ax"}}}},
		{"rb5009-home", Hardware{Board: "RB5009",
			Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5", "ether6", "ether7", "ether8"}}},
		{"chr-ci", Hardware{Board: "CHR", Ports: []string{"ether1", "ether2"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := Load(schema2Fixture(t, tc.name))
			if err != nil {
				t.Fatal(err)
			}
			if doc.SchemaVersion != 3 {
				t.Errorf("schemaVersion = %d, want 3", doc.SchemaVersion)
			}
			got := doc.Router.Hardware
			if got.Board != tc.want.Board || !slices.Equal(got.Ports, tc.want.Ports) {
				t.Errorf("hardware = %+v, want %+v", got, tc.want)
			}
			for _, key := range []string{"2g", "5g"} {
				if got.Radios[key] != tc.want.Radios[key] {
					t.Errorf("radios[%s] = %+v, want %+v", key, got.Radios[key], tc.want.Radios[key])
				}
			}
			if len(got.Radios) != len(tc.want.Radios) {
				t.Errorf("radios = %+v, want exactly %d entries", got.Radios, len(tc.want.Radios))
			}
			// The profile is emptied by the upgrade (Task 10): no document
			// read through Load carries one, and nothing writes one.
			if doc.Router.Profile != "" {
				t.Errorf("the profile must be empty after the upgrade: %q", doc.Router.Profile)
			}
			if problems := Validate(doc); len(problems) != 0 {
				t.Errorf("Validate refuses an upgraded document: %v", problems)
			}
		})
	}
}

// TestASchema3DocumentThatNamesAProfileIsRefused: the schema-3 format has
// no profile; one that names it is refused rather than silently ignored
// (spec D1).
func TestASchema3DocumentThatNamesAProfileIsRefused(t *testing.T) {
	_, err := Load([]byte("schemaVersion: 3\nrouter:\n  profile: hap-ax3\n  identity: r\n" +
		"  hardware: {board: hAP ax^3, ports: [ether1]}\n" +
		"wan: {interface: ether1, type: dhcp}\n" +
		"networks: [{key: main, name: Home, kind: main, vlan: 1, subnet: 192.168.88.0/24, gateway: 192.168.88.1}]\n"))
	if err == nil || !strings.Contains(err.Error(), "router.profile was replaced by router.hardware in schema 3.") {
		t.Fatalf("err = %v, want the replacement refusal", err)
	}
}

// TestASchema2DocumentWithAnUnknownProfileLeavesThePartEmpty: the upgrade's
// table knows three profiles; any other leaves the part empty and Validate
// refuses it, exactly as router-profile refused it at every write. No stored
// document has one, because router-profile refused it at every write. (Build
// the document from the fixture with its profile swapped, not by hand: a
// hand-trimmed document trips six other rules on its way past Validate.)
func TestASchema2DocumentWithAnUnknownProfileLeavesThePartEmpty(t *testing.T) {
	data := strings.Replace(string(schema2Fixture(t, "hap-ax3-home")), "profile: hap-ax3", "profile: hex-s", 1)
	doc, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Router.Hardware.Board != "" || len(doc.Router.Hardware.Ports) != 0 {
		t.Errorf("the part = %+v, want empty", doc.Router.Hardware)
	}
	problems := Validate(doc)
	if len(problems) != 1 || problems[0].Rule != "hardware-ports-required" {
		t.Errorf("problems = %v, want hardware-ports-required alone", problems)
	}
}

// TestEveryStoredFixtureLoadsAndValidates pins that the upgrade does not
// tighten Validate (spec §7 R1): every stored-document fixture this repository
// ships — the nine pre-M5b stage documents — loads through the upgrade and
// passes Validate.
func TestEveryStoredFixtureLoadsAndValidates(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "reconcile", "testdata", "pre-m5b", "*.intent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) < 9 {
		t.Fatalf("found %d pre-m5b fixtures, want at least the nine stages", len(paths))
	}
	for _, path := range paths {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Load(data)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if problems := Validate(doc); len(problems) != 0 {
				t.Fatalf("Validate refuses a stored document: %v", problems)
			}
		})
	}
}

// TestTheHardwareShapeRules is one row per shape rule, each shown to fail by
// flipping its condition alone (Step 6's mutations). Only Amberwall writes
// the part, so a malformed one arrives by import of a hand-edited document.
func TestTheHardwareShapeRules(t *testing.T) {
	base := func() Document {
		doc, err := Load(schema2Fixture(t, "hap-ax3-home"))
		if err != nil {
			t.Fatal(err)
		}
		return *doc
	}
	for _, tc := range []struct {
		name, rule, path string
		mutate           func(*Document)
	}{
		{"no ports", "hardware-ports-required", "router.hardware.ports",
			func(d *Document) { d.Router.Hardware.Ports = nil }},
		{"an empty port name", "hardware-port", "router.hardware.ports[#1]",
			func(d *Document) { d.Router.Hardware.Ports[1] = "" }},
		{"a repeated port", "hardware-port", "router.hardware.ports[ether1]",
			func(d *Document) { d.Router.Hardware.Ports[1] = "ether1" }},
		{"a radio key that is no band", "hardware-radio", "router.hardware.radios[6g]",
			func(d *Document) {
				d.Router.Hardware.Radios["6g"] = HardwareRadio{Interface: "wifi3", Band: "6ghz-e"}
			}},
		{"a radio with no interface", "hardware-radio", "router.hardware.radios[5g]",
			func(d *Document) { d.Router.Hardware.Radios["5g"] = HardwareRadio{Band: "5ghz-ax"} }},
		{"a radio with no band", "hardware-radio", "router.hardware.radios[5g]",
			func(d *Document) { d.Router.Hardware.Radios["5g"] = HardwareRadio{Interface: "wifi1"} }},
		{"a 2g radio on a 5 GHz band", "hardware-radio", "router.hardware.radios[2g]",
			func(d *Document) { d.Router.Hardware.Radios["2g"] = HardwareRadio{Interface: "wifi2", Band: "5ghz-ax"} }},
		{"a 5g radio on a 2.4 GHz band", "hardware-radio", "router.hardware.radios[5g]",
			func(d *Document) { d.Router.Hardware.Radios["5g"] = HardwareRadio{Interface: "wifi1", Band: "2ghz-ax"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := base()
			tc.mutate(&d)
			problems := Validate(&d)
			if len(problems) == 0 || problems[0].Rule != tc.rule || problems[0].Path != tc.path {
				t.Fatalf("problems = %v, want %s at %s first", problems, tc.rule, tc.path)
			}
		})
	}
	// The board is not required: a stranger's export with no board name still
	// validates, and the router fills it in at the doors (Task 2's LoadFor).
	d := base()
	d.Router.Hardware.Board = ""
	if problems := Validate(&d); len(problems) != 0 {
		t.Errorf("the board must not be required: %v", problems)
	}
}
