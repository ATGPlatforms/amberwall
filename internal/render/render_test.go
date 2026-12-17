package render

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestGolden(t *testing.T) {
	for _, name := range []string{"hap-ax3-home", "rb5009-home", "chr-ci",
		"wired-five", "rb5009-sfp-wan", "ac-radios", "wifi1-2g"} {
		t.Run(name, func(t *testing.T) {
			doc := loadDoc(t, name+".yaml")
			got, err := TakeoverScript(doc, testParams)
			if err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", "golden", name+".rsc")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update to create)", err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("golden mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTheNewGoldensNameTheRoutersOwnRadios is the review's other half: the
// goldens are reviewed by eye, and this is what stops a later change quietly
// re-writing the radios the ax3 measured onto another router (Any MikroTik
// spec §4.2, D1 task 4).
func TestTheNewGoldensNameTheRoutersOwnRadios(t *testing.T) {
	for _, tc := range []struct {
		name string
		want []string
		not  []string
	}{
		{"wired-five", []string{"board: hEX refresh"}, []string{"/interface/wifi"}},
		{"rb5009-sfp-wan", []string{"board: RB5009", "sfp-sfpplus1"}, []string{"/interface/wifi"}},
		{"ac-radios", []string{"band=5ghz-ac", "band=2ghz-n", "set wifi1 ", "set wifi2 "},
			[]string{"band=5ghz-ax", "band=2ghz-ax"}},
		{"wifi1-2g", []string{"aw-ch-2g band=2ghz-ax", "aw-ch-5g band=5ghz-ax",
			"set wifi1 configuration=aw-cfg-home-2g", "set wifi2 configuration=aw-cfg-home-5g"},
			[]string{"set wifi1 configuration=aw-cfg-home-5g"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := os.ReadFile(filepath.Join("testdata", "golden", tc.name+".rsc"))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(got), want) {
					t.Errorf("golden lacks %q", want)
				}
			}
			for _, not := range tc.not {
				if strings.Contains(string(got), not) {
					t.Errorf("golden must not contain %q", not)
				}
			}
		})
	}
}

// TestEveryCommittedFixtureValidatesAndRenders pins "Validate never
// tightens" (spec §2.1) for every document this repository ships: each intent
// fixture, and the web's own copy of the hAP ax3 defaults, loads, validates
// with no problem and renders. The versions an older Amberwall stored are
// pinned the same way by reconcile's
// TestNoPhantomChangesOnARouterAnOlderAmberwallSetUp, which renders all nine
// pre-M5b stage documents.
func TestEveryCommittedFixtureValidatesAndRenders(t *testing.T) {
	intentFixtures, err := filepath.Glob("../intent/testdata/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	webFixtures, err := filepath.Glob("../../web/src/testdata/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	visited := map[string]bool{}
	for _, path := range append(intentFixtures, webFixtures...) {
		name := strings.TrimSuffix(filepath.Base(path), ".yaml")
		visited[name] = true
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := intent.Load(data)
			if err != nil {
				t.Fatal(err)
			}
			if problems := intent.Validate(doc); len(problems) != 0 {
				t.Fatalf("Validate refuses a document this repository ships: %v", problems)
			}
			if _, err := Render(doc, testParams); err != nil {
				t.Fatalf("Render: %v", err)
			}
		})
	}
	// The floor: the fixtures the goldens and the web's tests stand on.
	for _, name := range []string{"hap-ax3-home", "rb5009-home", "chr-ci", "defaults-hap-ax3"} {
		if !visited[name] {
			t.Errorf("the walk never reached %s.yaml", name)
		}
	}
}

func TestRenderInvariants(t *testing.T) {
	// The ordering invariants below are properties of the renderer, not of one
	// fixture: the RB5009 take-over is a from-scratch apply on a device this
	// test never covered, and chr is what CI resets. (M2a carry-forward.)
	for _, name := range []string{"hap-ax3-home", "rb5009-home", "chr-ci"} {
		t.Run(name, func(t *testing.T) {
			doc := loadDoc(t, name+".yaml")
			set, err := Render(doc, testParams)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, o := range set.Objects {
				if o.Op == "raw" {
					continue
				}
				if !strings.HasPrefix(o.Menu, "/") {
					t.Errorf("menu without leading slash: %q", o.Menu)
				}
				if o.Op == "add" && o.Key == "" && !TakeoverOnly(o.Menu) {
					t.Errorf("add without key on %s: %v", o.Menu, o.Props)
				}
				if o.Key != "" {
					if seen[o.Key] {
						t.Errorf("duplicate key %q", o.Key)
					}
					seen[o.Key] = true
				}
			}
			lines := set.Lines()
			idx := func(prefix string) int {
				for i, l := range lines {
					if strings.HasPrefix(l, prefix) {
						return i
					}
				}
				return -1
			}
			// The service user comes first (M5c spec §2.6): whichever line the
			// router stops a take-over script at, a way in already exists.
			if !strings.HasPrefix(lines[0], "/user add name=amberwall ") {
				t.Errorf("first line = %q, want the service user", lines[0])
			}
			if last := lines[len(lines)-1]; !strings.HasPrefix(last, "/user set admin ") {
				t.Errorf("last line = %q, want the admin disable", last)
			}
			if idx("/interface/bridge set bridge vlan-filtering=yes") < idx("/interface/bridge/vlan add") {
				t.Error("vlan-filtering must be enabled after bridge VLANs exist")
			}
			if idx("/ip/service set www-ssl") < idx("/certificate sign "+testParams.CertName) {
				t.Error("www-ssl must be configured after the certificate is signed")
			}
			// A part with no radios renders no Wi-Fi at all, rather than an
			// empty configuration object the differ would then have to own.
			if len(doc.Router.Hardware.Radios) == 0 && idx("/interface/wifi") != -1 {
				t.Error("a radio-less part must render no /interface/wifi objects")
			}
		})
	}
}

func TestRenderRejectsInvalidAndHardwareless(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Passphrase = "short"
	if _, err := Render(doc, testParams); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("expected validation error, got %v", err)
	}
	// The part is the only hardware input now: a document whose part says no
	// ports is refused by Validate's hardware-ports-required, wrapped in the
	// same UnrenderableError the API answers 409 (spec §2.4, N1).
	doc = loadDoc(t, "hap-ax3-home.yaml")
	doc.Router.Hardware.Ports = nil
	_, err := Render(doc, testParams)
	if err == nil || !strings.Contains(err.Error(), "don't say which ports") {
		t.Errorf("expected the hardware refusal, got %v", err)
	}
}

func TestHeader(t *testing.T) {
	h := Header(loadDoc(t, "hap-ax3-home.yaml"))
	if !strings.Contains(h, "board: hAP ax^3") || !strings.Contains(h, "schema: 3") {
		t.Errorf("header = %q", h)
	}
}

// TestABandThePartLacksRendersNothing is D1's render change: a band the
// document configures and the part lacks renders nothing — no channel
// profile, no configuration, no radio row, no virtual row — and the missing
// ok-check at wifi.go's virtual rows no longer names an interface "-" + key
// with an empty master.
func TestABandThePartLacksRendersNothing(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	delete(doc.Router.Hardware.Radios, "5g")
	set, err := Render(doc, testParams)
	if err != nil {
		t.Fatal(err)
	}
	// The 5 GHz artifacts alone: the healthy 2.4 GHz render keeps its own
	// channel, configurations, radio row and virtual interface.
	for _, o := range set.Objects {
		if o.Menu == "/interface/wifi/channel" && o.Key == "wifi:ch:5g" ||
			o.Menu == "/interface/wifi/configuration" && strings.HasSuffix(o.Key, ":5g") ||
			o.Menu == "/interface/wifi" && strings.HasSuffix(o.Key, ":5g") {
			t.Errorf("%s %s rendered although the part has no 5g radio", o.Menu, o.Key)
		}
	}
	for _, l := range set.Lines() {
		if strings.Contains(l, "wifi1") || strings.Contains(l, "aw-ch-5g") || strings.Contains(l, "-5g") {
			t.Errorf("line %q names a radio the part does not have", l)
		}
	}
}

// TestTheSchema2FixturesRenderAsTheGoldens is the upgrade's proof, second
// half (spec §4.2): the frozen schema-2 fixtures render through the upgrade
// byte for byte as the goldens, which differ from what they held at c8f2b35
// in exactly two header lines each — schema (Task 1) and board (this task).
func TestTheSchema2FixturesRenderAsTheGoldens(t *testing.T) {
	for _, name := range []string{"hap-ax3-home", "rb5009-home", "chr-ci"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "intent", "testdata", "schema2", name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := intent.Load(data)
			if err != nil {
				t.Fatal(err)
			}
			got, err := TakeoverScript(doc, testParams)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", "golden", name+".rsc"))
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("the frozen fixture renders differently (-want +got):\n%s", diff)
			}
		})
	}
}

// TestDefaultsRenderForEveryRouter closes the gap between "the intent is
// valid" and "the take-over script exists": Defaults, with the country and
// the time zone the household chose (launch-safety spec T9), is what the
// wizard hands the renderer on a fresh router, and a router whose defaults
// do not render would fail at the worst possible moment — after the reset.
func TestDefaultsRenderForEveryRouter(t *testing.T) {
	for _, in := range []intent.DefaultsInput{
		{Hardware: intent.Hardware{Board: "hAP ax^3",
			Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
			Radios: map[string]intent.HardwareRadio{
				"2g": {Interface: "wifi2", Band: "2ghz-ax"},
				"5g": {Interface: "wifi1", Band: "5ghz-ax"},
			}},
			WANInterface: "ether1", Guest: true,
			Country: "United Kingdom", Timezone: "Europe/London"},
		{Hardware: intent.Hardware{Board: "RB5009",
			Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5", "ether6", "ether7", "ether8"}},
			WANInterface: "ether1", Guest: true, Timezone: "Europe/London"},
		{Hardware: intent.Hardware{Board: "CHR", Ports: []string{"ether1", "ether2"}},
			WANInterface: "ether1", Timezone: "Europe/London"},
	} {
		script, err := TakeoverScript(intent.Defaults(in), testParams)
		if err != nil {
			t.Fatalf("%s: %v", in.Hardware.Board, err)
		}
		if !strings.Contains(script, "/user set admin ") {
			t.Errorf("%s: the script must end by disabling admin", in.Hardware.Board)
		}
	}
}
