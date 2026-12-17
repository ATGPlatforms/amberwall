package intent

import (
	"slices"
	"testing"
)

// hardwareRules is the three rules of the strict tier's hardware check (Any
// MikroTik spec D1), with the names, paths and sentences the take-over's
// facts check used for them.
var hardwareRules = []string{"internet-port-not-on-router", "port-not-on-router", "radio-not-on-router"}

// TestAnRB5009sSettingsWithTheInternetOnSFPPlusPassTheStrictTier is D1's
// failing-first test: the RB5009's part, read from the router, carries its
// SFP+ port, and settings with the internet on it must pass. Today
// wan-interface-not-internet-port refuses them, because the model table ties
// the internet to ether1. A wired router's document carries no Wi-Fi: the
// part has no radios, and the settings must not configure any.
func TestAnRB5009sSettingsWithTheInternetOnSFPPlusPassTheStrictTier(t *testing.T) {
	doc := loadFixture(t)
	doc.Router.Profile = "rb5009"
	doc.Router.Hardware = hardwareFromProfile("rb5009")
	doc.Router.Hardware.Ports = append(doc.Router.Hardware.Ports, "sfp-sfpplus1")
	doc.Wifi.Radios, doc.Wifi.SSIDs = map[string]Radio{}, nil
	doc.WAN.Interface = "sfp-sfpplus1"
	doc.Networks[0].Ports = []string{"ether2", "ether3"}
	doc.Networks[1].Ports = nil
	if problems := Check(doc); len(problems) != 0 {
		t.Fatalf("Check refuses the SFP+ internet port: %v", problems)
	}
}

// TestEachModelsOwnPortsPass: a document on the part's own internet port,
// with every network port the part lists, raises none of the three rules.
// The wired rows take the Wi-Fi out (the fixture's radios are the ax3's).
func TestEachModelsOwnPortsPass(t *testing.T) {
	for _, tc := range []struct {
		profile string
		hw      Hardware
		wired   bool
	}{
		{"hap-ax3", hardwareFromProfile("hap-ax3"), false},
		{"rb5009", hardwareFromProfile("rb5009"), true},
		{"chr", hardwareFromProfile("chr"), true},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			d := loadFixture(t)
			d.Router.Profile = tc.profile
			d.Router.Hardware = tc.hw
			if tc.wired {
				d.Wifi.Radios, d.Wifi.SSIDs = map[string]Radio{}, nil
			}
			d.WAN.Interface = tc.hw.Ports[0]
			d.Networks[0].Ports = tc.hw.Ports[1:]
			d.Networks[1].Ports = nil
			for _, p := range Check(d) {
				if slices.Contains(hardwareRules, p.Rule) {
					t.Errorf("Check refuses the router's own ports: %#v", p)
				}
			}
		})
	}
}

// TestTheHardwareRulesNeedNoModel: with the part in the document the rules
// need no model name — the take-over's facts check needed a profile to compare
// with, and this is what replaces it.
func TestTheHardwareRulesNeedNoModel(t *testing.T) {
	d := loadFixture(t)
	d.Router.Profile = ""
	for _, p := range Check(d) {
		if slices.Contains(hardwareRules, p.Rule) {
			t.Errorf("a hardware rule spoke although the document carries a part: %#v", p)
		}
	}
}

// TestTheHardwareRules is one row per rule, each refusing for its own reason.
func TestTheHardwareRules(t *testing.T) {
	for _, tc := range []struct {
		name, rule, path string
		edit             func(*Document)
	}{
		{"the internet on a port the router lacks", "internet-port-not-on-router", "wan.interface",
			func(d *Document) { d.WAN.Interface = "ether9" }},
		{"a network on a port the router lacks", "port-not-on-router", "networks[main].ports[ether9]",
			func(d *Document) { d.Networks[0].Ports = append(d.Networks[0].Ports, "ether9") }},
		{"a band with no radio", "radio-not-on-router", "wifi.radios[5g]",
			func(d *Document) { delete(d.Router.Hardware.Radios, "5g") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := loadFixture(t)
			tc.edit(d)
			problems := Check(d)
			if len(problems) == 0 || problems[0].Rule != tc.rule || problems[0].Path != tc.path {
				t.Fatalf("Check = %v, want %s at %s first", problems, tc.rule, tc.path)
			}
		})
	}
}

// TestTheNetworkPortRuleLeavesTheInternetPortToValidate: a network on the
// internet port is Validate's problem (port-is-internet), and the household
// reads that one sentence at the port, not a second saying the router has no
// such port. An empty port is never one the router has, so the rule still
// names it — exactly as the rule this replaces did.
//
// The guard's own pin — a band Validate already refuses is the rules' alone —
// already exists: radio_test.go's TestARadioOnNoBandIsLeftToValidate
// (`radio_test.go:205`). This task must keep it green; it is mutation 8's
// test.
func TestTheNetworkPortRuleLeavesTheInternetPortToValidate(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Document)
		path string
		want []string
	}{
		{"a network on the internet port", func(d *Document) {
			d.Networks[0].Ports = append(d.Networks[0].Ports, "ether1")
		}, "networks[main].ports[ether1]", []string{"port-is-internet"}},
		{"an empty port, and no internet port", func(d *Document) {
			d.WAN.Interface = ""
			d.Networks[0].Ports = append(d.Networks[0].Ports, "")
		}, "networks[main].ports[#4]", []string{"port-not-on-router"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.edit(d)
			var got []string
			for _, p := range Check(d) {
				if p.Path == c.path {
					got = append(got, p.Rule)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("rules at %s = %q, want %q", c.path, got, c.want)
			}
		})
	}
}

// TestAnEmptyInternetPortIsTheRulesAlone is this plan's Review Focus 4: a
// document with no internet port gets Validate's own sentence at
// wan.interface, not a second "no port called ”" from the hardware rules.
// The strict rule skips an empty interface exactly as today's facts rule
// does (takeover/facts.go:69).
func TestAnEmptyInternetPortIsTheRulesAlone(t *testing.T) {
	d := loadFixture(t)
	d.WAN.Interface = ""
	var rules []string
	for _, p := range Check(d) {
		if p.Path == "wan.interface" {
			rules = append(rules, p.Rule)
		}
	}
	if !slices.Equal(rules, []string{"wan-interface-required"}) {
		t.Errorf("rules at wan.interface = %q, want wan-interface-required alone", rules)
	}
}

// TestTheInternetPortIsFixedOnceSetUp: wan-interface-moved fires in
// CheckChange — a write that starts from a document with another internet
// port — and never in Check, which has no document to start from. The port
// leaves the main network as it moves, or port-is-internet speaks for it
// first.
func TestTheInternetPortIsFixedOnceSetUp(t *testing.T) {
	before := loadFixture(t)
	after := loadFixture(t)
	after.WAN.Interface = "ether3"
	after.Networks[0].Ports = []string{"ether2", "ether4", "ether5"}
	if problems := Check(after); len(problems) != 0 {
		t.Errorf("Check refuses a document it should only read: %v", problems)
	}
	problems := CheckChange(before, after)
	if len(problems) != 1 || problems[0].Rule != "wan-interface-moved" || problems[0].Path != "wan.interface" {
		t.Fatalf("CheckChange = %v, want wan-interface-moved at wan.interface alone", problems)
	}
	if problems := WANMoved(nil, after); len(problems) != 0 {
		t.Errorf("WANMoved(nil, after) = %v, want nothing", problems)
	}
	if problems := WANMoved(before, before); len(problems) != 0 {
		t.Errorf("an unmoved port must not be a problem: %v", problems)
	}
}
