package takeover

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// basePreflight is a look at an ax3 that carried the part Tasks 1-5 built.
func basePreflight() Preflight {
	return Preflight{Board: "hAP ax^3",
		Hardware: intent.Hardware{Board: "hAP ax^3",
			Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
			Radios: map[string]intent.HardwareRadio{
				"2g": {Interface: "wifi2", Band: "2ghz-ax"},
				"5g": {Interface: "wifi1", Band: "5ghz-ax"},
			}}}
}

// baseDoc is the hAP ax3 fixture: the model's own internet port, its four
// network ports on 'Home' and both radios, so it fits basePreflight exactly.
func baseDoc(t *testing.T) *intent.Document {
	t.Helper()
	data, err := os.ReadFile("../intent/testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestFactsProblems is spec §2.6's check against the router, what is left of
// it: no network, nor remote access while it is on, overlaps the network on
// the router's internet port (launch-safety spec T1), each at its own path;
// remote access switched off, which the rules don't check either; and an
// upstream network nothing overlaps. The port and radio rules are the strict
// tier's own since Any MikroTik task 2, and the model comparison went with
// the profile tables: the door fits what it is given against the part
// instead (PutIntent). The first block gives the look an upstream network
// nothing uses, and a fitting document must raise nothing.
func TestFactsProblems(t *testing.T) {
	pf, doc := basePreflight(), baseDoc(t)
	pf.Host.UpstreamSubnet = "192.168.1.1/24"
	if problems := factsProblems(doc, pf); len(problems) != 0 {
		t.Fatalf("a fitting document must raise nothing: %v", problems)
	}
	for _, c := range []struct {
		name     string
		upstream string
		doc      func(*intent.Document)
		want     []intent.Problem
	}{
		{"the home network on the upstream network", "192.168.88.0/24", nil,
			[]intent.Problem{{Path: "networks[main].subnet", Rule: "network-overlaps-upstream",
				Message: "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too. Choose a different range."}}},
		{"the guest network inside the upstream network", "192.168.16.0/20", nil,
			[]intent.Problem{{Path: "networks[guest].subnet", Rule: "network-overlaps-upstream",
				Message: "Your other router already uses 192.168.16.0/20, so this router's networks can't use it too. Choose a different range."}}},
		{"remote access inside the upstream network", "10.44.0.0/16", nil,
			[]intent.Problem{{Path: "vpn.wireguard.subnet", Rule: "network-overlaps-upstream",
				Message: "Your other router already uses 10.44.0.0/16, so this router's networks can't use it too. Choose a different range."}}},
		{"remote access switched off, inside the upstream network", "10.44.0.0/16",
			func(d *intent.Document) { d.VPN.WireGuard.Enabled = false }, nil},
		{"both networks inside the upstream network", "192.168.0.0/16", nil,
			[]intent.Problem{{Path: "networks[main].subnet", Rule: "network-overlaps-upstream",
				Message: "Your other router already uses 192.168.0.0/16, so this router's networks can't use it too. Choose a different range."},
				{Path: "networks[guest].subnet", Rule: "network-overlaps-upstream",
					Message: "Your other router already uses 192.168.0.0/16, so this router's networks can't use it too. Choose a different range."}}},
		{"an upstream network nothing here uses", "192.168.1.0/24", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			pf, doc := basePreflight(), baseDoc(t)
			pf.Host.UpstreamSubnet = c.upstream
			if c.doc != nil {
				c.doc(doc)
			}
			if got := factsProblems(doc, pf); !reflect.DeepEqual(got, c.want) {
				t.Errorf("factsProblems =\n\t%#v\nwant\n\t%#v", got, c.want)
			}
		})
	}
}

// TestTheCheckSaysEachMistakeOnce: a port the rules refuse is one mistake,
// and the household reads the rule's sentence for it alone. The ports and the
// radios are Check's own since Any MikroTik task 2, so the check against the
// router carries no port of its own to add a second any more.
func TestTheCheckSaysEachMistakeOnce(t *testing.T) {
	doc := baseDoc(t)
	doc.Networks[0].Ports = append(doc.Networks[0].Ports, "ether6")
	facts, err := json.Marshal(basePreflight())
	if err != nil {
		t.Fatal(err)
	}
	err = checkAgainstRouter(doc, &store.TakeoverJob{Facts: facts})
	var ref *intent.Refusal
	if !errors.Is(err, ErrInvalidIntent) || !errors.As(err, &ref) {
		t.Fatalf("checkAgainstRouter = %v, want every problem as an *intent.Refusal behind ErrInvalidIntent", err)
	}
	var got []string
	for _, p := range ref.Problems {
		got = append(got, p.Path+" ["+p.Rule+"]")
	}
	want := []string{"networks[main].ports[ether6] [port-not-on-router]"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

// TestTheRulesAloneWhenTheFactsCarryNoHardware: facts that carry no part have
// nothing to fit the settings against and nothing of the router's to check
// them beside, whether none were written or they cannot be read, so the rules
// alone decide. These settings break one: the household reads that sentence,
// and none about the router.
func TestTheRulesAloneWhenTheFactsCarryNoHardware(t *testing.T) {
	for _, c := range []struct{ name, facts string }{
		{"a row written without facts", "{}"},
		{"facts that cannot be read", "{"},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := baseDoc(t)
			doc.Networks[0].DHCP.LeaseTime = "53w"
			err := checkAgainstRouter(doc, &store.TakeoverJob{Facts: []byte(c.facts)})
			var ref *intent.Refusal
			if !errors.As(err, &ref) {
				t.Fatalf("checkAgainstRouter = %v, want the lease refused", err)
			}
			var got []string
			for _, p := range ref.Problems {
				got = append(got, p.Path+" ["+p.Rule+"]")
			}
			if want := []string{"networks[main].dhcp.leaseTime [lease-time-too-long]"}; !reflect.DeepEqual(got, want) {
				t.Errorf("problems = %q, want %q", got, want)
			}
		})
	}
}

// portMoveWords is D2's move-the-cable warning, word for word, for a cable
// found in found and a household pick of picked.
func portMoveWords(found, picked string) string {
	return fmt.Sprintf("Your internet cable is in %s now. When the router restarts, move it to %s. "+
		"Until you do, the router has no internet, and the set-up waits for it.", found, picked)
}

// cableOutWords is the same warning, word for word, when the router said the
// found port has no link: no cable is in it, so the household plugs the cable
// into picked.
func cableOutWords(picked string) string {
	return fmt.Sprintf("Your internet cable isn't plugged in now. When the router restarts, plug it into %s. "+
		"Until you do, the router has no internet, and the set-up waits for it.", picked)
}

// TestTheChoiceRules is D2's table, one row per cell (spec §4.1):
//   - F a port, side lan, P=F → nothing, unless no cable is in F; P≠F → the
//     internet-port-moves warning;
//   - F a port, side wan/routed/unknown, P=F → nothing; P≠F → internet-port-stays
//     (each side its own sentence — one row each);
//   - F none → a free pick either way.
//
// The cable's sentences follow F's link, as the router read it. With no link
// there, no cable is in F, so they say the cable isn't plugged in; with a
// link, or with no link read for F, they say the cable is in F. The cable's
// sentence also covers the found port kept with no cable in it. In the three
// rows whose found port is ether2 and whose pick is ether1, Home lists F,
// ether2, so the refusal at that port speaks as well as the warning.
func TestTheChoiceRules(t *testing.T) {
	for _, c := range []struct {
		name         string
		side         string          // pf.Host.Side; "" is a side the router would not tell
		found        string          // pf.Internet.Port; "" when the finder found nothing
		links        map[string]bool // pf.Links; nil when no port's link was read
		pick         string          // the settings' wan.interface
		wantProblems []intent.Problem
		wantMove     []Problem
	}{
		{"the found port picked, on the router's own side", sideLAN, "ether2", nil, "ether2", nil, nil},
		{"another port picked, on the router's own side", sideLAN, "ether1", nil, "ether3", nil,
			[]Problem{{Path: "wan.interface", Message: portMoveWords("ether1", "ether3")}}},
		{"another port picked, beside the router on its internet side", sideWAN, "ether2", nil, "ether3",
			[]intent.Problem{{Path: "wan.interface", Rule: "internet-port-stays",
				Message: "The computer running Amberwall reaches this router through ether2, so that has to be the internet port."}}, nil},
		{"another port picked, beyond another router", sideRouted, "ether2", nil, "ether3",
			[]intent.Problem{{Path: "wan.interface", Rule: "internet-port-stays",
				Message: "The computer running Amberwall reaches this router from beyond another router, so the internet port has to stay ether2."}}, nil},
		{"another port picked, a side the router won't tell", "", "ether2", nil, "ether3",
			[]intent.Problem{{Path: "wan.interface", Rule: "internet-port-stays",
				Message: "Amberwall couldn't tell how its computer reaches this router, so the internet port has to stay ether2."}}, nil},
		{"nothing found, a pick on the router's own side", sideLAN, "", nil, "ether3", nil, nil},
		{"nothing found, a pick beside the router", sideWAN, "", nil, "ether3", nil, nil},
		{"another port picked, on the router's own side, with no cable in the found port", sideLAN, "ether2",
			map[string]bool{"ether1": true, "ether2": false, "ether3": true}, "ether1",
			[]intent.Problem{{Path: "networks[main].ports[ether2]", Rule: "internet-cable-port-in-network",
				Message: "Your internet cable isn't plugged in now, and the router's settings use ether2 for the internet, " +
					"so ether2 can't be on a network during the set-up. Once the cable is in ether1, Amberwall offers a change that adds it to Home."}},
			[]Problem{{Path: "wan.interface", Message: cableOutWords("ether1")}}},
		{"another port picked, on the router's own side, with a cable in the found port", sideLAN, "ether2",
			map[string]bool{"ether1": false, "ether2": true, "ether3": true}, "ether1",
			[]intent.Problem{{Path: "networks[main].ports[ether2]", Rule: "internet-cable-port-in-network",
				Message: "Your internet cable is in ether2 now, so ether2 can't be on a network during the set-up. " +
					"Once the cable is in ether1, Amberwall offers a change that adds it to Home."}},
			[]Problem{{Path: "wan.interface", Message: portMoveWords("ether2", "ether1")}}},
		{"another port picked, on the router's own side, with no link read for the found port", sideLAN, "ether2",
			map[string]bool{"ether1": true}, "ether1",
			[]intent.Problem{{Path: "networks[main].ports[ether2]", Rule: "internet-cable-port-in-network",
				Message: "Your internet cable is in ether2 now, so ether2 can't be on a network during the set-up. " +
					"Once the cable is in ether1, Amberwall offers a change that adds it to Home."}},
			[]Problem{{Path: "wan.interface", Message: portMoveWords("ether2", "ether1")}}},
		{"the found port kept, with no cable in it", sideLAN, "ether1",
			map[string]bool{"ether1": false, "ether2": true}, "ether1", nil,
			[]Problem{{Path: "wan.interface", Message: cableOutWords("ether1")}}},
		{"the found port kept, with its cable in", sideLAN, "ether1", map[string]bool{"ether1": true}, "ether1", nil, nil},
		{"the found port kept, its link not read", sideLAN, "ether1", map[string]bool{"ether2": true}, "ether1", nil, nil},
		{"the found port kept with no cable in it, beside the router on its internet side", sideWAN, "ether1",
			map[string]bool{"ether1": false}, "ether1", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			pf, doc := basePreflight(), baseDoc(t)
			pf.Host.Side, pf.Internet.Port, pf.Links = c.side, c.found, c.links
			doc.WAN.Interface = c.pick
			if got := factsProblems(doc, pf); !reflect.DeepEqual(got, c.wantProblems) {
				t.Errorf("factsProblems =\n\t%#v\nwant\n\t%#v", got, c.wantProblems)
			}
			facts, err := json.Marshal(pf)
			if err != nil {
				t.Fatal(err)
			}
			if got := portMoveWarnings(doc, &store.TakeoverJob{Facts: facts}); !reflect.DeepEqual(got, c.wantMove) {
				t.Errorf("portMoveWarnings =\n\t%#v\nwant\n\t%#v", got, c.wantMove)
			}
		})
	}
}

// TestTheComputerOwnPortRule: P is refused when it is HostSide.Port — and
// never when the port is unknown (this plan's Review Focus 2: a computer on
// the router's Wi-Fi, or a read that failed, has "" for its port).
func TestTheComputerOwnPortRule(t *testing.T) {
	for _, tc := range []struct {
		name string
		port string // the computer's own port, as HostSide.Port read it
		pick string // the settings' wan.interface
		want bool
	}{
		{"the computer's own port", "ether3", "ether3", true},
		{"a port the computer is not on", "ether2", "ether3", false},
		{"no port known — Wi-Fi, or a failed read", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf, doc := basePreflight(), baseDoc(t)
			pf.Host.Side, pf.Host.Port, pf.Internet.Port = sideLAN, tc.port, "ether1"
			doc.WAN.Interface = tc.pick
			var want []intent.Problem
			if tc.want {
				want = []intent.Problem{{Path: "wan.interface", Rule: "internet-port-is-amberwalls",
					Message: "The computer running Amberwall is plugged into " + tc.pick +
						", so that can't be the internet port. Choose another, or plug the computer into another port first."}}
			}
			if got := factsProblems(doc, pf); !reflect.DeepEqual(got, want) {
				t.Errorf("factsProblems =\n\t%#v\nwant\n\t%#v", got, want)
			}
		})
	}
}

// TestTheClashSentenceNeedsEveryCondition is P7's sentence for an unreachable
// ending when another router on the internet cable uses the same range as the
// main network. It needs facts, an internet that was not connected at sign-in,
// no upstream read, the computer on the router's own side, and a main network
// overlapping the factory range.
func TestTheClashSentenceNeedsEveryCondition(t *testing.T) {
	clash := func(subnet string) string {
		return "The router may be fine: its internet cable may go to another router that uses the same addresses, " + subnet +
			", which cuts it off from the computer running Amberwall. A reset won't help while that cable is in: the " +
			"router's factory settings use the same addresses. Unplug the router's internet cable, wait ten seconds, " +
			`then press Check again. The guide's "If the wizard stops" section says how to choose another range ` +
			"before you plug the cable back in."
	}
	for _, tc := range []struct {
		name   string
		change func(*Preflight, *intent.Document)
		want   string
	}{
		{"everything holds", func(*Preflight, *intent.Document) {}, clash("192.168.88.0/24")},
		{"the internet state is unknown", func(pf *Preflight, _ *intent.Document) { pf.Internet.State = "unknown" },
			clash("192.168.88.0/24")},
		{"the internet was connected at sign-in", func(pf *Preflight, _ *intent.Document) { pf.Internet.State = "connected" }, ""},
		{"an upstream was read", func(pf *Preflight, _ *intent.Document) { pf.Host.UpstreamSubnet = "192.168.1.0/24" }, ""},
		{"the computer is beside the router", func(pf *Preflight, _ *intent.Document) { pf.Host.Side = sideWAN }, ""},
		{"the main network is clear of the factory range", func(_ *Preflight, doc *intent.Document) {
			mainOn("10.10.0.0/24", "10.10.0.1", "10.10.0.100", "10.10.0.254")(doc)
		}, ""},
		{"the main network is inside the factory range", func(_ *Preflight, doc *intent.Document) {
			mainOn("192.168.88.0/25", "192.168.88.1", "192.168.88.100", "192.168.88.126")(doc)
		}, clash("192.168.88.0/25")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf, doc := basePreflight(), baseDoc(t)
			pf.Host.Side = sideLAN
			pf.Internet = Internet{Port: "ether1", State: "configured"}
			pf.Host.UpstreamSubnet = ""
			tc.change(&pf, doc)
			raw, err := doc.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			facts, err := json.Marshal(pf)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := upstreamClashMessage(&store.TakeoverJob{Intent: raw, Facts: facts})
			if ok != (tc.want != "") || got != tc.want {
				t.Errorf("upstreamClashMessage = %q, %v; want %q, %v", got, ok, tc.want, tc.want != "")
			}
		})
	}
	t.Run("rejoining the Wi-Fi comes first", func(t *testing.T) {
		pf, doc := basePreflight(), baseDoc(t)
		pf.Host.Side = sideLAN
		pf.Internet = Internet{Port: "ether1", State: "configured"}
		pf.Host.UpstreamSubnet = ""
		pf.Host.OnWifi = true
		raw, err := doc.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		facts, err := json.Marshal(pf)
		if err != nil {
			t.Fatal(err)
		}
		job := &store.TakeoverJob{Intent: raw, Facts: facts, HostIP: "192.168.88.20"}
		got, ok := cutOffMessage(job)
		want := `Connect the computer running Amberwall to your new Wi-Fi network, "MyHome", with the password you chose, then press Check again.`
		if !ok || got != want {
			t.Errorf("cutOffMessage = %q, %v; want the Wi-Fi sentence %q, not the clash one", got, ok, want)
		}
		if got == clash("192.168.88.0/24") {
			t.Error("cutOffMessage gave the clash sentence ahead of the Wi-Fi one")
		}
	})
}
