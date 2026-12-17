package intent

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// routerHW is the part of the router these tests fit documents against: five
// ports, both radios, and a board the fixtures do not use, so the tests can
// tell the router's board from the document's.
func routerHW() Hardware {
	return Hardware{Board: "hEX refresh",
		Ports:  []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
		Radios: map[string]HardwareRadio{"2g": {Interface: "wifi2", Band: "2ghz-ax"}, "5g": {Interface: "wifi1", Band: "5ghz-ax"}}}
}

// docWithoutPart is a schema-3 document that leaves the part out, as a hand
// export or an older Amberwall's file does.
func docWithoutPart() []byte {
	return []byte("schemaVersion: 3\nrouter:\n  identity: r\n  timezone: Europe/London\n" +
		"wan: {interface: ether1, type: dhcp}\n" +
		"networks: [{key: main, name: Home, kind: main, vlan: 1, subnet: 192.168.88.0/24, gateway: 192.168.88.1}]\n")
}

// docWithPart is the same document carrying hw's part, at schema 3. The
// radios nest under their own key, four spaces under hardware like the ports.
func docWithPart(hw Hardware) []byte {
	var b strings.Builder
	b.WriteString("schemaVersion: 3\nrouter:\n  identity: r\n  timezone: Europe/London\n  hardware:\n")
	b.WriteString("    board: " + hw.Board + "\n")
	b.WriteString("    ports: [" + strings.Join(hw.Ports, ", ") + "]\n")
	if len(hw.Radios) > 0 {
		b.WriteString("    radios:\n")
		for _, key := range []string{"2g", "5g"} {
			if r, ok := hw.Radios[key]; ok {
				b.WriteString("      " + key + ": {interface: " + r.Interface + ", band: " + r.Band + "}\n")
			}
		}
	}
	b.WriteString("wan: {interface: ether1, type: dhcp}\n")
	b.WriteString("networks: [{key: main, name: Home, kind: main, vlan: 1, subnet: 192.168.88.0/24, gateway: 192.168.88.1}]\n")
	return []byte(b.String())
}

func TestLoadForAcceptsEachWayOfLeavingThePartOut(t *testing.T) {
	hw := routerHW()
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"the part left out at schema 3", docWithoutPart()},
		{"schema 2", schema2Fixture(t, "hap-ax3-home")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, problems, err := LoadFor(tc.data, hw)
			if err != nil || len(problems) != 0 {
				t.Fatalf("LoadFor = %v, %v", problems, err)
			}
			if doc.Router.Hardware.Board != hw.Board || !slices.Equal(doc.Router.Hardware.Ports, hw.Ports) {
				t.Errorf("the part = %+v, want the router's", doc.Router.Hardware)
			}
		})
	}
}

func TestLoadForAdoptsTheRoutersBoardWhenTheShapeMatches(t *testing.T) {
	hw := routerHW()
	same := hw
	same.Ports = []string{"ether5", "ether1", "ether2", "ether3", "ether4"} // another order
	same.Board = "Some Other Board"
	doc, problems, err := LoadFor(docWithPart(same), hw)
	if err != nil || len(problems) != 0 {
		t.Fatalf("LoadFor = %v, %v", problems, err)
	}
	if doc.Router.Hardware.Board != "hEX refresh" {
		t.Errorf("board = %q, want the router's", doc.Router.Hardware.Board)
	}
	if !slices.Equal(doc.Router.Hardware.Ports, hw.Ports) {
		t.Errorf("ports = %v, want the router's order", doc.Router.Hardware.Ports)
	}
}

func TestLoadForRefusesAnotherRouter(t *testing.T) {
	for _, tc := range []struct {
		name string
		hw   Hardware
	}{
		{"another port", func() Hardware {
			hw := routerHW()
			hw.Board = "A Third Router" // so the graft-on-refusal assertion can bite
			hw.Ports = append(hw.Ports, "ether6")
			return hw
		}()},
		{"another radio interface", func() Hardware {
			hw := routerHW()
			hw.Radios["5g"] = HardwareRadio{Interface: "wifi3", Band: "5ghz-ax"}
			return hw
		}()},
		{"another band", func() Hardware {
			hw := routerHW()
			hw.Radios["5g"] = HardwareRadio{Interface: "wifi2", Band: "5ghz-ac"}
			return hw
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, problems, err := LoadFor(docWithPart(routerHW()), tc.hw)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != 1 || problems[0].Rule != "hardware-not-this-router" || problems[0].Path != "router.hardware" {
				t.Fatalf("problems = %v, want hardware-not-this-router at router.hardware", problems)
			}
			// The router's part is in the document even on refusal: the
			// caller refuses with the rest, and nothing downstream meets the
			// other router's.
			if doc.Router.Hardware.Board != tc.hw.Board {
				t.Errorf("the part = %+v, want the router's", doc.Router.Hardware)
			}
		})
	}
}

func TestSameShapeComparesPortsAsASetAndIgnoresTheBoard(t *testing.T) {
	hw := routerHW()
	other := hw
	other.Board = "Whatever"
	other.Ports = []string{"ether5", "ether4", "ether3", "ether2", "ether1"}
	if !hw.SameShape(other) {
		t.Errorf("the same ports in another order must match")
	}
	other.Ports = other.Ports[1:]
	if hw.SameShape(other) {
		t.Errorf("a port fewer must not match")
	}
	noRadios := hw
	noRadios.Radios = nil
	if hw.SameShape(noRadios) {
		t.Errorf("missing radios must not match")
	}
	// An extra radio on the document's side: the length term is the only
	// guard for a radio the router lacks that the document's part carries —
	// the loop only walks h's keys.
	extra := hw
	extra.Radios = maps.Clone(hw.Radios)
	extra.Radios["6g"] = HardwareRadio{Interface: "wifi3", Band: ""}
	if hw.SameShape(extra) {
		t.Errorf("a radio the router lacks must not match")
	}
	// A same-length different-port pair: the counts loop's zero-check is the
	// only term that decides it — the length term passes both sides equal,
	// and the radios are equal, so nothing else refuses a swapped port.
	different := hw
	different.Ports = []string{"ether1", "ether2", "ether3", "ether4", "ether9"}
	if hw.SameShape(different) {
		t.Errorf("a different port at the same length must not match")
	}
}
