package render

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// takeoverParts is the take-over script's order (M5c spec §2.6, which
// amends master §6.2's first three items, and launch-safety spec T2, which
// puts the early guard between the LAN core and the WAN), one entry per
// part, in the order the parts run. A rendered line belongs to the first part
// whose test it passes; a line no part claims is step 6, the rest.
//
// A step is split into parts only where the parts must run in order: the key
// is imported for a user that already exists, and admin gets the password
// Amberwall keeps straight after it, so the account has no empty password
// for the rest of the script; the LAN core runs as the spec
// lists it, which puts the main DHCP server straight after the main address,
// and puts the main network's reservations straight after the server, before
// it has run long enough to lease a reserved device another address; the
// early guard keeps its four pieces in the order the spec gives them; and in
// the WAN, the tidy-up runs before the client it makes room for, and the
// PPPoE connection's list member after the connection, which creates
// pppoe-wan.
var takeoverParts = []struct {
	step        int
	name        string
	dhcpOnly    bool // rendered only for an internet connection over DHCP
	pppoeOnly   bool // rendered only for an internet connection over PPPoE
	ipv6Only    bool // rendered only with IPv6 on
	ipv6OffOnly bool // rendered only with IPv6 off
	is          func(main string, o Object) bool
}{
	{step: 1, name: "the service user", is: func(_ string, o Object) bool { return o.Key == "user:amberwall" }},
	{step: 1, name: "its SSH key", is: func(_ string, o Object) bool { return strings.HasPrefix(o.Raw, "/user/ssh-keys ") }},
	{step: 1, name: "admin's password", is: func(_ string, o Object) bool {
		return strings.HasPrefix(o.Line(), "/user set admin password=")
	}},
	{step: 2, name: "the interface lists", is: func(_ string, o Object) bool { return strings.HasPrefix(o.Key, "net:list:") }},
	{step: 2, name: "the bridge", is: func(_ string, o Object) bool { return o.Key == "net:bridge" }},
	{step: 2, name: "the LAN list member", is: func(_ string, o Object) bool { return o.Key == "net:member:lan:bridge" }},
	{step: 2, name: "the WAN port's list member", is: func(_ string, o Object) bool {
		return strings.HasPrefix(o.Key, "net:member:wan:") && o.Key != "net:member:wan:pppoe-wan"
	}},
	{step: 2, name: "the main network's ports", is: func(main string, o Object) bool {
		return strings.HasPrefix(o.Key, "net:"+main+":port:")
	}},
	{step: 2, name: "the main address", is: func(main string, o Object) bool { return o.Key == "net:"+main+":address" }},
	{step: 2, name: "the main DHCP server", is: func(main string, o Object) bool {
		switch o.Key {
		case "net:" + main + ":pool", "net:" + main + ":dhcp", "net:" + main + ":dhcp-net":
			return true
		}
		return false
	}},
	{step: 2, name: "the main network's reservations", is: func(main string, o Object) bool {
		return o.Menu == "/ip/dhcp-server/lease" && o.Props["server"] == "aw-dhcp-"+main
	}},
	{step: 3, name: "Amberwall's own address and the places it may be managed from", is: func(_ string, o Object) bool {
		return o.Key == "fw:mgmt:host" || strings.HasPrefix(o.Key, "fw:mgmt:source:")
	}},
	{step: 3, name: "the IPv4 input chain", is: func(_ string, o Object) bool { return strings.HasPrefix(o.Key, "fw:in:") }},
	{step: 3, name: "the IPv6 firewall", ipv6Only: true, is: func(_ string, o Object) bool {
		return strings.HasPrefix(o.Key, "fw6:") || strings.HasPrefix(o.Key, "rule:") && strings.HasSuffix(o.Key, ":v6")
	}},
	{step: 3, name: "IPv6 switched off", ipv6OffOnly: true, is: func(_ string, o Object) bool {
		return o.Menu == "/ipv6/settings" && o.Props["disable-ipv6"] == "yes"
	}},
	{step: 3, name: "the MAC server, MAC WinBox and neighbour discovery limits", is: func(_ string, o Object) bool {
		switch o.Menu {
		case "/tool/mac-server", "/tool/mac-server/mac-winbox", "/ip/neighbor/discovery-settings":
			return true
		}
		return false
	}},
	{step: 4, name: "the WAN's tidy-up", dhcpOnly: true, is: func(_ string, o Object) bool {
		return strings.HasPrefix(o.Raw, "/ip/dhcp-client remove ")
	}},
	{step: 4, name: "the WAN connection", is: func(_ string, o Object) bool {
		switch o.Key {
		case "wan:dhcp-client", "wan:pppoe", "wan:address", "wan:route":
			return true
		}
		return false
	}},
	{step: 4, name: "the PPPoE connection's list member", pppoeOnly: true, is: func(_ string, o Object) bool {
		return o.Key == "net:member:wan:pppoe-wan"
	}},
	{step: 5, name: "identity, clock, NTP, the certificate and the CA bundle", is: func(_ string, o Object) bool {
		switch o.Menu {
		case "/system/identity", "/system/clock", "/system/ntp/client", "/certificate":
			return true
		}
		return strings.HasPrefix(o.Raw, "/certificate ") || o.Raw == ":delay 3s"
	}},
}

// TestTheTakeoverScriptRunsItsSixStepsInOrder pins the order M5c spec §2.6
// gives the take-over script, with launch-safety spec T2's early guard:
//
//  1. the service user amberwall, its SSH key, and admin's password;
//  2. the LAN core: the interface lists, the bridge, the LAN list member, the
//     WAN port's list member, the main network's ports, its address, its
//     DHCP server straight after the address, which a device renewing its
//     lease needs, and its reservations straight after the server, so a
//     device that asks for an address while the script runs gets its own;
//  3. the early guard: Amberwall's own address and the places it may be
//     managed from in aw-mgmt, the IPv4 input chain, the IPv6 firewall or,
//     with IPv6 off, IPv6 switched off, and the MAC server, MAC WinBox and
//     neighbour discovery limits;
//  4. the WAN, with the PPPoE connection's list member after it;
//  5. identity, clock, NTP, the certificate and the CA bundle;
//  6. the rest, in master §6.2's order, which ends with admin switched off.
//
// The last line switches admin off and does nothing else: a disabled admin
// is how the take-over knows the router ran every line.
//
// The router stops a take-over script at the first line it refuses, and what
// ran before that line is what the household is left with (Spike 4).
// Validation catches the bad values it knows about; this order makes an
// unknown one recoverable, because a script that stops anywhere after step 2
// leaves a router Amberwall can sign in to from the LAN, and "Put back what
// you had" can reach it. The early guard comes before the WAN, so a script
// that stops anywhere after it leaves no router facing the internet
// unfiltered.
//
// Every line is placed by what it is (takeoverParts), never by where it
// sits, so a line rendered in the wrong place shows as the order running
// backwards. It runs for every fixture the goldens stand on, with IPv6 on and
// off, because the early guard closes IPv6 differently for each, and with
// each kind of internet connection, because each renders a different WAN.
// Where the fixture has a guest network, a device has a reservation on it:
// its lease names the guest network's server, so it runs with the rest,
// after that server, and never with the main network's reservations.
func TestTheTakeoverScriptRunsItsSixStepsInOrder(t *testing.T) {
	connections := []struct {
		name string
		set  func(*intent.Document)
	}{
		{"dhcp", func(*intent.Document) {}},
		{"pppoe", func(d *intent.Document) {
			d.WAN.Type = "pppoe"
			d.WAN.PPPoE = &intent.PPPoE{Username: "user@isp", Password: "pw"}
		}},
		{"static", func(d *intent.Document) {
			d.WAN.Type = "static"
			d.WAN.Static = &intent.StaticWAN{Address: "203.0.113.5/29", Gateway: "203.0.113.1"}
		}},
	}
	rest := len(takeoverParts)
	name := func(part int) string {
		if part == rest {
			return "step 6, the rest"
		}
		return fmt.Sprintf("step %d, %s", takeoverParts[part].step, takeoverParts[part].name)
	}
	for _, f := range ipv6Fixtures {
		for _, c := range connections {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				doc := loadDoc(t, f.fixture+".yaml")
				doc.WAN.IPv6.Enabled = f.ipv6
				c.set(doc)
				if slices.ContainsFunc(doc.Networks, func(n intent.Network) bool { return n.Kind == "guest" }) {
					withGuestReservation(doc)
				}
				set, err := Render(doc, testParams)
				if err != nil {
					t.Fatal(err)
				}
				main := ""
				for _, n := range doc.Networks {
					if n.Kind == "main" {
						main = n.Key
					}
				}
				rendered := make([]bool, rest+1)
				var backwards []string
				reached := 0
				for _, o := range set.Objects {
					part := rest
					for i, p := range takeoverParts {
						if p.is(main, o) {
							part = i
							break
						}
					}
					rendered[part] = true
					if part < reached {
						backwards = append(backwards, fmt.Sprintf("%s (%s) runs after %s", o.Line(), name(part), name(reached)))
					}
					reached = max(reached, part)
				}
				if len(backwards) > 0 {
					t.Errorf("%d line(s) run out of order; the first: %s", len(backwards), backwards[0])
				}
				for i, p := range takeoverParts {
					if !rendered[i] && (!p.dhcpOnly || c.name == "dhcp") && (!p.pppoeOnly || c.name == "pppoe") &&
						(!p.ipv6Only || doc.WAN.IPv6.Enabled) && (!p.ipv6OffOnly || !doc.WAN.IPv6.Enabled) {
						t.Errorf("nothing rendered for %s", name(i))
					}
				}
				if !rendered[rest] {
					t.Errorf("nothing rendered for %s", name(rest))
				}
				if last := set.Objects[len(set.Objects)-1].Line(); last != "/user set admin disabled=yes" {
					t.Errorf("the last line is %s; want /user set admin disabled=yes", last)
				}
			})
		}
	}
}

// TestTheMainNetworksReservationsAreOnlyItsLeases checks the order test's own
// part for the main network's reservations against the lines it must tell
// apart: the main network's lease is one, and the guest network's lease is
// not. No rendered line outside /ip/dhcp-server/lease names a DHCP server, so
// the main network's lease moved to another menu stands in for one: it is not
// a reservation either.
func TestTheMainNetworksReservationsAreOnlyItsLeases(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	withGuestReservation(doc)
	set, err := Render(doc, testParams)
	if err != nil {
		t.Fatal(err)
	}
	var reservations func(string, Object) bool
	for _, p := range takeoverParts {
		if p.name == "the main network's reservations" {
			reservations = p.is
		}
	}
	if reservations == nil {
		t.Fatal("the order test has no part for the main network's reservations")
	}
	byKey := map[string]Object{}
	for _, o := range set.Objects {
		byKey[o.Key] = o
	}
	mainLease, okMain := byKey["dev:kids-ipad:lease"]
	guestLease, okGuest := byKey["dev:guest-tablet:lease"]
	if !okMain || !okGuest {
		t.Fatalf("the render has a lease for kids-ipad: %v, for guest-tablet: %v; want both", okMain, okGuest)
	}
	elsewhere := mainLease
	elsewhere.Menu = "/ip/dhcp-server/network"
	for _, c := range []struct {
		name string
		o    Object
		want bool
	}{
		{"the main network's lease", mainLease, true},
		{"the guest network's lease", guestLease, false},
		{"the main network's lease on another menu", elsewhere, false},
	} {
		if got := reservations("main", c.o); got != c.want {
			t.Errorf("%s (%s) taken as the main network's reservation: %v, want %v", c.name, c.o.Line(), got, c.want)
		}
	}
}
