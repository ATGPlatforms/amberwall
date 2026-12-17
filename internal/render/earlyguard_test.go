package render

import (
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// internetConnections are the three kinds of internet connection a take-over
// script brings up, each on the fixture's own WAN port.
var internetConnections = []struct {
	name string
	set  func(*intent.Document)
}{
	{"dhcp", func(*intent.Document) {}},
	{"static", func(d *intent.Document) {
		d.WAN.Type = "static"
		d.WAN.Static = &intent.StaticWAN{Address: "203.0.113.5/29", Gateway: "203.0.113.1"}
	}},
	{"pppoe", func(d *intent.Document) {
		d.WAN.Type = "pppoe"
		d.WAN.PPPoE = &intent.PPPoE{Username: "user@isp", Password: "pw"}
	}},
}

// ipv6Fixtures are the fixtures the goldens stand on, each with IPv6 on and
// with it off, whatever the fixture has: chr-ci has it off and the others on,
// and the early guard closes IPv6 differently for each. Prefix delegation
// stays as the fixture has it, which the rules allow with IPv6 off.
var ipv6Fixtures = []struct {
	name, fixture string
	ipv6          bool
}{
	{"hap-ax3-home/ipv6-on", "hap-ax3-home", true}, {"hap-ax3-home/ipv6-off", "hap-ax3-home", false},
	{"rb5009-home/ipv6-on", "rb5009-home", true}, {"rb5009-home/ipv6-off", "rb5009-home", false},
	{"chr-ci/ipv6-on", "chr-ci", true}, {"chr-ci/ipv6-off", "chr-ci", false},
}

// TestNothingFacesTheInternetBeforeTheEarlyGuard is launch-safety spec T2's
// failing-first test. The router runs a take-over script line by line, and a
// script it stops at a refused line leaves the router as far as it got. The
// line that brings the internet connection up opens the router to the
// internet side, so the input chain must already be in place: no line that
// adds a DHCP client, a PPPoE client or an address on the WAN port may come
// before comment=aw:fw:in:drop. Every port, the WAN port too, has a
// link-local IPv6 address as soon as its link is up, before any WAN line
// runs, so neither those lines nor a DHCPv6 client may come before what
// closes IPv6: comment=aw:fw6:in:drop with IPv6 on, and IPv6 switched off
// with it off. It runs for each kind of internet connection, on every fixture
// the goldens stand on, with IPv6 on and off.
func TestNothingFacesTheInternetBeforeTheEarlyGuard(t *testing.T) {
	for _, f := range ipv6Fixtures {
		for _, c := range internetConnections {
			t.Run(f.name+"/"+c.name, func(t *testing.T) {
				doc := loadDoc(t, f.fixture+".yaml")
				doc.WAN.IPv6.Enabled = f.ipv6
				c.set(doc)
				set, err := Render(doc, testParams)
				if err != nil {
					t.Fatal(err)
				}
				closer6, closes6 := "comment=aw:fw6:in:drop", func(o Object) bool { return o.Key == "fw6:in:drop" }
				if !f.ipv6 {
					closer6 = "/ipv6/settings set disable-ipv6=yes"
					closes6 = func(o Object) bool { return o.Menu == "/ipv6/settings" && o.Props["disable-ipv6"] == "yes" }
				}
				guarded, guarded6 := false, false
				connections, connections6 := 0, 0
				for _, o := range set.Objects {
					switch {
					case o.Key == "fw:in:drop":
						guarded = true
					case closes6(o):
						guarded6 = true
					case o.Op == "add" && (o.Menu == "/ip/dhcp-client" || o.Menu == "/interface/pppoe-client" ||
						o.Menu == "/ip/address" && o.Props["interface"] == doc.WAN.Interface):
						connections++
						if !guarded {
							t.Errorf("%s comes before comment=aw:fw:in:drop", o.Line())
						}
						if !guarded6 {
							t.Errorf("%s comes before %s", o.Line(), closer6)
						}
					case o.Op == "add" && o.Menu == "/ipv6/dhcp-client":
						connections6++
						if !guarded6 {
							t.Errorf("%s comes before %s", o.Line(), closer6)
						}
					}
				}
				want6 := 0
				if doc.WAN.IPv6.Enabled {
					want6 = 1
				}
				if connections != 1 || connections6 != want6 {
					t.Errorf("the script brings up %d IPv4 and %d IPv6 internet connections; want 1 and %d",
						connections, connections6, want6)
				}
			})
		}
	}
}

// TestTheEarlyGuardNamesOnlyWhatRunsBeforeIt is the check spec §9's R6 asks
// of the reorder: a line moved ahead of something it names fails on the
// router, part-way through a take-over. Every line before the WAN connection
// (the user, the LAN core with the WAN port's list member, and the early
// guard) may name an interface list, or an interface the script creates,
// only once the script has created it, and an address list the script fills
// only after that list's first row. None of them may name the certificate,
// which step 5 makes after the WAN. A filter may name an address list no line
// of the script fills, as chr-ci.rsc's rule:no-video-kids names
// aw-dom-no-video-kids, so aw-doh-resolvers and a rule's aw-dom-<key> are not
// held here. The walk must reach the early guard's four pieces and the WAN
// port's list member: each is a line it checked.
func TestTheEarlyGuardNamesOnlyWhatRunsBeforeIt(t *testing.T) {
	type variant struct {
		name    string
		fixture string
		set     func(*intent.Document)
		reach   []string // what the walk must reach beyond the four pieces
	}
	var variants []variant
	for _, fixture := range []string{"hap-ax3-home", "rb5009-home", "chr-ci"} {
		for _, c := range internetConnections {
			variants = append(variants, variant{fixture + "/" + c.name, fixture, c.set, nil})
		}
	}
	// The early guard's rows that no fixture renders: management from the
	// internet side and its source, and a scheduled block for everyone,
	// whose IPv6 twin sits in the IPv6 firewall.
	variants = append(variants, variant{"hap-ax3-home/every optional row", "hap-ax3-home", func(d *intent.Document) {
		d.Security.ManagementFromWan = true
		d.Security.ManagementSources = []string{"10.0.2.0/24"}
		d.Rules = append(d.Rules, intent.Rule{Key: "hw", Name: "Homework hours", Enabled: true, Action: "block",
			Target: intent.Target{Type: "domain", Value: "homework.example"}, Scope: intent.Scope{Type: "all"},
			Schedule:  &intent.RuleSchedule{Days: []string{"mon"}, From: "09:00", To: "17:00"},
			Direction: "outbound"})
	}, []string{"fw:mgmt:source:10.0.2.0/24", "fw:in:mgmt-wan", "rule:hw:v6"}})

	interfaceMenus := map[string]bool{"/interface/bridge": true, "/interface/vlan": true,
		"/interface/pppoe-client": true, "/interface/wireguard": true, "/interface/wifi": true}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			doc := loadDoc(t, v.fixture+".yaml")
			v.set(doc)
			set, err := Render(doc, testParams)
			if err != nil {
				t.Fatal(err)
			}
			// What the whole script makes: an interface, or rows in an
			// address list (keyed by the address-list menu, one per family).
			makes := map[string]bool{}
			for _, o := range set.Objects {
				if o.Op != "add" {
					continue
				}
				if interfaceMenus[o.Menu] && o.Props["name"] != "" {
					makes["interface "+o.Props["name"]] = true
				}
				if strings.HasSuffix(o.Menu, "/firewall/address-list") {
					makes[o.Menu+" "+o.Props["list"]] = true
				}
			}
			made := map[string]bool{}
			reached := map[string]bool{}
			for _, o := range set.Objects {
				if strings.HasPrefix(o.Key, "wan:") || strings.HasPrefix(o.Raw, "/ip/dhcp-client remove ") {
					break // the WAN connection: the end of what this test walks
				}
				reached[o.Key] = true
				reached[o.Menu] = true
				lists := []string{"in-interface-list", "out-interface-list", "allowed-interface-list", "discover-interface-list"}
				if o.Menu == "/interface/list/member" {
					lists = append(lists, "list")
				}
				for _, p := range lists {
					if name := strings.TrimPrefix(o.Props[p], "!"); name != "" && name != "none" && !made["interface list "+name] {
						t.Errorf("%s names the interface list %s before the script creates it", o.Line(), name)
					}
				}
				for _, p := range []string{"interface", "bridge"} {
					if name := o.Props[p]; makes["interface "+name] && !made["interface "+name] {
						t.Errorf("%s names the interface %s before the script creates it", o.Line(), name)
					}
				}
				family := strings.TrimSuffix(o.Menu, "/filter") + "/address-list"
				for _, p := range []string{"src-address-list", "dst-address-list"} {
					if name := o.Props[p]; makes[family+" "+name] && !made[family+" "+name] {
						t.Errorf("%s names the address list %s before its first row", o.Line(), name)
					}
				}
				if _, ok := o.Props["certificate"]; ok {
					t.Errorf("%s names the certificate, which the script makes after the WAN", o.Line())
				}
				if o.Op == "add" {
					switch {
					case o.Menu == "/interface/list":
						made["interface list "+o.Props["name"]] = true
					case interfaceMenus[o.Menu]:
						made["interface "+o.Props["name"]] = true
					case strings.HasSuffix(o.Menu, "/firewall/address-list"):
						made[o.Menu+" "+o.Props["list"]] = true
					}
				}
			}
			reach := append([]string{"fw:mgmt:host", "fw:in:drop", "/tool/mac-server", "/tool/mac-server/mac-winbox",
				"/ip/neighbor/discovery-settings", "net:member:wan:" + doc.WAN.Interface}, v.reach...)
			if doc.WAN.IPv6.Enabled {
				reach = append(reach, "fw6:in:drop", "fw6:fwd:wan-drop")
			}
			for _, r := range reach {
				if !reached[r] {
					t.Errorf("%s does not run before the WAN connection", r)
				}
			}
		})
	}
}

// TestEarlyGuardSection is the take-over script's third step for the hAP ax3
// fixture (launch-safety spec T2): exactly the lines firewall() and
// hardening() rendered before, in the order they had there.
func TestEarlyGuardSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.earlyGuard()
	assertLines(t, b, []string{
		"/ip/firewall/address-list add address=192.168.88.10 disabled=no list=aw-mgmt comment=aw:fw:mgmt:host",
		"/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN src-address-list=aw-mgmt comment=aw:fw:in:mgmt",
		"/ip/firewall/filter add chain=input action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:in:established",
		"/ip/firewall/filter add chain=input action=drop connection-state=invalid disabled=no comment=aw:fw:in:invalid",
		"/ip/firewall/filter add chain=input action=accept disabled=no protocol=icmp comment=aw:fw:in:icmp",
		"/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN comment=aw:fw:in:lan",
		"/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=VPN comment=aw:fw:in:vpn",
		"/ip/firewall/filter add chain=input action=accept disabled=no dst-port=53,67,123 in-interface-list=GUEST protocol=udp comment=aw:fw:in:guest-udp",
		"/ip/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=tcp comment=aw:fw:in:guest-tcp",
		"/ip/firewall/filter add chain=input action=accept disabled=no dst-port=13231 in-interface-list=WAN protocol=udp comment=aw:fw:in:wireguard",
		"/ip/firewall/filter add chain=input action=drop disabled=no comment=aw:fw:in:drop",
		"/ipv6/firewall/address-list add address=::/128 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:1",
		"/ipv6/firewall/address-list add address=::1/128 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:2",
		"/ipv6/firewall/address-list add address=fec0::/10 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:3",
		"/ipv6/firewall/address-list add address=::ffff:0.0.0.0/96 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:4",
		"/ipv6/firewall/address-list add address=::/96 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:5",
		"/ipv6/firewall/address-list add address=100::/64 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:6",
		"/ipv6/firewall/address-list add address=2001:db8::/32 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:7",
		"/ipv6/firewall/address-list add address=2001:10::/28 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:8",
		"/ipv6/firewall/address-list add address=3ffe::/16 disabled=no list=aw-bad-ipv6 comment=aw:fw6:bad:9",
		"/ipv6/firewall/filter add chain=input action=accept connection-state=established,related,untracked disabled=no comment=aw:fw6:in:established",
		"/ipv6/firewall/filter add chain=input action=drop connection-state=invalid disabled=no comment=aw:fw6:in:invalid",
		"/ipv6/firewall/filter add chain=input action=accept disabled=no protocol=icmpv6 comment=aw:fw6:in:icmpv6",
		"/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=33434-33534 protocol=udp comment=aw:fw6:in:traceroute",
		"/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=546 protocol=udp src-address=fe80::/10 comment=aw:fw6:in:dhcpv6",
		"/ipv6/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN comment=aw:fw6:in:lan",
		"/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=udp comment=aw:fw6:in:guest-dns-udp",
		"/ipv6/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=tcp comment=aw:fw6:in:guest-dns-tcp",
		"/ipv6/firewall/filter add chain=input action=drop disabled=no comment=aw:fw6:in:drop",
		"/ipv6/firewall/filter add chain=forward action=accept connection-state=established,related,untracked disabled=no comment=aw:fw6:fwd:established",
		"/ipv6/firewall/filter add chain=forward action=drop connection-state=invalid disabled=no comment=aw:fw6:fwd:invalid",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no src-address-list=aw-bad-ipv6 comment=aw:fw6:fwd:bad-src",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-bad-ipv6 comment=aw:fw6:fwd:bad-dst",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-port=853 in-interface-list=!WAN log=yes log-prefix=aw-bypass:dot: protocol=tcp comment=aw:fw6:fwd:block-dot",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-doh-resolvers in-interface-list=!WAN log=yes log-prefix=aw-bypass:doh: comment=aw:fw6:fwd:block-doh",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no hop-limit=equal:1 protocol=icmpv6 comment=aw:fw6:fwd:bad-hop",
		"/ipv6/firewall/filter add chain=forward action=accept disabled=no protocol=icmpv6 comment=aw:fw6:fwd:icmpv6",
		"/ipv6/firewall/filter add chain=forward action=accept disabled=no dst-port=33434-33534 protocol=udp comment=aw:fw6:fwd:traceroute",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no in-interface-list=GUEST out-interface-list=!WAN comment=aw:fw6:fwd:guest-isolation",
		"/ipv6/firewall/filter add chain=forward action=drop disabled=no in-interface-list=WAN comment=aw:fw6:fwd:wan-drop",
		"/tool/mac-server set allowed-interface-list=LAN",
		"/tool/mac-server/mac-winbox set allowed-interface-list=LAN",
		"/ip/neighbor/discovery-settings set discover-interface-list=LAN",
	})
}

// TestEarlyGuardSectionWithIPv6Off is the same step for the hAP ax3 fixture
// with IPv6 off: the same lines, with IPv6 switched off where the IPv6
// firewall goes when it is on.
func TestEarlyGuardSectionWithIPv6Off(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.WAN.IPv6.Enabled = false
	b.earlyGuard()
	assertLines(t, b, []string{
		"/ip/firewall/address-list add address=192.168.88.10 disabled=no list=aw-mgmt comment=aw:fw:mgmt:host",
		"/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN src-address-list=aw-mgmt comment=aw:fw:in:mgmt",
		"/ip/firewall/filter add chain=input action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:in:established",
		"/ip/firewall/filter add chain=input action=drop connection-state=invalid disabled=no comment=aw:fw:in:invalid",
		"/ip/firewall/filter add chain=input action=accept disabled=no protocol=icmp comment=aw:fw:in:icmp",
		"/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN comment=aw:fw:in:lan",
		"/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=VPN comment=aw:fw:in:vpn",
		"/ip/firewall/filter add chain=input action=accept disabled=no dst-port=53,67,123 in-interface-list=GUEST protocol=udp comment=aw:fw:in:guest-udp",
		"/ip/firewall/filter add chain=input action=accept disabled=no dst-port=53 in-interface-list=GUEST protocol=tcp comment=aw:fw:in:guest-tcp",
		"/ip/firewall/filter add chain=input action=accept disabled=no dst-port=13231 in-interface-list=WAN protocol=udp comment=aw:fw:in:wireguard",
		"/ip/firewall/filter add chain=input action=drop disabled=no comment=aw:fw:in:drop",
		"/ipv6/settings set disable-ipv6=yes",
		"/tool/mac-server set allowed-interface-list=LAN",
		"/tool/mac-server/mac-winbox set allowed-interface-list=LAN",
		"/ip/neighbor/discovery-settings set discover-interface-list=LAN",
	})
}
