package render

import (
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

// TestLANCoreSection is the take-over script's second step (M5c spec §2.6):
// what the router needs to be reachable from the main network, with the main
// DHCP server straight after the main address, and the main network's
// reservations straight after the server, so a device that asks for an
// address while the script runs gets its own. A guest network's reservation
// is not here: it names the guest network's server, which comes later. The
// WAN port's list member sits beside the LAN's (launch-safety spec T2), so
// the early guard's in-interface-list=WAN rules match the port from their
// first line.
func TestLANCoreSection(t *testing.T) {
	b := fixtureBuilder(t)
	withGuestReservation(b.doc)
	b.lanCore()
	assertLines(t, b, []string{
		"/interface/list add name=WAN comment=aw:net:list:wan",
		"/interface/list add name=LAN comment=aw:net:list:lan",
		"/interface/list add name=GUEST comment=aw:net:list:guest",
		"/interface/list add name=VPN comment=aw:net:list:vpn",
		"/interface/bridge add name=bridge disabled=no comment=aw:net:bridge",
		"/interface/list/member add disabled=no interface=bridge list=LAN comment=aw:net:member:lan:bridge",
		"/interface/list/member add disabled=no interface=ether1 list=WAN comment=aw:net:member:wan:ether1",
		"/interface/bridge/port add bridge=bridge disabled=no interface=ether2 pvid=1 comment=aw:net:main:port:ether2",
		"/interface/bridge/port add bridge=bridge disabled=no interface=ether3 pvid=1 comment=aw:net:main:port:ether3",
		"/interface/bridge/port add bridge=bridge disabled=no interface=ether4 pvid=1 comment=aw:net:main:port:ether4",
		"/interface/bridge/port add bridge=bridge disabled=no interface=ether5 pvid=1 comment=aw:net:main:port:ether5",
		"/ip/address add address=192.168.88.1/24 disabled=no interface=bridge comment=aw:net:main:address",
		"/ip/pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.254 comment=aw:net:main:pool",
		"/ip/dhcp-server add name=aw-dhcp-main address-lists=aw-net-main address-pool=aw-pool-main disabled=no interface=bridge lease-time=1d comment=aw:net:main:dhcp",
		"/ip/dhcp-server/network add address=192.168.88.0/24 dns-server=192.168.88.1 gateway=192.168.88.1 ntp-server=192.168.88.1 comment=aw:net:main:dhcp-net",
		"/ip/dhcp-server/lease add address=192.168.88.50 address-lists=\"\" disabled=no mac-address=AA:BB:CC:DD:EE:FF server=aw-dhcp-main comment=aw:dev:kids-ipad:lease",
		"/ip/dhcp-server/lease add address=192.168.88.51 address-lists=\"\" disabled=no mac-address=AA:BB:CC:DD:EE:01 server=aw-dhcp-main comment=aw:dev:old-tv:lease",
	})
}

// TestWANSectionDHCP is the WAN step for an internet connection over DHCP:
// the tidy-up, then the client. The port's list member is in the LAN core.
func TestWANSectionDHCP(t *testing.T) {
	b := fixtureBuilder(t)
	b.wan()
	assertLines(t, b, []string{
		"/ip/dhcp-client remove [find interface=ether1]",
		"/ip/dhcp-client add add-default-route=yes disabled=no interface=ether1 use-peer-dns=no use-peer-ntp=no comment=aw:wan:dhcp-client",
	})
}

// TestNetworkSectionTheRest is what network() leaves for step 5, in master
// §6.2's order: every other network, then the reservations on those
// networks, after their DHCP servers, then IPv6. The main network's
// reservations are in the LAN core; a guest network's still follow its own
// server, which they name.
func TestNetworkSectionTheRest(t *testing.T) {
	b := fixtureBuilder(t)
	withGuestReservation(b.doc)
	b.network()
	assertLines(t, b, []string{
		"/interface/vlan add name=vlan-guest disabled=no interface=bridge vlan-id=20 comment=aw:net:guest:vlan",
		"/interface/bridge/vlan add bridge=bridge disabled=no tagged=bridge vlan-ids=20 comment=aw:net:guest:bridge-vlan",
		"/interface/list/member add disabled=no interface=vlan-guest list=GUEST comment=aw:net:member:guest:vlan-guest",
		"/ip/address add address=192.168.20.1/24 disabled=no interface=vlan-guest comment=aw:net:guest:address",
		"/ip/pool add name=aw-pool-guest ranges=192.168.20.100-192.168.20.254 comment=aw:net:guest:pool",
		"/ip/dhcp-server add name=aw-dhcp-guest address-lists=aw-net-guest address-pool=aw-pool-guest disabled=no interface=vlan-guest lease-time=4h comment=aw:net:guest:dhcp",
		"/ip/dhcp-server/network add address=192.168.20.0/24 dns-server=192.168.20.1 gateway=192.168.20.1 ntp-server=192.168.20.1 comment=aw:net:guest:dhcp-net",
		"/ip/dhcp-server/lease add address=192.168.20.50 address-lists=\"\" disabled=no mac-address=AA:BB:CC:DD:EE:20 server=aw-dhcp-guest comment=aw:dev:guest-tablet:lease",
		"/ipv6/settings set disable-ipv6=no",
		"/ipv6/dhcp-client add add-default-route=yes disabled=no interface=ether1 pool-name=aw-pd request=prefix use-peer-dns=no comment=aw:wan:dhcpv6-client",
		"/ipv6/address add address=::1/64 advertise=yes disabled=no from-pool=aw-pd interface=bridge comment=aw:net:main:address6",
	})
}

// withGuestReservation gives doc a device with a reservation on the guest
// network, which no fixture has.
func withGuestReservation(doc *intent.Document) {
	doc.Devices = append(doc.Devices, intent.Device{Key: "guest-tablet", MAC: "AA:BB:CC:DD:EE:20",
		Name: "Guest tablet", ReservedIP: "192.168.20.50"})
}

// TestPrefixDelegationOffNamesNoPool: with IPv6 on and prefix delegation off,
// the DHCPv6 client asks for an address and says it names no pool. A client
// that left pool-name out would leave aw-pd on a router that used to delegate
// (M5b spec §4.6).
func TestPrefixDelegationOffNamesNoPool(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.WAN.IPv6.PrefixDelegation = false
	b.ipv6()
	assertLines(t, b, []string{
		"/ipv6/settings set disable-ipv6=no",
		`/ipv6/dhcp-client add add-default-route=yes disabled=no interface=ether1 pool-name="" request=address use-peer-dns=no comment=aw:wan:dhcpv6-client`,
	})
}

// TestWANSectionPPPoEAndStatic is the WAN step for the other two kinds of
// internet connection, and IPv6's lines from step 5, with IPv6 on. The PPPoE
// connection's list member comes after the connection: pppoe-wan is an
// interface the PPPoE client creates. The port's own list member is in the
// LAN core. The DHCPv6 client is on the interface the internet address
// arrives on (launch-safety spec T5): pppoe-wan for PPPoE, the port for a
// static address.
func TestWANSectionPPPoEAndStatic(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.WAN.Type = "pppoe"
	b.doc.WAN.PPPoE = &intent.PPPoE{Username: "user@isp", Password: "pw"}
	b.wan()
	b.ipv6()
	assertLines(t, b, []string{
		`/interface/pppoe-client add name=pppoe-wan add-default-route=yes disabled=no interface=ether1 password="pw" use-peer-dns=no user=user@isp comment=aw:wan:pppoe`,
		"/interface/list/member add disabled=no interface=pppoe-wan list=WAN comment=aw:net:member:wan:pppoe-wan",
		"/ipv6/settings set disable-ipv6=no",
		"/ipv6/dhcp-client add add-default-route=yes disabled=no interface=pppoe-wan pool-name=aw-pd request=prefix use-peer-dns=no comment=aw:wan:dhcpv6-client",
		"/ipv6/address add address=::1/64 advertise=yes disabled=no from-pool=aw-pd interface=bridge comment=aw:net:main:address6",
	})

	b = fixtureBuilder(t)
	b.doc.WAN.Type = "static"
	b.doc.WAN.Static = &intent.StaticWAN{Address: "203.0.113.5/29", Gateway: "203.0.113.1"}
	b.wan()
	b.ipv6()
	assertLines(t, b, []string{
		"/ip/address add address=203.0.113.5/29 disabled=no interface=ether1 comment=aw:wan:address",
		"/ip/route add disabled=no dst-address=0.0.0.0/0 gateway=203.0.113.1 comment=aw:wan:route",
		"/ipv6/settings set disable-ipv6=no",
		"/ipv6/dhcp-client add add-default-route=yes disabled=no interface=ether1 pool-name=aw-pd request=prefix use-peer-dns=no comment=aw:wan:dhcpv6-client",
		"/ipv6/address add address=::1/64 advertise=yes disabled=no from-pool=aw-pd interface=bridge comment=aw:net:main:address6",
	})
}

// TestIPv6OffIsSwitchedOffByTheEarlyGuardOnly: with IPv6 off, ipv6() renders
// nothing, neither the setting nor a DHCPv6 client, because the early guard
// has switched IPv6 off already; the whole set holds that one row.
func TestIPv6OffIsSwitchedOffByTheEarlyGuardOnly(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.WAN.IPv6.Enabled = false
	b.ipv6()
	if lines := b.set.Lines(); len(lines) != 0 {
		t.Errorf("ipv6() rendered %q; want nothing, as the early guard has switched IPv6 off", lines)
	}
	set, err := Render(b.doc, testParams)
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, o := range set.Objects {
		if o.Menu == "/ipv6/settings" {
			rows = append(rows, o.Line())
		}
	}
	if diff := cmp.Diff([]string{"/ipv6/settings set disable-ipv6=yes"}, rows); diff != "" {
		t.Errorf("the set's /ipv6/settings rows (-want +got):\n%s", diff)
	}
}

func TestNetworkGuestWiredPortsAndNoGuest(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.Networks[0].Ports = []string{"ether2", "ether3"}
	b.doc.Networks[1].Ports = []string{"ether4"}
	b.network()
	mustContain(t, b.set.Lines(), "/interface/bridge/port add bridge=bridge disabled=no interface=ether4 pvid=20 comment=aw:net:guest:port:ether4")

	b = fixtureBuilder(t)
	b.doc.Networks = b.doc.Networks[:1]
	b.doc.Wifi.SSIDs = b.doc.Wifi.SSIDs[:1]
	b.network()
	mustNotContain(t, b.set.Lines(), "/interface/vlan add name=vlan-guest disabled=no interface=bridge vlan-id=20 comment=aw:net:guest:vlan")
}

func TestBridgeVLANFiltering(t *testing.T) {
	b := fixtureBuilder(t)
	b.bridgeVLANFiltering()
	assertLines(t, b, []string{"/interface/bridge set bridge vlan-filtering=yes"})
}

// TestInterfaceListsAreTheOnesTheRendererCreates holds the exported names
// against what lanCore() actually writes (ruling R46). reconcile's audit reads
// LANSideLists to decide which firewall rules demonstrably cannot face the
// internet, and a fifth list added here without the exported set knowing would
// make it call a legitimate rule a way in.
func TestInterfaceListsAreTheOnesTheRendererCreates(t *testing.T) {
	b := fixtureBuilder(t)
	b.lanCore()
	created := map[string]bool{}
	for _, o := range b.set.Objects {
		if o.Menu == "/interface/list" && o.Op == "add" {
			created[o.Props["name"]] = true
		}
	}
	for _, name := range InterfaceLists() {
		if !created[name] {
			t.Errorf("InterfaceLists names %q, which lanCore() never creates", name)
		}
		delete(created, name)
	}
	for name := range created {
		t.Errorf("lanCore() creates the interface list %q, which InterfaceLists does not name", name)
	}
	// The internet-facing one, and only that one, is left out of LANSideLists:
	// a rule pinned to WAN is exactly the rule the audit must still report.
	lan := map[string]bool{}
	for _, name := range LANSideLists() {
		lan[name] = true
	}
	if lan[WANList] {
		t.Errorf("LANSideLists = %v, which must never include the internet list %q", LANSideLists(), WANList)
	}
	if len(lan) != len(InterfaceLists())-1 {
		t.Errorf("LANSideLists = %v, want every list in %v except %q", LANSideLists(), InterfaceLists(), WANList)
	}
}

// RouterOS fills a lease's address-lists only while the lease is bound, and a
// static lease made for a device already on a dynamic one sits "waiting" until
// the device next speaks DHCP (bench 2026-09-19: probe 1 in the fix-round
// plan). Membership therefore lives in rows of its own, and the lease carries
// an explicitly empty list: written, not omitted, so an existing lease's
// lists are cleared (changedProps compares only the keys the desired side has).
func TestReservedDeviceMembershipIsItsOwnRows(t *testing.T) {
	set, err := Render(loadDoc(t, "hap-ax3-home.yaml"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"dev:kids-ipad:member": {"address": "192.168.88.50", "disabled": "no", "list": "aw-dev-kids-ipad"},
		"dev:kids-ipad:group":  {"address": "192.168.88.50", "disabled": "no", "list": "aw-grp-kids"},
		"dev:old-tv:member":    {"address": "192.168.88.51", "disabled": "no", "list": "aw-dev-old-tv"},
	}
	got := map[string]map[string]string{}
	for _, o := range set.Objects {
		if o.Menu == "/ip/firewall/address-list" && strings.HasPrefix(o.Key, "dev:") {
			got[o.Key] = o.Props
		}
		if o.Menu == "/ip/dhcp-server/lease" {
			v, ok := o.Props["address-lists"]
			if !ok || v != "" {
				t.Errorf("%s: address-lists = %q (present %v), want present and empty", o.Key, v, ok)
			}
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("membership rows (-want +got):\n%s", diff)
	}
}

// A device promoted only for a pause or a bedtime has no reservedIp (D10 —
// the bench's own paused iPhone is that shape), so both device loops must skip
// it: no lease with an empty address, and no membership row for an address
// nobody holds. The reserved device beside it, same group, still renders every
// row of its own — the group row included, so the group alone cannot be what
// puts a device in a list.
func TestDeviceWithoutAReservationRendersNoLeaseOrMembershipRows(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	// No rule is a scope any more, so no reservation is required
	// (validate.go's scopedDevices) and a device may go without one.
	doc.Rules = nil
	doc.Device("kids-ipad").ReservedIP = ""
	doc.Device("old-tv").Group = "kids"
	set, err := Render(doc, testParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range set.Objects {
		if strings.HasPrefix(o.Key, "dev:kids-ipad:") {
			t.Errorf("%s renders %s, want nothing for a device with no reservation", o.Key, o.Line())
		}
	}
	mustContain(t, set.Lines(),
		"/ip/dhcp-server/lease add address=192.168.88.51 address-lists=\"\" disabled=no mac-address=AA:BB:CC:DD:EE:01 server=aw-dhcp-main comment=aw:dev:old-tv:lease",
		"/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-dev-old-tv comment=aw:dev:old-tv:member",
		"/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-grp-kids comment=aw:dev:old-tv:group",
	)
}

func mustContain(t *testing.T, lines []string, want ...string) {
	t.Helper()
	for _, w := range want {
		found := false
		for _, l := range lines {
			if l == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing line:\n  %s\nin:\n  %s", w, joinLines(lines))
		}
	}
}

func mustNotContain(t *testing.T, lines []string, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		for _, l := range lines {
			if l == u {
				t.Errorf("unexpected line: %s", u)
			}
		}
	}
}

func joinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n  "
	}
	return out
}

// TestTheTakeoverTidyUpQuotesTheWANInterface is the first of M5c spec §2.4's
// two raw splices. Before it adds the WAN's DHCP client, the take-over script
// removes any client already on that interface with
// /ip/dhcp-client remove [find interface=…]. That line is written as text,
// not as an object, and it spliced the WAN interface in raw, so a value that
// closed the bracket ran as commands of its own on the real run (M5b's Spike
// 4). It goes through Quote now, like the same value on the lines after it: a
// plain name stays bare, and anything else is one quoted, escaped argument.
// The "a double quote", "a backslash" and "a dollar sign" rows are what tell
// quoting from wrapping the value in quotes.
func TestTheTakeoverTidyUpQuotesTheWANInterface(t *testing.T) {
	for _, tc := range []struct{ name, iface, want string }{
		{"a plain name stays bare", "ether1",
			`/ip/dhcp-client remove [find interface=ether1]`},
		{"a closing bracket and a command", "ether1] ; /system reboot ; [find",
			`/ip/dhcp-client remove [find interface="ether1] ; /system reboot ; [find"]`},
		{"a double quote", `ether1" ; /system reboot ; :put "`,
			`/ip/dhcp-client remove [find interface="ether1\" ; /system reboot ; :put \""]`},
		{"a backslash", `ether\1`,
			`/ip/dhcp-client remove [find interface="ether\\1"]`},
		{"a dollar sign", "$ether1",
			`/ip/dhcp-client remove [find interface="\$ether1"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			doc.WAN.Interface = tc.iface
			script, err := TakeoverScript(doc, testParams)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range strings.Split(script, "\n") {
				if strings.HasPrefix(l, "/ip/dhcp-client remove ") {
					got = append(got, l)
				}
			}
			if len(got) != 1 {
				t.Fatalf("%d tidy-up lines, want 1: %s", len(got), strings.Join(got, " | "))
			}
			if got[0] != tc.want {
				t.Errorf("tidy-up = %s, want %s", got[0], tc.want)
			}
		})
	}
}
