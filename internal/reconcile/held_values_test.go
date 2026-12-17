package reconcile

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// RouterOS lets only one row of some menus hold a value: one bridge port per
// interface, one static lease per address and per device on a DHCP server,
// one entry per address on an address list, and so on (heldAlone, measured
// on CHR 7.24.1). A change that hands such a value from one row to another
// plans an add, or a set, and a removal. Diff ran every add and set before
// every removal, so the router refused the add or the set. These tests pin
// the removal first.

// The menus these tests read.
const (
	bridgePortMenu  = "/interface/bridge/port"
	staticLeaseMenu = "/ip/dhcp-server/lease"
	addrListMenu    = "/ip/firewall/address-list"
	kidDevMenu      = "/ip/kid-control/device"
	dnsStaticMenu   = "/ip/dns/static"
	dhcpNetMenu     = "/ip/dhcp-server/network"
	wgPeerMenu      = "/interface/wireguard/peers"
)

// The network port operations the fixture's changes plan most often.
const (
	portOffMain4 = "/interface/bridge/port remove aw:net:main:port:ether4"
	portOffMain5 = "/interface/bridge/port remove aw:net:main:port:ether5"
	portOnGuest4 = "/interface/bridge/port add aw:net:guest:port:ether4 bridge=bridge comment=aw:net:guest:port:ether4 disabled=no interface=ether4 pvid=20"
	portOnGuest5 = "/interface/bridge/port add aw:net:guest:port:ether5 bridge=bridge comment=aw:net:guest:port:ether5 disabled=no interface=ether5 pvid=20"
)

// opLinesOn is the plan's lines on the named menus, in plan order.
func opLinesOn(p Plan, menus ...string) []string {
	var out []string
	for _, o := range p.Ops {
		for _, m := range menus {
			if o.Menu == m {
				out = append(out, o.Line())
				break
			}
		}
	}
	return out
}

// addGamesRule adds a second domain rule for the kids group, like the
// fixture's no-tiktok-kids.
func addGamesRule(d *intent.Document) {
	r := d.Rules[0] // no-tiktok-kids
	r.Key, r.Name, r.Target.Value = "no-games-kids", "No games for kids", "roblox.com"
	d.Rules = append(d.Rules, r)
}

// TestAPortMovedLeavesItsOldNetworkFirst: RouterOS refuses a second bridge
// port for an interface ("device already added as bridge port"), so a port
// moved to another network is taken off its old one first. The menu's
// removals go together, in the order Diff gives them, ahead of the first add
// that takes an interface one of them holds: a swap keeps its order, and a
// port taken off beside a move goes first with it.
func TestAPortMovedLeavesItsOldNetworkFirst(t *testing.T) {
	for _, tc := range []struct {
		name           string
		before, change func(*intent.Document)
		want           []string
	}{
		{name: "a port moved to the guest network",
			change: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			want:   []string{portOffMain5, portOnGuest5}},
		{name: "two ports moved",
			change: func(d *intent.Document) {
				movePort(d, 0, 1, "ether4")
				movePort(d, 0, 1, "ether5")
			},
			want: []string{portOffMain4, portOffMain5, portOnGuest4, portOnGuest5}},
		{name: "two ports swap networks",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) {
				movePort(d, 1, 0, "ether5")
				movePort(d, 0, 1, "ether4")
			},
			want: []string{portOffMain4,
				"/interface/bridge/port remove aw:net:guest:port:ether5",
				"/interface/bridge/port add aw:net:main:port:ether5 bridge=bridge comment=aw:net:main:port:ether5 disabled=no interface=ether5 pvid=1",
				portOnGuest4}},
		{name: "a port moved back to the main network",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) { movePort(d, 1, 0, "ether5") },
			want: []string{"/interface/bridge/port remove aw:net:guest:port:ether5",
				"/interface/bridge/port add aw:net:main:port:ether5 bridge=bridge comment=aw:net:main:port:ether5 disabled=no interface=ether5 pvid=1"}},
		{name: "a port moved to a network added in the same change",
			change: func(d *intent.Document) {
				addThingsNetwork(d)
				movePort(d, 0, 2, "ether5")
			},
			want: []string{portOffMain5,
				"/interface/bridge/port add aw:net:iot:port:ether5 bridge=bridge comment=aw:net:iot:port:ether5 disabled=no interface=ether5 pvid=30"}},
		{name: "a port taken off while another moves",
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				movePort(d, 0, 1, "ether5")
			},
			want: []string{portOffMain4, portOffMain5, portOnGuest5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := predictInputBetween(t, tc.before, tc.change).Plan
			if diff := cmp.Diff(tc.want, opLinesOn(p, bridgePortMenu)); diff != "" {
				t.Errorf("the network port operations (-want +got):\n%s", diff)
			}
		})
	}
}

// TestARemovalNothingTakesStaysLast: a removal whose value no add or set takes
// stays where Diff put it, after every add and set, and the removals keep
// reverse menu order. So do the removals beside a move on other menus, even on
// menus whose values RouterOS lets one row hold, and a removal whose value a
// set would take only by unsetting a property (propsAfter).
func TestARemovalNothingTakesStaysLast(t *testing.T) {
	for _, tc := range []struct {
		name           string
		before, change func(*intent.Document)
		want           []string
	}{
		{name: "a port taken off, with no add",
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether5")
				d.Networks[1].DHCP.LeaseTime = "8h" // a set the removal could wrongly run ahead of
			},
			want: []string{"/ip/dhcp-server set aw:net:guest:dhcp lease-time=8h", portOffMain5}},
		{name: "a port added, with no removal",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) { d.Networks[1].Ports = append(d.Networks[1].Ports, "ether5") },
			want:   []string{portOnGuest5}},
		{name: "a port added while another is taken off",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				d.Networks[1].Ports = append(d.Networks[1].Ports, "ether5")
			},
			want: []string{portOnGuest5, portOffMain4}},
		{name: "a port moved beside removals on other menus",
			change: func(d *intent.Document) {
				movePort(d, 0, 1, "ether5")
				d.DNS.LocalRecords = nil
				d.VPN.WireGuard.Peers = nil
			},
			want: []string{portOffMain5, portOnGuest5,
				"/ip/dns/static remove aw:dns:local:nas.home",
				"/interface/wireguard/peers remove aw:vpn:peer:ajay-phone"}},
		{name: "a reservation changed while another device is deleted",
			change: func(d *intent.Document) {
				d.Devices[0].ReservedIP = "192.168.88.52"
				d.Devices = d.Devices[:1] // old-tv
			},
			want: []string{
				"/ip/dhcp-server/lease set aw:dev:kids-ipad:lease address=192.168.88.52",
				"/ip/firewall/address-list set aw:dev:kids-ipad:member address=192.168.88.52",
				"/ip/firewall/address-list set aw:dev:kids-ipad:group address=192.168.88.52",
				"/ip/firewall/filter remove aw:pause:old-tv",
				"/ip/firewall/address-list remove aw:dev:old-tv:member",
				"/ip/dhcp-server/lease remove aw:dev:old-tv:lease",
			}},
		{name: "a rule's domain changed while another rule is deleted",
			before: addGamesRule,
			change: func(d *intent.Document) {
				d.Rules[2].Target.Value = "youtube.com" // no-games-kids
				d.Rules = d.Rules[1:]                   // no-tiktok-kids
			},
			want: []string{
				"/ip/dns/static set aw:rule:no-games-kids:dns name=youtube.com",
				"/ip/firewall/filter remove aw:rule:no-tiktok-kids",
				"/ip/dns/static remove aw:rule:no-tiktok-kids:dns",
			}},
		{name: "a block for kids made one for everyone while the one for everyone on its name is deleted",
			before: func(d *intent.Document) {
				addGamesRule(d) // no-games-kids: roblox.com for the kids group, a forward
				r := d.Rules[2]
				r.Key, r.Name, r.Scope = "no-games-all", "No games for anyone", intent.Scope{Type: "all"}
				d.Rules = append(d.Rules, r) // roblox.com for everyone, unscheduled: a refusal
			},
			change: func(d *intent.Document) {
				d.Rules = d.Rules[:3]                        // no-games-all
				d.Rules[2].Scope = intent.Scope{Type: "all"} // no-games-kids
			},
			// The set unsets the forward-to, and RouterOS took it beside the refusal
			// it then matches: an unset takes nothing.
			want: []string{
				"/ip/dns/static set aw:rule:no-games-kids:dns address-list= !forward-to type=NXDOMAIN",
				"/ip/firewall/filter remove aw:rule:no-games-kids",
				"/ip/dns/static remove aw:rule:no-games-all:dns",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := predictInputBetween(t, tc.before, tc.change).Plan
			if diff := cmp.Diff(tc.want, opLines(p)); diff != "" {
				t.Errorf("the plan (-want +got):\n%s", diff)
			}
		})
	}
}

// TestAPlanThatFreesAConfigurationAndMovesAPort: the first Wi-Fi network
// deleted frees a configuration (freeConfigurationsFirst) and a port moves in
// the same change. Each removal runs before the op that waits on it, and the
// rest of the plan keeps its order.
func TestAPlanThatFreesAConfigurationAndMovesAPort(t *testing.T) {
	p := predictInputBetween(t, nil, func(d *intent.Document) {
		d.Wifi.SSIDs = d.Wifi.SSIDs[1:]
		movePort(d, 0, 1, "ether5")
	}).Plan
	want := []string{
		portOffMain5,
		portOnGuest5,
		"/interface/wifi remove aw:wifi:if:guest:2g",
		"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
		"/interface/wifi remove aw:wifi:if:guest:5g",
		"/interface/wifi set aw:wifi:radio:5g configuration=aw-cfg-guest-5g",
		"/interface/wifi/configuration remove aw:wifi:cfg:home:2g",
		"/interface/wifi/configuration remove aw:wifi:cfg:home:5g",
		"/interface/wifi/datapath remove aw:wifi:dp:home",
		"/interface/wifi/security remove aw:wifi:sec:home",
	}
	if diff := cmp.Diff(want, opLines(p)); diff != "" {
		t.Errorf("the plan (-want +got):\n%s", diff)
	}
}

// TestAHandMadePortRowReassertedAwayGoesFirst: re-assert with "also remove
// additions" removes a port row Amberwall did not make. When the change puts
// that interface on a network, the hand-made row goes first too.
func TestAHandMadePortRowReassertedAwayGoesFirst(t *testing.T) {
	was := loadDoc(t, "hap-ax3-home.yaml")
	dropPort(was, 0, "ether5")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	dropPort(doc, 0, "ether5")
	doc.Networks[1].Ports = []string{"ether5"}
	prev := mustRender(t, was)
	live := liveOf(t, prev)
	st := mustMenu(t, &live, bridgePortMenu)
	st.Rows = append(st.Rows, Row{Ref: Ref{Kind: RefAnon, Value: "hand-made"}, ID: "*h1",
		Props: map[string]string{"bridge": "bridge", "disabled": "no", "interface": "ether5", "pvid": "1"}})
	setLiveMenu(&live, st)
	p := Diff(live, mustRender(t, doc), Options{Previous: prev, RemoveUntagged: true})
	want := []string{"/interface/bridge/port remove anon:hand-made", portOnGuest5}
	if diff := cmp.Diff(want, opLinesOn(p, bridgePortMenu)); diff != "" {
		t.Errorf("the network port operations (-want +got):\n%s", diff)
	}
}

// TestAValueOneRowMayHoldIsFreedBeforeItIsTaken: the other menus where
// RouterOS lets one row hold a value, each with a change that hands one from
// a removed row to an added one. The maintenance screen's document editor or
// a restored version makes most of them; a domain handed from a rule to a
// list, or a private relay name blocked, is an everyday edit.
func TestAValueOneRowMayHoldIsFreedBeforeItIsTaken(t *testing.T) {
	for _, tc := range []struct {
		name           string
		before, change func(*intent.Document)
		menus          []string
		want           []string
	}{
		{name: "a device replaced on its address by a new one",
			change: func(d *intent.Document) {
				d.Devices[0] = intent.Device{Key: "new-ipad", MAC: "AA:BB:CC:DD:EE:02", Name: "New iPad", Icon: "tablet",
					Group: "kids", ReservedIP: "192.168.88.50"}
			},
			menus: []string{staticLeaseMenu, addrListMenu},
			want: []string{
				"/ip/dhcp-server/lease remove aw:dev:kids-ipad:lease",
				"/ip/dhcp-server/lease add aw:dev:new-ipad:lease address=192.168.88.50 address-lists= comment=aw:dev:new-ipad:lease disabled=no mac-address=AA:BB:CC:DD:EE:02 server=aw-dhcp-main",
				"/ip/firewall/address-list add aw:dev:new-ipad:member address=192.168.88.50 comment=aw:dev:new-ipad:member disabled=no list=aw-dev-new-ipad",
				"/ip/firewall/address-list remove aw:dev:kids-ipad:member",
				"/ip/firewall/address-list remove aw:dev:kids-ipad:group",
				"/ip/firewall/address-list add aw:dev:new-ipad:group address=192.168.88.50 comment=aw:dev:new-ipad:group disabled=no list=aw-grp-kids",
			}},
		{name: "a device on a bedtime given a new key and address",
			change: func(d *intent.Document) {
				d.Devices[0].Key = "kids-ipad-2"
				d.Devices[0].ReservedIP = "192.168.88.52"
			},
			menus: []string{staticLeaseMenu, addrListMenu, kidDevMenu},
			want: []string{
				"/ip/dhcp-server/lease remove aw:dev:kids-ipad:lease",
				"/ip/dhcp-server/lease add aw:dev:kids-ipad-2:lease address=192.168.88.52 address-lists= comment=aw:dev:kids-ipad-2:lease disabled=no mac-address=AA:BB:CC:DD:EE:FF server=aw-dhcp-main",
				"/ip/firewall/address-list add aw:dev:kids-ipad-2:member address=192.168.88.52 comment=aw:dev:kids-ipad-2:member disabled=no list=aw-dev-kids-ipad-2",
				"/ip/firewall/address-list add aw:dev:kids-ipad-2:group address=192.168.88.52 comment=aw:dev:kids-ipad-2:group disabled=no list=aw-grp-kids",
				"/ip/kid-control/device remove name:kids-ipad",
				"/ip/kid-control/device add name:kids-ipad-2 disabled=no mac-address=AA:BB:CC:DD:EE:FF name=kids-ipad-2 user=aw-kc-kids-ipad-2",
				"/ip/firewall/address-list remove aw:dev:kids-ipad:member",
				"/ip/firewall/address-list remove aw:dev:kids-ipad:group",
			}},
		{name: "a domain rule's name put on the allow list",
			change: func(d *intent.Document) {
				d.Rules = d.Rules[1:] // no-tiktok-kids
				d.DNS.AllowedDomains = append(d.DNS.AllowedDomains, intent.DomainRef{Domain: "tiktok.com", IncludeSubdomains: true})
			},
			menus: []string{dnsStaticMenu, "/ip/firewall/filter"},
			want: []string{
				"/ip/dns/static remove aw:rule:no-tiktok-kids:dns",
				"/ip/dns/static add aw:dns:allow:tiktok.com comment=aw:dns:allow:tiktok.com disabled=no forward-to=aw-upstream match-subdomain=yes name=tiktok.com type=FWD",
				"/ip/firewall/filter remove aw:rule:no-tiktok-kids",
			}},
		{name: "a private relay name put on the block list",
			change: func(d *intent.Document) {
				d.DNS.BlockedDomains = append(d.DNS.BlockedDomains, intent.DomainRef{Domain: "mask.icloud.com", IncludeSubdomains: true})
			},
			menus: []string{dnsStaticMenu},
			want: []string{
				"/ip/dns/static remove aw:dns:relay:mask.icloud.com",
				"/ip/dns/static add aw:dns:block:mask.icloud.com comment=aw:dns:block:mask.icloud.com disabled=no match-subdomain=yes name=mask.icloud.com type=NXDOMAIN",
			}},
		{name: "a network replaced by a new one on its subnet",
			change: func(d *intent.Document) {
				n := d.Networks[1]
				n.Key, n.Name, n.VLAN = "things", "Things", 30
				d.Networks[1] = n
				for i := range d.Wifi.SSIDs {
					if d.Wifi.SSIDs[i].Network == "guest" {
						d.Wifi.SSIDs[i].Network = "things"
					}
				}
			},
			menus: []string{dhcpNetMenu},
			want: []string{
				"/ip/dhcp-server/network remove aw:net:guest:dhcp-net",
				"/ip/dhcp-server/network add aw:net:things:dhcp-net address=192.168.20.0/24 comment=aw:net:things:dhcp-net dns-server=192.168.20.1 gateway=192.168.20.1 ntp-server=192.168.20.1",
			}},
		{name: "a remote-access device given a new key",
			change: func(d *intent.Document) { d.VPN.WireGuard.Peers[0].Key = "ajay-phone-2" },
			menus:  []string{wgPeerMenu},
			want: []string{
				"/interface/wireguard/peers remove aw:vpn:peer:ajay-phone",
				"/interface/wireguard/peers add aw:vpn:peer:ajay-phone-2 allowed-address=10.44.0.2/32 comment=aw:vpn:peer:ajay-phone-2 disabled=no interface=wireguard1 name=ajay-phone-2 public-key=pPeerPublicKeyBase64ForTestsOnly00000000000=",
			}},
		{name: "a rule deleted while another rule takes its domain",
			before: addGamesRule,
			change: func(d *intent.Document) {
				d.Rules[2].Target.Value = "tiktok.com" // no-games-kids
				d.Rules = d.Rules[1:]                  // no-tiktok-kids
			},
			menus: []string{dnsStaticMenu},
			want: []string{
				"/ip/dns/static remove aw:rule:no-tiktok-kids:dns",
				"/ip/dns/static set aw:rule:no-games-kids:dns name=tiktok.com",
			}},
		{name: "a reservation moved onto a deleted device's address",
			change: func(d *intent.Document) {
				d.Devices[0].ReservedIP = "192.168.88.51" // old-tv's
				d.Devices = d.Devices[:1]                 // old-tv
			},
			menus: []string{staticLeaseMenu},
			want: []string{
				"/ip/dhcp-server/lease remove aw:dev:old-tv:lease",
				"/ip/dhcp-server/lease set aw:dev:kids-ipad:lease address=192.168.88.51",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := predictInputBetween(t, tc.before, tc.change).Plan
			if diff := cmp.Diff(tc.want, opLinesOn(p, tc.menus...)); diff != "" {
				t.Errorf("the operations (-want +got):\n%s", diff)
			}
		})
	}
}

// TestHeldAloneIsWhatRouterOSRefused: each row is a pair of rows tried on CHR
// 7.24.1 (M5c Task 40a): one the router holds, and one added beside it or
// set to the first one's values. Where RouterOS refused the add or the set,
// freeHeldValuesFirst must run the first row's removal ahead of it; where
// RouterOS took it, the removal stays last. A row is as the router reads it,
// and an add or a set as Diff writes it. One pair a plan can make is not
// here: RouterOS took a set of a peer's public key to another peer's, and
// the pass runs the removal first for it all the same, which costs nothing.
func TestHeldAloneIsWhatRouterOSRefused(t *testing.T) {
	type props = map[string]string
	for _, tc := range []struct {
		name    string
		menu    string
		holds   props // the row the plan removes
		row     props // the row a set changes; nil for an add
		takes   props // the add's properties, or the set's
		refused bool  // RouterOS refused the add or the set while holds stood
	}{
		// "device already added as bridge port"
		{"a port on a second network", bridgePortMenu,
			props{"bridge": "bridge", "interface": "ether2", "pvid": "1"}, nil,
			props{"bridge": "bridge", "interface": "ether2", "pvid": "20"}, true},
		{"a second port on a network", bridgePortMenu, // every network with two ports
			props{"bridge": "bridge", "interface": "ether2", "pvid": "1"}, nil,
			props{"bridge": "bridge", "interface": "ether3", "pvid": "1"}, false},
		{"a port set to another port's interface", bridgePortMenu, // a hand edit put back
			props{"bridge": "bridge", "interface": "ether2", "pvid": "1"},
			props{"bridge": "bridge", "interface": "ether3", "pvid": "1"},
			props{"interface": "ether2"}, true},
		// "entry already exists"
		{"a peer with another peer's public key", wgPeerMenu,
			props{"name": "pa", "interface": "wireguard1", "public-key": "key-a", "allowed-address": "10.8.0.2/32"}, nil,
			props{"name": "pc", "interface": "wireguard1", "public-key": "key-a", "allowed-address": "10.8.0.3/32"}, true},
		{"a peer on another peer's address", wgPeerMenu,
			props{"name": "pa", "interface": "wireguard1", "public-key": "key-a", "allowed-address": "10.8.0.2/32"}, nil,
			props{"name": "pb", "interface": "wireguard1", "public-key": "key-b", "allowed-address": "10.8.0.2/32"}, false},
		// "such network already exists"
		{"a DHCP network on another's subnet", dhcpNetMenu,
			props{"address": "192.168.20.0/24", "gateway": "192.168.20.1"}, nil,
			props{"address": "192.168.20.0/24", "gateway": "192.168.20.1", "dns-server": "192.168.20.1"}, true},
		{"a DHCP network on its own subnet", dhcpNetMenu,
			props{"address": "192.168.20.0/24", "gateway": "192.168.20.1"}, nil,
			props{"address": "192.168.22.0/24", "gateway": "192.168.22.1"}, false},
		{"a DHCP network set to another's subnet", dhcpNetMenu,
			props{"address": "192.168.20.0/24", "gateway": "192.168.20.1"},
			props{"address": "192.168.22.0/24", "gateway": "192.168.22.1"},
			props{"address": "192.168.20.0/24"}, true},
		// "already have static lease with this IP address", "... for this client"
		{"a lease on another lease's address", staticLeaseMenu,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.50", "mac-address": "AA:BB:CC:00:00:01"}, nil,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.50", "mac-address": "AA:BB:CC:00:00:02"}, true},
		{"a lease for another lease's device", staticLeaseMenu,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.50", "mac-address": "AA:BB:CC:00:00:01"}, nil,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.51", "mac-address": "AA:BB:CC:00:00:01"}, true},
		{"a lease for the device on another server", staticLeaseMenu,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.50", "mac-address": "AA:BB:CC:00:00:01"}, nil,
			props{"server": "aw-dhcp-things", "address": "192.168.21.50", "mac-address": "AA:BB:CC:00:00:01"}, false},
		{"a lease set to another lease's address", staticLeaseMenu,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.52", "mac-address": "AA:BB:CC:00:00:02"},
			props{"server": "aw-dhcp-guest", "address": "192.168.20.53", "mac-address": "AA:BB:CC:00:00:03"},
			props{"address": "192.168.20.52"}, true},
		{"a lease set to another lease's device", staticLeaseMenu,
			props{"server": "aw-dhcp-guest", "address": "192.168.20.52", "mac-address": "AA:BB:CC:00:00:02"},
			props{"server": "aw-dhcp-guest", "address": "192.168.20.53", "mac-address": "AA:BB:CC:00:00:03"},
			props{"mac-address": "AA:BB:CC:00:00:02"}, true},
		// "entry already exists": the name, the type and the answer
		{"a refusal beside the same refusal", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"}, nil,
			props{"name": "example.com", "type": "NXDOMAIN", "match-subdomain": "no"}, true},
		{"a refusal for the same name with an address list", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"}, nil,
			props{"name": "example.com", "type": "NXDOMAIN", "address-list": "aw-grp-kids"}, true},
		{"a refusal for the same name with its subdomains", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"}, nil,
			props{"name": "example.com", "type": "NXDOMAIN", "match-subdomain": "yes"}, true},
		{"a forward beside the same forward", dnsStaticMenu,
			props{"name": "example.org", "type": "FWD", "forward-to": "1.1.1.1"}, nil,
			props{"name": "example.org", "type": "FWD", "forward-to": "1.1.1.1", "match-subdomain": "no"}, true},
		{"a forward without an address list beside one with it", dnsStaticMenu,
			props{"name": "tiktok.com", "type": "FWD", "forward-to": "aw-upstream", "address-list": "aw-dom-no-tiktok-kids", "match-subdomain": "yes"}, nil,
			props{"name": "tiktok.com", "type": "FWD", "forward-to": "aw-upstream", "match-subdomain": "yes"}, true},
		{"a local name written without its type", dnsStaticMenu,
			props{"name": "nas.lan", "type": "A", "address": "192.168.20.5"}, nil,
			props{"name": "nas.lan", "address": "192.168.20.5"}, true},
		{"an alias beside the same alias", dnsStaticMenu,
			props{"name": "www.google.com", "type": "CNAME", "cname": "forcesafesearch.google.com"}, nil,
			props{"name": "www.google.com", "type": "CNAME", "cname": "forcesafesearch.google.com"}, true},
		{"a forward beside a refusal", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"}, nil,
			props{"name": "example.com", "type": "FWD", "forward-to": "1.1.1.1", "match-subdomain": "no"}, false},
		{"an address beside a refusal", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"}, nil,
			props{"name": "example.com", "type": "A", "address": "1.2.3.4"}, false},
		{"a local name on another address", dnsStaticMenu,
			props{"name": "nas.lan", "type": "A", "address": "192.168.20.5"}, nil,
			props{"name": "nas.lan", "address": "192.168.20.6"}, false},
		{"a forward to another resolver", dnsStaticMenu,
			props{"name": "example.org", "type": "FWD", "forward-to": "1.1.1.1"}, nil,
			props{"name": "example.org", "type": "FWD", "forward-to": "9.9.9.9", "match-subdomain": "no"}, false},
		{"an alias for another name", dnsStaticMenu,
			props{"name": "www.google.com", "type": "CNAME", "cname": "forcesafesearch.google.com"}, nil,
			props{"name": "www.google.com", "type": "CNAME", "cname": "other.google.com"}, false},
		{"a refusal for another name", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"}, nil,
			props{"name": "example.org", "type": "NXDOMAIN", "match-subdomain": "no"}, false},
		{"a refusal renamed to another refusal's name", dnsStaticMenu,
			props{"name": "example.com", "type": "NXDOMAIN"},
			props{"name": "example.org", "type": "NXDOMAIN"},
			props{"name": "example.com"}, true},
		{"a local name set to another entry's address", dnsStaticMenu,
			props{"name": "nas.lan", "type": "A", "address": "192.168.20.5"},
			props{"name": "nas.lan", "type": "A", "address": "192.168.20.6"},
			props{"address": "192.168.20.5"}, true},
		{"a forward set to another forward's resolver", dnsStaticMenu,
			props{"name": "example.net", "type": "FWD", "forward-to": "1.1.1.1"},
			props{"name": "example.net", "type": "FWD", "forward-to": "9.9.9.9"},
			props{"forward-to": "1.1.1.1"}, true},
		{"an alias set to another alias's name", dnsStaticMenu,
			props{"name": "www.google.com", "type": "CNAME", "cname": "forcesafesearch.google.com"},
			props{"name": "www.google.com", "type": "CNAME", "cname": "other.google.com"},
			props{"cname": "forcesafesearch.google.com"}, true},
		{"a refusal turned into the same name's forward", dnsStaticMenu,
			props{"name": "example.com.au", "type": "FWD", "forward-to": "1.1.1.1"},
			props{"name": "example.com.au", "type": "NXDOMAIN"},
			props{"type": "FWD", "forward-to": "1.1.1.1"}, true},
		{"a forward turned into the same name's refusal", dnsStaticMenu, // RouterOS does not count the unset
			props{"name": "example.com", "type": "NXDOMAIN"},
			props{"name": "example.com", "type": "FWD", "forward-to": "1.1.1.1"},
			props{"type": "NXDOMAIN", "forward-to": render.NotSet}, false},
		// "already have such entry"
		{"an entry on a list that has its address", addrListMenu,
			props{"list": "aw-grp-kids", "address": "192.168.20.50"}, nil,
			props{"list": "aw-grp-kids", "address": "192.168.20.50"}, true},
		{"another address on a list", addrListMenu,
			props{"list": "aw-grp-kids", "address": "192.168.20.50"}, nil,
			props{"list": "aw-grp-kids", "address": "192.168.20.53"}, false},
		{"the address on another list", addrListMenu, // a device's own list and its group's
			props{"list": "aw-grp-kids", "address": "192.168.88.50"}, nil,
			props{"list": "aw-dev-rig-tablet", "address": "192.168.88.50"}, false},
		{"an entry set to an address its list has", addrListMenu,
			props{"list": "aw-grp-kids", "address": "192.168.20.50"},
			props{"list": "aw-grp-kids", "address": "192.168.20.53"},
			props{"address": "192.168.20.50"}, true},
		// "already have device with this MAC address"
		{"a bedtime device for another's MAC address", kidDevMenu,
			props{"name": "laptop", "mac-address": "AA:BB:CC:00:00:01", "user": "aw-kc-laptop"}, nil,
			props{"name": "phone", "mac-address": "AA:BB:CC:00:00:01", "user": "aw-kc-phone"}, true},
		{"a bedtime device for another MAC address", kidDevMenu,
			props{"name": "phone", "mac-address": "AA:BB:CC:00:00:01", "user": "aw-kc-phone"}, nil,
			props{"name": "tab", "mac-address": "AA:BB:CC:00:00:03", "user": "aw-kc-laptop"}, false},
		{"a bedtime device set to another's MAC address", kidDevMenu,
			props{"name": "phone", "mac-address": "AA:BB:CC:00:00:01", "user": "aw-kc-phone"},
			props{"name": "tab", "mac-address": "AA:BB:CC:00:00:03", "user": "aw-kc-laptop"},
			props{"mac-address": "AA:BB:CC:00:00:01"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := []Row{{Ref: Ref{Kind: RefAW, Value: "held"}, ID: "*1", Props: tc.holds}}
			take := Op{Kind: OpAdd, Menu: tc.menu, Ref: "aw:taker", Props: tc.takes}
			if tc.row != nil {
				rows = append(rows, Row{Ref: Ref{Kind: RefAW, Value: "taker"}, ID: "*2", Props: tc.row})
				take = Op{Kind: OpSet, Menu: tc.menu, Ref: "aw:taker", ID: "*2", Props: tc.takes}
			}
			live := Live{}
			setLiveMenu(&live, MenuState{Menu: menuOf(t, tc.menu), Rows: rows})
			remove := Op{Kind: OpRemove, Menu: tc.menu, Ref: "aw:held", ID: "*1"}
			want := []string{take.Line(), remove.Line()}
			if tc.refused {
				want = []string{remove.Line(), take.Line()}
			}
			var got []string
			for _, o := range freeHeldValuesFirst([]Op{take, remove}, live) {
				got = append(got, o.Line())
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("the operations (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFreeingAHeldValueOnlyReorders: freeHeldValuesFirst only reorders a
// plan. A removal two adds wait on, one for its address and one for its
// device, still runs once. The plan is crafted: a render gives each address
// and each device one lease, so no change hands both to two rows.
func TestFreeingAHeldValueOnlyReorders(t *testing.T) {
	live := Live{}
	setLiveMenu(&live, MenuState{Menu: menuOf(t, staticLeaseMenu), Rows: []Row{{
		Ref: Ref{Kind: RefAW, Value: "dev:a:lease"}, ID: "*1",
		Props: map[string]string{"address": "192.168.88.50", "mac-address": "AA:BB:CC:00:00:01", "server": "aw-dhcp-main"}}}})
	ops := []Op{
		{Kind: OpAdd, Menu: staticLeaseMenu, Ref: "aw:dev:b:lease",
			Props: map[string]string{"address": "192.168.88.50", "mac-address": "AA:BB:CC:00:00:02", "server": "aw-dhcp-main"}},
		{Kind: OpAdd, Menu: staticLeaseMenu, Ref: "aw:dev:c:lease",
			Props: map[string]string{"address": "192.168.88.52", "mac-address": "AA:BB:CC:00:00:01", "server": "aw-dhcp-main"}},
		{Kind: OpRemove, Menu: staticLeaseMenu, Ref: "aw:dev:a:lease", ID: "*1"},
	}
	var got []string
	for _, o := range freeHeldValuesFirst(ops, live) {
		got = append(got, o.Line())
	}
	want := []string{
		"/ip/dhcp-server/lease remove aw:dev:a:lease",
		"/ip/dhcp-server/lease add aw:dev:b:lease address=192.168.88.50 mac-address=AA:BB:CC:00:00:02 server=aw-dhcp-main",
		"/ip/dhcp-server/lease add aw:dev:c:lease address=192.168.88.52 mac-address=AA:BB:CC:00:00:01 server=aw-dhcp-main",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the operations (-want +got):\n%s", diff)
	}
}

// TestPortWarningsReadTheReorderedPlanAsBefore: the port warnings (M5c
// Task 40) read the network ports' removals in plan order. The reorder moves
// them together and keeps their order, so the warnings come out as they did
// before it: the same warnings, in the same order, whether or not the plan
// is reordered.
func TestPortWarningsReadTheReorderedPlanAsBefore(t *testing.T) {
	for _, tc := range []struct {
		name           string
		before, change func(*intent.Document)
		want           []string // the port warnings, in the order Predict raises them
		ports          []string // the network port operations, reordered
	}{
		{name: "two ports swap networks",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) {
				movePort(d, 1, 0, "ether5")
				movePort(d, 0, 1, "ether4")
			},
			want: []string{
				"port-moved: the network port ether4 would move to 'Guests'; anything plugged into it would drop off until it reconnects there",
				"port-moved: the network port ether5 would move to 'Home'; anything plugged into it would drop off until it reconnects there",
			},
			ports: []string{portOffMain4,
				"/interface/bridge/port remove aw:net:guest:port:ether5",
				"/interface/bridge/port add aw:net:main:port:ether5 bridge=bridge comment=aw:net:main:port:ether5 disabled=no interface=ether5 pvid=1",
				portOnGuest4}},
		{name: "a port taken off while another moves",
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				movePort(d, 0, 1, "ether5")
			},
			want: []string{
				"port-removed: the network port ether4 would no longer be on any network; anything plugged into it would drop off",
				"port-moved: the network port ether5 would move to 'Guests'; anything plugged into it would drop off until it reconnects there",
			},
			ports: []string{portOffMain4, portOffMain5, portOnGuest5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := predictInputBetween(t, tc.before, tc.change)
			var got []string
			for _, f := range Predict(in) {
				if f.Rule == "port-removed" || f.Rule == "port-moved" {
					got = append(got, f.Rule+": "+f.Message)
				}
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("the port warnings (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.ports, opLinesOn(in.Plan, bridgePortMenu)); diff != "" {
				t.Errorf("the network port operations (-want +got):\n%s", diff)
			}
		})
	}
}

// handCopy puts a copy someone made by hand in place of Amberwall's row keyed
// key on f's menu path: the same properties with no comment, and the .id
// *hand1, as RouterOS gives a row added in WinBox. edit, when not nil,
// changes the copy first.
func handCopy(t *testing.T, f *routeros.Fake, path, key string, edit func(routeros.Object)) {
	t.Helper()
	row := maps.Clone(rowWhere(t, f, path, "comment", "aw:"+key))
	dropRow(t, f, path, "aw:"+key)
	delete(row, "comment")
	row[".id"] = "*hand1"
	if edit != nil {
		edit(row)
	}
	f.Tables[path] = append(f.Tables[path], row)
}

// opMarks is the plan's operations on menu, each as its kind, its ref and its
// mark. A removal shows its .id instead of its ref: a row someone added has no
// ref a test can know beforehand.
func opMarks(p Plan, menu string) []string {
	var out []string
	for _, op := range p.Ops {
		if op.Menu != menu {
			continue
		}
		ref := op.Ref
		if op.Kind == OpRemove {
			ref = op.ID
		}
		out = append(out, strings.TrimSpace(string(op.Kind)+" "+ref+" "+string(op.Why)))
	}
	return out
}

// TestAHandMadeCopyOfAnAmberwallRowIsTakenOver: someone removed one of
// Amberwall's rows on the router and added the same row again by hand.
// RouterOS lets only one row hold its value, so it refused the add that put
// Amberwall's row back, and the apply stopped there; ticked, the review
// removed the copy and added Amberwall's row, as if the port had moved. Diff
// takes the copy over instead: one set by .id that gives it Amberwall's
// comment, ticked or not, and in an adoption, which has no version.
func TestAHandMadeCopyOfAnAmberwallRowIsTakenOver(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	for _, tc := range []struct{ menu, key, line string }{
		{bridgePortMenu, "net:main:port:ether2", "Take over network port ether2 on 'Home', which someone added on the router by hand"},
		{staticLeaseMenu, "dev:old-tv:lease", "Take over fixed address 'Old TV', which someone added on the router by hand"},
		{dnsStaticMenu, "dns:local:nas.home", "Take over local name 'nas.home', which someone added on the router by hand"},
		{addrListMenu, "dev:kids-ipad:group", "Take over address list entry 'Kids iPad', which someone added on the router by hand"},
		{dhcpNetMenu, "net:main:dhcp-net", "Take over address handout settings 'Home', which someone added on the router by hand"},
	} {
		m := menuOf(t, tc.menu)
		for _, c := range []struct {
			name string
			opts Options
		}{
			{"unticked", Options{Previous: set}},
			{"ticked", Options{Previous: set, RemoveUntagged: true}},
			{"an adoption", Options{}},
		} {
			t.Run(tc.key+"/"+c.name, func(t *testing.T) {
				f := routerAfter(t, doc, set)
				handCopy(t, f, m.Path, tc.key, nil)
				p := Diff(readLive(t, f), set, c.opts)
				want := []Op{{Kind: OpSet, Menu: tc.menu, Path: m.Path, Ref: "aw:" + tc.key, ID: "*hand1",
					Props: map[string]string{"comment": "aw:" + tc.key}, Why: WhyTakenOver}}
				if diff := cmp.Diff(want, p.Ops); diff != "" {
					t.Errorf("the plan (-want +got):\n%s", diff)
				}
				if got := reviewOf(Plan{Ops: p.Ops}, doc); got != tc.line {
					t.Errorf("review = %q, want %q", got, tc.line)
				}
			})
		}
	}
}

// TestATakeOverSwitchesTheRowOnAsTheSettingsHaveIt: a copy someone added and
// switched off is still a copy. The take-over gives it Amberwall's comment
// and switches it on, as the settings have it, and the review says so.
func TestATakeOverSwitchesTheRowOnAsTheSettingsHaveIt(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	handCopy(t, f, "interface/bridge/port", "net:main:port:ether2", func(r routeros.Object) { r["disabled"] = "true" })
	p := Diff(readLive(t, f), set, Options{Previous: set})
	want := []Op{{Kind: OpSet, Menu: bridgePortMenu, Path: "interface/bridge/port", Ref: "aw:net:main:port:ether2", ID: "*hand1",
		Props: map[string]string{"comment": "aw:net:main:port:ether2", "disabled": "no"},
		Prev:  map[string]string{"disabled": "yes"}, Why: WhyTakenOver}}
	if diff := cmp.Diff(want, p.Ops); diff != "" {
		t.Errorf("the plan (-want +got):\n%s", diff)
	}
	const line = "Take over network port ether2 on 'Home', which someone added on the router by hand, and switch it on"
	if got := reviewOf(Plan{Ops: p.Ops}, doc); got != line {
		t.Errorf("review = %q, want %q", got, line)
	}
}

// TestATakeOverSwitchesTheRowOffAsTheSettingsHaveIt: a copy someone added
// switched on, of a row the settings have switched off, is switched off. No
// menu Diff takes over renders a row switched off today, so the settings' row
// is edited here.
func TestATakeOverSwitchesTheRowOffAsTheSettingsHaveIt(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	handCopy(t, f, "interface/bridge/port", "net:main:port:ether2", nil)
	off := cloneSet(set)
	objectIn(t, off, bridgePortMenu, "net:main:port:ether2").Props["disabled"] = "yes"
	p := Diff(readLive(t, f), off, Options{Previous: set})
	want := []string{"/interface/bridge/port set aw:net:main:port:ether2 comment=aw:net:main:port:ether2 disabled=yes"}
	if diff := cmp.Diff(want, opLines(p)); diff != "" {
		t.Errorf("the plan (-want +got):\n%s", diff)
	}
	const line = "Take over network port ether2 on 'Home', which someone added on the router by hand, and switch it off"
	if got := reviewOf(Plan{Ops: p.Ops}, doc); got != line {
		t.Errorf("review = %q, want %q", got, line)
	}
}

// TestNoTakeOverWhenTheHandRowIsNotACopy: a row someone added that holds the
// value of a row Amberwall puts back, but is not a copy of it, is not taken
// over. Unticked, the add stays, and the review's held-value refuses it
// (predict_test.go); ticked, the row is removed first, and when the port is
// the Amberwall computer's own, host-port says it would move, which is true.
// A row that holds another value as well, in a property RouterOS keys the
// menu's rows by, holds none of the add's values.
func TestNoTakeOverWhenTheHandRowIsNotACopy(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	otherVLAN := func(r routeros.Object) { r["pvid"] = "99" }
	for _, tc := range []struct {
		name   string
		menu   string
		key    string
		edit   func(routeros.Object)
		ticked bool
		want   []string // opMarks on menu
	}{
		{"a port on another VLAN", bridgePortMenu, "net:main:port:ether2", otherVLAN, false,
			[]string{"add aw:net:main:port:ether2 removed-by-hand"}},
		{"a port on another VLAN, ticked", bridgePortMenu, "net:main:port:ether2", otherVLAN, true,
			[]string{"remove *hand1", "add aw:net:main:port:ether2 removed-by-hand"}},
		{"a fixed address for another device", staticLeaseMenu, "dev:old-tv:lease",
			func(r routeros.Object) { r["mac-address"] = "02:00:00:00:00:99" }, false,
			[]string{"add aw:dev:old-tv:lease removed-by-hand"}},
		{"a local name with another answer as well", dnsStaticMenu, "dns:local:nas.home",
			func(r routeros.Object) { r["cname"] = "nas.example" }, false,
			[]string{"add aw:dns:local:nas.home removed-by-hand"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := menuOf(t, tc.menu)
			f := routerAfter(t, doc, set)
			handCopy(t, f, m.Path, tc.key, tc.edit)
			live := readLive(t, f)
			p := Diff(live, set, Options{Previous: set, RemoveUntagged: tc.ticked})
			if diff := cmp.Diff(tc.want, opMarks(p, tc.menu)); diff != "" {
				t.Errorf("the operations (-want +got):\n%s", diff)
			}
			if !tc.ticked {
				return
			}
			in := PredictInput{Doc: doc, Desired: set, Live: live, Plan: p, HostIP: testParams.HostIP,
				Host: HostAttachment{Port: "ether2"}}
			want := []string{"fatal: this change is refused: the Amberwall computer is plugged into the network port ether2, which would move to 'Home', so Amberwall would lose its connection to the router. Plug it into another port on 'Home' first."}
			if diff := cmp.Diff(want, ruleFindings(Predict(in), "host-port")); diff != "" {
				t.Errorf("host-port (-want +got):\n%s", diff)
			}
		})
	}
}

// TestATakeOverNeedsARouterAndARowNobodyClaims: what a take-over may take. A
// version diff has no router in the room, so it takes nothing over. A row
// Amberwall made under a key the settings no longer have is Amberwall's own,
// not someone's copy: it is removed, first, and the row put back. A row one
// row took over is not taken over again. The first and last inputs are
// crafted: a version's rows are never someone's, and a render never gives two
// rows one value.
func TestATakeOverNeedsARouterAndARowNobodyClaims(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	t.Run("a version diff", func(t *testing.T) {
		live := LiveFromRendered(set, "b")
		st := mustMenu(t, &live, bridgePortMenu)
		for i := range st.Rows {
			if st.Rows[i].Ref.String() == "aw:net:main:port:ether2" {
				delete(st.Rows[i].Props, "comment")
				st.Rows[i].Ref, st.Rows[i].ID = Ref{Kind: RefAnon, Value: "hand-made"}, "*hand1"
			}
		}
		setLiveMenu(&live, st)
		p := Diff(live, set, Options{Previous: set, Projection: true})
		if ops := opsOf(p, OpSet); len(ops) != 0 || len(p.Ops) != 1 || p.Ops[0].Kind != OpAdd {
			t.Errorf("the plan = %v, want the port's add alone", opLines(p))
		}
	})
	t.Run("Amberwall's row under another key", func(t *testing.T) {
		f := routerAfter(t, doc, set)
		handCopy(t, f, "interface/bridge/port", "net:main:port:ether2",
			func(r routeros.Object) { r["comment"] = "aw:net:old:port:ether2" })
		p := Diff(readLive(t, f), set, Options{Previous: set})
		want := []string{"remove *hand1 left-on-router", "add aw:net:main:port:ether2 removed-by-hand"}
		if diff := cmp.Diff(want, opMarks(p, bridgePortMenu)); diff != "" {
			t.Errorf("the operations (-want +got):\n%s", diff)
		}
	})
	t.Run("a row another row took over", func(t *testing.T) {
		f := routerAfter(t, doc, set)
		handCopy(t, f, "ip/firewall/address-list", "dev:kids-ipad:group", nil)
		twice := cloneSet(set)
		o := *objectIn(t, twice, addrListMenu, "dev:kids-ipad:group")
		o.Key, o.Props = "dev:kids-ipad-2:group", maps.Clone(o.Props)
		twice.Objects = append(twice.Objects, o)
		p := Diff(readLive(t, f), twice, Options{Previous: set})
		want := []string{"set aw:dev:kids-ipad:group taken-over", "add aw:dev:kids-ipad-2:group"}
		if diff := cmp.Diff(want, opMarks(p, addrListMenu)); diff != "" {
			t.Errorf("the operations (-want +got):\n%s", diff)
		}
	})
}

// TestATakenOverRowIsStillReportedAsAdded: the take-over changes the plan, not
// what the drift check reads. Amberwall's row is missing and someone added a
// row, in that order, with or without the take-over, so the check's hash and
// every ignore stay as they were. A row the household chose Ignore this on is
// taken over all the same, and its item stays ignored.
func TestATakenOverRowIsStillReportedAsAdded(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	handCopy(t, f, "interface/bridge/port", "net:main:port:ether2", nil)
	live := readLive(t, f)
	var hand string // the copy's fingerprint
	for _, row := range mustMenu(t, &live, bridgePortMenu).Rows {
		if row.ID == "*hand1" {
			hand = Fingerprint(menuOf(t, bridgePortMenu), row.Props)
		}
	}
	if hand == "" {
		t.Fatal("the router reads no row *hand1")
	}
	for _, c := range []struct {
		name    string
		ignores []Ignore
	}{
		{"not ignored", nil},
		{"ignored", []Ignore{{Menu: bridgePortMenu, Fingerprint: hand}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := Diff(live, set, Options{Previous: set, Ignores: c.ignores})
			var got []string
			for _, d := range p.Drift {
				id := d.Key
				if d.Kind == DriftUntagged {
					id = d.Fingerprint
				}
				got = append(got, fmt.Sprintf("%s %s %s ignored=%t", d.Kind, d.Menu, id, d.Ignored))
			}
			want := []string{
				"missing /interface/bridge/port net:main:port:ether2 ignored=false",
				fmt.Sprintf("untagged /interface/bridge/port %s ignored=%t", hand, c.ignores != nil),
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("drift (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]string{"set aw:net:main:port:ether2 taken-over"}, opMarks(p, bridgePortMenu)); diff != "" {
				t.Errorf("the operations (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTheTakeOverMenusAreTheFiveMeasuredOnes: Diff takes rows over on five
// menus, those where RouterOS refuses a second row with a value (heldAlone)
// and Amberwall can read and set everything a row holds. A menu that gains a
// write-only property, a row in heldAlone or another identity changes the
// list, and each condition alone keeps a menu out.
func TestTheTakeOverMenusAreTheFiveMeasuredOnes(t *testing.T) {
	var got []string
	for _, m := range render.Managed() {
		if takesOver(m) {
			got = append(got, m.Script)
		}
	}
	want := []string{bridgePortMenu, dhcpNetMenu, staticLeaseMenu, dnsStaticMenu, addrListMenu}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the take-over menus (-want +got):\n%s", diff)
	}
	for _, tc := range []struct {
		name string
		edit func(*render.Menu)
	}{
		{"a menu RouterOS lets hold a value twice", func(m *render.Menu) { m.Script = "/interface/vlan" }},
		{"a menu read by name", func(m *render.Menu) { m.Identity = render.ByName }},
		{"a menu Amberwall shares", func(m *render.Menu) { m.Exclusive = false }},
		{"a write-only property", func(m *render.Menu) { m.WriteOnly = []string{"pvid"} }},
		{"a property only an add writes", func(m *render.Menu) { m.NeverSet = []string{"pvid"} }},
	} {
		m := menuOf(t, bridgePortMenu)
		tc.edit(&m)
		if takesOver(m) {
			t.Errorf("%s: the network port menu is taken over, want not", tc.name)
		}
	}
}
