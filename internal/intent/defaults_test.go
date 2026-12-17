package intent

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func ax3Input() DefaultsInput {
	return DefaultsInput{
		Hardware:     hardwareFromProfile("hap-ax3"),
		WANInterface: "ether1",
		Guest:        true,
	}
}

func TestDefaultsValidatesForEveryRouter(t *testing.T) {
	for _, in := range []DefaultsInput{
		ax3Input(),
		{Hardware: hardwareFromProfile("rb5009"), WANInterface: "ether1", Guest: true},
		{Hardware: hardwareFromProfile("chr"), WANInterface: "ether1", Guest: false},
	} {
		doc := Defaults(in)
		if problems := Validate(doc); len(problems) > 0 {
			t.Errorf("%s: %d problem(s): %v", in.Hardware.Board, len(problems), problems)
		}
		if doc.SchemaVersion != SchemaVersion {
			t.Errorf("%s: schemaVersion = %d", in.Hardware.Board, doc.SchemaVersion)
		}
	}
}

// TestDefaultsFillsTheHardwarePart: Defaults copies the part the caller
// carried in from the router (Any MikroTik spec D1), so every document the
// wizard offers carries the router's own.
func TestDefaultsFillsTheHardwarePart(t *testing.T) {
	in := ax3Input()
	doc := Defaults(in)
	want := in.Hardware
	got := doc.Router.Hardware
	if got.Board != want.Board || !slices.Equal(got.Ports, want.Ports) || len(got.Radios) != 2 {
		t.Errorf("part = %+v, want %+v", got, want)
	}
}

func TestDefaultsMatchTheBaselineTemplate(t *testing.T) {
	doc := Defaults(ax3Input())
	if len(doc.Networks) != 2 {
		t.Fatalf("networks = %d, want main + guest", len(doc.Networks))
	}
	main, guest := doc.Networks[0], doc.Networks[1]
	if main.Kind != "main" || main.VLAN != 1 || main.Subnet != "192.168.88.0/24" || main.Gateway != "192.168.88.1" {
		t.Errorf("main = %+v", main)
	}
	if got := strings.Join(main.Ports, ","); got != "ether2,ether3,ether4,ether5" {
		t.Errorf("main ports = %q, want every LAN port", got)
	}
	if guest.Kind != "guest" || guest.VLAN != 20 || guest.Subnet != "192.168.20.0/24" {
		t.Errorf("guest = %+v", guest)
	}
	if len(guest.Ports) != 0 {
		t.Errorf("guest ports = %v, want none — the wizard's port form assigns them", guest.Ports)
	}
	if doc.WAN.Interface != "ether1" || doc.WAN.Type != "dhcp" {
		t.Errorf("wan = %+v", doc.WAN)
	}
	// Launch-safety spec T10: pausing a device, the device and group rules,
	// keeping lookups on the router and the threat lists hold over IPv4 only,
	// so IPv6 starts off, with prefix delegation ticked for the day it is
	// turned on; and encrypted lookups fail on the hAP ax3, so lookups start
	// plain, to Quad9's two addresses.
	if want := (IPv6{Enabled: false, PrefixDelegation: true}); doc.WAN.IPv6 != want {
		t.Errorf("wan ipv6 = %+v, want %+v", doc.WAN.IPv6, want)
	}
	if want := (Upstream{Mode: "plain", Servers: []string{"9.9.9.9", "149.112.112.112"}}); !reflect.DeepEqual(doc.DNS.Upstream, want) {
		t.Errorf("dns upstream = %+v, want %+v", doc.DNS.Upstream, want)
	}
	if !doc.DNS.ForceLocalDNS {
		t.Error("a fresh router forces local DNS (master §6.2 step 11)")
	}
	for svc, want := range map[string]string{
		"winbox": "lan", "ssh": "lan", "wwwSsl": "lan",
		"www": "off", "api": "off", "apiSsl": "off", "ftp": "off", "telnet": "off",
	} {
		if doc.Security.Services[svc] != want {
			t.Errorf("service %s = %q, want %q", svc, doc.Security.Services[svc], want)
		}
	}
	if doc.Security.NeighborDiscovery != "lan" {
		t.Errorf("neighborDiscovery = %q", doc.Security.NeighborDiscovery)
	}
}

func TestDefaultsCarryNoDemoContent(t *testing.T) {
	doc := Defaults(ax3Input())
	if len(doc.Devices) != 0 || len(doc.Groups) != 0 || len(doc.Rules) != 0 {
		t.Error("a fresh household router must not arrive with example devices, groups or rules")
	}
	// D3: a new document has FireHOL level 1, Spamhaus DROP and Feodo on,
	// written in catalogue order, and logHits on. No adlist is enabled by
	// default — that is the Protect screen's own choice to offer.
	if len(doc.DNS.Adlists) != 0 {
		t.Errorf("adlists = %v, want none", doc.DNS.Adlists)
	}
	wantFeeds := []ThreatFeed{{Key: "feodo", Enabled: true},
		{Key: "spamhaus-drop", Enabled: true}, {Key: "firehol-level1", Enabled: true}}
	if !reflect.DeepEqual(doc.Protect.ThreatFeeds, wantFeeds) {
		t.Errorf("threatFeeds = %+v, want %+v", doc.Protect.ThreatFeeds, wantFeeds)
	}
	if !doc.Protect.LogHits {
		t.Error("logHits = false, want true (D3)")
	}
	if !doc.Protect.PortScanDetection {
		t.Error("portScanDetection = false, want true (D3: it stays on)")
	}
	if len(doc.DNS.LocalRecords) != 0 || len(doc.DNS.BlockedDomains) != 0 || len(doc.DNS.AllowedDomains) != 0 {
		t.Error("no example DNS records")
	}
	if doc.VPN.WireGuard.Enabled || len(doc.VPN.WireGuard.Peers) != 0 {
		t.Error("WireGuard is off until the user turns it on; a generated private key would be a secret nobody asked for")
	}
}

func TestDefaultsWifiFollowsTheRadiosTheDeviceReports(t *testing.T) {
	doc := Defaults(ax3Input())
	if len(doc.Wifi.Radios) != 2 || !doc.Wifi.Radios["2g"].Enabled || !doc.Wifi.Radios["5g"].Enabled {
		t.Fatalf("radios = %+v", doc.Wifi.Radios)
	}
	if doc.Wifi.Radios["5g"].ChannelWidth != "20/40/80mhz" || doc.Wifi.Radios["2g"].ChannelWidth != "20/40mhz" {
		t.Errorf("channel widths = %+v", doc.Wifi.Radios)
	}
	if len(doc.Wifi.SSIDs) != 2 {
		t.Fatalf("ssids = %d, want 2", len(doc.Wifi.SSIDs))
	}
	if doc.Wifi.SSIDs[0].Security != "wpa2-wpa3" || doc.Wifi.SSIDs[1].Security != "wpa2" {
		t.Errorf("security = %q / %q, want mixed on main and wpa2 on guest", doc.Wifi.SSIDs[0].Security, doc.Wifi.SSIDs[1].Security)
	}
	if !doc.Wifi.SSIDs[1].ClientIsolation {
		t.Error("guest Wi-Fi isolates its clients")
	}
	// A router with no radios renders no Wi-Fi at all.
	wired := Defaults(DefaultsInput{Hardware: hardwareFromProfile("rb5009"), WANInterface: "ether1", Guest: true})
	if len(wired.Wifi.Radios) != 0 || len(wired.Wifi.SSIDs) != 0 {
		t.Errorf("a radio-less device has no Wi-Fi: radios=%d ssids=%d", len(wired.Wifi.Radios), len(wired.Wifi.SSIDs))
	}
}

func TestDefaultsPassphrasesAreGeneratedAndDifferent(t *testing.T) {
	doc := Defaults(ax3Input())
	a, b := doc.Wifi.SSIDs[0].Passphrase, doc.Wifi.SSIDs[1].Passphrase
	if len(a) < 12 || len(b) < 12 {
		t.Fatalf("passphrase lengths = %d / %d, want something a person can read out but not guess (at least 12 characters)", len(a), len(b))
	}
	if a == b {
		t.Error("the guest network must not share the main network's password")
	}
	if again := Defaults(ax3Input()); again.Wifi.SSIDs[0].Passphrase == a {
		t.Error("passphrases must be freshly generated per call, never a constant")
	}
}

func TestDefaultsGuestCanBeLeftOut(t *testing.T) {
	in := ax3Input()
	in.Guest = false
	doc := Defaults(in)
	if len(doc.Networks) != 1 || len(doc.Wifi.SSIDs) != 1 {
		t.Fatalf("networks=%d ssids=%d, want just the main pair", len(doc.Networks), len(doc.Wifi.SSIDs))
	}
	if problems := Validate(doc); len(problems) > 0 {
		t.Errorf("%v", problems)
	}
}

// netWords is a network as its subnet, its gateway and the addresses it
// hands out.
func netWords(n Network) string {
	return n.Subnet + " at " + n.Gateway + ", handing out " + n.DHCP.RangeStart + "-" + n.DHCP.RangeEnd
}

// placed is in with a country and a time zone chosen, which the strict tier
// requires, so that Check speaks only of the networks.
func placed(in DefaultsInput) DefaultsInput {
	in.Country, in.Timezone = "United Kingdom", "Europe/London"
	return in
}

// TestDefaultsKeepTheRoutersOwnRange is launch-safety spec T1: given the
// range the router's LAN has now, the main network keeps it and its gateway,
// and hands out addresses from 100/256 of the way in to the last usable
// address, .100 to .254 on a /24. The settings pass Check for a /24, a /23
// and a /25. With no country or time zone chosen yet Check refuses the
// settings with or without the kept range, and the range is still kept.
func TestDefaultsKeepTheRoutersOwnRange(t *testing.T) {
	for _, tc := range []struct {
		name, subnet, want string
		placed             bool
	}{
		{"a /24", "10.10.0.0/24", "10.10.0.0/24 at 10.10.0.1, handing out 10.10.0.100-10.10.0.254", true},
		{"a /23", "10.10.0.0/23", "10.10.0.0/23 at 10.10.0.1, handing out 10.10.0.200-10.10.1.254", true},
		{"a /25", "10.10.0.0/25", "10.10.0.0/25 at 10.10.0.1, handing out 10.10.0.50-10.10.0.126", true},
		{"a /24, with no country or time zone chosen yet", "10.10.0.0/24",
			"10.10.0.0/24 at 10.10.0.1, handing out 10.10.0.100-10.10.0.254", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := ax3Input()
			if tc.placed {
				in = placed(in)
			}
			in.MainSubnet, in.MainGateway = tc.subnet, "10.10.0.1"
			doc := Defaults(in)
			if got := netWords(doc.Networks[0]); got != tc.want {
				t.Errorf("main = %s, want %s", got, tc.want)
			}
			if !tc.placed {
				return
			}
			if problems := Check(doc); len(problems) > 0 {
				t.Errorf("Check finds %v, want nothing", problems)
			}
		})
	}
}

// TestDefaultsKeepTheGatewayOutOfWhatTheyHandOut is T1's ⚑ adjustment: a
// kept gateway among the addresses the network would hand out ends them just
// before it when it is in the upper half of the network, the middle address
// included, and starts them just after it otherwise. The rules refuse a
// gateway among them (gateway-in-dhcp-range).
func TestDefaultsKeepTheGatewayOutOfWhatTheyHandOut(t *testing.T) {
	for _, tc := range []struct{ name, subnet, gateway, want string }{
		{"in the upper half", "10.10.0.0/24", "10.10.0.200", "10.10.0.0/24 at 10.10.0.200, handing out 10.10.0.100-10.10.0.199"},
		{"the last of them", "10.10.0.0/24", "10.10.0.254", "10.10.0.0/24 at 10.10.0.254, handing out 10.10.0.100-10.10.0.253"},
		{"the middle address, in the upper half", "10.10.0.0/24", "10.10.0.128", "10.10.0.0/24 at 10.10.0.128, handing out 10.10.0.100-10.10.0.127"},
		{"in the lower half", "10.10.0.0/24", "10.10.0.120", "10.10.0.0/24 at 10.10.0.120, handing out 10.10.0.121-10.10.0.254"},
		{"the first of them", "10.10.0.0/24", "10.10.0.100", "10.10.0.0/24 at 10.10.0.100, handing out 10.10.0.101-10.10.0.254"},
		{"in a /25's upper half", "10.10.0.0/25", "10.10.0.100", "10.10.0.0/25 at 10.10.0.100, handing out 10.10.0.50-10.10.0.99"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := placed(ax3Input())
			in.MainSubnet, in.MainGateway = tc.subnet, tc.gateway
			doc := Defaults(in)
			if got := netWords(doc.Networks[0]); got != tc.want {
				t.Errorf("main = %s, want %s", got, tc.want)
			}
			if problems := Check(doc); len(problems) > 0 {
				t.Errorf("Check finds %v, want nothing", problems)
			}
		})
	}
}

// TestDefaultsAvoidTheUpstreamNetwork is T1's ⚑ candidate lists: unless the
// router's range is kept, the main network is the first of 192.168.88.0/24,
// 192.168.89.0/24 and 10.88.0.0/24 that the network on the router's internet
// port doesn't overlap, and the guest network is the first of 192.168.20.0/24
// and 10.20.0.0/24 that overlaps neither. Each gateway is the network's .1.
func TestDefaultsAvoidTheUpstreamNetwork(t *testing.T) {
	const (
		main88  = "192.168.88.0/24 at 192.168.88.1, handing out 192.168.88.100-192.168.88.254"
		main10  = "10.88.0.0/24 at 10.88.0.1, handing out 10.88.0.100-10.88.0.254"
		guest20 = "192.168.20.0/24 at 192.168.20.1, handing out 192.168.20.100-192.168.20.254"
		guest10 = "10.20.0.0/24 at 10.20.0.1, handing out 10.20.0.100-10.20.0.254"
	)
	for _, tc := range []struct{ name, kept, keptGateway, upstream, main, guest string }{
		{"no upstream network", "", "", "", main88, guest20},
		{"an upstream network on 192.168.88.0/24", "", "", "192.168.88.0/24",
			"192.168.89.0/24 at 192.168.89.1, handing out 192.168.89.100-192.168.89.254", guest20},
		{"an upstream network on 192.168.88.0/23", "", "", "192.168.88.0/23", main10, guest20},
		{"an upstream network on 192.168.20.0/24", "", "", "192.168.20.0/24", main88, guest10},
		{"an upstream network on 192.168.0.0/16", "", "", "192.168.0.0/16", main10, guest10},
		{"the router's range kept on 192.168.20.0/24", "192.168.20.0/24", "192.168.20.1", "",
			"192.168.20.0/24 at 192.168.20.1, handing out 192.168.20.100-192.168.20.254", guest10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := placed(ax3Input())
			in.MainSubnet, in.MainGateway, in.UpstreamSubnet = tc.kept, tc.keptGateway, tc.upstream
			doc := Defaults(in)
			if got := netWords(doc.Networks[0]); got != tc.main {
				t.Errorf("main = %s, want %s", got, tc.main)
			}
			if got := netWords(doc.Networks[1]); got != tc.guest {
				t.Errorf("guest = %s, want %s", got, tc.guest)
			}
			if problems := Check(doc); len(problems) > 0 {
				t.Errorf("Check finds %v, want nothing", problems)
			}
		})
	}
}

// TestDefaultsFallBackWhenCheckRefusesTheKeptRange is T1's fall-back: when
// Check finds a problem in the settings with the router's range kept that the
// settings without it don't have, Defaults gives those instead. Here the kept
// range, 192.168.0.0/16, covers the first guest network and the upstream
// network, 10.0.0.0/8, covers the second, so the guest network lands on the
// kept range and the two overlap (subnet-overlap).
func TestDefaultsFallBackWhenCheckRefusesTheKeptRange(t *testing.T) {
	in := placed(ax3Input())
	in.MainSubnet, in.MainGateway, in.UpstreamSubnet = "192.168.0.0/16", "192.168.0.1", "10.0.0.0/8"
	doc := Defaults(in)
	main, guest := netWords(doc.Networks[0]), netWords(doc.Networks[1])
	if main != "192.168.88.0/24 at 192.168.88.1, handing out 192.168.88.100-192.168.88.254" ||
		guest != "192.168.20.0/24 at 192.168.20.1, handing out 192.168.20.100-192.168.20.254" {
		t.Errorf("main = %s and guest = %s, want the networks Amberwall chooses without the kept range", main, guest)
	}
	if problems := Check(doc); len(problems) > 0 {
		t.Errorf("Check finds %v, want nothing", problems)
	}
}

// TestDefaultsFallBackFromAKeptRangeOnAReservedAddress: nothing on a network
// can use its first or last address, and a network holds at least 4
// addresses, so Check refuses a kept range with the router on either end of
// it, or one too small, and Defaults gives the settings without it. A range
// of 4 addresses (/30) is kept, handing out the one address the router
// leaves, and the guest network moves off it.
func TestDefaultsFallBackFromAKeptRangeOnAReservedAddress(t *testing.T) {
	const (
		main88  = "192.168.88.0/24 at 192.168.88.1, handing out 192.168.88.100-192.168.88.254"
		guest20 = "192.168.20.0/24 at 192.168.20.1, handing out 192.168.20.100-192.168.20.254"
	)
	for _, tc := range []struct{ name, kept, keptGateway, main, guest string }{
		{"the router on its network's first address", "192.168.20.0/24", "192.168.20.0", main88, guest20},
		{"the router on its network's last address", "192.168.20.0/24", "192.168.20.255", main88, guest20},
		{"a network of 2 addresses (/31)", "192.168.20.0/31", "192.168.20.1", main88, guest20},
		{"a network of 4 addresses (/30)", "192.168.20.0/30", "192.168.20.1",
			"192.168.20.0/30 at 192.168.20.1, handing out 192.168.20.2-192.168.20.2",
			"10.20.0.0/24 at 10.20.0.1, handing out 10.20.0.100-10.20.0.254"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := placed(ax3Input())
			in.MainSubnet, in.MainGateway = tc.kept, tc.keptGateway
			doc := Defaults(in)
			if got := netWords(doc.Networks[0]); got != tc.main {
				t.Errorf("main = %s, want %s", got, tc.main)
			}
			if got := netWords(doc.Networks[1]); got != tc.guest {
				t.Errorf("guest = %s, want %s", got, tc.guest)
			}
			if problems := Check(doc); len(problems) > 0 {
				t.Errorf("Check finds %v, want nothing", problems)
			}
		})
	}
}

// TestDefaultsReserveAmberwallsAddress is launch-safety spec T4's reservation:
// given the MAC address and the address of Amberwall's own computer, the main
// network reserves the address for it, as the device "amberwall", named
// "Amberwall". The rows flip one of the conditions Defaults holds at a time:
// a MAC address the rules accept; an address the main network holds, the
// range it keeps or the one Amberwall chose; an address a device may use,
// not the network's gateway and not its first or last address; and a MAC
// address the new Wi-Fi network won't change, which is a universal one, or
// any on a cable. A computer on Wi-Fi by a locally administered address, a
// private Wi-Fi address, gets a new one on the new network, and a reservation
// for the old one would hold an address no device asks for. The last
// condition, side lan, is the preflight's (internal/takeover's
// TestTheAmberwallDeviceNeedsTheLANSide). Every document passes Check, and
// every row checks the main network too: Defaults falls back from a kept
// range when Check refuses the settings with it, so a reservation the rules
// refuse would cost the household its range rather than show as a device.
func TestDefaultsReserveAmberwallsAddress(t *testing.T) {
	amberwall := func(ip string) []Device {
		return []Device{{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:50", ReservedIP: ip}}
	}
	for _, tc := range []struct {
		name, kept, keptGateway, upstream, mac, ip, main string
		wifi                                             bool
		want                                             []Device
	}{
		{name: "a computer on the kept range, by its MAC address", kept: "10.10.0.0/24", keptGateway: "10.10.0.1",
			mac: "AA:BB:CC:DD:EE:50", ip: "10.10.0.50", main: "10.10.0.0/24", want: amberwall("10.10.0.50")},
		{name: "a computer on the main network Amberwall chose", mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.50",
			main: "192.168.88.0/24", want: amberwall("192.168.88.50")},
		{name: "a computer on Wi-Fi by a private address, which the new Wi-Fi network changes", wifi: true,
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.50", main: "192.168.88.0/24"},
		{name: "a computer on Wi-Fi by a universal address", wifi: true, mac: "00:00:5E:00:53:50", ip: "192.168.88.50",
			main: "192.168.88.0/24",
			want: []Device{{Key: "amberwall", Name: "Amberwall", MAC: "00:00:5E:00:53:50", ReservedIP: "192.168.88.50"}}},
		{name: "a computer on a cable by a locally administered address", mac: "02:AA:BB:CC:DD:50", ip: "192.168.88.50",
			main: "192.168.88.0/24",
			want: []Device{{Key: "amberwall", Name: "Amberwall", MAC: "02:AA:BB:CC:DD:50", ReservedIP: "192.168.88.50"}}},
		{name: "no MAC address", kept: "10.10.0.0/24", keptGateway: "10.10.0.1", ip: "10.10.0.50", main: "10.10.0.0/24"},
		{name: "no MAC address, on the main network Amberwall chose", ip: "192.168.88.50", main: "192.168.88.0/24"},
		{name: "a MAC address the rules refuse", kept: "10.10.0.0/24", keptGateway: "10.10.0.1",
			mac: "AA:BB:CC:DD:EE", ip: "10.10.0.50", main: "10.10.0.0/24"},
		{name: "an address outside the main network", kept: "10.10.0.0/24", keptGateway: "10.10.0.1",
			mac: "AA:BB:CC:DD:EE:50", ip: "10.10.1.50", main: "10.10.0.0/24"},
		{name: "no address", kept: "10.10.0.0/24", keptGateway: "10.10.0.1", mac: "AA:BB:CC:DD:EE:50", main: "10.10.0.0/24"},
		{name: "a kept range Check refuses, so the main network Amberwall chose doesn't hold the address",
			kept: "192.168.0.0/16", keptGateway: "192.168.0.1", upstream: "10.0.0.0/8",
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.5.20", main: "192.168.88.0/24"},
		{name: "a kept range Check refuses, so the address is the gateway of the main network Amberwall chose",
			kept: "192.168.0.0/16", keptGateway: "192.168.0.1", upstream: "10.0.0.0/8",
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.1", main: "192.168.88.0/24"},
		{name: "a kept range Check refuses, so the address is the last of the main network Amberwall chose",
			kept: "192.168.0.0/16", keptGateway: "192.168.0.1", upstream: "10.0.0.0/8",
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.255", main: "192.168.88.0/24"},
		{name: "a kept range Check refuses, so the address is the first of the main network Amberwall chose",
			kept: "192.168.0.0/16", keptGateway: "192.168.0.1", upstream: "10.0.0.0/8",
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.0", main: "192.168.88.0/24"},
		{name: "a kept range too small for Check, so the address is the gateway of the main network Amberwall chose",
			kept: "192.168.88.0/31", keptGateway: "192.168.88.0",
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.1", main: "192.168.88.0/24"},
		{name: "a kept range Check refuses, and an address the main network Amberwall chose can reserve",
			kept: "192.168.0.0/16", keptGateway: "192.168.0.1", upstream: "10.0.0.0/8",
			mac: "AA:BB:CC:DD:EE:50", ip: "192.168.88.20", main: "192.168.88.0/24", want: amberwall("192.168.88.20")},
		{name: "a kept range that is not IPv4, which the main network Amberwall chose doesn't hold",
			kept: "fd00:88::/64", keptGateway: "fd00:88::1",
			mac: "AA:BB:CC:DD:EE:50", ip: "fd00:88::50", main: "192.168.88.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := placed(ax3Input())
			in.MainSubnet, in.MainGateway, in.UpstreamSubnet = tc.kept, tc.keptGateway, tc.upstream
			in.HostMAC, in.HostIP, in.HostOnWifi = tc.mac, tc.ip, tc.wifi
			doc := Defaults(in)
			if main := doc.Networks[0].Subnet; main != tc.main {
				t.Errorf("main network = %s, want %s", main, tc.main)
			}
			if !reflect.DeepEqual(doc.Devices, append([]Device{}, tc.want...)) {
				t.Errorf("devices = %+v, want %+v", doc.Devices, tc.want)
			}
			if problems := Check(doc); len(problems) > 0 {
				t.Errorf("Check finds %v, want nothing", problems)
			}
		})
	}
}

// TestLocallyAdministered: a MAC address is locally administered, as a
// private Wi-Fi address is, when the second-lowest bit of its first octet is
// set, in either case. The lowest bit marks multicast, not this. A MAC address
// the rules refuse is not locally administered.
func TestLocallyAdministered(t *testing.T) {
	for _, tc := range []struct {
		mac  string
		want bool
	}{
		{"00:00:5E:00:53:50", false},
		{"02:00:5E:00:53:50", true},
		{"AA:BB:CC:DD:EE:50", true},
		{"aa:bb:cc:dd:ee:50", true},
		{"A8:00:5E:00:53:50", false},
		{"01:00:5E:00:53:50", false},
		{"AA:BB:CC:DD:EE", false},
		{"", false},
	} {
		if got := LocallyAdministered(tc.mac); got != tc.want {
			t.Errorf("LocallyAdministered(%q) = %v, want %v", tc.mac, got, tc.want)
		}
	}
}

// TestSetAmberwallDeviceFollowsTheComputer is the change the take-over offers
// once it has read Amberwall's own computer again over the new settings: the
// device "amberwall" takes the computer's MAC address and reserves its
// address on the main network (192.168.88.0/24, at 192.168.88.1), by
// amberwallDevice's rules. A computer on Wi-Fi by a private address is
// reserved by its new one, which stays the same on this network unless the
// computer is set to rotate it. With no device, one is added, named
// "Amberwall". An address the main network can't reserve adds no device, and
// the device that is there loses only its reservation. Everything else the
// household gave the device stays.
func TestSetAmberwallDeviceFollowsTheComputer(t *testing.T) {
	takeover := Device{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:20", ReservedIP: "192.168.88.20"}
	restored := Device{Key: "amberwall", Name: "Ajay's Mac", Icon: "laptop", Group: "grown-ups",
		MAC: "AA:BB:CC:DD:EE:20", ReservedIP: "192.168.88.20", Notes: "in the study", Paused: true, NotifyPresence: true,
		Schedule: &Schedule{Enabled: true, Allow: map[string][]string{"mon-fri": {"07:00-22:00"}}}}
	with := func(d Device, mac, ip string) []Device {
		d.MAC, d.ReservedIP = mac, ip
		return []Device{d}
	}
	for _, tc := range []struct {
		name    string
		devices []Device
		mac, ip string
		want    []Device
	}{
		{"no device, and an address the main network can reserve", nil, "AA:BB:CC:DD:EE:21", "192.168.88.21",
			[]Device{{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:21", ReservedIP: "192.168.88.21"}}},
		{"no device, and an address the main network doesn't hold", nil, "AA:BB:CC:DD:EE:21", "192.168.20.21", nil},
		{"a new address", []Device{takeover}, "AA:BB:CC:DD:EE:20", "192.168.88.21",
			with(takeover, "AA:BB:CC:DD:EE:20", "192.168.88.21")},
		{"a new MAC address", []Device{takeover}, "AA:BB:CC:DD:EE:21", "192.168.88.20",
			with(takeover, "AA:BB:CC:DD:EE:21", "192.168.88.20")},
		{"a private Wi-Fi address, reserved by the new one", nil, "02:00:5E:00:53:21", "192.168.88.21",
			[]Device{{Key: "amberwall", Name: "Amberwall", MAC: "02:00:5E:00:53:21", ReservedIP: "192.168.88.21"}}},
		{"an address the main network doesn't hold clears only the reservation", []Device{takeover},
			"AA:BB:CC:DD:EE:21", "192.168.20.21", with(takeover, "AA:BB:CC:DD:EE:20", "")},
		{"the main network's gateway clears only the reservation", []Device{takeover},
			"AA:BB:CC:DD:EE:20", "192.168.88.1", with(takeover, "AA:BB:CC:DD:EE:20", "")},
		{"no MAC address clears only the reservation", []Device{takeover}, "", "192.168.88.21",
			with(takeover, "AA:BB:CC:DD:EE:20", "")},
		{"a device a restore brought back keeps the household's name, group, notes, schedule and pause",
			[]Device{restored}, "02:00:5E:00:53:21", "192.168.88.21", with(restored, "02:00:5E:00:53:21", "192.168.88.21")},
		{"a device a restore brought back loses only its reservation", []Device{restored},
			"02:00:5E:00:53:21", "192.168.20.21", with(restored, "AA:BB:CC:DD:EE:20", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := Defaults(placed(ax3Input()))
			doc.Devices = append([]Device{}, tc.devices...)
			SetAmberwallDevice(doc, tc.mac, tc.ip)
			if !reflect.DeepEqual(doc.Devices, append([]Device{}, tc.want...)) {
				t.Errorf("devices = %+v, want %+v", doc.Devices, tc.want)
			}
		})
	}
}

func TestDefaultsCarryTheManagementDecision(t *testing.T) {
	in := ax3Input()
	in.ManagementFromWan = true
	in.ManagementSources = []string{"10.73.31.204/32"}
	doc := Defaults(in)
	if !doc.Security.ManagementFromWan {
		t.Error("the host being outside every network must reach the intent (spec §4 step 1)")
	}
	if len(doc.Security.ManagementSources) != 1 || doc.Security.ManagementSources[0] != "10.73.31.204/32" {
		t.Errorf("managementSources = %v", doc.Security.ManagementSources)
	}
}

func TestDefaultsAppliesItsOwnFallbacks(t *testing.T) {
	doc := Defaults(DefaultsInput{Hardware: hardwareFromProfile("chr"), WANInterface: "ether1"})
	if doc.Router.Timezone != "" || doc.Router.Identity != "amberwall-router" {
		t.Errorf("router = %+v, want the identity's fallback and no time zone", doc.Router)
	}
	if problems := Validate(doc); len(problems) > 0 {
		t.Errorf("an input with only the three required fields must still validate: %v", problems)
	}
}

// TestDefaultsTakeTheCountryAndTheTimeZoneAsGiven is the launch-safety
// spec's T9: the country and the time zone are the household's to choose, so
// Defaults makes neither up. Empty in is empty out, for the time zone and for
// every radio's country, and the document still passes Validate: the strict
// tier requires them (time-zone-required, country-required), not Validate.
// Given in is given out.
func TestDefaultsTakeTheCountryAndTheTimeZoneAsGiven(t *testing.T) {
	for _, tc := range []struct {
		name, country, timezone string
	}{
		{"none chosen", "", ""},
		{"both chosen", "France", "Europe/Paris"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := ax3Input()
			in.Country, in.Timezone = tc.country, tc.timezone
			doc := Defaults(in)
			if doc.Router.Timezone != tc.timezone {
				t.Errorf("timezone = %q, want %q", doc.Router.Timezone, tc.timezone)
			}
			radios := 0
			for band, r := range doc.Wifi.Radios {
				radios++
				if r.Country != tc.country {
					t.Errorf("the %s radio's country = %q, want %q", band, r.Country, tc.country)
				}
			}
			if radios != 2 {
				t.Fatalf("radios = %d, want the ax3's two", radios)
			}
			if problems := Validate(doc); len(problems) > 0 {
				t.Errorf("Defaults must always return a document that validates: %v", problems)
			}
		})
	}
}

// TestDefaultsNeverPutsTheInternetPortOnTheBridge guards the same promise from
// the other side, for ruling R50's invariant: putting the internet port into a
// network is how a take-over ends with no way back in, and Validate refuses
// it — so a caller that lists it among the LAN ports must get a document
// without it, not one that fails the validation Defaults promises to pass.
func TestDefaultsNeverPutsTheInternetPortOnTheBridge(t *testing.T) {
	in := ax3Input()
	// The internet port named as a port the part has: the invariant — the
	// internet port is never part of a network — must still hold.
	in.WANInterface = "ether3"
	doc := Defaults(in)
	for _, n := range doc.Networks {
		for _, p := range n.Ports {
			if p == in.WANInterface {
				t.Errorf("network %q was given the internet port %s", n.Key, p)
			}
		}
	}
	if problems := Validate(doc); len(problems) > 0 {
		t.Errorf("Defaults must always return a document that validates: %v", problems)
	}
}

// TestDefaultsCopiesThePartAndValidateRefusesAMistakenOne guards the same
// promise from the part's side: Defaults copies the part it is given verbatim,
// so a mistaken radio line in it is Validate's to refuse (hardware-radio),
// while the Wi-Fi block itself is still built only for the bands 2g/5g, which
// is all intent models.
func TestDefaultsCopiesThePartAndValidateRefusesAMistakenOne(t *testing.T) {
	in := ax3Input()
	in.Hardware.Radios["6g"] = HardwareRadio{Interface: "wifi3", Band: "6ghz-e"}
	doc := Defaults(in)
	if _, ok := doc.Router.Hardware.Radios["6g"]; !ok {
		t.Error("the part must be copied as given: a mistaken line is Validate's to refuse, not Defaults's to fix")
	}
	refused := false
	for _, p := range Validate(doc) {
		if p.Rule == "hardware-radio" {
			refused = true
		}
	}
	if !refused {
		t.Error("Validate must refuse the mistaken 6g radio line (hardware-radio)")
	}
	if len(doc.Wifi.Radios) != 2 {
		t.Fatalf("radios = %d, want exactly 2g and 5g", len(doc.Wifi.Radios))
	}
	if _, ok := doc.Wifi.Radios["6g"]; ok {
		t.Error("6g must not become a radio: the wizard's preflight only ever reports 2g/5g")
	}
	for _, ssid := range doc.Wifi.SSIDs {
		for _, b := range ssid.Bands {
			if b != "2g" && b != "5g" {
				t.Errorf("ssid %s bands = %v, want only 2g/5g", ssid.Key, ssid.Bands)
			}
		}
	}
}

// TestDefaultsFallsBackFromAnOverlongName guards the same promise for SSID
// names: intent.Validate rejects a name over RouterOS's 32-byte limit, so an
// overlong MainSSID/GuestSSID must be treated as absent rather than handed
// through to Validate to reject.
func TestDefaultsFallsBackFromAnOverlongName(t *testing.T) {
	in := ax3Input()
	in.MainSSID = strings.Repeat("a", 40)
	doc := Defaults(in)
	if problems := Validate(doc); len(problems) > 0 {
		t.Errorf("%d problem(s): %v", len(problems), problems)
	}
	if doc.Wifi.SSIDs[0].Name != "Amberwall" {
		t.Errorf("name = %q, want the default because the given one is over RouterOS's 32-byte SSID limit", doc.Wifi.SSIDs[0].Name)
	}
}
