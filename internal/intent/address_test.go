package intent

import (
	"bytes"
	"os"
	"slices"
	"testing"
)

// guestAddresses moves the fixture's network 'Guests' whole: its subnet, its
// gateway, and the first and last address it hands out. So a row changes the
// subnet and still passes Validate's checks on the rest.
func guestAddresses(subnet, gateway, first, last string) func(d *Document) {
	return func(d *Document) {
		n := &d.Networks[1]
		n.Subnet, n.Gateway, n.DHCP.RangeStart, n.DHCP.RangeEnd = subnet, gateway, first, last
	}
}

// staticWAN switches the fixture's internet connection to a fixed address.
func staticWAN(address, gateway string) func(d *Document) {
	return func(d *Document) {
		d.WAN.Type, d.WAN.Static = "static", &StaticWAN{Address: address, Gateway: gateway}
	}
}

// ruleTarget points the fixture's first rule, 'No TikTok for kids', at an
// address or a range.
func ruleTarget(kind, value string) func(d *Document) {
	return func(d *Document) { d.Rules[0].Target = Target{Type: kind, Value: value} }
}

// remoteAccess gives the fixture a remote-access range, and its one device,
// 'Ajay's phone', an address.
func remoteAccess(subnet, device string) func(d *Document) {
	return func(d *Document) {
		d.VPN.WireGuard.Subnet, d.VPN.WireGuard.Peers[0].Address = subnet, device
	}
}

// fixedAddress gives the fixture's device i, 'Kids iPad' (0) or 'Old TV' (1),
// the fixed address ip.
func fixedAddress(i int, ip string) func(d *Document) {
	return func(d *Document) { d.Devices[i].ReservedIP = ip }
}

// TestANetworkTooSmallIsRefusedForItsSizeAlone: a range of fewer than 4
// addresses is refused for its size, and for nothing more. Which of its
// addresses are its first and last is a question about a range big enough
// to hold the router and a device, and a sentence that answered it about
// this one would send the household after the wrong value.
func TestANetworkTooSmallIsRefusedForItsSizeAlone(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(d *Document)
		want   []string
	}{
		{"a network of 2 addresses (/31), with a device on it", func(d *Document) {
			guestAddresses("192.168.20.0/31", "192.168.20.0", "192.168.20.1", "192.168.20.1")(d)
			fixedAddress(1, "192.168.20.1")(d)
		}, []string{"networks[guest].subnet [network-subnet-size]"}},
		{"a network of 1 address (/32)", guestAddresses("192.168.20.0/32", "192.168.20.0", "192.168.20.0", "192.168.20.0"),
			[]string{"networks[guest].subnet [network-subnet-size]"}},
		{"a remote-access range of 2 addresses (/31)", remoteAccess("10.44.0.0/31", "10.44.0.1/32"),
			[]string{"vpn.wireguard.subnet [remote-access-subnet-size]"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.mutate(d)
			var got []string
			for _, p := range strictProblems(d) {
				got = append(got, p.Path+" ["+p.Rule+"]")
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("the strict tier refuses %q, want %q", got, c.want)
			}
		})
	}
}

// TestARemoteAccessDeviceWithARangeIsRefusedForThatAlone: a remote-access
// device needs one address, and Validate refuses a range for that. Which
// address of the remote-access range it is, the first or the router's own,
// is a question about one address, so a range on either is refused once.
func TestARemoteAccessDeviceWithARangeIsRefusedForThatAlone(t *testing.T) {
	for _, device := range []string{"10.44.0.0/24", "10.44.0.1/24"} {
		d := loadFixture(t)
		remoteAccess("10.44.0.0/24", device)(d)
		var got []string
		for _, p := range Check(d) {
			got = append(got, p.Path+" ["+p.Rule+"]")
		}
		if want := []string{"vpn.wireguard.peers[ajay-phone].address [remote-access-device-address]"}; !slices.Equal(got, want) {
			t.Errorf("a device on %s: Check = %q, want %q", device, got, want)
		}
	}
}

// TestAStoredGatewayOnTheNetworkAddressStillLoadsAndTakesAChange: a
// document saved before the reserved-address rules, with the gateway of
// 'Guests' on its subnet's first address, still loads, and Check names the
// gateway for the attention card. A change beside it is saved, because
// CheckChange refuses only the problems a write brings.
func TestAStoredGatewayOnTheNetworkAddressStillLoadsAndTakesAChange(t *testing.T) {
	data, err := os.ReadFile("testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	stored := bytes.Replace(data, []byte("gateway: 192.168.20.1"), []byte("gateway: 192.168.20.0"), 1)
	if bytes.Equal(stored, data) {
		t.Fatal("the fixture has no gateway 192.168.20.1 to move, so this test proves nothing")
	}
	before, err := Load(stored)
	if err != nil {
		t.Fatalf("the stored document no longer loads: %v", err)
	}
	var got []string
	for _, p := range Check(before) {
		got = append(got, p.Path+" ["+p.Rule+"]")
	}
	if want := []string{"networks[guest].gateway [network-gateway-reserved]"}; !slices.Equal(got, want) {
		t.Fatalf("Check = %q, want %q", got, want)
	}
	after, err := Load(stored)
	if err != nil {
		t.Fatal(err)
	}
	after.Networks[0].DHCP.LeaseTime = "2d"
	if problems := CheckChange(before, after); len(problems) > 0 {
		t.Errorf("a change beside the stored gateway is refused:%s", describeQuoted(problems))
	}
}

// TestAnAddressThatIsNotIPv4IsRefusedForThatAlone: a range that is not IPv4
// is refused for that, and for nothing more. Its first address, its size and
// what it overlaps are questions about an IPv4 range, and a sentence that
// answered one of them about an IPv6 range would be false.
func TestAnAddressThatIsNotIPv4IsRefusedForThatAlone(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(d *Document)
		path   string
		want   []string
	}{
		{"an IPv6 subnet written with host bits", guestAddresses("fd00:20::5/64", "fd00:20::1", "fd00:20::100", "fd00:20::200"),
			"networks[guest].subnet", []string{"network-subnet-ipv4"}},
		{"a rule naming an IPv6 range written with host bits", ruleTarget("cidr", "2001:db8::5/32"),
			"rules[no-tiktok-kids].target.value", []string{"rule-range-ipv4"}},
		{"an IPv6 remote-access range written with host bits", remoteAccess("fd00:44::5/64", "fd00:44::2/32"),
			"vpn.wireguard.subnet", []string{"remote-access-subnet-ipv4"}},
		{"an IPv6 place to manage the router from written with host bits", func(d *Document) { d.Security.ManagementSources = []string{"2001:db8::5/32"} },
			"security.managementSources[2001:db8::5/32]", []string{"management-source-ipv4"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.mutate(d)
			var got []string
			for _, p := range Check(d) {
				if p.Path == c.path {
					got = append(got, p.Rule)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("Check refuses %q at %s, want %q", got, c.path, c.want)
			}
		})
	}
}

// TestCheckAcceptsTheAddressesTheRouterTakes is the other side of each
// address rule's edge (spec §2.3, §6.3): the values the rules must let
// through. Each row's whole document passes Check.
func TestCheckAcceptsTheAddressesTheRouterTakes(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(d *Document)
	}{
		{"the fixture as it is", func(*Document) {}},
		{"a remote-access range of 4 addresses (/30)", remoteAccess("10.44.0.0/30", "10.44.0.2/32")},
		{"a remote-access range beside a network", remoteAccess("192.168.89.0/24", "192.168.89.2/32")},
		{"a remote-access device on the range's last address but one", remoteAccess("10.44.0.0/24", "10.44.0.254/32")},
		{"a network of 4 addresses (/30)", guestAddresses("192.168.20.0/30", "192.168.20.1", "192.168.20.2", "192.168.20.2")},
		{"a gateway on the subnet's last address but one", guestAddresses("192.168.20.0/24", "192.168.20.254", "192.168.20.1", "192.168.20.253")},
		{"a device on its network's last address but one", fixedAddress(0, "192.168.88.254")},
		{"a device on the first address its network hands out", fixedAddress(1, "192.168.88.100")},
		// A device a rule reaches needs a fixed address, so 'Kids iPad'
		// leaves the group the rule names.
		{"two devices with no fixed address", func(d *Document) {
			d.Devices[0].Group, d.Devices[0].ReservedIP, d.Devices[1].ReservedIP = "", "", ""
		}},
		// The fixed address is the router's own address with its network's
		// size, so it keeps its host bits.
		{"a fixed address from your provider, with its host bits", staticWAN("203.0.113.5/24", "203.0.113.1")},
		{"an IPv6 and an IPv4 lookup server", func(d *Document) {
			d.DNS.Upstream = Upstream{Mode: "plain", Servers: []string{"2620:fe::fe", "9.9.9.9"}}
		}},
		// The router is given neither of these, so neither is checked, just
		// as Validate checks neither.
		{"remote access switched off", func(d *Document) {
			d.VPN.WireGuard.Enabled = false
			remoteAccess("192.168.88.0/24", "fd00:44::2/32")(d)
		}},
		{"a fixed address kept while the connection is automatic", func(d *Document) {
			d.WAN.Static = &StaticWAN{Address: "2001:db8::2/64", Gateway: "fe80::1%ether1"}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.mutate(d)
			if problems := Check(d); len(problems) > 0 {
				t.Errorf("Check refuses what the router takes:%s", describeQuoted(problems))
			}
		})
	}
}
