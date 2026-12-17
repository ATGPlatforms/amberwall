package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestEveryLowPowerCountryIsOneTheRouterKnows is spec §2.3's render test.
// lowPower5GHz is keyed by the router's own country names, and the strict
// tier accepts no other. A key the router does not spell that way is one no
// document can reach, so that country's radios would be offered its
// low-power band again.
func TestEveryLowPowerCountryIsOneTheRouterKnows(t *testing.T) {
	if len(lowPower5GHz) == 0 {
		t.Fatal("lowPower5GHz is empty, so this test proves nothing")
	}
	for country := range lowPower5GHz {
		if !intent.IsCountry(country) {
			t.Errorf("lowPower5GHz names %q, which is not one of the router's countries", country)
		}
	}
}

// inCountry puts every radio of d in country.
func inCountry(country string) func(d *intent.Document) {
	return func(d *intent.Document) {
		for band := range d.Wifi.Radios {
			editRadio(band, func(r *intent.Radio) { r.Country = country })(d)
		}
	}
}

// TestAValueTheStrictTierRefusesStillRenders: Validate never tightens (spec
// §2.1). A stored document that holds a value the strict tier refuses still
// loads, validates and renders, and the strict tier names the value, for the
// attention card to show. A task that adds a strict rule adds its rows.
func TestAValueTheStrictTierRefusesStillRenders(t *testing.T) {
	for _, c := range []struct {
		name       string
		store      func(d *intent.Document)
		path, rule string
	}{
		{"no time zone", func(d *intent.Document) { d.Router.Timezone = "" }, "router.timezone", "time-zone-required"},
		{"a time zone the router doesn't know", func(d *intent.Document) { d.Router.Timezone = "London" }, "router.timezone", "time-zone-unknown"},
		{"no country", inCountry(""), "wifi.radios[2g].country", "country-required"},
		{"a country the router doesn't know", inCountry("UK"), "wifi.radios[2g].country", "country-unknown"},
		{"Superchannel", inCountry("Superchannel"), "wifi.radios[5g].country", "country-superchannel"},
		{"radios in two countries", editRadio("5g", func(r *intent.Radio) { r.Country = "Germany" }), "wifi.radios[5g].country", "country-differs"},
		// The radio grammar. The renderer sends each value as the document
		// holds it, an empty width as an empty width.
		{"no channel width", editRadio("2g", func(r *intent.Radio) { r.ChannelWidth = "" }), "wifi.radios[2g].channelWidth", "channel-width-required"},
		{"a width the radio doesn't have", editRadio("2g", func(r *intent.Radio) { r.ChannelWidth = "20/40/80mhz" }), "wifi.radios[2g].channelWidth", "channel-width-unknown"},
		{"a width its channel doesn't run", editRadio("5g", func(r *intent.Radio) { r.Channel = "5865" }), "wifi.radios[5g].channelWidth", "channel-width-unavailable"},
		{"a channel number", editRadio("2g", func(r *intent.Radio) { r.Channel = "6" }), "wifi.radios[2g].channel", "channel-number"},
		{"a channel the radio can't use", editRadio("2g", func(r *intent.Radio) { r.Channel = "5180" }), "wifi.radios[2g].channel", "channel-unknown"},
		{"a negative power", editRadio("5g", func(r *intent.Radio) { r.TxPower = "-1" }), "wifi.radios[5g].txPower", "tx-power-format"},
		{"a power past 40", editRadio("5g", func(r *intent.Radio) { r.TxPower = "41" }), "wifi.radios[5g].txPower", "tx-power-range"},
		// The address rules.
		{"an IPv6 subnet", guestAddresses("fd00:20::/64", "fd00:20::1", "fd00:20::100", "fd00:20::200"),
			"networks[guest].subnet", "network-subnet-ipv4"},
		{"a subnet written with host bits", guestAddresses("192.168.20.5/24", "192.168.20.1", "192.168.20.100", "192.168.20.254"),
			"networks[guest].subnet", "network-subnet-host-bits"},
		{"an IPv6 fixed address from your provider", staticWAN("2001:db8::2/64", "203.0.113.1"),
			"wan.static.address", "static-wan-address-ipv4"},
		{"a gateway from your provider with a zone", staticWAN("203.0.113.5/24", "fe80::1%ether1"),
			"wan.static.gateway", "static-wan-gateway-ipv4"},
		{"a rule naming an IPv6 address", ruleTarget("ip", "2001:db8::1"),
			"rules[no-tiktok-kids].target.value", "rule-address-ipv4"},
		{"a rule naming an IPv6 range", ruleTarget("cidr", "2001:db8::/32"),
			"rules[no-tiktok-kids].target.value", "rule-range-ipv4"},
		{"a rule naming a range written with host bits", ruleTarget("cidr", "10.1.2.3/8"),
			"rules[no-tiktok-kids].target.value", "rule-range-host-bits"},
		{"an IPv6 remote-access range", remoteAccess("fd00:44::/64", "fd00:44::2/32"),
			"vpn.wireguard.subnet", "remote-access-subnet-ipv4"},
		{"a remote-access range written with host bits", remoteAccess("10.44.0.5/24", "10.44.0.2/32"),
			"vpn.wireguard.subnet", "remote-access-subnet-host-bits"},
		{"a remote-access range of 2 addresses (/31)", remoteAccess("10.44.0.0/31", "10.44.0.1/32"),
			"vpn.wireguard.subnet", "remote-access-subnet-size"},
		{"the home network's own range as the remote-access range (N10)", remoteAccess("192.168.88.0/24", "192.168.88.2/32"),
			"vpn.wireguard.subnet", "remote-access-subnet-overlap"},
		{"a remote-access device with an IPv6 address (A1)", remoteAccess("fd00:44::/64", "fd00:44::2/32"),
			"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-ipv4"},
		// The reserved addresses. The renderer sends each address as the
		// document holds it.
		{"a subnet of 2 addresses (/31)", guestAddresses("192.168.20.0/31", "192.168.20.0", "192.168.20.1", "192.168.20.1"),
			"networks[guest].subnet", "network-subnet-size"},
		{"a gateway on the subnet's first address", guestAddresses("192.168.20.0/24", "192.168.20.0", "192.168.20.100", "192.168.20.254"),
			"networks[guest].gateway", "network-gateway-reserved"},
		{"addresses handed out from the subnet's first address", guestAddresses("192.168.20.0/24", "192.168.20.254", "192.168.20.0", "192.168.20.10"),
			"networks[guest].dhcp.rangeStart", "dhcp-range-start-reserved"},
		{"addresses handed out up to the subnet's last address", guestAddresses("192.168.20.0/24", "192.168.20.1", "192.168.20.200", "192.168.20.255"),
			"networks[guest].dhcp.rangeEnd", "dhcp-range-end-reserved"},
		{"a remote-access device on the range's last address", remoteAccess("10.44.0.0/24", "10.44.0.255/32"),
			"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-reserved"},
		{"a remote-access device on the router's own address", remoteAccess("10.44.0.0/24", "10.44.0.1/32"),
			"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-gateway"},
		{"a device on its network's first address", func(d *intent.Document) { d.Devices[0].ReservedIP = "192.168.88.0" },
			"devices[kids-ipad].reservedIp", "device-address-reserved"},
		{"a device on its network's gateway", func(d *intent.Document) { d.Devices[0].ReservedIP = "192.168.88.1" },
			"devices[kids-ipad].reservedIp", "device-address-gateway"},
		{"two devices on one fixed address", func(d *intent.Document) { d.Devices[1].ReservedIP = "192.168.88.50" },
			"devices[old-tv].reservedIp", "device-address-duplicate"},
		{"an IPv6 place to manage the router from", func(d *intent.Document) { d.Security.ManagementSources = []string{"2001:db8::/32"} },
			"security.managementSources[2001:db8::/32]", "management-source-ipv4"},
		{"a place to manage the router from written with host bits", func(d *intent.Document) { d.Security.ManagementSources = []string{"10.9.8.7/24"} },
			"security.managementSources[10.9.8.7/24]", "management-source-host-bits"},
		{"a lookup server with a zone", func(d *intent.Document) {
			d.DNS.Upstream = intent.Upstream{Mode: "plain", Servers: []string{"fe80::1%x,6.6.6.6"}}
		}, "dns.upstream.servers[fe80::1%x,6.6.6.6]", "dns-server-zone"},
		// Task 15, the names. The stored value is one Load does not
		// normalise away: a * stays, and a local name is only made small.
		{"a rule's website with a *", ruleTarget("domain", "*.tiktok.com"),
			"rules[no-tiktok-kids].target.value", "rule-domain-wildcard"},
		{"a rule's website longer than 253 characters", ruleTarget("domain", strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 62)),
			"rules[no-tiktok-kids].target.value", "rule-domain-too-long"},
		{"a rule's website with a letter outside a to z", ruleTarget("domain", "tïktok.com"),
			"rules[no-tiktok-kids].target.value", "rule-domain-format"},
		{"a rule's website with a part longer than 63 characters", ruleTarget("domain", strings.Repeat("a", 64)+".com"),
			"rules[no-tiktok-kids].target.value", "rule-domain-label-too-long"},
		{"a local name with a character the router can't take", func(d *intent.Document) { d.DNS.LocalRecords[0].Name = "nas.home!" },
			"dns.localRecords[nas.home!].name", "local-record-name-format"},
		{"a local name longer than 253 characters", func(d *intent.Document) {
			d.DNS.LocalRecords[0].Name = strings.Repeat("n", 250) + ".home"
		}, "dns.localRecords[" + strings.Repeat("n", 250) + ".home].name", "local-record-name-too-long"},
		{"a local name with a part longer than 63 characters", func(d *intent.Document) {
			d.DNS.LocalRecords[0].Name = strings.Repeat("n", 64) + ".home"
		}, "dns.localRecords[" + strings.Repeat("n", 64) + ".home].name", "local-record-name-label-too-long"},
		// Review Focus 1: two names that differ only in case load as two
		// records under one name.
		{"two local names that differ only in case", func(d *intent.Document) {
			d.DNS.LocalRecords = []intent.LocalRecord{{Name: "NAS.home", Address: "192.168.88.10"}, {Name: "nas.home", Address: "192.168.88.11"}}
		}, "dns.localRecords[nas.home].name", "local-record-duplicate"},
		{"a router's name of 65 plain letters", func(d *intent.Document) { d.Router.Identity = strings.Repeat("a", 65) },
			"router.identity", "identity-too-long"},
		{"a router's name of 33 accented letters", func(d *intent.Document) { d.Router.Identity = strings.Repeat("é", 33) },
			"router.identity", "identity-too-long"},
		{"a router's name with a space after it", func(d *intent.Document) { d.Router.Identity = "home-router " },
			"router.identity", "identity-space"},
		{"a Wi-Fi password with an accent", func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "café au lait" },
			"wifi.ssids[home].passphrase", "wifi-password-ascii"},
		{"a Wi-Fi password with a space before it", func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = " correct horse battery" },
			"wifi.ssids[home].passphrase", "wifi-password-space"},
		{"a rule's port with a plus sign", func(d *intent.Document) { d.Rules[1].Target.Value = "+80" },
			"rules[no-telnet].target.value", "rule-ports-form"},
		// Task 16, the web addresses, the name remote access is reached
		// through, and the lease time.
		{"an address for encrypted lookups with a space", func(d *intent.Document) {
			d.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example/dns query", Servers: []string{"9.9.9.9"}}
		}, "dns.upstream.url", "dns-custom-url-space"},
		{"an address for encrypted lookups with a comma", func(d *intent.Document) {
			d.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example,https://evil.example/q", Servers: []string{"9.9.9.9"}}
		}, "dns.upstream.url", "dns-custom-url-comma"},
		{"an address for encrypted lookups with a ?", func(d *intent.Document) {
			d.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example/dns-query?ct=1", Servers: []string{"9.9.9.9"}}
		}, "dns.upstream.url", "dns-custom-url-query"},
		{"a bare https://", func(d *intent.Document) {
			d.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "custom", URL: "https://", Servers: []string{"9.9.9.9"}}
		}, "dns.upstream.url", "dns-custom-url-form"},
		{"an address for encrypted lookups with port 0", func(d *intent.Document) {
			d.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example:0/dns-query", Servers: []string{"9.9.9.9"}}
		}, "dns.upstream.url", "dns-custom-url-port"},
		{"a blocklist address with a space", func(d *intent.Document) {
			d.DNS.Adlists = append(d.DNS.Adlists, intent.Adlist{Key: "my-list", URL: "https://lists.example/my list.txt", Enabled: true})
		}, "dns.adlists[my-list].url", "blocklist-url-space"},
		{"a blocklist address with a comma", func(d *intent.Document) {
			d.DNS.Adlists = append(d.DNS.Adlists, intent.Adlist{Key: "my-list", URL: "https://lists.example/a,b.txt", Enabled: true})
		}, "dns.adlists[my-list].url", "blocklist-url-comma"},
		{"a bare https:// for a blocklist", func(d *intent.Document) {
			d.DNS.Adlists = append(d.DNS.Adlists, intent.Adlist{Key: "my-list", URL: "https://", Enabled: true})
		}, "dns.adlists[my-list].url", "blocklist-url-form"},
		{"a blocklist address with port 99999", func(d *intent.Document) {
			d.DNS.Adlists = append(d.DNS.Adlists, intent.Adlist{Key: "my-list", URL: "https://lists.example:99999/hosts.txt", Enabled: true})
		}, "dns.adlists[my-list].url", "blocklist-url-port"},
		{"a name for remote access with a port", func(d *intent.Document) {
			d.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "manual", Host: "home.example.com:51820"}
		}, "vpn.wireguard.endpoint.host", "remote-access-host-form"},
		{"a lease time in words", func(d *intent.Document) { d.Networks[1].DHCP.LeaseTime = "24 hours" },
			"networks[guest].dhcp.leaseTime", "lease-time-form"},
		{"a lease time of 0s", func(d *intent.Document) { d.Networks[1].DHCP.LeaseTime = "0s" },
			"networks[guest].dhcp.leaseTime", "lease-time-zero"},
		{"a lease time of 53 weeks", func(d *intent.Document) { d.Networks[1].DHCP.LeaseTime = "53w" },
			"networks[guest].dhcp.leaseTime", "lease-time-too-long"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stored := loadDoc(t, "hap-ax3-home.yaml")
			c.store(stored)
			data, err := stored.YAML()
			if err != nil {
				t.Fatal(err)
			}
			doc, err := intent.Load(data)
			if err != nil {
				t.Fatalf("the stored document no longer loads: %v", err)
			}
			if problems := intent.Validate(doc); len(problems) > 0 {
				t.Fatalf("the stored document no longer validates: %v", problems)
			}
			if _, err := Render(doc, testParams); err != nil {
				t.Fatalf("the stored document no longer renders: %v", err)
			}
			problems := intent.Check(doc)
			for _, p := range problems {
				if p.Path == c.path && p.Rule == c.rule {
					return
				}
			}
			t.Errorf("the strict tier does not name it: no %s problem at %s in %v", c.rule, c.path, problems)
		})
	}
}

// TestTheFiveGHzCentresAreTheStrictTiers: spec §2.3's 5 GHz channel rule is
// the base5GHz list, the centres the renderer offers a 5 GHz radio left to
// choose (auto5GHz). The strict tier keeps its own copy, since intent imports
// nothing from render, and this test keeps the two the same.
func TestTheFiveGHzCentresAreTheStrictTiers(t *testing.T) {
	if strict := intent.Channels("5g"); !slices.Equal(base5GHz, strict) {
		t.Errorf("base5GHz is %v, and the strict tier's 5 GHz centres are %v", base5GHz, strict)
	}
}

// guestAddresses moves the fixture's network 'Guests' whole: its subnet, its
// gateway, and the first and last address it hands out.
func guestAddresses(subnet, gateway, first, last string) func(d *intent.Document) {
	return func(d *intent.Document) {
		n := &d.Networks[1]
		n.Subnet, n.Gateway, n.DHCP.RangeStart, n.DHCP.RangeEnd = subnet, gateway, first, last
	}
}

// staticWAN connects the fixture through a fixed address from the provider.
func staticWAN(address, gateway string) func(d *intent.Document) {
	return func(d *intent.Document) {
		d.WAN.Type, d.WAN.Static = "static", &intent.StaticWAN{Address: address, Gateway: gateway}
	}
}

// ruleTarget points the fixture's first rule at value, of kind.
func ruleTarget(kind, value string) func(d *intent.Document) {
	return func(d *intent.Document) { d.Rules[0].Target = intent.Target{Type: kind, Value: value} }
}

// remoteAccess gives the fixture's remote access a range, and its first
// device an address.
func remoteAccess(subnet, device string) func(d *intent.Document) {
	return func(d *intent.Document) {
		d.VPN.WireGuard.Subnet, d.VPN.WireGuard.Peers[0].Address = subnet, device
	}
}
