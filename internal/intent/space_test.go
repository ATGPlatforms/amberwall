package intent

import "testing"

// spaceCases is Review Focus 5: a value typed with a space around it is
// refused in its field's own sentence, or normalised where spec §2.2 says so.
// It is never sent to the router as typed. A task that owns a typed field adds
// its rows here, and a row that is normalised goes in that task's table of
// normalisations.
//
// No address takes a space: netip parses none. So each address row is
// Validate's problem, which Check gives first, and no stored document holds
// one.
var spaceCases = []ruleCase{
	{"a subnet with a space before it", guestAddresses(" 192.168.20.0/24", "192.168.20.1", "192.168.20.100", "192.168.20.254"),
		"networks[guest].subnet", "network-subnet", "The subnet of 'Guests' must be an address and a size, like 192.168.88.0/24, not ' 192.168.20.0/24'."},
	{"a fixed address from your provider with a space after it", staticWAN("203.0.113.5/24 ", "203.0.113.1"),
		"wan.static.address", "static-wan-address", "The fixed address from your provider must be an address and a size, like 203.0.113.5/24, not '203.0.113.5/24 '."},
	{"a gateway from your provider with a space before it", staticWAN("203.0.113.5/24", " 203.0.113.1"),
		"wan.static.gateway", "static-wan-gateway", "The gateway from your provider must be an address, like 203.0.113.1, not ' 203.0.113.1'."},
	{"a rule's address with a space after it", ruleTarget("ip", "203.0.113.7 "),
		"rules[no-tiktok-kids].target.value", "rule-address", "The rule 'No TikTok for kids' must name an address, like 203.0.113.7, not '203.0.113.7 '."},
	{"a rule's range with a space before it", ruleTarget("cidr", " 203.0.113.0/24"),
		"rules[no-tiktok-kids].target.value", "rule-range", "The rule 'No TikTok for kids' must name a range of addresses, like 203.0.113.0/24, not ' 203.0.113.0/24'."},
	{"the remote-access range with a space after it", remoteAccess("10.44.0.0/24 ", "10.44.0.2/32"),
		"vpn.wireguard.subnet", "remote-access-subnet", "The remote-access range must be an address and a size, like 10.44.0.0/24, not '10.44.0.0/24 '."},
	{"a remote-access device's address with a space before it", remoteAccess("10.44.0.0/24", " 10.44.0.2/32"),
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-address", "The remote-access device 'Ajay's phone' needs one address inside 10.44.0.0/24, written like 10.44.0.2/32, not ' 10.44.0.2/32'."},
	{"a place to manage the router from with a space after it", func(d *Document) { d.Security.ManagementSources = []string{"192.168.88.0/24 "} },
		"security.managementSources[192.168.88.0/24 ]", "management-source", "Every place the router may be managed from must be an address and a size, like 192.168.88.0/24, not '192.168.88.0/24 '."},
	{"a lookup server with a space after it", func(d *Document) { d.DNS.Upstream = Upstream{Mode: "plain", Servers: []string{"1.1.1.1 "}} },
		"dns.upstream.servers[1.1.1.1 ]", "dns-server-address", "Lookup servers must be addresses, like 9.9.9.9, not '1.1.1.1 '."},
	{"a lookup server with a space before it", func(d *Document) { d.DNS.Upstream = Upstream{Mode: "plain", Servers: []string{" 1.1.1.1"}} },
		"dns.upstream.servers[ 1.1.1.1]", "dns-server-address", "Lookup servers must be addresses, like 9.9.9.9, not ' 1.1.1.1'."},
	// The names. A rule's website is normalised, not refused: its rows are
	// in names_test.go's nameNormalisations. A local name is only made small
	// (spec §2.2), and the router's name and a Wi-Fi password are never
	// rewritten, so a space at an end of any of the three is refused.
	{"a local name with a space before it", localName(" nas.home"),
		"dns.localRecords[ nas.home].name", "local-record-name-format", "The local name ' nas.home' must be written like nas.home, in the letters a to z, digits, hyphens and underscores with dots between the parts."},
	{"the router's name with a space before it", func(d *Document) { d.Router.Identity = " home-router" },
		"router.identity", "identity-space", "The router's name must not start or end with a space, not ' home-router'."},
	{"a Wi-Fi password with a space after it", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "correct horse battery " },
		"wifi.ssids[home].passphrase", "wifi-password-space", "The Wi-Fi password for 'MyHome' must not start or end with a space."},
	// The web addresses, the name remote access is reached through, and the
	// lease time. An address with a space before it does not start https://,
	// which is Validate's problem.
	{"the address for encrypted lookups with a space after it", customLookups("https://dns.example/dns-query "),
		"dns.upstream.url", "dns-custom-url-space", "The address for encrypted lookups must have no spaces in it, not 'https://dns.example/dns-query '."},
	{"the address for encrypted lookups with a space before it", customLookups(" https://dns.example/dns-query"),
		"dns.upstream.url", "dns-custom-url", "Encrypted lookups to an address you give need an https:// address, not ' https://dns.example/dns-query'."},
	{"a blocklist address with a space after it", ownBlocklist("https://lists.example/hosts.txt "),
		"dns.adlists[my-list].url", "blocklist-url-space", "The address of the blocklist 'my-list' must have no spaces in it, not 'https://lists.example/hosts.txt '."},
	{"a blocklist address with a space before it", ownBlocklist(" https://lists.example/hosts.txt"),
		"dns.adlists[my-list].url", "blocklist-url-https", "The blocklist 'my-list' needs an https:// address, not ' https://lists.example/hosts.txt'."},
	{"a name for remote access with a space before it", ownName(" home.example.com"),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not ' home.example.com'."},
	{"a name for remote access with a space after it", ownName("home.example.com "),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not 'home.example.com '."},
	{"a lease time with a space before it", guestLease(" 1d"),
		"networks[guest].dhcp.leaseTime", "lease-time-form", "The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not ' 1d'."},
	{"a lease time with a space after it", guestLease("1d "),
		"networks[guest].dhcp.leaseTime", "lease-time-form", "The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not '1d '."},
}

// TestAValueTypedWithASpaceAroundItIsRefused runs spaceCases through Check,
// which is what a write asks: each row's problem at exactly its path, under
// exactly its rule, in exactly its words.
func TestAValueTypedWithASpaceAroundItIsRefused(t *testing.T) {
	for _, c := range spaceCases {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.mutate(d)
			problems := Check(d)
			for _, p := range problems {
				if p.Path == c.path && p.Rule == c.rule {
					if p.Message != c.message {
						t.Errorf("%q [%s] says\n\t%q\nwant\n\t%q", c.path, c.rule, p.Message, c.message)
					}
					return
				}
			}
			t.Errorf("no %s problem at %q; Check raised:%s", c.rule, c.path, describeQuoted(problems))
		})
	}
}
