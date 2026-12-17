package intent

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ATGPlatforms/amberwall/internal/rosprop"
)

// The every-string rule's two sentences, after the thing's name.
const (
	hidden     = " has a hidden character in it, such as a tab or a line break: type it again without one."
	unreadable = " has characters Amberwall can't read: type it again."
)

// describeQuoted is describe for problems whose paths and sentences may carry
// what the strict tier refuses: each part quoted, so a failure prints one
// problem to a line, and in UTF-8.
func describeQuoted(problems []Problem) string {
	var b strings.Builder
	for _, p := range problems {
		fmt.Fprintf(&b, "\n\t%q [%s] %q", p.Path, p.Rule, p.Message)
	}
	return b.String()
}

// strictCases holds a row for every rule id the strict tier raises and
// Validate does not (TestEveryRuleHasARow keeps ruleCases and strictCases
// complete between them). A task that adds a rule to the strict tier adds its
// rows here.
var strictCases = []ruleCase{
	// The every-string rule (spec §2.3): a row per term — C0, DEL, C1 and
	// text that is not UTF-8.
	{"a tab in the router's name (C0)", func(d *Document) { d.Router.Identity = "home\trouter" },
		"router.identity", "text-control", "The router's name" + hidden},
	{"a line break in a Wi-Fi password (C0)", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "correct horse\nbattery" },
		"wifi.ssids[home].passphrase", "text-control", "The Wi-Fi password for 'MyHome'" + hidden},
	{"a delete character in a device's note (DEL)", func(d *Document) { d.Devices[1].Notes = "paused until replaced\x7f" },
		"devices[old-tv].notes", "text-control", "The note on 'Old TV'" + hidden},
	// The sentence names the network without the character it refuses.
	{"a C1 character in a network's name (C1)", func(d *Document) { d.Networks[1].Name = "Guests\u0085" },
		"networks[guest].name", "text-control", "The name of the network 'Guests'" + hidden},
	{"a group name that is not UTF-8", func(d *Document) { d.Groups[0].Name = "Kids\xff" },
		"groups[kids].name", "text-utf8", "The name of the group 'Kids'" + unreadable},
	// The renderer's marker is C0. Typed as a power, the renderer cannot
	// tell it from its own clear and sends it as one (render/complete.go
	// accepts the marker on tx-power), so the strict tier is what refuses it.
	{"the renderer's marker as a transmit power", func(d *Document) {
		r := d.Wifi.Radios["5g"]
		r.TxPower = rosprop.NotSet
		d.Wifi.Radios["5g"] = r
	}, "wifi.radios[5g].txPower", "text-control", "The transmit power of the 5 GHz radio" + hidden},
	// How the sentence names the entry a string belongs to: a service as the
	// lockout rules do, or by its key when Amberwall doesn't know it; an entry
	// with a name and no key by its name; a domain by itself; an entry with a
	// key and no name by its key.
	{"a tab in a service's setting", func(d *Document) { d.Security.Services["ssh"] = "lan\t" },
		"security.services[ssh]", "text-control", "The setting for secure shell access" + hidden},
	{"a tab in the setting of a service Amberwall doesn't know", func(d *Document) { d.Security.Services["tftp"] = "off\t" },
		"security.services[tftp]", "text-control", "The setting for tftp" + hidden},
	{"a tab in a local name's address", func(d *Document) { d.DNS.LocalRecords[0].Address = "192.168.88.10\t" },
		"dns.localRecords[nas.home].address", "text-control", "The address of the local name 'nas.home'" + hidden},
	{"a tab in a blocked domain", func(d *Document) { d.DNS.BlockedDomains[0].Domain = "example.com\t" },
		"dns.blockedDomains[example.com\t].domain", "text-control", "'example.com' on the blocked list" + hidden},
	{"a tab in a blocklist's address", func(d *Document) { d.DNS.Adlists[0].URL = "https://example.com/hosts.txt\t" },
		"dns.adlists[hagezi-pro].url", "text-control", "The address of the blocklist 'hagezi-pro'" + hidden},
	// Where the walk goes: behind a pointer, into a list of strings named by
	// their own text, into a map's keys, and into the times under a day,
	// which sit at the day.
	{"a tab in the password from your provider", func(d *Document) {
		d.WAN.Type, d.WAN.PPPoE = "pppoe", &PPPoE{Username: "user@isp", Password: "pro\tvider"}
	}, "wan.pppoe.password", "text-control", "The password from your provider" + hidden},
	{"a tab in a port", func(d *Document) { d.Networks[0].Ports = append(d.Networks[0].Ports, "ether6\t") },
		"networks[main].ports[ether6\t]", "text-control", "A port on 'Home'" + hidden},
	{"a line break in a day of a schedule", func(d *Document) { d.Devices[0].Schedule.Allow["sat\n"] = []string{"09:00-10:00"} },
		"devices[kids-ipad].schedule.allow[sat\n]", "text-control", "A day in the schedule for 'Kids iPad'" + hidden},
	{"a tab in a time of a schedule", func(d *Document) { d.Devices[0].Schedule.Allow["mon-fri"] = []string{"07:00-20:00\t"} },
		"devices[kids-ipad].schedule.allow[mon-fri]", "text-control", "A time in the schedule for 'Kids iPad'" + hidden},
	// The value lists (spec §2.3): the time zone and each radio's country
	// are RouterOS 7.24.1's own, case and all, since Check reads a value as
	// the write sends it (Normalise fixes the case first, on Load and on
	// every write). Superchannel is on the router's list and is refused, and
	// a router is in one country.
	{"no time zone", func(d *Document) { d.Router.Timezone = "" },
		"router.timezone", "time-zone-required", "The router needs a time zone, like Europe/London."},
	{"a time zone the router doesn't know", func(d *Document) { d.Router.Timezone = "London" },
		"router.timezone", "time-zone-unknown", "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC."},
	{"a time zone with a space before it", func(d *Document) { d.Router.Timezone = " Europe/London" },
		"router.timezone", "time-zone-unknown", "The time zone ' Europe/London' isn't one the router knows: use a name from its list, like Europe/London, or UTC."},
	{"a time zone in lower case", func(d *Document) { d.Router.Timezone = "europe/london" },
		"router.timezone", "time-zone-unknown", "The time zone 'europe/london' isn't one the router knows: use a name from its list, like Europe/London, or UTC."},
	{"no country", func(d *Document) { inCountry(d, "") },
		"wifi.radios[2g].country", "country-required", "The 2.4 GHz radio needs the country the router is in, like United Kingdom."},
	{"a country the router doesn't know", func(d *Document) { inCountry(d, "UK") },
		"wifi.radios[5g].country", "country-unknown", "The country of the 5 GHz radio, 'UK', isn't one the router knows: use a name from its list, like United Kingdom."},
	{"a country with a space after it", func(d *Document) { inCountry(d, "United Kingdom ") },
		"wifi.radios[2g].country", "country-unknown", "The country of the 2.4 GHz radio, 'United Kingdom ', isn't one the router knows: use a name from its list, like United Kingdom."},
	{"a country in lower case", func(d *Document) { inCountry(d, "united kingdom") },
		"wifi.radios[2g].country", "country-unknown", "The country of the 2.4 GHz radio, 'united kingdom', isn't one the router knows: use a name from its list, like United Kingdom."},
	{"Superchannel", func(d *Document) { inCountry(d, "Superchannel") },
		"wifi.radios[5g].country", "country-superchannel", "The country of the 5 GHz radio is Superchannel, which isn't a country: use the one the router is in, like United Kingdom."},
	{"radios in two countries", func(d *Document) { setRadio(d, "5g", "country", "Germany") },
		"wifi.radios[5g].country", "country-differs", "The country of the 5 GHz radio, 'Germany', isn't the 2.4 GHz radio's, 'United Kingdom': a router is in one country, so every radio needs the same one."},
	// The radio grammar (spec §2.3): each band's own widths, never none; a
	// channel centre of the radio's band in MHz, with a channel number's
	// frequency as a hint; a transmit power from 0 to 40 dBm, written
	// plainly. A value with a space at an end is refused with its field's
	// sentence, which quotes it as typed.
	{"no channel width", func(d *Document) { setRadio(d, "2g", "channelWidth", "") },
		"wifi.radios[2g].channelWidth", "channel-width-required", "The 2.4 GHz radio needs a channel width: choose 20 MHz or 20/40 MHz."},
	{"no channel width on the 5 GHz radio", func(d *Document) { setRadio(d, "5g", "channelWidth", "") },
		"wifi.radios[5g].channelWidth", "channel-width-required", "The 5 GHz radio needs a channel width: choose 20 MHz, 20/40 MHz or 20/40/80 MHz."},
	{"a width the 2.4 GHz radio doesn't have", func(d *Document) { setRadio(d, "2g", "channelWidth", "20/40/80mhz") },
		"wifi.radios[2g].channelWidth", "channel-width-unknown", "The channel width of the 2.4 GHz radio, '20/40/80mhz', isn't one it can use: choose 20 MHz or 20/40 MHz."},
	{"a width with a space after it", func(d *Document) { setRadio(d, "5g", "channelWidth", "20mhz ") },
		"wifi.radios[5g].channelWidth", "channel-width-unknown", "The channel width of the 5 GHz radio, '20mhz ', isn't one it can use: choose 20 MHz, 20/40 MHz or 20/40/80 MHz."},
	// On a channel its country limits, a radio takes only the widths it runs
	// there, and the width's sentences name those.
	{"a width 5865 MHz doesn't run in the United Kingdom", func(d *Document) { setRadio(d, "5g", "channel", "5865") },
		"wifi.radios[5g].channelWidth", "channel-width-unavailable", "The channel width of the 5 GHz radio, '20/40/80mhz', isn't one it can use on 5865 MHz: choose 20 MHz, or leave the channel automatic."},
	{"a width 5825 MHz doesn't run in the United Kingdom", func(d *Document) { setRadio(d, "5g", "channel", "5825") },
		"wifi.radios[5g].channelWidth", "channel-width-unavailable", "The channel width of the 5 GHz radio, '20/40/80mhz', isn't one it can use on 5825 MHz: choose 20 MHz or 20/40 MHz, or leave the channel automatic."},
	{"no channel width on 5865 MHz", func(d *Document) {
		setRadio(d, "5g", "channel", "5865")
		setRadio(d, "5g", "channelWidth", "")
	}, "wifi.radios[5g].channelWidth", "channel-width-required", "The 5 GHz radio needs a channel width: choose 20 MHz."},
	{"a width the 5 GHz radio doesn't have, on 5865 MHz", func(d *Document) {
		setRadio(d, "5g", "channel", "5865")
		setRadio(d, "5g", "channelWidth", "40mhz")
	}, "wifi.radios[5g].channelWidth", "channel-width-unknown", "The channel width of the 5 GHz radio, '40mhz', isn't one it can use: choose 20 MHz."},
	{"channel 6", func(d *Document) { setRadio(d, "2g", "channel", "6") },
		"wifi.radios[2g].channel", "channel-number", "The channel of the 2.4 GHz radio, '6', is a channel number, not a frequency in MHz: channel 6 is 2437."},
	{"channel 36", func(d *Document) { setRadio(d, "5g", "channel", "36") },
		"wifi.radios[5g].channel", "channel-number", "The channel of the 5 GHz radio, '36', is a channel number, not a frequency in MHz: channel 36 is 5180."},
	{"a 5 GHz channel on the 2.4 GHz radio", func(d *Document) { setRadio(d, "2g", "channel", "5180") },
		"wifi.radios[2g].channel", "channel-unknown", "The channel of the 2.4 GHz radio, '5180', isn't one it can use: leave it automatic, or choose a frequency from 2412 to 2472 MHz, in steps of 5."},
	// The fixture's radios are in the United Kingdom, whose 5 GHz choices
	// reach 5865 (A3; radio_test.go has another country's sentence).
	{"a channel between the 5 GHz blocks", func(d *Document) { setRadio(d, "5g", "channel", "5340") },
		"wifi.radios[5g].channel", "channel-unknown", "The channel of the 5 GHz radio, '5340', isn't one it can use: leave it automatic, or choose a frequency from 5180 to 5320, 5500 to 5720 or 5745 to 5865 MHz, in steps of 20."},
	{"an automatic channel with a space after it", func(d *Document) { setRadio(d, "2g", "channel", "auto ") },
		"wifi.radios[2g].channel", "channel-unknown", "The channel of the 2.4 GHz radio, 'auto ', isn't one it can use: leave it automatic, or choose a frequency from 2412 to 2472 MHz, in steps of 5."},
	{"a negative power", func(d *Document) { setRadio(d, "5g", "txPower", "-1") },
		"wifi.radios[5g].txPower", "tx-power-format", "The transmit power of the 5 GHz radio, '-1', isn't a plain whole number of dBm: leave it automatic, or type a number from 0 to 40, like 17."},
	{"a power with a space after it", func(d *Document) { setRadio(d, "2g", "txPower", "17 ") },
		"wifi.radios[2g].txPower", "tx-power-format", "The transmit power of the 2.4 GHz radio, '17 ', isn't a plain whole number of dBm: leave it automatic, or type a number from 0 to 40, like 17."},
	{"a power past 40", func(d *Document) { setRadio(d, "5g", "txPower", "41") },
		"wifi.radios[5g].txPower", "tx-power-range", "The transmit power of the 5 GHz radio, '41', is more than 40 dBm: leave it automatic, or type a number from 0 to 40."},
	// The address rules (spec §2.3). The menus these values reach take IPv4
	// only. The rows give an IPv6 value, the mapped ::ffff: form (IPv6 too)
	// and a zone (which only IPv6 has) between them. A range is written from
	// its first address, and the sentence gives that form. Every row's
	// document passes Validate, as a document stored before the rules does.
	{"an IPv6 subnet", guestAddresses("fd00:20::/64", "fd00:20::1", "fd00:20::100", "fd00:20::200"),
		"networks[guest].subnet", "network-subnet-ipv4", "The subnet of 'Guests' must be an IPv4 address and a size, like 192.168.88.0/24, not 'fd00:20::/64'."},
	{"a subnet in the mapped ::ffff: form", guestAddresses("::ffff:192.168.20.0/120", "::ffff:192.168.20.1", "::ffff:192.168.20.100", "::ffff:192.168.20.254"),
		"networks[guest].subnet", "network-subnet-ipv4", "The subnet of 'Guests' must be an IPv4 address and a size, like 192.168.88.0/24, not '::ffff:192.168.20.0/120'."},
	{"a subnet written with host bits", guestAddresses("192.168.20.5/24", "192.168.20.1", "192.168.20.100", "192.168.20.254"),
		"networks[guest].subnet", "network-subnet-host-bits", "The subnet of 'Guests' must be written from its first address, as 192.168.20.0/24, not '192.168.20.5/24'."},
	{"an IPv6 fixed address from your provider", staticWAN("2001:db8::2/64", "203.0.113.1"),
		"wan.static.address", "static-wan-address-ipv4", "The fixed address from your provider must be an IPv4 address and a size, like 203.0.113.5/24, not '2001:db8::2/64'."},
	{"a gateway from your provider with a zone", staticWAN("203.0.113.5/24", "fe80::1%ether1"),
		"wan.static.gateway", "static-wan-gateway-ipv4", "The gateway from your provider must be an IPv4 address, like 203.0.113.1, not 'fe80::1%ether1'."},
	{"a rule naming an IPv6 address", ruleTarget("ip", "2001:db8::1"),
		"rules[no-tiktok-kids].target.value", "rule-address-ipv4", "The rule 'No TikTok for kids' must name an IPv4 address, like 203.0.113.7, not '2001:db8::1'."},
	{"a rule naming an address in the mapped ::ffff: form", ruleTarget("ip", "::ffff:203.0.113.7"),
		"rules[no-tiktok-kids].target.value", "rule-address-ipv4", "The rule 'No TikTok for kids' must name an IPv4 address, like 203.0.113.7, not '::ffff:203.0.113.7'."},
	{"a rule naming an IPv6 range", ruleTarget("cidr", "2001:db8::/32"),
		"rules[no-tiktok-kids].target.value", "rule-range-ipv4", "The rule 'No TikTok for kids' must name a range of IPv4 addresses, like 203.0.113.0/24, not '2001:db8::/32'."},
	{"a rule naming a range written with host bits", ruleTarget("cidr", "10.1.2.3/8"),
		"rules[no-tiktok-kids].target.value", "rule-range-host-bits", "The range the rule 'No TikTok for kids' names must be written from its first address, as 10.0.0.0/8, not '10.1.2.3/8'."},
	{"an IPv6 remote-access range", remoteAccess("fd00:44::/64", "fd00:44::2/32"),
		"vpn.wireguard.subnet", "remote-access-subnet-ipv4", "The remote-access range must be an IPv4 address and a size, like 10.44.0.0/24, not 'fd00:44::/64'."},
	{"a remote-access range written with host bits", remoteAccess("10.44.0.5/24", "10.44.0.2/32"),
		"vpn.wireguard.subnet", "remote-access-subnet-host-bits", "The remote-access range must be written from its first address, as 10.44.0.0/24, not '10.44.0.5/24'."},
	{"a remote-access range of 2 addresses (/31)", remoteAccess("10.44.0.0/31", "10.44.0.1/32"),
		"vpn.wireguard.subnet", "remote-access-subnet-size", "The remote-access range must hold at least 4 addresses (a /30), like 10.44.0.0/24, not '10.44.0.0/31'."},
	// The overlap, a row per way two ranges can share addresses: the same
	// range, one inside the other, and one holding the other.
	{"the home network's own range as the remote-access range (N10)", remoteAccess("192.168.88.0/24", "192.168.88.2/32"),
		"vpn.wireguard.subnet", "remote-access-subnet-overlap", "The remote-access range overlaps 'Home' (192.168.88.0/24): remote access needs addresses of its own."},
	{"a remote-access range inside a network", remoteAccess("192.168.20.128/25", "192.168.20.130/32"),
		"vpn.wireguard.subnet", "remote-access-subnet-overlap", "The remote-access range overlaps 'Guests' (192.168.20.0/24): remote access needs addresses of its own."},
	{"a remote-access range that holds a network", remoteAccess("192.168.0.0/16", "192.168.0.2/32"),
		"vpn.wireguard.subnet", "remote-access-subnet-overlap", "The remote-access range overlaps 'Home' (192.168.88.0/24): remote access needs addresses of its own."},
	// M4b's A1: a /32 of an IPv6 address passes Validate's size check.
	{"a remote-access device with an IPv6 address (A1)", remoteAccess("fd00:44::/64", "fd00:44::2/32"),
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-ipv4", "The remote-access device 'Ajay's phone' needs an IPv4 address, written like 10.44.0.2/32, not 'fd00:44::2/32'."},
	{"a remote-access device in the mapped ::ffff: form (A1)", remoteAccess("::ffff:10.44.0.0/120", "::ffff:10.44.0.2/32"),
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-ipv4", "The remote-access device 'Ajay's phone' needs an IPv4 address, written like 10.44.0.2/32, not '::ffff:10.44.0.2/32'."},
	// The reserved addresses. Nothing on a network can use its first or last
	// address, so neither is a gateway, an end of the addresses a network
	// hands out, or a device's fixed address, and a network holds at least 4
	// addresses (a /30). The router has the remote-access range's next
	// address after its first, and no two devices share a fixed address.
	{"a subnet of 2 addresses (/31)", guestAddresses("192.168.20.0/31", "192.168.20.0", "192.168.20.1", "192.168.20.1"),
		"networks[guest].subnet", "network-subnet-size", "The subnet of 'Guests' must hold at least 4 addresses (a /30), like 192.168.88.0/24, not '192.168.20.0/31'."},
	{"a gateway on the subnet's first address", guestAddresses("192.168.20.0/24", "192.168.20.0", "192.168.20.100", "192.168.20.254"),
		"networks[guest].gateway", "network-gateway-reserved", "The gateway of 'Guests' can't be '192.168.20.0': nothing on a network can use its first or last address."},
	{"a gateway on the subnet's last address", guestAddresses("192.168.20.0/24", "192.168.20.255", "192.168.20.100", "192.168.20.254"),
		"networks[guest].gateway", "network-gateway-reserved", "The gateway of 'Guests' can't be '192.168.20.255': nothing on a network can use its first or last address."},
	{"addresses handed out from the subnet's first address", guestAddresses("192.168.20.0/24", "192.168.20.254", "192.168.20.0", "192.168.20.10"),
		"networks[guest].dhcp.rangeStart", "dhcp-range-start-reserved", "The first address to hand out on 'Guests' can't be '192.168.20.0': nothing on a network can use its first or last address."},
	{"addresses handed out up to the subnet's last address", guestAddresses("192.168.20.0/24", "192.168.20.1", "192.168.20.200", "192.168.20.255"),
		"networks[guest].dhcp.rangeEnd", "dhcp-range-end-reserved", "The last address to hand out on 'Guests' can't be '192.168.20.255': nothing on a network can use its first or last address."},
	{"a remote-access device on the range's first address", remoteAccess("10.44.0.0/24", "10.44.0.0/32"),
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-reserved", "The remote-access device 'Ajay's phone' can't have the address '10.44.0.0/32': nothing can use the first or last address of the remote-access range."},
	{"a remote-access device on the range's last address", remoteAccess("10.44.0.0/24", "10.44.0.255/32"),
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-reserved", "The remote-access device 'Ajay's phone' can't have the address '10.44.0.255/32': nothing can use the first or last address of the remote-access range."},
	{"a remote-access device on the router's own address", remoteAccess("10.44.0.0/24", "10.44.0.1/32"),
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-gateway", "The remote-access device 'Ajay's phone' can't have the address '10.44.0.1/32': it is the router's own address for remote access."},
	{"a device on its network's first address", fixedAddress(0, "192.168.88.0"),
		"devices[kids-ipad].reservedIp", "device-address-reserved", "The fixed address of 'Kids iPad' can't be '192.168.88.0': nothing on a network can use its first or last address."},
	{"a device on its network's last address", fixedAddress(0, "192.168.88.255"),
		"devices[kids-ipad].reservedIp", "device-address-reserved", "The fixed address of 'Kids iPad' can't be '192.168.88.255': nothing on a network can use its first or last address."},
	{"a device on its network's gateway", fixedAddress(0, "192.168.88.1"),
		"devices[kids-ipad].reservedIp", "device-address-gateway", "The fixed address of 'Kids iPad' can't be '192.168.88.1': it is the router's own address on 'Home'."},
	{"two devices on one fixed address", fixedAddress(1, "192.168.88.50"),
		"devices[old-tv].reservedIp", "device-address-duplicate", "Another device already has the fixed address 192.168.88.50."},
	{"an IPv6 place to manage the router from", func(d *Document) { d.Security.ManagementSources = []string{"2001:db8::/32"} },
		"security.managementSources[2001:db8::/32]", "management-source-ipv4", "Every place the router may be managed from must be an IPv4 address and a size, like 192.168.88.0/24, not '2001:db8::/32'."},
	{"a place to manage the router from written with host bits", func(d *Document) { d.Security.ManagementSources = []string{"10.9.8.7/24"} },
		"security.managementSources[10.9.8.7/24]", "management-source-host-bits", "A place the router may be managed from must be written from its first address, as 10.9.8.0/24, not '10.9.8.7/24'."},
	// A lookup server may be IPv6. Its zone is text, and the servers are
	// joined with commas, so this one would reach the router as two.
	{"a lookup server with a zone", func(d *Document) { d.DNS.Upstream = Upstream{Mode: "plain", Servers: []string{"fe80::1%x,6.6.6.6"}} },
		"dns.upstream.servers[fe80::1%x,6.6.6.6]", "dns-server-zone", "Lookup servers must be addresses with nothing after a %, like 9.9.9.9 or 2620:fe::fe, not 'fe80::1%x,6.6.6.6'."},
	// The names (spec §2.3). A rule's website is a name like example.com,
	// as a name on the blocked or the allowed list is, and never a *. A
	// local name may also hold an underscore, and a name has one record.
	// The router's name is at most 64 bytes, as RouterOS counts them: 64
	// plain letters, fewer accented letters or symbols. A Wi-Fi password is
	// printable ASCII. Every row's document passes Validate, as a document
	// stored before the rules does.
	{"a rule's website with a * before it", ruleWebsite("*.tiktok.com"),
		"rules[no-tiktok-kids].target.value", "rule-domain-wildcard", "The rule 'No TikTok for kids' must name a website without a *, not '*.tiktok.com': name the website itself, like tiktok.com, and tick 'Everything under it too'."},
	{"a * inside a rule's website", ruleWebsite("tik*tok.com"),
		"rules[no-tiktok-kids].target.value", "rule-domain-wildcard", "The rule 'No TikTok for kids' must name a website without a *, not 'tik*tok.com': name the website itself, like example.com, and tick 'Everything under it too'."},
	{"a rule's website longer than 253 characters", ruleWebsite(nameOfLength(254)),
		"rules[no-tiktok-kids].target.value", "rule-domain-too-long", "The website the rule 'No TikTok for kids' names is longer than 253 characters, the most a name can have."},
	{"a rule's website with a letter outside a to z", ruleWebsite("tïktok.com"),
		"rules[no-tiktok-kids].target.value", "rule-domain-format", "The rule 'No TikTok for kids' must name a website like example.com, in the letters a to z, digits and hyphens with dots between the parts, not 'tïktok.com'."},
	{"a rule's website with two dots at its end", ruleWebsite("tiktok.com.."),
		"rules[no-tiktok-kids].target.value", "rule-domain-format", "The rule 'No TikTok for kids' must name a website like example.com, in the letters a to z, digits and hyphens with dots between the parts, not 'tiktok.com..'."},
	{"a rule's website with a part longer than 63 characters", ruleWebsite(strings.Repeat("a", 64) + ".com"),
		"rules[no-tiktok-kids].target.value", "rule-domain-label-too-long", "The website the rule 'No TikTok for kids' names, '" + strings.Repeat("a", 64) + ".com', has a part longer than 63 characters, the most a part between dots can have."},
	{"a local name with a character the router can't take", localName("nas.home!"),
		"dns.localRecords[nas.home!].name", "local-record-name-format", "The local name 'nas.home!' must be written like nas.home, in the letters a to z, digits, hyphens and underscores with dots between the parts."},
	{"a local name longer than 253 characters", localName(nameOfLength(254)),
		"dns.localRecords[" + nameOfLength(254) + "].name", "local-record-name-too-long", "A local name is longer than 253 characters, the most a name can have."},
	{"a local name with a part longer than 63 characters", localName(strings.Repeat("n", 64) + ".home"),
		"dns.localRecords[" + strings.Repeat("n", 64) + ".home].name", "local-record-name-label-too-long", "The local name '" + strings.Repeat("n", 64) + ".home' has a part longer than 63 characters, the most a part between dots can have."},
	{"a local name with a dot at its end", localName("nas.home."),
		"dns.localRecords[nas.home.].name", "local-record-name-format", "The local name 'nas.home.' must be written like nas.home, in the letters a to z, digits, hyphens and underscores with dots between the parts."},
	{"a local name that starts with a hyphen", localName("-nas.home"),
		"dns.localRecords[-nas.home].name", "local-record-name-format", "The local name '-nas.home' must be written like nas.home, in the letters a to z, digits, hyphens and underscores with dots between the parts."},
	// A name with two things wrong is refused for the first: its length,
	// then how it is written, then a part's length.
	{"a local name longer than 253 characters with a character the router can't take", localName(nameOfLength(253) + "!"),
		"dns.localRecords[" + nameOfLength(253) + "!].name", "local-record-name-too-long", "A local name is longer than 253 characters, the most a name can have."},
	{"a rule's website with a part longer than 63 characters and a letter outside a to z", ruleWebsite(strings.Repeat("a", 64) + ".c\u00f6m"),
		"rules[no-tiktok-kids].target.value", "rule-domain-format", "The rule 'No TikTok for kids' must name a website like example.com, in the letters a to z, digits and hyphens with dots between the parts, not '" + strings.Repeat("a", 64) + ".c\u00f6m'."},
	// A rule's ports, written plainly: digits alone, with no sign and no
	// leading zero, and a range low-high with low below high. RouterOS
	// refuses 080, and stores +80 and 80-80 as 80. The sentence names the
	// plain form. A row for each term, and one for each end of a range.
	{"a rule's port with a plus sign", telnetPorts("+80"),
		"rules[no-telnet].target.value", "rule-ports-form", "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '80', not '+80'."},
	{"a rule's port with a leading zero", telnetPorts("080"),
		"rules[no-telnet].target.value", "rule-ports-form", "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '80', not '080'."},
	{"a rule's range of one port", telnetPorts("80-80"),
		"rules[no-telnet].target.value", "rule-ports-form", "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '80', not '80-80'."},
	{"a rule's range with a leading zero at its high end", telnetPorts("8000-08080"),
		"rules[no-telnet].target.value", "rule-ports-form", "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '8000-8080', not '8000-08080'."},
	{"a rule's range with a plus sign at its high end", telnetPorts("8000-+8080"),
		"rules[no-telnet].target.value", "rule-ports-form", "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '8000-8080', not '8000-+8080'."},
	{"a rule's ports with all three, and a plain one", telnetPorts("+80,0443,22,8000-8000"),
		"rules[no-telnet].target.value", "rule-ports-form", "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '80,443,22,8000', not '+80,0443,22,8000-8000'."},
	// A website allow applies to every device, at all times (launch-safety
	// spec O5): a row for its times and one for its scope.
	{"a website allow with times", allowTikTok(func(r *Rule) { r.Scope, r.Schedule = Scope{Type: "all"}, weekdayAfternoons() }),
		"rules[no-tiktok-kids].schedule", "rule-website-allow-times", "A website allow applies at all times, so it can't have times."},
	{"a website allow for some devices", allowTikTok(func(*Rule) {}),
		"rules[no-tiktok-kids].scope", "rule-website-allow-scope", "A website allow applies to every device, so it can't be limited to some."},
	// One record for each name: an IPv4 and an IPv6 address under one name
	// are two records, and a name is read without regard to case.
	{"a local name with an IPv4 and an IPv6 address", secondRecord("nas.home", "fd00::10"),
		"dns.localRecords[nas.home].name", "local-record-duplicate", "The local name 'nas.home' is given twice, to 192.168.88.10 and to fd00::10: a name can point to only one address, so remove one."},
	{"two local names that differ only in case", secondRecord("NAS.home", "192.168.88.11"),
		"dns.localRecords[NAS.home].name", "local-record-duplicate", "The local name 'NAS.home' is given twice, to 192.168.88.10 and to 192.168.88.11: a name can point to only one address, so remove one."},
	{"a router's name of 65 plain letters", func(d *Document) { d.Router.Identity = strings.Repeat("a", 65) },
		"router.identity", "identity-too-long", "The router's name is too long: '" + strings.Repeat("a", 65) + "'. Use a shorter name — the router takes 64 plain letters at most, and fewer if the name has accented letters or symbols."},
	{"a router's name of 33 accented letters, 66 bytes", func(d *Document) { d.Router.Identity = strings.Repeat("é", 33) },
		"router.identity", "identity-too-long", "The router's name is too long: '" + strings.Repeat("é", 33) + "'. Use a shorter name — the router takes 64 plain letters at most, and fewer if the name has accented letters or symbols."},
	{"a router's name of 64 letters, one of them accented, 65 bytes", func(d *Document) { d.Router.Identity = strings.Repeat("a", 63) + "é" },
		"router.identity", "identity-too-long", "The router's name is too long: '" + strings.Repeat("a", 63) + "é'. Use a shorter name — the router takes 64 plain letters at most, and fewer if the name has accented letters or symbols."},
	{"a router's name of 17 emoji, 68 bytes", func(d *Document) { d.Router.Identity = strings.Repeat("🏠", 17) },
		"router.identity", "identity-too-long", "The router's name is too long: '" + strings.Repeat("🏠", 17) + "'. Use a shorter name — the router takes 64 plain letters at most, and fewer if the name has accented letters or symbols."},
	{"a router's name with a space after it", func(d *Document) { d.Router.Identity = "home-router " },
		"router.identity", "identity-space", "The router's name must not start or end with a space, not 'home-router '."},
	{"a router's name with a no-break space before it", func(d *Document) { d.Router.Identity = " home-router" },
		"router.identity", "identity-space", "The router's name must not start or end with a space, not ' home-router'."},
	// A password's sentence never shows the password.
	{"a Wi-Fi password with an accent", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "café au lait" },
		"wifi.ssids[home].passphrase", "wifi-password-ascii", "The Wi-Fi password for 'MyHome' must use only letters without accents, digits, spaces and symbols like ! or #: a device may not join a network whose password has anything else."},
	{"a Wi-Fi password with the replacement character typed into it", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "correct horse � battery" },
		"wifi.ssids[home].passphrase", "wifi-password-ascii", "The Wi-Fi password for 'MyHome' must use only letters without accents, digits, spaces and symbols like ! or #: a device may not join a network whose password has anything else."},
	{"a Wi-Fi password with a space before it", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = " correct horse battery" },
		"wifi.ssids[home].passphrase", "wifi-password-space", "The Wi-Fi password for 'MyHome' must not start or end with a space."},
	// The web addresses (spec §2.3): https:// and a server's name, with no
	// space and no comma in it, and a ? or an & only in a blocklist's. The
	// router takes the servers for encrypted lookups as a list with commas
	// between them, so one address with a comma in it is two.
	{"an address for encrypted lookups with a comma", customLookups("https://dns.example,https://evil.example/q"),
		"dns.upstream.url", "dns-custom-url-comma", "The address for encrypted lookups must be one address, with no commas in it, not 'https://dns.example,https://evil.example/q'."},
	{"an address for encrypted lookups with a space", customLookups("https://dns.example/dns query"),
		"dns.upstream.url", "dns-custom-url-space", "The address for encrypted lookups must have no spaces in it, not 'https://dns.example/dns query'."},
	{"an address for encrypted lookups with a ?", customLookups("https://dns.example/dns-query?ct=1"),
		"dns.upstream.url", "dns-custom-url-query", "The address for encrypted lookups must have no ? or & in it, like https://dns.example/dns-query, not 'https://dns.example/dns-query?ct=1'."},
	{"an address for encrypted lookups with an &", customLookups("https://dns.example/dns&query"),
		"dns.upstream.url", "dns-custom-url-query", "The address for encrypted lookups must have no ? or & in it, like https://dns.example/dns-query, not 'https://dns.example/dns&query'."},
	{"a bare https://", customLookups("https://"),
		"dns.upstream.url", "dns-custom-url-form", "The address for encrypted lookups must be https:// and a server's name, like https://dns.example/dns-query, not 'https://'."},
	{"an address for encrypted lookups with a port and no server's name", customLookups("https://:443/dns-query"),
		"dns.upstream.url", "dns-custom-url-form", "The address for encrypted lookups must be https:// and a server's name, like https://dns.example/dns-query, not 'https://:443/dns-query'."},
	{"an address for encrypted lookups that does not read as one", customLookups("https://dns.example/%zz"),
		"dns.upstream.url", "dns-custom-url-form", "The address for encrypted lookups must be https:// and a server's name, like https://dns.example/dns-query, not 'https://dns.example/%zz'."},
	{"an address for encrypted lookups at an address with a zone", customLookups("https://[fe80::1%25ether1]/dns-query"),
		"dns.upstream.url", "dns-custom-url-form", "The address for encrypted lookups must be https:// and a server's name, like https://dns.example/dns-query, not 'https://[fe80::1%25ether1]/dns-query'."},
	// A port, if the address names one, is from 1 to 65535. The router keeps
	// any port as it is written, even :99999, and a lookup through it cannot
	// work (plan Task 23).
	{"an address for encrypted lookups with port 0", customLookups("https://dns.example:0/dns-query"),
		"dns.upstream.url", "dns-custom-url-port", "The address for encrypted lookups can only have a port from 1 to 65535, like https://dns.example:8443/dns-query, not 'https://dns.example:0/dns-query'."},
	{"an address for encrypted lookups with port 65536", customLookups("https://dns.example:65536/dns-query"),
		"dns.upstream.url", "dns-custom-url-port", "The address for encrypted lookups can only have a port from 1 to 65535, like https://dns.example:8443/dns-query, not 'https://dns.example:65536/dns-query'."},
	{"an address for encrypted lookups with port 99999", customLookups("https://dns.example:99999/dns-query"),
		"dns.upstream.url", "dns-custom-url-port", "The address for encrypted lookups can only have a port from 1 to 65535, like https://dns.example:8443/dns-query, not 'https://dns.example:99999/dns-query'."},
	{"a blocklist address with a comma", ownBlocklist("https://lists.example/a,b.txt"),
		"dns.adlists[my-list].url", "blocklist-url-comma", "The address of the blocklist 'my-list' must have no commas in it, not 'https://lists.example/a,b.txt'."},
	{"a blocklist address with a space", ownBlocklist("https://lists.example/my list.txt"),
		"dns.adlists[my-list].url", "blocklist-url-space", "The address of the blocklist 'my-list' must have no spaces in it, not 'https://lists.example/my list.txt'."},
	{"a bare https:// for a blocklist", ownBlocklist("https://"),
		"dns.adlists[my-list].url", "blocklist-url-form", "The address of the blocklist 'my-list' must be https:// and a server's name, like https://lists.example/hosts.txt, not 'https://'."},
	{"a blocklist address with a ? and no server's name", ownBlocklist("https://?list=1"),
		"dns.adlists[my-list].url", "blocklist-url-form", "The address of the blocklist 'my-list' must be https:// and a server's name, like https://lists.example/hosts.txt, not 'https://?list=1'."},
	{"a blocklist address with port 0", ownBlocklist("https://lists.example:0/hosts.txt"),
		"dns.adlists[my-list].url", "blocklist-url-port", "The address of the blocklist 'my-list' can only have a port from 1 to 65535, like https://lists.example:8443/hosts.txt, not 'https://lists.example:0/hosts.txt'."},
	{"a blocklist address with port 65536", ownBlocklist("https://lists.example:65536/hosts.txt"),
		"dns.adlists[my-list].url", "blocklist-url-port", "The address of the blocklist 'my-list' can only have a port from 1 to 65535, like https://lists.example:8443/hosts.txt, not 'https://lists.example:65536/hosts.txt'."},
	{"a blocklist address with port 99999", ownBlocklist("https://lists.example:99999/hosts.txt"),
		"dns.adlists[my-list].url", "blocklist-url-port", "The address of the blocklist 'my-list' can only have a port from 1 to 65535, like https://lists.example:8443/hosts.txt, not 'https://lists.example:99999/hosts.txt'."},
	// A blocklist that is off is checked too, as Validate checks it, so an
	// address is refused where it is typed, not when the list is turned on.
	{"a blocklist address with a comma, on a blocklist that is off", func(d *Document) {
		ownBlocklist("https://lists.example/a,b.txt")(d)
		d.DNS.Adlists[len(d.DNS.Adlists)-1].Enabled = false
	}, "dns.adlists[my-list].url", "blocklist-url-comma", "The address of the blocklist 'my-list' must have no commas in it, not 'https://lists.example/a,b.txt'."},
	// The name remote access is reached through: a host name or an address,
	// with no port and no zone. Amberwall adds the port itself.
	{"a name for remote access with a port", ownName("home.example.com:51820"),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not 'home.example.com:51820'."},
	{"an IPv6 address for remote access in brackets", ownName("[2001:db8::1]"),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not '[2001:db8::1]'."},
	{"an address for remote access with a zone", ownName("fe80::1%ether1"),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not 'fe80::1%ether1'."},
	{"a name for remote access with a _ in it", ownName("home_router.example.com"),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not 'home_router.example.com'."},
	{"a name for remote access that starts with a hyphen", ownName("-home.example.com"),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not '-home.example.com'."},
	{"a name for remote access with a dot at the end", ownName("home.example.com."),
		"vpn.wireguard.endpoint.host", "remote-access-host-form", "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not 'home.example.com.'."},
	// The lease time: the router's grammar, longer than nothing, and at most
	// 52 weeks (⚑8), however it is written.
	{"a lease time in words", guestLease("24 hours"),
		"networks[guest].dhcp.leaseTime", "lease-time-form", "The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not '24 hours'."},
	{"a lease time in capitals", guestLease("1D"),
		"networks[guest].dhcp.leaseTime", "lease-time-form", "The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not '1D'."},
	{"a lease time of 0s", guestLease("0s"),
		"networks[guest].dhcp.leaseTime", "lease-time-zero", "The time a device on 'Guests' keeps its address must be longer than 0s, like 1d or 4h, not '0s'."},
	{"a lease time of nothing in every unit", guestLease("0w0d0h0m0s"),
		"networks[guest].dhcp.leaseTime", "lease-time-zero", "The time a device on 'Guests' keeps its address must be longer than 0s, like 1d or 4h, not '0w0d0h0m0s'."},
	{"a lease time of 53 weeks", guestLease("53w"),
		"networks[guest].dhcp.leaseTime", "lease-time-too-long", "The time a device on 'Guests' keeps its address can be 52 weeks (52w) at most, not '53w'."},
	{"a lease time a second past 52 weeks", guestLease("52w1s"),
		"networks[guest].dhcp.leaseTime", "lease-time-too-long", "The time a device on 'Guests' keeps its address can be 52 weeks (52w) at most, not '52w1s'."},
	{"a lease time of 365 days", guestLease("365d"),
		"networks[guest].dhcp.leaseTime", "lease-time-too-long", "The time a device on 'Guests' keeps its address can be 52 weeks (52w) at most, not '365d'."},
	{"a lease time too big to count", guestLease("99999999999999999999w"),
		"networks[guest].dhcp.leaseTime", "lease-time-too-long", "The time a device on 'Guests' keeps its address can be 52 weeks (52w) at most, not '99999999999999999999w'."},
	// 30500568904944 weeks in seconds is 2^64 and 579584 more: counted in
	// 64 bits, it comes round to under 7 days.
	{"a lease time that counts round to under 7 days", guestLease("30500568904944w"),
		"networks[guest].dhcp.leaseTime", "lease-time-too-long", "The time a device on 'Guests' keeps its address can be 52 weeks (52w) at most, not '30500568904944w'."},

	// The internet port and the network ports (Any MikroTik spec D1): a row
	// per rule, against the document's own part.
	{"the internet on a port the router lacks", func(d *Document) { d.WAN.Interface = "ether9" },
		"wan.interface", "internet-port-not-on-router", "This router has no port called 'ether9', so the internet can't come in on it."},
	{"a port the router's networks can't use", func(d *Document) { d.Networks[0].Ports = append(d.Networks[0].Ports, "ether9") },
		"networks[main].ports[ether9]", "port-not-on-router",
		"This router has no port called 'ether9', so no network can use it."},
	{"a band with no radio", func(d *Document) { delete(d.Router.Hardware.Radios, "5g") },
		"wifi.radios[5g]", "radio-not-on-router", "This router has no 5 GHz radio."},
}

// TestCheckRejects runs every row of the strict table through Check, as
// TestValidateRejects runs the rule table through Validate: each row's
// problem at exactly its path, under exactly its rule, in exactly its words.
// A row's rule is one Validate does not raise there, because Validate never
// tightens (spec §2.1), and its sentence never carries the character it
// refuses to a screen.
func TestCheckRejects(t *testing.T) {
	for _, c := range strictCases {
		t.Run(c.name, func(t *testing.T) {
			prevURL, prevKey, prevFeed := CuratedURL, CatalogueKey, KnownThreatFeed
			t.Cleanup(func() { CuratedURL, CatalogueKey, KnownThreatFeed = prevURL, prevKey, prevFeed })
			d := loadFixture(t)
			c.mutate(d)
			for _, p := range Validate(d) {
				if p.Path == c.path && p.Rule == c.rule {
					t.Fatalf("Validate raises %s at %q: a strict rule belongs to Check alone, because Validate never tightens", c.rule, c.path)
				}
			}
			problems := Check(d)
			for _, p := range problems {
				if !ruleIDPattern.MatchString(p.Rule) {
					t.Errorf("%q: rule %q is not a kebab-case id", p.Path, p.Rule)
				}
				if indexPath.MatchString(p.Path) {
					t.Errorf("%q: the path names a list entry by its position", p.Path)
				}
				if !strings.HasSuffix(p.Message, ".") {
					t.Errorf("%q: %q does not end a sentence", p.Path, p.Message)
				}
				for _, bad := range []string{"%!", `"`, "VPN", "WireGuard", "wireguard", "RouterOS"} {
					if strings.Contains(p.Message, bad) {
						t.Errorf("%q: %q carries %q", p.Path, p.Message, bad)
					}
				}
			}
			for _, p := range problems {
				if p.Path == c.path && p.Rule == c.rule {
					if p.Message != c.message {
						t.Errorf("%q [%s] says\n\t%q\nwant\n\t%q", c.path, c.rule, p.Message, c.message)
					}
					if strings.IndexFunc(p.Message, control) >= 0 || !utf8.ValidString(p.Message) {
						t.Errorf("%q [%s]: the sentence carries what the rule refuses: %q", c.path, c.rule, p.Message)
					}
					return
				}
			}
			t.Errorf("no %s problem at %q; Check raised:%s", c.rule, c.path, describeQuoted(problems))
		})
	}
}

// TestCheckIsValidateThenTheStrictTier pins spec §2.1: Check is Validate's
// problems, first and all of them, then the strict tier's.
func TestCheckIsValidateThenTheStrictTier(t *testing.T) {
	d := loadFixture(t)
	d.Networks[1].DHCP.LeaseTime = ""
	d.Router.Identity = "home\trouter"
	var got []string
	for _, p := range Check(d) {
		got = append(got, p.Path+" ["+p.Rule+"]")
	}
	want := []string{"networks[guest].dhcp.leaseTime [lease-time-required]", "router.identity [text-control]"}
	if !slices.Equal(got, want) {
		t.Errorf("Check = %q, want %q", got, want)
	}
}

// TestIntroducedComparesThePathTheRuleAndTheValue pins spec §2.1 ⚑7, a test
// per term: a problem is introduced unless the document the write started
// from has the same problem — the same path, the same rule and the same
// value. The sentence is not compared, and each problem found stands for one
// problem only.
func TestIntroducedComparesThePathTheRuleAndTheValue(t *testing.T) {
	was := Problem{Path: "networks[guest].name", Rule: "text-control",
		Message: "The name of the network 'Guests'" + hidden, value: "Guests\t"}
	with := func(edit func(p *Problem)) Problem {
		p := was
		edit(&p)
		return p
	}
	for _, c := range []struct {
		name          string
		before, after []Problem
		want          int
	}{
		{"the same problem", []Problem{was}, []Problem{was}, 0},
		{"the same problem in other words", []Problem{was},
			[]Problem{with(func(p *Problem) { p.Message = "The name of the network 'Visitors'" + hidden })}, 0},
		{"another value", []Problem{was}, []Problem{with(func(p *Problem) { p.value = "Guests\n" })}, 1},
		{"another path", []Problem{was}, []Problem{with(func(p *Problem) { p.Path = "networks[main].name" })}, 1},
		{"another rule", []Problem{was}, []Problem{with(func(p *Problem) { p.Rule = "text-utf8" })}, 1},
		{"a second copy of the problem", []Problem{was}, []Problem{was, was}, 1},
		{"the problem mended", []Problem{was}, nil, 0},
		{"nothing to start from", nil, []Problem{was}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Introduced(c.before, c.after); len(got) != c.want {
				t.Errorf("Introduced = %d problems%s, want %d", len(got), describeQuoted(got), c.want)
			}
		})
	}
}

// changeCases pins strict on change (spec §2.1, ⚑7, §6.2): a write is
// refused for the problems it brings, never for one it finds. start makes the
// document the write started from out of the hap-ax3-home fixture; write is
// the write's own change, made to a copy of it; refused is every problem
// CheckChange answers, as "path [rule]", in order. A row that expects nothing
// must start from a document that has a problem, or it proves nothing. A task
// that adds a rule to the strict tier adds a row here for an edit beside a
// value its rule grandfathers.
var changeCases = []struct {
	name         string
	start, write func(d *Document)
	refused      []string
}{
	{"an edit beside a grandfathered value is saved",
		func(d *Document) { d.Networks[1].Name = "Guests\t" },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a write that brings a problem is refused",
		func(*Document) {},
		func(d *Document) { d.Networks[1].Name = "Guests\t" },
		[]string{"networks[guest].name [text-control]"}},
	{"a refused value changed to another refused value is refused",
		func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "correct horse\tbattery" },
		func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "correct horse\tstaple" },
		[]string{"wifi.ssids[home].passphrase [text-control]"}},
	{"renaming the network a grandfathered value is in is saved",
		func(d *Document) { d.Networks[1].DHCP.LeaseTime = "4h\t" },
		func(d *Document) { d.Networks[1].Name = "Visitors" },
		nil},
	{"deleting the network before a grandfathered value is saved",
		func(d *Document) {
			things := d.Networks[1]
			things.Key, things.Name, things.VLAN, things.Ports = "things", "Things", 30, nil
			things.Subnet, things.Gateway = "192.168.30.0/24", "192.168.30.1"
			things.DHCP.RangeStart, things.DHCP.RangeEnd = "192.168.30.100", "192.168.30.200"
			d.Networks = []Network{d.Networks[0], things, d.Networks[1]}
			d.Networks[2].Name = "Guests\t"
		},
		func(d *Document) { d.Networks = slices.Delete(d.Networks, 1, 2) },
		nil},
	{"Validate's problems refuse even when the write found them",
		func(d *Document) { d.Networks[1].DHCP.LeaseTime = "" },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		[]string{"networks[guest].dhcp.leaseTime [lease-time-required]"}},
	// The value lists: an edit beside each rule's grandfathered value is
	// saved, and a refused value changed to another is refused. The value of
	// one country for every radio is both countries, so moving either radio
	// to a third country is a change of its own.
	{"an edit beside no time zone is saved",
		func(d *Document) { d.Router.Timezone = "" },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a time zone the router doesn't know is saved",
		func(d *Document) { d.Router.Timezone = "London" },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a time zone changed to another the router doesn't know is refused",
		func(d *Document) { d.Router.Timezone = "London" },
		func(d *Document) { d.Router.Timezone = "Paris" },
		[]string{"router.timezone [time-zone-unknown]"}},
	{"an edit beside no country is saved",
		func(d *Document) { inCountry(d, "") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a country the router doesn't know is saved",
		func(d *Document) { inCountry(d, "UK") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside Superchannel is saved",
		func(d *Document) { inCountry(d, "Superchannel") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside radios in two countries is saved",
		func(d *Document) { setRadio(d, "5g", "country", "Germany") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a country changed to another the router doesn't know is refused",
		func(d *Document) { inCountry(d, "UK") },
		func(d *Document) { inCountry(d, "Britain") },
		[]string{"wifi.radios[2g].country [country-unknown]", "wifi.radios[5g].country [country-unknown]"}},
	{"moving the radio that differs to a third country is refused",
		func(d *Document) { setRadio(d, "5g", "country", "Germany") },
		func(d *Document) { setRadio(d, "5g", "country", "France") },
		[]string{"wifi.radios[5g].country [country-differs]"}},
	{"moving the other radio to a third country is refused",
		func(d *Document) { setRadio(d, "5g", "country", "Germany") },
		func(d *Document) { setRadio(d, "2g", "country", "France") },
		[]string{"wifi.radios[5g].country [country-differs]"}},
	// The radio grammar: an edit beside each rule's grandfathered value is
	// saved, and a refused value changed to another is refused. No width has
	// one value only, so it has no second row.
	{"an edit beside no channel width is saved",
		func(d *Document) { setRadio(d, "2g", "channelWidth", "") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a width the radio doesn't have is saved",
		func(d *Document) { setRadio(d, "2g", "channelWidth", "20/40/80mhz") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a width the radio doesn't have changed to another is refused",
		func(d *Document) { setRadio(d, "2g", "channelWidth", "20/40/80mhz") },
		func(d *Document) { setRadio(d, "2g", "channelWidth", "40mhz") },
		[]string{"wifi.radios[2g].channelWidth [channel-width-unknown]"}},
	{"an edit beside a width its channel doesn't run is saved",
		func(d *Document) { setRadio(d, "5g", "channel", "5865") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a width its channel doesn't run changed to another it doesn't run is refused",
		func(d *Document) { setRadio(d, "5g", "channel", "5865") },
		func(d *Document) { setRadio(d, "5g", "channelWidth", "20/40mhz") },
		[]string{"wifi.radios[5g].channelWidth [channel-width-unavailable]"}},
	{"a width moved to another channel that doesn't run it is refused",
		func(d *Document) { setRadio(d, "5g", "channel", "5865") },
		func(d *Document) { setRadio(d, "5g", "channel", "5845") },
		[]string{"wifi.radios[5g].channelWidth [channel-width-unavailable]"}},
	{"an edit beside a channel number is saved",
		func(d *Document) { setRadio(d, "2g", "channel", "6") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a channel number changed to another is refused",
		func(d *Document) { setRadio(d, "2g", "channel", "6") },
		func(d *Document) { setRadio(d, "2g", "channel", "11") },
		[]string{"wifi.radios[2g].channel [channel-number]"}},
	{"an edit beside a channel the radio can't use is saved",
		func(d *Document) { setRadio(d, "2g", "channel", "5180") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a channel the radio can't use changed to another is refused",
		func(d *Document) { setRadio(d, "2g", "channel", "5180") },
		func(d *Document) { setRadio(d, "2g", "channel", "5200") },
		[]string{"wifi.radios[2g].channel [channel-unknown]"}},
	{"an edit beside a power that isn't a plain whole number is saved",
		func(d *Document) { setRadio(d, "5g", "txPower", "017") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a power that isn't a plain whole number changed to another is refused",
		func(d *Document) { setRadio(d, "5g", "txPower", "017") },
		func(d *Document) { setRadio(d, "5g", "txPower", "-1") },
		[]string{"wifi.radios[5g].txPower [tx-power-format]"}},
	{"an edit beside a power past 40 is saved",
		func(d *Document) { setRadio(d, "5g", "txPower", "41") },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a power past 40 changed to another is refused",
		func(d *Document) { setRadio(d, "5g", "txPower", "41") },
		func(d *Document) { setRadio(d, "5g", "txPower", "42") },
		[]string{"wifi.radios[5g].txPower [tx-power-range]"}},
	{"an edit beside a subnet written with host bits is saved",
		guestAddresses("192.168.20.5/24", "192.168.20.1", "192.168.20.100", "192.168.20.254"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a subnet written with host bits changed to another is refused",
		guestAddresses("192.168.20.5/24", "192.168.20.1", "192.168.20.100", "192.168.20.254"),
		func(d *Document) { d.Networks[1].Subnet = "192.168.20.6/24" },
		[]string{"networks[guest].subnet [network-subnet-host-bits]"}},
	// The overlap is the remote-access range's problem, whichever side
	// moved, and its value is the range: the network's name is only words.
	{"a network moved onto the remote-access range is refused",
		func(*Document) {},
		guestAddresses("10.44.0.0/24", "10.44.0.1", "10.44.0.100", "10.44.0.254"),
		[]string{"vpn.wireguard.subnet [remote-access-subnet-overlap]"}},
	{"renaming a network the remote-access range overlaps is saved",
		remoteAccess("192.168.88.0/24", "192.168.88.2/32"),
		func(d *Document) { d.Networks[0].Name = "House" },
		nil},
	// An edit beside each value the validation report's §4.2 names is saved
	// (spec §6.2). A problem in a list is named by its item's key or its
	// value, never by its place, so where the value is in a list the edit
	// puts a new item in front of it.
	{"an edit beside a rule naming a range written with host bits is saved",
		ruleTarget("cidr", "10.1.2.3/8"),
		func(d *Document) {
			ssh := Rule{Key: "no-ssh", Name: "No SSH anywhere", Enabled: true, Action: "block",
				Target: Target{Type: "port", Value: "22", Protocol: "tcp"}, Scope: Scope{Type: "all"}, Direction: "outbound"}
			d.Rules = append([]Rule{ssh}, d.Rules...)
		},
		nil},
	{"an edit beside a remote-access range written with host bits is saved",
		remoteAccess("10.44.0.5/24", "10.44.0.2/32"),
		func(d *Document) {
			d.VPN.WireGuard.Peers = append(d.VPN.WireGuard.Peers, Peer{Key: "ajay-laptop", Name: "Ajay's laptop",
				PublicKey: "qPeerPublicKeyBase64ForTestsOnly00000000000=", Address: "10.44.0.3/32", CreatedAt: "2026-09-27T00:00:00Z"})
		},
		nil},
	{"an edit beside a place to manage the router from written with host bits is saved",
		func(d *Document) { d.Security.ManagementSources = []string{"10.9.8.7/24"} },
		func(d *Document) {
			d.Security.ManagementSources = append([]string{"192.168.88.0/24"}, d.Security.ManagementSources...)
		},
		nil},
	{"an edit beside a lookup server with a zone is saved",
		func(d *Document) { d.DNS.Upstream = Upstream{Mode: "plain", Servers: []string{"fe80::1%x,6.6.6.6"}} },
		func(d *Document) { d.DNS.Upstream.Servers = append([]string{"9.9.9.9"}, d.DNS.Upstream.Servers...) },
		nil},
	// The names: an edit beside a value each set of rules grandfathers is
	// saved, and a refused value changed to another is refused. Two records
	// under one name are one problem whose value is both addresses, so moving
	// either record while both are there is a change of its own.
	{"an edit beside a rule's website with a * is saved",
		ruleWebsite("*.tiktok.com"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a rule's website with a * changed to another is refused",
		ruleWebsite("*.tiktok.com"),
		ruleWebsite("*.tiktok.net"),
		[]string{"rules[no-tiktok-kids].target.value [rule-domain-wildcard]"}},
	{"an edit beside a local name the router can't take is saved",
		localName("nas.home!"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside two records under one name is saved",
		secondRecord("nas.home", "192.168.88.11"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"moving the second of two records under one name is refused",
		secondRecord("nas.home", "192.168.88.11"),
		func(d *Document) { d.DNS.LocalRecords[1].Address = "192.168.88.12" },
		[]string{"dns.localRecords[nas.home].name [local-record-duplicate]"}},
	{"moving the first of two records under one name is refused",
		secondRecord("nas.home", "192.168.88.11"),
		func(d *Document) { d.DNS.LocalRecords[0].Address = "192.168.88.12" },
		[]string{"dns.localRecords[nas.home].name [local-record-duplicate]"}},
	{"an edit beside a router's name of 65 plain letters is saved",
		func(d *Document) { d.Router.Identity = strings.Repeat("a", 65) },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a Wi-Fi password with an accent is saved",
		func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "café au lait" },
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a Wi-Fi password with an accent changed to another is refused",
		func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "café au lait" },
		func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "café crème" },
		[]string{"wifi.ssids[home].passphrase [wifi-password-ascii]"}},
	{"an edit beside a rule's port with a plus sign is saved",
		telnetPorts("+80"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a rule's port with a plus sign changed to another is refused",
		telnetPorts("+80"),
		telnetPorts("+81"),
		[]string{"rules[no-telnet].target.value [rule-ports-form]"}},
	// A website allow's times and scope (O5): an edit beside either is saved,
	// and so is renaming the rule; changing the days, either time or who it
	// is for is refused, and so is turning a rule that has times and a scope
	// into a website allow.
	{"an edit beside a website allow with times is saved",
		allowTikTok(func(r *Rule) { r.Scope, r.Schedule = Scope{Type: "all"}, weekdayAfternoons() }),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"renaming a website allow for some devices is saved",
		allowTikTok(func(*Rule) {}),
		func(d *Document) { d.Rules[0].Name = "TikTok after all" },
		nil},
	{"a website allow's days changed are refused",
		allowTikTok(func(r *Rule) { r.Scope, r.Schedule = Scope{Type: "all"}, weekdayAfternoons() }),
		func(d *Document) { d.Rules[0].Schedule.Days = []string{"sat", "sun"} },
		[]string{"rules[no-tiktok-kids].schedule [rule-website-allow-times]"}},
	{"a website allow's start time changed is refused",
		allowTikTok(func(r *Rule) { r.Scope, r.Schedule = Scope{Type: "all"}, weekdayAfternoons() }),
		func(d *Document) { d.Rules[0].Schedule.From = "15:00" },
		[]string{"rules[no-tiktok-kids].schedule [rule-website-allow-times]"}},
	{"a website allow's end time changed is refused",
		allowTikTok(func(r *Rule) { r.Scope, r.Schedule = Scope{Type: "all"}, weekdayAfternoons() }),
		func(d *Document) { d.Rules[0].Schedule.To = "19:00" },
		[]string{"rules[no-tiktok-kids].schedule [rule-website-allow-times]"}},
	{"a website allow moved to another device is refused",
		allowTikTok(func(r *Rule) { r.Scope = Scope{Type: "device", Ref: "kids-ipad"} }),
		func(d *Document) { d.Rules[0].Scope.Ref = "old-tv" },
		[]string{"rules[no-tiktok-kids].scope [rule-website-allow-scope]"}},
	{"a block with times for some devices turned into an allow is refused",
		func(d *Document) { d.Rules[0].Schedule = weekdayAfternoons() },
		func(d *Document) { d.Rules[0].Action = "allow" },
		[]string{"rules[no-tiktok-kids].schedule [rule-website-allow-times]", "rules[no-tiktok-kids].scope [rule-website-allow-scope]"}},
	{"an edit beside a lease time of 53 weeks is saved",
		guestLease("53w"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a lease time too long changed to another is refused",
		guestLease("53w"),
		func(d *Document) { d.Networks[1].DHCP.LeaseTime = "54w" },
		[]string{"networks[guest].dhcp.leaseTime [lease-time-too-long]"}},
	{"an edit beside a name for remote access with a port is saved",
		ownName("home.example.com:51820"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	// The reserved addresses: an edit beside each rule's grandfathered value
	// is saved, and a gateway moved from one reserved address to the other is
	// refused.
	{"an edit beside a subnet of 2 addresses is saved",
		guestAddresses("192.168.20.0/31", "192.168.20.0", "192.168.20.1", "192.168.20.1"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a gateway on the subnet's first address is saved",
		guestAddresses("192.168.20.0/24", "192.168.20.0", "192.168.20.100", "192.168.20.254"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"a gateway moved from the subnet's first address to its last is refused",
		guestAddresses("192.168.20.0/24", "192.168.20.0", "192.168.20.100", "192.168.20.254"),
		func(d *Document) { d.Networks[1].Gateway = "192.168.20.255" },
		[]string{"networks[guest].gateway [network-gateway-reserved]"}},
	{"an edit beside addresses handed out from the subnet's first address is saved",
		guestAddresses("192.168.20.0/24", "192.168.20.254", "192.168.20.0", "192.168.20.10"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside addresses handed out up to the subnet's last address is saved",
		guestAddresses("192.168.20.0/24", "192.168.20.1", "192.168.20.200", "192.168.20.255"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a remote-access device on the range's first address is saved",
		remoteAccess("10.44.0.0/24", "10.44.0.0/32"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a remote-access device on the router's own address is saved",
		remoteAccess("10.44.0.0/24", "10.44.0.1/32"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a device on its network's first address is saved",
		fixedAddress(0, "192.168.88.0"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside a device on its network's gateway is saved",
		fixedAddress(0, "192.168.88.1"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	{"an edit beside two devices on one fixed address is saved",
		fixedAddress(1, "192.168.88.50"),
		func(d *Document) { d.Networks[0].DHCP.LeaseTime = "2d" },
		nil},
	// Each rule's value moved to another value the same rule refuses is
	// refused.
	{"a subnet of 2 addresses moved to another is refused",
		guestAddresses("192.168.20.0/31", "192.168.20.0", "192.168.20.1", "192.168.20.1"),
		guestAddresses("192.168.20.4/31", "192.168.20.4", "192.168.20.5", "192.168.20.5"),
		[]string{"networks[guest].subnet [network-subnet-size]"}},
	{"addresses handed out from the first address of a smaller subnet are refused",
		guestAddresses("192.168.20.0/24", "192.168.20.254", "192.168.20.0", "192.168.20.10"),
		guestAddresses("192.168.20.128/25", "192.168.20.254", "192.168.20.128", "192.168.20.138"),
		[]string{"networks[guest].dhcp.rangeStart [dhcp-range-start-reserved]"}},
	{"addresses handed out up to the last address of a smaller subnet are refused",
		guestAddresses("192.168.20.0/24", "192.168.20.1", "192.168.20.200", "192.168.20.255"),
		guestAddresses("192.168.20.0/25", "192.168.20.1", "192.168.20.100", "192.168.20.127"),
		[]string{"networks[guest].dhcp.rangeEnd [dhcp-range-end-reserved]"}},
	{"a remote-access device moved from the range's first address to its last is refused",
		remoteAccess("10.44.0.0/24", "10.44.0.0/32"),
		remoteAccess("10.44.0.0/24", "10.44.0.255/32"),
		[]string{"vpn.wireguard.peers[ajay-phone].address [remote-access-device-reserved]"}},
	{"a remote-access device moved to the router's own address in a smaller range is refused",
		remoteAccess("10.44.0.0/24", "10.44.0.1/32"),
		remoteAccess("10.44.0.128/25", "10.44.0.129/32"),
		[]string{"vpn.wireguard.peers[ajay-phone].address [remote-access-device-gateway]"}},
	{"a device moved from its network's first address to its last is refused",
		fixedAddress(0, "192.168.88.0"),
		fixedAddress(0, "192.168.88.255"),
		[]string{"devices[kids-ipad].reservedIp [device-address-reserved]"}},
	{"a device moved from one network's gateway to another's is refused",
		fixedAddress(0, "192.168.88.1"),
		fixedAddress(0, "192.168.20.1"),
		[]string{"devices[kids-ipad].reservedIp [device-address-gateway]"}},
	{"two devices on one fixed address, moved together onto another, are refused",
		fixedAddress(1, "192.168.88.50"),
		func(d *Document) { d.Devices[0].ReservedIP, d.Devices[1].ReservedIP = "192.168.88.60", "192.168.88.60" },
		[]string{"devices[old-tv].reservedIp [device-address-duplicate]"}},
}

func TestCheckChange(t *testing.T) {
	for _, c := range changeCases {
		t.Run(c.name, func(t *testing.T) {
			before, after := loadFixture(t), loadFixture(t)
			c.start(before)
			c.start(after)
			c.write(after)
			if len(c.refused) == 0 && len(Check(after)) == 0 {
				t.Fatal("the document has no problem to grandfather, so the row proves nothing")
			}
			var got []string
			for _, p := range CheckChange(before, after) {
				got = append(got, p.Path+" ["+p.Rule+"]")
			}
			if !slices.Equal(got, c.refused) {
				t.Errorf("CheckChange refuses %q, want %q", got, c.refused)
			}
		})
	}
}

// TestCheckChangeWithNothingToStartFromIsCheck: a write with no document to
// start from has nothing to grandfather, so it is refused for every problem
// Check finds.
func TestCheckChangeWithNothingToStartFromIsCheck(t *testing.T) {
	d := loadFixture(t)
	d.Networks[1].DHCP.LeaseTime = ""
	d.Router.Identity = "home\trouter"
	if got, want := describeQuoted(CheckChange(nil, d)), describeQuoted(Check(d)); got != want || want == "" {
		t.Errorf("CheckChange(nil, d) =%s\nwant Check's%s", got, want)
	}
}
