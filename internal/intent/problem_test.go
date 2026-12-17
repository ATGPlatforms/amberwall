package intent

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestAProblemKeepsItsPathWhenAnEarlierNetworkIsDeleted pins the key-based
// path (spec §2.1, §6.2). A problem is named by the keys on the way to it,
// never by position, so deleting an earlier network cannot move a later
// network's problem — which is what lets a write tell a problem it brought
// from one that was already there (⚑7).
func TestAProblemKeepsItsPathWhenAnEarlierNetworkIsDeleted(t *testing.T) {
	d := loadFixture(t)
	things := d.Networks[1] // a copy of the guest network, on its own VLAN and subnet
	things.Key, things.Name, things.VLAN, things.Ports = "things", "Things", 30, nil
	things.Subnet, things.Gateway = "192.168.30.0/24", "192.168.30.1"
	things.DHCP.RangeStart, things.DHCP.RangeEnd = "192.168.30.100", "192.168.30.200"
	d.Networks = []Network{d.Networks[0], things, d.Networks[1]}
	d.Networks[2].DHCP.LeaseTime = ""

	paths := func() []string {
		var out []string
		for _, p := range Validate(d) {
			out = append(out, p.Path)
		}
		return out
	}
	want := []string{"networks[guest].dhcp.leaseTime"}
	if got := paths(); !slices.Equal(got, want) {
		t.Fatalf("with three networks, Validate's paths = %q, want %q", got, want)
	}
	d.Networks = slices.Delete(d.Networks, 1, 2)
	if got := paths(); !slices.Equal(got, want) {
		t.Fatalf("with the network before it deleted, Validate's paths = %q, want %q", got, want)
	}
}

// ruleCase is one row of the rule table: a change to the hap-ax3-home
// fixture, and the problem it must raise — exactly where, under which rule,
// in which words. A row may set one of the catalogue hooks (CuratedURL,
// CatalogueKey, KnownThreatFeed); TestValidateRejects puts them back after it.
type ruleCase struct {
	name                string
	mutate              func(d *Document)
	path, rule, message string
}

const (
	keyWords  = "must be 1 to 32 lower-case letters, digits and dashes, starting with a letter or a digit."
	nameBytes = "Letters and digits take 1 byte each; accented letters, other alphabets and emoji take 2 to 4."
	notAKey   = "is not a key Amberwall can use"
	// validKey is 32 bytes once decoded: the fixture's own private key.
	validKey = "dGVzdC1vbmx5LTMyLWJ5dGUtcGxhY2Vob2xkZXIteHg="
)

var (
	longName  = strings.Repeat("a.", 130) + "example"
	longLabel = strings.Repeat("a", 64) + ".example"
)

// ruleCases holds a row for every rule id Validate can raise
// (TestEveryRuleHasARow keeps it complete) and, for every list, a row whose
// path names an entry by its key.
var ruleCases = []ruleCase{
	// The router and the internet connection.
	{"settings that say no ports", func(d *Document) { d.Router.Hardware.Ports = nil },
		"router.hardware.ports", "hardware-ports-required",
		"These settings don't say which ports the router has. Amberwall reads them from the router when it sets the router up."},
	{"a port listed twice", func(d *Document) { d.Router.Hardware.Ports[1] = "ether1" },
		"router.hardware.ports[ether1]", "hardware-port",
		"'ether1' is listed twice among the router's ports."},
	{"a radio line for no band", func(d *Document) {
		d.Router.Hardware.Radios["6g"] = HardwareRadio{Interface: "wifi3", Band: "6ghz-e"}
	}, "router.hardware.radios[6g]", "hardware-radio",
		"There is no '6g' radio: the radios are 2g and 5g."},
	{"a router with no name", func(d *Document) { d.Router.Identity = "" },
		"router.identity", "identity-required", "The router needs a name."},
	{"no internet port", func(d *Document) { d.WAN.Interface = "" },
		"wan.interface", "wan-interface-required", "Say which port the internet comes in on."},
	{"a provider sign-in with nothing given", func(d *Document) { d.WAN.Type = "pppoe" },
		"wan.pppoe", "pppoe-credentials-required", "Signing in to your provider needs the username and password they gave you."},
	{"a provider sign-in with no password", func(d *Document) { d.WAN.Type, d.WAN.PPPoE = "pppoe", &PPPoE{Username: "user@isp"} },
		"wan.pppoe", "pppoe-credentials-required", "Signing in to your provider needs the username and password they gave you."},
	{"a fixed address with nothing given", func(d *Document) { d.WAN.Type = "static" },
		"wan.static", "static-wan-required", "A fixed address needs the address and gateway your provider gave you."},
	{"a fixed address with no size", func(d *Document) {
		d.WAN.Type, d.WAN.Static = "static", &StaticWAN{Address: "203.0.113.5", Gateway: "203.0.113.1"}
	}, "wan.static.address", "static-wan-address", "The fixed address from your provider must be an address and a size, like 203.0.113.5/24, not '203.0.113.5'."},
	{"a provider gateway that is not an address", func(d *Document) {
		d.WAN.Type, d.WAN.Static = "static", &StaticWAN{Address: "203.0.113.5/24", Gateway: "gateway"}
	}, "wan.static.gateway", "static-wan-gateway", "The gateway from your provider must be an address, like 203.0.113.1, not 'gateway'."},
	{"an unknown connection type", func(d *Document) { d.WAN.Type = "cable" },
		"wan.type", "wan-type", "The internet connection must be dhcp (automatic), static (a fixed address) or pppoe (a username and password), not 'cable'."},

	// Networks.
	{"a network key with a space", func(d *Document) { d.Networks[0].Key = "Main Net" },
		"networks[Main Net].key", "key-format", "The network key 'Main Net' " + keyWords},
	{"a network with no key", func(d *Document) { d.Networks[1].Key = "" },
		"networks[#1].key", "key-required", "Every network needs a key: 1 to 32 lower-case letters, digits and dashes, starting with a letter or a digit."},
	{"two networks with one key", func(d *Document) { d.Networks[1].Key = "main" },
		"networks[main].key", "key-duplicate", "Another network already has the key 'main'."},
	{"a network that is neither main nor guest", func(d *Document) { d.Networks[1].Kind = "iot" },
		"networks[guest].kind", "network-kind", "The network 'Guests' must be main or guest, not 'iot'."},
	{"a main network on a VLAN", func(d *Document) { d.Networks[0].VLAN = 5 },
		"networks[main].vlan", "main-network-vlan", "The main network 'Home' must use VLAN 1, not 5."},
	{"a guest network on VLAN 1", func(d *Document) { d.Networks[1].VLAN = 1 },
		"networks[guest].vlan", "guest-network-vlan", "The guest network 'Guests' needs a VLAN from 2 to 4094, not 1."},
	{"two networks on one VLAN", func(d *Document) { d.Networks[1].VLAN = 1 },
		"networks[guest].vlan", "vlan-duplicate", "The network 'Guests' uses VLAN 1, and so does 'Home'."},
	{"a subnet with no size", func(d *Document) { d.Networks[1].Subnet = "192.168.20.0" },
		"networks[guest].subnet", "network-subnet", "The subnet of 'Guests' must be an address and a size, like 192.168.88.0/24, not '192.168.20.0'."},
	{"a gateway that is not an address", func(d *Document) { d.Networks[1].Gateway = "router" },
		"networks[guest].gateway", "network-gateway", "The gateway of 'Guests' must be an address, like 192.168.88.1, not 'router'."},
	{"a gateway outside its subnet", func(d *Document) { d.Networks[1].Gateway = "192.168.21.1" },
		"networks[guest].gateway", "gateway-outside-subnet", "The gateway of 'Guests' must be inside 192.168.20.0/24."},
	{"a first address that is not an address", func(d *Document) { d.Networks[0].DHCP.RangeStart = "start" },
		"networks[main].dhcp.rangeStart", "dhcp-range-start", "The first address to hand out on 'Home' must be an address, like 192.168.88.100, not 'start'."},
	{"a last address that is not an address", func(d *Document) { d.Networks[0].DHCP.RangeEnd = "end" },
		"networks[main].dhcp.rangeEnd", "dhcp-range-end", "The last address to hand out on 'Home' must be an address, like 192.168.88.254, not 'end'."},
	{"a first address outside the subnet", func(d *Document) { d.Networks[0].DHCP.RangeStart = "192.168.87.100" },
		"networks[main].dhcp.rangeStart", "dhcp-range-start-outside", "The first address to hand out on 'Home' must be inside 192.168.88.0/24."},
	{"a last address outside the subnet", func(d *Document) { d.Networks[0].DHCP.RangeEnd = "192.168.89.5" },
		"networks[main].dhcp.rangeEnd", "dhcp-range-end-outside", "The last address to hand out on 'Home' must be inside 192.168.88.0/24."},
	{"a range that runs backwards", func(d *Document) {
		d.Networks[0].DHCP.RangeStart, d.Networks[0].DHCP.RangeEnd = "192.168.88.200", "192.168.88.100"
	}, "networks[main].dhcp", "dhcp-range-order", "The first address to hand out on 'Home' must come before the last one."},
	{"a gateway inside the range", func(d *Document) { d.Networks[0].Gateway = "192.168.88.150" },
		"networks[main].gateway", "gateway-in-dhcp-range", "The gateway of 'Home' must be outside the addresses it hands out."},
	{"no lease time", func(d *Document) { d.Networks[1].DHCP.LeaseTime = "" },
		"networks[guest].dhcp.leaseTime", "lease-time-required", "Say how long a device on 'Guests' keeps its address, like 1d or 4h."},
	{"overlapping subnets", func(d *Document) { d.Networks[1].Subnet = "192.168.88.128/25" },
		"networks[guest].subnet", "subnet-overlap", "The subnet of 'Guests' overlaps 'Home' (192.168.88.0/24): two networks can't share addresses."},
	{"a port on two networks", func(d *Document) { d.Networks[1].Ports = []string{"ether2"} },
		"networks[guest].ports[ether2]", "port-duplicate", "ether2 is already on 'Home'."},
	// Ruling R50: the manager refuses this on every UI path, but a
	// hand-edited YAML through PUT /draft used to walk straight past it.
	{"the internet port on the main network", func(d *Document) { d.Networks[0].Ports = append(d.Networks[0].Ports, "ether1") },
		"networks[main].ports[ether1]", "port-is-internet", "ether1 is the internet port and can never be part of a network."},
	{"the internet port on a guest network", func(d *Document) { d.Networks[1].Ports = []string{"ether1"} },
		"networks[guest].ports[ether1]", "port-is-internet", "ether1 is the internet port and can never be part of a network."},
	{"two main networks", func(d *Document) { d.Networks[1].Kind = "main" },
		"networks", "main-network-count", "There must be exactly one main network, not 2."},

	// Groups.
	{"a group key with a space", func(d *Document) {
		d.Groups[0].Key, d.Devices[0].Group, d.Rules[0].Scope.Ref = "Kids Group", "Kids Group", "Kids Group"
	}, "groups[Kids Group].key", "key-format", "The group key 'Kids Group' " + keyWords},
	{"two groups with one key", func(d *Document) { d.Groups = append(d.Groups, Group{Key: "kids", Name: "Kids again"}) },
		"groups[kids].key", "key-duplicate", "Another group already has the key 'kids'."},

	// Wi-Fi.
	{"a radio nobody has", func(d *Document) { d.Wifi.Radios["6g"] = d.Wifi.Radios["5g"] },
		"wifi.radios[6g]", "radio-band", "There is no '6g' radio: the radios are 2g and 5g."},
	{"a Wi-Fi network key with a capital", func(d *Document) { d.Wifi.SSIDs[0].Key = "Home" },
		"wifi.ssids[Home].key", "key-format", "The Wi-Fi network key 'Home' " + keyWords},
	{"a Wi-Fi network with no name", func(d *Document) { d.Wifi.SSIDs[1].Name = "" },
		"wifi.ssids[guest].name", "wifi-name-required", "The Wi-Fi network 'guest' needs a name."},
	// 17 characters, 34 bytes: the rule counts bytes, and the sentence says so.
	{"a Wi-Fi name over 32 bytes", func(d *Document) { d.Wifi.SSIDs[0].Name = strings.Repeat("é", 17) },
		"wifi.ssids[home].name", "wifi-name-length", "A Wi-Fi name must be 1 to 32 bytes, and '" + strings.Repeat("é", 17) + "' is 34. " + nameBytes},
	{"a short Wi-Fi password", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "short" },
		"wifi.ssids[home].passphrase", "wifi-password-length", "The Wi-Fi password for 'MyHome' must be 8 to 63 characters."},
	{"an unknown Wi-Fi security", func(d *Document) { d.Wifi.SSIDs[0].Security = "wep" },
		"wifi.ssids[home].security", "wifi-security", "The Wi-Fi network 'MyHome' must use wpa2, wpa3 or wpa2-wpa3 security, not 'wep'."},
	{"a Wi-Fi network for a missing network", func(d *Document) { d.Wifi.SSIDs[1].Network = "iot" },
		"wifi.ssids[guest].network", "wifi-network-unknown", "The Wi-Fi network 'MyHome-Guest' is for the network 'iot', which doesn't exist."},
	{"a Wi-Fi network on no band", func(d *Document) { d.Wifi.SSIDs[0].Bands = nil },
		"wifi.ssids[home].bands", "wifi-bands-required", "The Wi-Fi network 'MyHome' needs at least one band: 2g, 5g or both."},
	{"an unknown band", func(d *Document) { d.Wifi.SSIDs[0].Bands = []string{"6g"} },
		"wifi.ssids[home].bands[6g]", "wifi-band-unknown", "The Wi-Fi network 'MyHome' names the band '6g': the bands are 2g and 5g."},
	{"a band with no radio", func(d *Document) { delete(d.Wifi.Radios, "5g") },
		"wifi.ssids[home].bands[5g]", "wifi-band-no-radio", "The Wi-Fi network 'MyHome' is on 5 GHz, but the 5 GHz radio has no settings."},

	// Where lookups go.
	{"an unknown provider", func(d *Document) { d.DNS.Upstream.Provider = "google" },
		"dns.upstream.provider", "dns-provider", "Encrypted lookups must go to quad9, cloudflare, mullvad or custom, not 'google'."},
	{"an address you give that is not https", func(d *Document) {
		d.DNS.Upstream = Upstream{Mode: "doh", Provider: "custom", URL: "http://dns.example/q", Servers: []string{"9.9.9.9"}}
	}, "dns.upstream.url", "dns-custom-url", "Encrypted lookups to an address you give need an https:// address, not 'http://dns.example/q'."},
	{"an address you give with no bootstrap", func(d *Document) {
		d.DNS.Upstream = Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example/dns-query"}
	}, "dns.upstream.servers", "dns-custom-bootstrap", "Encrypted lookups to an address you give also need bootstrap addresses, like 9.9.9.9."},
	{"plain lookups with no server", func(d *Document) { d.DNS.Upstream = Upstream{Mode: "plain"} },
		"dns.upstream.servers", "dns-plain-servers", "Plain lookups need at least one server address, like 9.9.9.9."},
	{"an unknown lookup mode", func(d *Document) { d.DNS.Upstream.Mode = "tls" },
		"dns.upstream.mode", "dns-mode", "Lookups must be doh (encrypted) or plain, not 'tls'."},
	{"a server that is not an address", func(d *Document) {
		d.DNS.Upstream = Upstream{Mode: "plain", Servers: []string{"9.9.9.9", "dns.example"}}
	}, "dns.upstream.servers[dns.example]", "dns-server-address", "Lookup servers must be addresses, like 9.9.9.9, not 'dns.example'."},

	// Blocklists.
	{"a blocklist key with capitals", func(d *Document) { d.DNS.Adlists[0].Key = "HaGeZi" },
		"dns.adlists[HaGeZi].key", "key-format", "The blocklist key 'HaGeZi' " + keyWords},
	{"a blocklist that is not https", func(d *Document) {
		d.DNS.Adlists = []Adlist{{Key: "one", URL: "http://lists.example/x.txt", Enabled: true}}
	}, "dns.adlists[one].url", "blocklist-url-https", "The blocklist 'one' needs an https:// address, not 'http://lists.example/x.txt'."},
	{"a blocklist key kept for something else", func(d *Document) {
		CatalogueKey = func(key string) bool { return key == "doh-resolvers-v4" }
		d.DNS.Adlists = []Adlist{{Key: "doh-resolvers-v4", URL: "https://elsewhere.example/x.txt", Enabled: true}}
	}, "dns.adlists[doh-resolvers-v4].key", "blocklist-key-reserved", "'doh-resolvers-v4' is the name of a list Amberwall keeps for something else: give this blocklist another key."},
	{"a curated blocklist at another address", func(d *Document) {
		CuratedURL = func(key string) (string, bool) {
			return "https://lists.example/hagezi/light.txt", key == "hagezi-light"
		}
		d.DNS.Adlists = []Adlist{{Key: "hagezi-light", URL: "https://elsewhere.example/l.txt", Enabled: true}}
	}, "dns.adlists[hagezi-light].url", "blocklist-curated-url", "The blocklist 'hagezi-light' is one Amberwall ships, so its address stays the one Amberwall gives it (https://lists.example/hagezi/light.txt)."},
	{"two blocklists at one address", func(d *Document) {
		d.DNS.Adlists = []Adlist{
			{Key: "one", URL: "https://lists.example/x.txt", Enabled: true},
			{Key: "two", URL: "https://lists.example/x.txt", Enabled: true},
		}
	}, "dns.adlists[two].url", "blocklist-url-duplicate", "The blocklist 'two' has the same address as another blocklist."},

	// Blocked and allowed names.
	{"an empty blocked name", func(d *Document) { d.DNS.BlockedDomains = []DomainRef{{Domain: ""}} },
		"dns.blockedDomains[#0].domain", "domain-required", "A name on the blocked list is empty: give a name like example.com."},
	{"an empty allowed name", func(d *Document) { d.DNS.AllowedDomains = []DomainRef{{Domain: ""}} },
		"dns.allowedDomains[#0].domain", "domain-required", "A name on the allowed list is empty: give a name like example.com."},
	// domainPattern constrains the alphabet but not the length, so these two
	// are the only rules that stop a name no DNS server would answer reaching
	// /ip/dns/static and the aw:dns:block:<domain> identity.
	{"a blocked name longer than a name may be", func(d *Document) { d.DNS.BlockedDomains = []DomainRef{{Domain: longName}} },
		"dns.blockedDomains[" + longName + "].domain", "domain-too-long", "A name on the blocked list is longer than 253 characters, the most a name can have."},
	{"an allowed name with a part longer than 63", func(d *Document) { d.DNS.AllowedDomains = []DomainRef{{Domain: longLabel}} },
		"dns.allowedDomains[" + longLabel + "].domain", "domain-label-too-long", "'" + longLabel + "' on the allowed list has a part longer than 63 characters, the most a part between dots can have."},
	{"a blocked name with capitals", func(d *Document) { d.DNS.BlockedDomains = []DomainRef{{Domain: "Example.com"}} },
		"dns.blockedDomains[Example.com].domain", "domain-format", "'Example.com' on the blocked list must be a lower-case name like example.com, with no dot at the start or the end."},
	{"a blocked name with a leading dot", func(d *Document) { d.DNS.BlockedDomains = []DomainRef{{Domain: ".example.com"}} },
		"dns.blockedDomains[.example.com].domain", "domain-format", "'.example.com' on the blocked list must be a lower-case name like example.com, with no dot at the start or the end."},
	{"a blocked name with a trailing dot", func(d *Document) { d.DNS.BlockedDomains = []DomainRef{{Domain: "example.com."}} },
		"dns.blockedDomains[example.com.].domain", "domain-format", "'example.com.' on the blocked list must be a lower-case name like example.com, with no dot at the start or the end."},
	{"a blocked name that is a web address", func(d *Document) { d.DNS.BlockedDomains = []DomainRef{{Domain: "https://example.com/ads"}} },
		"dns.blockedDomains[https://example.com/ads].domain", "domain-format", "'https://example.com/ads' on the blocked list must be a lower-case name like example.com, with no dot at the start or the end."},
	{"an allowed name with a part starting with a dash", func(d *Document) { d.DNS.AllowedDomains = []DomainRef{{Domain: "-bad.example.com"}} },
		"dns.allowedDomains[-bad.example.com].domain", "domain-format", "'-bad.example.com' on the allowed list must be a lower-case name like example.com, with no dot at the start or the end."},
	{"a name blocked twice", func(d *Document) {
		d.DNS.BlockedDomains = []DomainRef{{Domain: "example.net"}, {Domain: "example.net"}}
	}, "dns.blockedDomains[example.net].domain", "domain-duplicate", "'example.net' is on the blocked list twice."},
	{"a name blocked and allowed", func(d *Document) {
		d.DNS.BlockedDomains = []DomainRef{{Domain: "example.net"}}
		d.DNS.AllowedDomains = []DomainRef{{Domain: "example.net"}}
	}, "dns.allowedDomains[example.net].domain", "domain-blocked-and-allowed", "'example.net' is on both the blocked and the allowed list: keep it on one."},

	// Local names.
	{"a local name pointing at no address", func(d *Document) { d.DNS.LocalRecords[0].Address = "nas" },
		"dns.localRecords[nas.home].address", "local-record-address", "The local name 'nas.home' must point to an address, like 192.168.88.10, not 'nas'."},
	{"a local name with no name", func(d *Document) { d.DNS.LocalRecords[0].Name = "" },
		"dns.localRecords[#0].name", "local-record-name-required", "The local name for 192.168.88.10 is empty: give it a name like nas.home."},

	// Threat lists.
	{"a threat list twice", func(d *Document) {
		d.Protect.ThreatFeeds = []ThreatFeed{{Key: "feodo", Enabled: true}, {Key: "feodo", Enabled: false}}
	}, "protect.threatFeeds[feodo].key", "threat-feed-duplicate", "The threat list 'feodo' is listed twice."},
	{"a threat list nobody ships", func(d *Document) {
		KnownThreatFeed = func(key string) bool { return key == "feodo" }
		d.Protect.ThreatFeeds = []ThreatFeed{{Key: "feodo", Enabled: true}, {Key: "not-a-feed", Enabled: true}}
	}, "protect.threatFeeds[not-a-feed].key", "threat-feed-unknown", "'not-a-feed' is not a threat list Amberwall ships."},

	// Devices and their schedules.
	{"a device key with capitals", func(d *Document) { d.Devices[1].Key = "Old-TV" },
		"devices[Old-TV].key", "key-format", "The device key 'Old-TV' " + keyWords},
	{"a hardware address that is not one", func(d *Document) { d.Devices[0].MAC = "nope" },
		"devices[kids-ipad].mac", "device-mac", "The device 'Kids iPad' needs a hardware address like AA:BB:CC:DD:EE:FF, not 'nope'."},
	{"two devices with one hardware address", func(d *Document) { d.Devices[1].MAC = d.Devices[0].MAC },
		"devices[old-tv].mac", "device-mac-duplicate", "Another device already has the hardware address AA:BB:CC:DD:EE:FF."},
	{"a device in a missing group", func(d *Document) { d.Devices[0].Group = "adults" },
		"devices[kids-ipad].group", "device-group-unknown", "The device 'Kids iPad' is in the group 'adults', which doesn't exist."},
	{"a fixed address that is not an address", func(d *Document) { d.Devices[1].ReservedIP = "tv" },
		"devices[old-tv].reservedIp", "device-address", "The fixed address of 'Old TV' must be an address, like 192.168.88.50, not 'tv'."},
	{"a fixed address in no network", func(d *Document) { d.Devices[0].ReservedIP = "10.0.0.5" },
		"devices[kids-ipad].reservedIp", "device-address-outside", "The fixed address of 'Kids iPad' must be inside one of the networks, and 10.0.0.5 is not."},
	{"a device a rule needs, with no fixed address", func(d *Document) { d.Devices[0].ReservedIP = "" },
		"devices[kids-ipad].reservedIp", "device-address-required", "'Kids iPad' needs a fixed address, because a rule applies to it."},
	{"a schedule day nobody has", func(d *Document) { d.Devices[0].Schedule.Allow["funday"] = []string{"07:00-20:00"} },
		"devices[kids-ipad].schedule.allow[funday]", "schedule-day", "The schedule for 'Kids iPad' names the day 'funday': use mon, tue, wed, thu, fri, sat, sun, mon-fri, sat-sun or mon-sun."},
	{"two times on one day", func(d *Document) { d.Devices[0].Schedule.Allow["mon-fri"] = []string{"07:00-09:00", "16:00-20:00"} },
		"devices[kids-ipad].schedule.allow[mon-fri]", "schedule-one-window", "The schedule for 'Kids iPad' gives mon-fri more than one time: a day can have one."},
	{"a schedule time that is not one", func(d *Document) { d.Devices[0].Schedule.Allow["mon-fri"] = []string{"7am-8pm"} },
		"devices[kids-ipad].schedule.allow[mon-fri]", "schedule-window-format", "The schedule for 'Kids iPad' on mon-fri must be a time like 07:00-20:00, starting before it ends, not '7am-8pm'."},

	// Rules.
	{"a rule key with a space", func(d *Document) { d.Rules[1].Key = "No Telnet" },
		"rules[No Telnet].key", "key-format", "The rule key 'No Telnet' " + keyWords},
	{"a rule that neither blocks nor allows", func(d *Document) { d.Rules[0].Action = "deny" },
		"rules[no-tiktok-kids].action", "rule-action", "The rule 'No TikTok for kids' must block or allow, not 'deny'."},
	{"an inbound rule", func(d *Document) { d.Rules[1].Direction = "inbound" },
		"rules[no-telnet].direction", "rule-direction", "The rule 'No telnet anywhere' can only act on traffic going out (outbound), not 'inbound'."},
	{"a website that is not a name", func(d *Document) { d.Rules[0].Target.Value = "tiktok.com/foryou" },
		"rules[no-tiktok-kids].target.value", "rule-domain", "The rule 'No TikTok for kids' must name a website, like example.com, not 'tiktok.com/foryou'."},
	{"a rule address that is not one", func(d *Document) { d.Rules[0].Target = Target{Type: "ip", Value: "203.0.113"} },
		"rules[no-tiktok-kids].target.value", "rule-address", "The rule 'No TikTok for kids' must name an address, like 203.0.113.7, not '203.0.113'."},
	{"a rule range with no size", func(d *Document) { d.Rules[0].Target = Target{Type: "cidr", Value: "203.0.113.0"} },
		"rules[no-tiktok-kids].target.value", "rule-range", "The rule 'No TikTok for kids' must name a range of addresses, like 203.0.113.0/24, not '203.0.113.0'."},
	{"a port out of range", func(d *Document) { d.Rules[1].Target.Value = "70000" },
		"rules[no-telnet].target.value", "rule-ports", "The rule 'No telnet anywhere' must name ports from 1 to 65535, like 443 or 8000-8080, separated by commas, not '70000'."},
	{"a port with no protocol", func(d *Document) { d.Rules[1].Target.Protocol = "" },
		"rules[no-telnet].target.protocol", "rule-protocol", "The rule 'No telnet anywhere' must name tcp or udp for its ports, not ''."},
	{"a list key with capitals", func(d *Document) { d.Rules[0].Target = Target{Type: "list", Value: "Ads"} },
		"rules[no-tiktok-kids].target.value", "rule-list-key", "The rule 'No TikTok for kids' must name a list by its key, lower-case letters, digits and dashes, not 'Ads'."},
	{"an unknown target", func(d *Document) { d.Rules[0].Target.Type = "app" },
		"rules[no-tiktok-kids].target.type", "rule-target", "The rule 'No TikTok for kids' must be about a website (domain), an address (ip), a range of addresses (cidr), a port or a list, not 'app'."},
	{"a rule for a missing group", func(d *Document) { d.Rules[0].Scope.Ref = "teens" },
		"rules[no-tiktok-kids].scope.ref", "rule-group-unknown", "The rule 'No TikTok for kids' applies to the group 'teens', which doesn't exist."},
	{"a rule for a missing device", func(d *Document) { d.Rules[1].Scope = Scope{Type: "device", Ref: "tablet"} },
		"rules[no-telnet].scope.ref", "rule-device-unknown", "The rule 'No telnet anywhere' applies to the device 'tablet', which doesn't exist."},
	{"an unknown scope", func(d *Document) { d.Rules[1].Scope.Type = "everyone" },
		"rules[no-telnet].scope.type", "rule-scope", "The rule 'No telnet anywhere' must apply to everyone (all), a group or a device, not 'everyone'."},
	{"a rule schedule with no days", func(d *Document) { d.Rules[1].Schedule.Days = nil },
		"rules[no-telnet].schedule.days", "rule-days-required", "The rule 'No telnet anywhere' needs at least one day to apply on."},
	{"a rule day nobody has", func(d *Document) { d.Rules[1].Schedule.Days = []string{"mon", "someday"} },
		"rules[no-telnet].schedule.days[someday]", "rule-day", "The rule 'No telnet anywhere' names the day 'someday': use mon, tue, wed, thu, fri, sat or sun."},
	{"a rule start that is not a time", func(d *Document) { d.Rules[1].Schedule.From = "9am" },
		"rules[no-telnet].schedule.from", "rule-time-from", "The rule 'No telnet anywhere' must start at a time like 09:00, not '9am'."},
	{"a rule end that is not a time", func(d *Document) { d.Rules[1].Schedule.To = "25:00" },
		"rules[no-telnet].schedule.to", "rule-time-to", "The rule 'No telnet anywhere' must end at a time like 17:00, not '25:00'."},
	{"a rule that ends before it starts", func(d *Document) { d.Rules[1].Schedule.From, d.Rules[1].Schedule.To = "17:00", "09:00" },
		"rules[no-telnet].schedule", "rule-time-order", "The rule 'No telnet anywhere' must start before it ends."},

	// Remote access.
	{"remote access on port 0", func(d *Document) { d.VPN.WireGuard.ListenPort = 0 },
		"vpn.wireguard.listenPort", "remote-access-port", "Remote access must listen on a port from 1 to 65535, not 0."},
	{"no router key", func(d *Document) { d.VPN.WireGuard.PrivateKey = "" },
		"vpn.wireguard.privateKey", "remote-access-key-required", "The router's remote-access key is missing."},
	{"a router key that is not base64", func(d *Document) { d.VPN.WireGuard.PrivateKey = "not base64!!" },
		"vpn.wireguard.privateKey", "remote-access-key-format", "The router's remote-access key " + notAKey + ": it must be base64 text."},
	{"a router key of the wrong length", func(d *Document) { d.VPN.WireGuard.PrivateKey = "dG9vLXNob3J0" },
		"vpn.wireguard.privateKey", "remote-access-key-length", "The router's remote-access key " + notAKey + ": it must be 32 bytes, not 9."},
	{"an unknown way in", func(d *Document) { d.VPN.WireGuard.Endpoint.Mode = "ddns" },
		"vpn.wireguard.endpoint.mode", "remote-access-endpoint-mode", "Remote access must be reached through MikroTik's free address service (mikrotik-cloud) or a name you own (manual), not 'ddns'."},
	{"a name you own, not given", func(d *Document) { d.VPN.WireGuard.Endpoint = Endpoint{Mode: "manual"} },
		"vpn.wireguard.endpoint.host", "remote-access-host-required", "Remote access through a name you own needs that name, like home.example.com."},
	{"a remote-access range with no size", func(d *Document) { d.VPN.WireGuard.Subnet = "10.44.0.0" },
		"vpn.wireguard.subnet", "remote-access-subnet", "The remote-access range must be an address and a size, like 10.44.0.0/24, not '10.44.0.0'."},
	{"a remote-access device key with a capital", func(d *Document) { d.VPN.WireGuard.Peers[0].Key = "Ajay" },
		"vpn.wireguard.peers[Ajay].key", "key-format", "The remote-access device key 'Ajay' " + keyWords},
	{"a device key that is not base64", func(d *Document) { d.VPN.WireGuard.Peers[0].PublicKey = "not base64!!" },
		"vpn.wireguard.peers[ajay-phone].publicKey", "remote-access-key-format", "The key of the remote-access device 'Ajay's phone' " + notAKey + ": it must be base64 text."},
	{"a device key of the wrong length", func(d *Document) { d.VPN.WireGuard.Peers[0].PublicKey = "dG9vLXNob3J0" },
		"vpn.wireguard.peers[ajay-phone].publicKey", "remote-access-key-length", "The key of the remote-access device 'Ajay's phone' " + notAKey + ": it must be 32 bytes, not 9."},
	{"a remote-access device with a range", func(d *Document) { d.VPN.WireGuard.Peers[0].Address = "10.44.0.2/24" },
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-address", "The remote-access device 'Ajay's phone' needs one address inside 10.44.0.0/24, written like 10.44.0.2/32, not '10.44.0.2/24'."},
	{"a remote-access device outside the range", func(d *Document) { d.VPN.WireGuard.Peers[0].Address = "10.45.0.2/32" },
		"vpn.wireguard.peers[ajay-phone].address", "remote-access-device-outside", "The remote-access device 'Ajay's phone' must have an address inside 10.44.0.0/24."},
	{"two remote-access devices at one address", func(d *Document) {
		d.VPN.WireGuard.Peers = append(d.VPN.WireGuard.Peers, Peer{Key: "tablet", Name: "Tablet", PublicKey: validKey, Address: "10.44.0.2/32"})
	}, "vpn.wireguard.peers[tablet].address", "remote-access-device-duplicate", "Another remote-access device already has the address 10.44.0.2."},

	// The router's own services.
	{"shell access from outside", func(d *Document) { d.Security.Services["ssh"] = "wan" },
		"security.services[ssh]", "service-lan-or-off", "Secure shell access must be lan (from home only) or off, not 'wan'."},
	{"secure web access off", func(d *Document) { d.Security.Services["wwwSsl"] = "off" },
		"security.services[wwwSsl]", "service-lan", "Secure web access is how Amberwall reaches the router, so it must be lan, not 'off'."},
	{"plain web access on", func(d *Document) { d.Security.Services["www"] = "lan" },
		"security.services[www]", "service-off", "Web access must be off, not 'lan'."},
	{"an unknown service", func(d *Document) { d.Security.Services["smb"] = "off" },
		"security.services[smb]", "service-unknown", "Amberwall doesn't know the service 'smb'."},
	{"a management source that is not a range", func(d *Document) { d.Security.ManagementSources = []string{"192.168.88.0/24", "home"} },
		"security.managementSources[home]", "management-source", "Every place the router may be managed from must be an address and a size, like 192.168.88.0/24, not 'home'."},
	{"neighbor discovery everywhere", func(d *Document) { d.Security.NeighborDiscovery = "all" },
		"security.neighborDiscovery", "neighbor-discovery", "Neighbor discovery, which lets MikroTik's tools find the router, must be lan or off, not 'all'."},
}

var (
	ruleIDPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// indexPath is a list entry named by its bare position: the shape this
	// task retires. A position is only ever a fallback, and it carries a #.
	indexPath = regexp.MustCompile(`\[[0-9]+\]`)
)

// describe lists problems with their rules, which String leaves out.
func describe(problems []Problem) string {
	var b strings.Builder
	for _, p := range problems {
		fmt.Fprintf(&b, "\n\t%s [%s] %s", p.Path, p.Rule, p.Message)
	}
	return b.String()
}

// TestValidateRejects runs every row of the rule table. Each row must raise
// its problem at exactly its path, under exactly its rule, in exactly its
// words — and every problem a row raises, not only the one it is for, must
// read as a household sentence under a key-based path.
func TestValidateRejects(t *testing.T) {
	for _, c := range ruleCases {
		t.Run(c.name, func(t *testing.T) {
			prevURL, prevKey, prevFeed := CuratedURL, CatalogueKey, KnownThreatFeed
			t.Cleanup(func() { CuratedURL, CatalogueKey, KnownThreatFeed = prevURL, prevKey, prevFeed })
			d := loadFixture(t)
			c.mutate(d)
			problems := Validate(d)
			for _, p := range problems {
				if !ruleIDPattern.MatchString(p.Rule) {
					t.Errorf("%s: rule %q is not a kebab-case id", p.Path, p.Rule)
				}
				if indexPath.MatchString(p.Path) {
					t.Errorf("%s: the path names a list entry by its position", p.Path)
				}
				if !strings.HasSuffix(p.Message, ".") {
					t.Errorf("%s: %q does not end a sentence", p.Path, p.Message)
				}
				for _, bad := range []string{"%!", `"`, "VPN", "WireGuard", "wireguard", "RouterOS"} {
					if strings.Contains(p.Message, bad) {
						t.Errorf("%s: %q carries %q", p.Path, p.Message, bad)
					}
				}
			}
			for _, p := range problems {
				if p.Path == c.path && p.Rule == c.rule {
					if p.Message != c.message {
						t.Errorf("%s [%s] says\n\t%s\nwant\n\t%s", c.path, c.rule, p.Message, c.message)
					}
					return
				}
			}
			t.Errorf("no %s problem at %s; Validate raised:%s", c.rule, c.path, describe(problems))
		})
	}
}

// TestTheHardwareRadioSentencesAreAjays pins the two hardware-radio sentences the
// owner ruled on (2026-10-06 13:19), word for word, for the bands their rows use.
func TestTheHardwareRadioSentencesAreAjays(t *testing.T) {
	d := loadFixture(t)
	d.Router.Hardware.Radios["5g"] = HardwareRadio{Band: "5ghz-ax"}
	var got string
	for _, p := range Validate(d) {
		if p.Rule == "hardware-radio" {
			got = p.Message
		}
	}
	if want := "The 5 GHz radio's line doesn't say which interface and band it uses."; got != want {
		t.Errorf("incomplete line = %q, want %q", got, want)
	}
	d = loadFixture(t)
	d.Router.Hardware.Radios["2g"] = HardwareRadio{Interface: "wifi2", Band: "5ghz-ax"}
	got = ""
	for _, p := range Validate(d) {
		if p.Rule == "hardware-radio" {
			got = p.Message
		}
	}
	if want := "The 2.4 GHz radio can't use the band '5ghz-ax'."; got != want {
		t.Errorf("wrong band = %q, want %q", got, want)
	}
}

// TestEveryRuleHasARow is the census behind "every problem has a rule". It
// reads this package's own source, finds every function that takes a
// parameter named rule, collects the rule id every call to one of them
// passes, and fails unless ruleCases (Validate's) or strictCases (the strict
// tier's) pins each id, and unless each id they pin is raised. A rule id is a
// literal at its call site; only a helper forwarding its own rule parameter
// may pass a name instead.
func TestEveryRuleHasARow(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	ruleArg := map[string]int{} // function name → position of its rule parameter
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			i := 0
			for _, field := range fd.Type.Params.List {
				for _, n := range field.Names {
					if n.Name == "rule" {
						ruleArg[fd.Name.Name] = i
					}
					i++
				}
			}
		}
	}
	raised := map[string]bool{}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var fn string
			switch f := call.Fun.(type) {
			case *ast.Ident:
				fn = f.Name
			case *ast.SelectorExpr:
				fn = f.Sel.Name
			default:
				return true
			}
			i, ok := ruleArg[fn]
			if !ok || i >= len(call.Args) {
				return true
			}
			switch a := call.Args[i].(type) {
			case *ast.BasicLit:
				id, err := strconv.Unquote(a.Value)
				if err != nil || !ruleIDPattern.MatchString(id) {
					t.Errorf("%s: %s is not a kebab-case rule id", fset.Position(a.Pos()), a.Value)
				}
				raised[id] = true
			case *ast.Ident:
				if a.Name != "rule" {
					t.Errorf("%s: the rule id passed to %s is %s, not a literal", fset.Position(a.Pos()), fn, a.Name)
				}
			default:
				t.Errorf("%s: the rule id passed to %s is not a literal", fset.Position(call.Pos()), fn)
			}
			return true
		})
	}
	pinned := map[string]bool{}
	for _, c := range ruleCases {
		pinned[c.rule] = true
	}
	for _, c := range strictCases {
		pinned[c.rule] = true
	}
	for _, c := range adoptCases {
		pinned[c.rule] = true
	}
	for _, id := range slices.Sorted(maps.Keys(raised)) {
		if !pinned[id] {
			t.Errorf("rule %q has no row in ruleCases, strictCases or adoptCases", id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(pinned)) {
		if !raised[id] {
			t.Errorf("a row pins %q, which nothing raises", id)
		}
	}
	// Validate raises 100 rule ids and the every-string rule 2. Each set of
	// strict rules adds its own count below: a census that found fewer than
	// floor has stopped reading the source.
	floor := 102
	floor += 6 // the value lists: the time zone and the country
	floor += 6 // the radio grammar: the width, the channel and the transmit power
	// the addresses: IPv4, no host bits, the remote-access range, the lookup servers
	floor += 15
	// the names: the rule's website and ports, the local names, the router's name, the Wi-Fi password
	floor += 13
	// the web addresses, the remote-access name, the lease time
	floor += 13
	floor += 4 // Adopt's values beside the document: the address and the two names
	// the internet port, the network ports and the radio, against the part
	floor += 3
	// the reserved addresses: a network's size, its gateway and the two ends
	// of what it hands out, a remote-access device's two, and a device's three
	floor += 9
	floor++ // a width the radio's channel doesn't run in its country
	if len(raised) < floor {
		t.Errorf("the census found %d rule ids, want at least %d", len(raised), floor)
	}
}

// TestAProblemsValueIsComparedButNeverShown pins the unexported value: it is
// the offending value exactly as the document holds it, for Introduced to
// compare (spec §2.1 ⚑7), and it never reaches text — not String, not any
// fmt verb, not JSON — because it can be a Wi-Fi password or the router's
// remote-access key.
func TestAProblemsValueIsComparedButNeverShown(t *testing.T) {
	d := loadFixture(t)
	d.Wifi.SSIDs[0].Passphrase = "s3cr3t!"
	d.VPN.WireGuard.PrivateKey = "c2VjcmV0LWtleQ==" // "secret-key": 10 bytes
	d.Networks[1].VLAN = 4095
	d.Networks[1].DHCP.LeaseTime = ""
	byRule := map[string]Problem{}
	for _, p := range Validate(d) {
		byRule[p.Rule] = p
	}
	for _, want := range []struct{ rule, value string }{
		{"wifi-password-length", "s3cr3t!"},
		{"remote-access-key-length", "c2VjcmV0LWtleQ=="},
		{"guest-network-vlan", "4095"},
		{"lease-time-required", ""},
	} {
		p, ok := byRule[want.rule]
		if !ok {
			t.Fatalf("no %s problem; Validate raised:%s", want.rule, describe(Validate(d)))
		}
		if p.value != want.value {
			t.Errorf("%s: value = %q, want %q", want.rule, p.value, want.value)
		}
	}
	for _, secret := range []struct{ rule, value string }{
		{"wifi-password-length", "s3cr3t!"},
		{"remote-access-key-length", "c2VjcmV0LWtleQ=="},
	} {
		p := byRule[secret.rule]
		js, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, shown := range []string{p.String(), p.Message, fmt.Sprintf("%v", p), fmt.Sprintf("%+v", p),
			fmt.Sprintf("%#v", p), fmt.Sprint([]Problem{p}), string(js)} {
			if strings.Contains(shown, secret.value) {
				t.Errorf("%s: the secret shows in %s", secret.rule, shown)
			}
		}
	}
}
