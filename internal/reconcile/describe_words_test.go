package reconcile

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/google/go-cmp/cmp"
)

// reviewText is the one review line Describe gives op against doc.
func reviewText(t *testing.T, op Op, doc *intent.Document) string {
	t.Helper()
	lines := Describe(Plan{Ops: []Op{op}}, doc)
	if len(lines) != 1 {
		t.Fatalf("Describe(%s) = %+v, want one line", op.Line(), lines)
	}
	return lines[0].Text
}

// TestReviewLabelsNameTheThing: a review line names the thing the household
// set up, never the key Amberwall tags it with (M5c spec §4.7). A virtual
// interface is its radio's extra network, not a "Wi-Fi radio"; a Wi-Fi
// network that loses one band says which band; a network port names the
// port; the name lookup rows, the Kid-Control rows and every other row of
// Amberwall's own read in words; and a row the settings no longer have says
// so, instead of showing its key.
func TestReviewLabelsNameTheThing(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	add := func(menu, ref string) Op { return Op{Kind: OpAdd, Menu: menu, Ref: ref} }
	remove := func(menu, ref string) Op { return Op{Kind: OpRemove, Menu: menu, Ref: ref, ID: "*1"} }
	switchOff := func(menu, ref string) Op {
		return Op{Kind: OpSet, Menu: menu, Ref: ref, ID: "*1", Props: map[string]string{"disabled": "yes"}}
	}
	for _, tc := range []struct {
		name string
		op   Op
		want string
	}{
		{"a virtual interface is its radio's extra network",
			add("/interface/wifi", "aw:wifi:if:guest:2g"), "Add the 2.4 GHz radio's extra network 'MyHome-Guest'"},
		{"a virtual interface's removal names the band too",
			remove("/interface/wifi", "aw:wifi:if:guest:5g"), "Remove the 5 GHz radio's extra network 'MyHome-Guest'"},
		{"a Wi-Fi network losing one band says which band",
			remove("/interface/wifi/configuration", "aw:wifi:cfg:home:2g"), "Remove Wi-Fi network 'MyHome' on 2.4 GHz"},
		{"a network port names the port",
			remove("/interface/bridge/port", "aw:net:main:port:ether3"), "Remove network port ether3 on 'Home'"},
		{"a network port added names the port too",
			add("/interface/bridge/port", "aw:net:main:port:ether1"), "Add network port ether1 on 'Home'"},
		{"a Wi-Fi network the settings no longer have",
			remove("/interface/wifi/configuration", "aw:wifi:cfg:gone:5g"), "Remove the Wi-Fi network on 5 GHz no longer in your settings"},
		{"an extra network the settings no longer have",
			remove("/interface/wifi", "aw:wifi:if:gone:2g"), "Remove the 2.4 GHz radio's extra network no longer in your settings"},
		{"a Wi-Fi password the settings no longer have",
			remove("/interface/wifi/security", "aw:wifi:sec:gone"), "Remove the Wi-Fi password no longer in your settings"},
		{"a port on a network the settings no longer have",
			remove("/interface/bridge/port", "aw:net:gone:port:ether6"), "Remove network port ether6 on the network no longer in your settings"},
		{"the main network's group membership",
			add("/interface/list/member", "aw:net:member:lan:bridge"), "Add network group membership for 'Home'"},
		{"a guest network's group membership",
			add("/interface/list/member", "aw:net:member:guest:vlan-guest"), "Add network group membership for 'Guests'"},
		{"a membership for a network the settings no longer have",
			remove("/interface/list/member", "aw:net:member:guest:vlan-gone"), "Remove network group membership for the network no longer in your settings"},
		{"the internet port's group membership",
			add("/interface/list/member", "aw:net:member:wan:ether1"), "Add network group membership for ether1"},
		{"the dial-up connection's group membership",
			add("/interface/list/member", "aw:net:member:wan:pppoe-wan"), "Add network group membership for the internet dial-up connection"},
		{"remote access's group membership",
			add("/interface/list/member", "aw:net:member:vpn:wireguard1"), "Add network group membership for remote access"},
		{"a blocked name",
			add("/ip/dns/static", "aw:dns:block:example.com"), "Add blocked name 'example.com'"},
		{"an allowed name",
			add("/ip/dns/static", "aw:dns:allow:needed.example.net"), "Add allowed name 'needed.example.net'"},
		{"a local name",
			remove("/ip/dns/static", "aw:dns:local:nas.home"), "Remove local name 'nas.home'"},
		{"a safe search entry",
			add("/ip/dns/static", "aw:dns:safesearch:youtube-2"), "Add safe search for YouTube (m.youtube.com)"},
		{"the name lookup provider",
			add("/ip/dns/forwarders", "aw:dns:forwarder:upstream"), "Add the name lookup provider"},
		{"a blocklist of the household's own reads as the name the Protect screen shows",
			add("/ip/dns/adlist", "aw:dns:adlist:hagezi-pro"), "Add blocklist 'hagezi-pro'"},
		{"a curated blocklist reads as its name",
			add("/ip/dns/adlist", "aw:dns:adlist:hagezi-light"), "Add blocklist 'HaGeZi Light'"},
		{"a blocklist the household removed still reads as its name",
			remove("/ip/dns/adlist", "aw:dns:adlist:old-list"), "Remove blocklist 'old-list'"},
		{"a threat list's incoming rule",
			add("/ip/firewall/raw", "aw:fw:raw:threat-src:feodo"), "Add block traffic from Feodo Tracker addresses rule"},
		{"a threat list's outgoing rule",
			remove("/ip/firewall/raw", "aw:fw:raw:threat-dst:firehol-level1"), "Remove block traffic to FireHOL level 1 addresses rule"},
		{"a threat list Amberwall no longer ships",
			remove("/ip/firewall/raw", "aw:fw:raw:threat-src:retired"), "Remove block traffic from a threat list's addresses rule"},
		{"an IPv6 rule of Amberwall's own",
			add("/ipv6/firewall/filter", "aw:fw6:in:drop"), "Add block unwanted IPv6 traffic to the router rule"},
		{"a reserved IPv6 range",
			add("/ipv6/firewall/address-list", "aw:fw6:bad:3"), "Add reserved IPv6 range 3"},
		{"a place the router may be managed from",
			add("/ip/firewall/address-list", "aw:fw:mgmt:source:10.0.2.0/24"), "Add management access from 10.0.2.0/24"},
		{"a place the router may be managed from, taken away",
			remove("/ip/firewall/address-list", "aw:fw:mgmt:source:203.0.113.7/32"), "Remove management access from 203.0.113.7/32"},
		{"the internet address setup",
			remove("/ip/dhcp-client", "aw:wan:dhcp-client"), "Remove the internet address setup"},
		{"a network group",
			add("/interface/list", "aw:net:list:wan"), "Add the Internet network group"},
		{"remote access",
			add("/interface/wireguard", "aw:vpn:wg"), "Add remote access"},
		{"Amberwall's own router account",
			add("/user", "aw:user:amberwall"), "Add Amberwall's router account"},
		{"a pause",
			add("/ip/firewall/filter", "aw:pause:kids-ipad"), "Add the pause on 'Kids iPad'"},
		{"a pause on a device the settings no longer have",
			remove("/ip/firewall/filter", "aw:pause:nobody"), "Remove the pause no longer in your settings"},
		{"a rule the settings no longer have",
			remove("/ip/firewall/filter", "aw:rule:gone"), "Remove the protection rule no longer in your settings"},
		{"a device's list the settings no longer have",
			remove("/ip/firewall/address-list", "aw:dev:gone:member"), "Remove the address list entry no longer in your settings"},
		{"a row someone added outside Amberwall",
			remove("/ip/firewall/filter", "anon:abc"), "Remove the protection rule someone added outside Amberwall"},
		{"a screen-time schedule reads as its device",
			remove("/ip/kid-control", "name:aw-kc-kids-ipad"), "Remove screen-time schedule 'Kids iPad'"},
		{"a screen-time device reads as its device",
			remove("/ip/kid-control/device", "name:kids-ipad"), "Remove screen-time device 'Kids iPad'"},
		{"a screen-time schedule for a device the settings no longer have",
			remove("/ip/kid-control", "name:aw-kc-gone"), "Remove the screen-time schedule no longer in your settings"},
		{"a screen-time device the settings no longer have",
			remove("/ip/kid-control/device", "name:gone"), "Remove the screen-time device no longer in your settings"},
		{"a row the router names keeps its own name",
			switchOff("/ip/service", "name:telnet"), "Change router service 'telnet': turn off"},
		{"a move names both rows",
			Op{Kind: OpMove, Menu: "/ip/firewall/filter", Ref: "aw:pause:kids-ipad", BeforeRef: "aw:pause:old-tv"},
			"Move the pause on 'Kids iPad' before the pause on 'Old TV'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reviewText(t, tc.op, doc); got != tc.want {
				t.Errorf("the review reads %q, want %q", got, tc.want)
			}
		})
	}
	// A tag that only looks like one of keyed's keys borrows none of its
	// wording: in another namespace, a part short or a part over, or of
	// another kind, it is a row the settings no longer have. A hand-edited
	// comment or another version's key can read like this. There is one tag
	// for each term of keyed's cases that no case above pins, and a part
	// short would index past the key's end if its length went unchecked.
	for _, tc := range []struct{ menu, ref, what string }{
		{"/interface/wifi/configuration", "aw:wifi:cfg:gone", "Wi-Fi network"},
		{"/interface/wifi/configuration", "aw:zz:cfg:home:2g", "Wi-Fi network"},
		{"/interface/wifi", "aw:wifi:if:gone", "Wi-Fi radio"},
		{"/interface/wifi", "aw:zz:if:guest:2g", "Wi-Fi radio"},
		{"/interface/wifi/datapath", "aw:wifi:zz:gone:2g", "Wi-Fi network placement"},
		{"/interface/bridge/port", "aw:net:gone:port", "network port"},
		{"/interface/bridge/port", "aw:zz:main:port:ether3", "network port"},
		{"/interface/list/member", "aw:net:member:gone", "network group membership"},
		{"/interface/list/member", "aw:zz:member:lan:bridge", "network group membership"},
		{"/interface/list/member", "aw:net:gone:zz:bridge", "network group membership"},
		{"/ip/dns/static", "aw:dns:block:example.com:extra", "name lookup entry"},
		{"/ip/dns/static", "aw:zz:block:example.com", "name lookup entry"},
		{"/ip/dns/static", "aw:dns:allow:needed.example.net:extra", "name lookup entry"},
		{"/ip/dns/static", "aw:zz:allow:needed.example.net", "name lookup entry"},
		{"/ip/dns/static", "aw:dns:local:nas.home:extra", "name lookup entry"},
		{"/ip/dns/static", "aw:zz:local:nas.home", "name lookup entry"},
		{"/ip/dns/static", "aw:dns:safesearch:retired", "name lookup entry"},
		{"/ip/dns/adlist", "aw:dns:adlist:hagezi-light:extra", "blocklist"},
		{"/ip/dns/adlist", "aw:zz:adlist:hagezi-light", "blocklist"},
		{"/ip/firewall/raw", "aw:fw:raw:threat-src", "early protection rule"},
		{"/ip/firewall/raw", "aw:fw6:raw:threat-src:feodo", "early protection rule"},
		{"/ip/firewall/raw", "aw:fw:fwd:threat-src:feodo", "early protection rule"},
		{"/ip/firewall/raw", "aw:fw:raw:bogons:in", "early protection rule"},
		{"/ipv6/firewall/address-list", "aw:fw6:bad:3:extra", "IPv6 address list entry"},
		{"/ipv6/firewall/address-list", "aw:fw:bad:3", "IPv6 address list entry"},
		{"/ipv6/firewall/filter", "aw:fw6:fwd:retired", "IPv6 protection rule"},
		{"/ip/firewall/filter", "aw:pause:kids-ipad:extra", "protection rule"},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			want := "Remove the " + tc.what + " no longer in your settings"
			if got := reviewText(t, remove(tc.menu, tc.ref), doc); got != want {
				t.Errorf("the review reads %q, want %q", got, want)
			}
		})
	}
}

// TestAnUnnamedDeviceNeverReadsAsGone is bench 2026-09-27 finding 40(b): a
// device promoted from a sighting keeps the empty name the household never
// gave it, and every line about it read as if the settings no longer had it —
// "Add the fixed address no longer in your settings". A device the settings
// have is never gone: its rows read as for a device you haven't named. There
// is one case for each place a line looks a device's name up: a device's own
// rows, its pause, its screen-time schedule, and a list that holds it. The
// last case is not a device's row at all: a rule the settings no longer have
// is gone, even when its key is the unnamed device's.
func TestAnUnnamedDeviceNeverReadsAsGone(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	dev := doc.Device("kids-ipad")
	if dev == nil {
		t.Fatal("the fixture has no device kids-ipad")
	}
	dev.Name = ""
	add := func(menu, ref string) Op { return Op{Kind: OpAdd, Menu: menu, Ref: ref} }
	remove := func(menu, ref string) Op { return Op{Kind: OpRemove, Menu: menu, Ref: ref, ID: "*1"} }
	for _, tc := range []struct {
		name string
		op   Op
		want string
	}{
		{"a device's fixed address",
			add("/ip/dhcp-server/lease", "aw:dev:kids-ipad:lease"), "Add fixed address for a device you haven't named"},
		{"a device's address list entry",
			add("/ip/firewall/address-list", "aw:dev:kids-ipad:member"), "Add address list entry for a device you haven't named"},
		{"a device's pause",
			add("/ip/firewall/filter", "aw:pause:kids-ipad"), "Add the pause on a device you haven't named"},
		{"a device's screen-time schedule",
			add("/ip/kid-control", "name:aw-kc-kids-ipad"), "Add screen-time schedule for a device you haven't named"},
		{"a list that holds the device",
			Op{Kind: OpSet, Menu: "/ip/firewall/filter", Ref: "aw:rule:no-tiktok-kids", ID: "*1",
				Props: map[string]string{"src-address-list": "aw-dev-kids-ipad"}},
			"Change protection rule 'No TikTok for kids': src-address-list → a device you haven't named"},
		{"a rule the settings no longer have, keyed like the device",
			remove("/ip/firewall/filter", "aw:rule:kids-ipad"), "Remove the protection rule no longer in your settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reviewText(t, tc.op, doc); got != tc.want {
				t.Errorf("the review reads %q, want %q", got, tc.want)
			}
		})
	}
	// Describe's callers always pass the settings, and the look-up guards
	// against none as namer.name does: with nothing to look in, a device's row
	// reads as gone, as it always has, and the review still has its line.
	noSettings := reviewText(t, add("/ip/dhcp-server/lease", "aw:dev:kids-ipad:lease"), nil)
	if want := "Add the fixed address no longer in your settings"; noSettings != want {
		t.Errorf("with no settings to look in, the review reads %q, want %q", noSettings, want)
	}
}

// TestTheFixedAddressOfAmberwallsComputerReadsAsItself: the take-over offers
// to move the fixed address of the computer running Amberwall with that
// computer, and the review says what that does in the household's words,
// whatever the device is called: the address the computer keeps and the
// hardware address it keeps it by, or that it keeps none. A fixed address
// put back after someone removed or changed it on the router, and another
// device's, read as they always have, and with no settings to look in, or
// settings without the device, an added one reads as gone.
func TestTheFixedAddressOfAmberwallsComputerReadsAsItself(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Devices = append(doc.Devices, intent.Device{Key: intent.AmberwallDevice, Name: "Ajay's Mac",
		MAC: "AA:BB:CC:DD:EE:21", ReservedIP: "192.168.88.21"})
	const menu, lease = "/ip/dhcp-server/lease", "aw:dev:amberwall:lease"
	given := "Give the computer running Amberwall the fixed address 192.168.88.21 (hardware address AA:BB:CC:DD:EE:21)"
	taken := "Remove the fixed address of the computer running Amberwall"
	added := Op{Kind: OpAdd, Menu: menu, Ref: lease,
		Props: map[string]string{"address": "192.168.88.21", "mac-address": "AA:BB:CC:DD:EE:21", "server": "aw-dhcp-main"}}
	for _, tc := range []struct {
		name string
		op   Op
		doc  *intent.Document
		want string
	}{
		{"added", added, doc, given},
		{"a new address", Op{Kind: OpSet, Menu: menu, Ref: lease, ID: "*1",
			Props: map[string]string{"address": "192.168.88.21"}}, doc, given},
		{"a new hardware address", Op{Kind: OpSet, Menu: menu, Ref: lease, ID: "*1",
			Props: map[string]string{"mac-address": "AA:BB:CC:DD:EE:21"}}, doc, given},
		{"taken away", Op{Kind: OpRemove, Menu: menu, Ref: lease, ID: "*1"}, doc, taken},
		{"taken away with the device", Op{Kind: OpRemove, Menu: menu, Ref: lease, ID: "*1"},
			loadDoc(t, "hap-ax3-home.yaml"), taken},
		{"put back after someone removed it", Op{Kind: OpAdd, Menu: menu, Ref: lease, Why: WhyRemovedByHand}, doc,
			"Put back fixed address 'Ajay's Mac', which was removed on the router by hand"},
		{"put back after someone changed its handout", Op{Kind: OpSet, Menu: menu, Ref: lease, ID: "*1",
			Props: map[string]string{"server": "aw-dhcp-main"}}, doc,
			"Put back fixed address 'Ajay's Mac' as your settings have it"},
		{"another device's", Op{Kind: OpSet, Menu: menu, Ref: "aw:dev:old-tv:lease", ID: "*1",
			Props: map[string]string{"address": "192.168.88.52"}}, doc, "Change fixed address 'Old TV': address → 192.168.88.52"},
		{"no settings to look in", added, nil, "Add the fixed address no longer in your settings"},
		{"settings without the device", added, loadDoc(t, "hap-ax3-home.yaml"),
			"Add the fixed address no longer in your settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reviewText(t, tc.op, tc.doc); got != tc.want {
				t.Errorf("the review reads %q, want %q", got, tc.want)
			}
		})
	}
}

// TestSomeoneAddedReadsWithItsArticle: a row someone added outside Amberwall
// reads "an address list entry", never "a address list entry".
func TestSomeoneAddedReadsWithItsArticle(t *testing.T) {
	for _, tc := range []struct{ menu, want string }{
		{"/ip/firewall/address-list", "Someone added an address list entry outside Amberwall"},
		{"/ip/firewall/filter", "Someone added a protection rule outside Amberwall"},
	} {
		lines := Describe(Plan{Drift: []DriftItem{{Menu: tc.menu, Kind: DriftUntagged}}}, nil)
		if len(lines) != 1 || lines[0].Text != tc.want {
			t.Errorf("%s: lines = %+v, want one reading %q", tc.menu, lines, tc.want)
		}
	}
}

// TestReviewValuesReadInWords: a changed value reads as what it means to the
// household (M5c spec §4.7): Wi-Fi security, isolation, placement, power,
// country and width in words; an address list as the device, group or rule
// it belongs to, or "a device or group that has since been removed"; an
// interface list as the networks it covers; and Amberwall's own names for
// the hit log, the provider's addresses and the printer relay as sentences.
func TestReviewValuesReadInWords(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := func(menu, ref string, props map[string]string) Op {
		return Op{Kind: OpSet, Menu: menu, Ref: ref, ID: "*1", Props: props}
	}
	const rule = "aw:rule:no-tiktok-kids"
	for _, tc := range []struct {
		name string
		op   Op
		want string
	}{
		{"security narrowed to WPA3",
			set("/interface/wifi/security", "aw:wifi:sec:home", map[string]string{"authentication-types": "wpa3-psk"}),
			"Change Wi-Fi password 'MyHome': security is now WPA3 only"},
		{"security narrowed to WPA2",
			set("/interface/wifi/security", "aw:wifi:sec:home", map[string]string{"authentication-types": "wpa2-psk"}),
			"Change Wi-Fi password 'MyHome': security is now WPA2 only"},
		{"security widened to both",
			set("/interface/wifi/security", "aw:wifi:sec:home", map[string]string{"authentication-types": "wpa2-psk,wpa3-psk"}),
			"Change Wi-Fi password 'MyHome': security is now WPA2 and WPA3"},
		{"security and the password together",
			set("/interface/wifi/security", "aw:wifi:sec:home", map[string]string{"authentication-types": "wpa3-psk", "passphrase": "a-brand-new-one"}),
			"Change Wi-Fi password 'MyHome': security is now WPA3 only, the password changes"},
		{"isolation switched on",
			set("/interface/wifi/datapath", "aw:wifi:dp:guest", map[string]string{"client-isolation": "yes"}),
			"Change Wi-Fi network placement 'MyHome-Guest': devices on it are now kept from seeing each other"},
		{"isolation switched off",
			set("/interface/wifi/datapath", "aw:wifi:dp:guest", map[string]string{"client-isolation": "no"}),
			"Change Wi-Fi network placement 'MyHome-Guest': devices on it can see each other again"},
		{"a Wi-Fi network moved to the guest network",
			set("/interface/wifi/datapath", "aw:wifi:dp:home", map[string]string{"vlan-id": "20"}),
			"Change Wi-Fi network placement 'MyHome': devices on it now join 'Guests'"},
		{"a Wi-Fi network moved back to the main network",
			set("/interface/wifi/datapath", "aw:wifi:dp:guest", map[string]string{"vlan-id": render.NotSet}),
			"Change Wi-Fi network placement 'MyHome-Guest': devices on it now join 'Home'"},
		{"a Wi-Fi network moved to a network the settings do not have",
			set("/interface/wifi/datapath", "aw:wifi:dp:home", map[string]string{"vlan-id": "99"}),
			"Change Wi-Fi network placement 'MyHome': devices on it now join another network"},
		{"a fixed transmit power",
			set("/interface/wifi/configuration", "aw:wifi:cfg:home:5g", map[string]string{"tx-power": "17"}),
			"Change Wi-Fi network 'MyHome' on 5 GHz: transmit power is now 17 dBm"},
		{"automatic transmit power",
			set("/interface/wifi/configuration", "aw:wifi:cfg:home:5g", map[string]string{"tx-power": render.NotSet}),
			"Change Wi-Fi network 'MyHome' on 5 GHz: transmit power is now as strong as the country allows"},
		{"the country",
			set("/interface/wifi/configuration", "aw:wifi:cfg:home:2g", map[string]string{"country": "United States"}),
			"Change Wi-Fi network 'MyHome' on 2.4 GHz: the country is now United States"},
		{"a renamed network's other changes",
			set("/interface/wifi/configuration", "aw:wifi:cfg:home:5g", map[string]string{"ssid": "Home 2", "tx-power": "17"}),
			"Rename Wi-Fi network 'MyHome' to 'Home 2' on 5 GHz — devices on 'MyHome' will need to reconnect; transmit power is now 17 dBm"},
		{"the channel width",
			set("/interface/wifi/channel", "aw:wifi:ch:2g", map[string]string{"width": "20mhz"}),
			"Change the 2.4 GHz radio: channel width is now 20 MHz"},
		{"the channel and its width",
			set("/interface/wifi/channel", "aw:wifi:ch:2g", map[string]string{"frequency": "2437", "width": "20/40mhz"}),
			"Change the 2.4 GHz radio: now on channel 6, channel width is now 20/40 MHz"},
		{"a width that is not stated",
			set("/interface/wifi/channel", "aw:wifi:ch:5g", map[string]string{"width": ""}),
			"Change the 5 GHz radio: channel width is now automatic"},
		{"a group's list",
			set("/ip/firewall/filter", rule, map[string]string{"src-address-list": "aw-grp-kids"}),
			"Change protection rule 'No TikTok for kids': src-address-list → the group 'Kids'"},
		{"a device's list",
			set("/ip/firewall/filter", rule, map[string]string{"src-address-list": "aw-dev-kids-ipad"}),
			"Change protection rule 'No TikTok for kids': src-address-list → the device 'Kids iPad'"},
		{"a group that has since been removed",
			set("/ip/firewall/filter", rule, map[string]string{"src-address-list": "aw-grp-gone"}),
			"Change protection rule 'No TikTok for kids': src-address-list → a device or group that has since been removed"},
		{"a device that has since been removed",
			set("/ip/firewall/filter", rule, map[string]string{"src-address-list": "aw-dev-gone"}),
			"Change protection rule 'No TikTok for kids': src-address-list → a device or group that has since been removed"},
		{"a rule's addresses",
			set("/ip/firewall/filter", rule, map[string]string{"dst-address-list": "aw-dom-no-tiktok-kids"}),
			"Change protection rule 'No TikTok for kids': dst-address-list → the addresses of the rule 'No TikTok for kids'"},
		{"a rule that has since been removed",
			set("/ip/firewall/filter", rule, map[string]string{"dst-address-list": "aw-dom-gone"}),
			"Change protection rule 'No TikTok for kids': dst-address-list → the addresses of a rule that has since been removed"},
		{"a list the household keeps",
			set("/ip/firewall/filter", rule, map[string]string{"dst-address-list": "aw-list-gambling"}),
			"Change protection rule 'No TikTok for kids': dst-address-list → the list 'gambling'"},
		{"a device's place in its group",
			set("/ip/firewall/address-list", "aw:dev:kids-ipad:group", map[string]string{"list": "aw-grp-kids"}),
			"Change address list entry 'Kids iPad': list → the group 'Kids'"},
		{"the lists an address handout fills",
			set("/ip/dhcp-server", "aw:net:main:dhcp", map[string]string{"address-lists": "aw-net-main"}),
			"Change address handout 'Home': address-lists → the devices on 'Home'"},
		{"the lists of a network that has since been removed",
			set("/ip/dhcp-server", "aw:net:main:dhcp", map[string]string{"address-lists": "aw-net-gone,aw-net-guest"}),
			"Change address handout 'Home': address-lists → the devices on a network that has since been removed and the devices on 'Guests'"},
		{"Amberwall's management address",
			set("/ip/firewall/filter", "aw:fw:in:mgmt", map[string]string{"src-address-list": "aw-mgmt"}),
			"Change allow home network management access rule: src-address-list → Amberwall's management address"},
		{"the remote-access address range",
			set("/ip/firewall/address-list", "aw:vpn:clients", map[string]string{"list": "aw-vpn-clients"}),
			"Change the remote-access address range: list → the remote-access address range"},
		{"the reserved IPv6 ranges",
			set("/ipv6/firewall/filter", "aw:fw6:fwd:bad-src", map[string]string{"src-address-list": "aw-bad-ipv6"}),
			"Change drop traffic from reserved IPv6 addresses rule: src-address-list → the reserved IPv6 ranges"},
		{"the known encrypted DNS services",
			set("/ip/firewall/filter", "aw:fw:fwd:block-doh", map[string]string{"dst-address-list": "aw-doh-resolvers"}),
			"Change block encrypted DNS bypass rule: dst-address-list → the known encrypted DNS services"},
		{"the port scanners",
			set("/ip/firewall/filter", "aw:fw:fwd:psd", map[string]string{"address-list": "aw-portscan"}),
			"Change detect port scans rule: address-list → the addresses caught scanning ports"},
		{"a threat list's addresses",
			set("/ip/firewall/raw", "aw:fw:raw:threat-src:dshield", map[string]string{"src-address-list": "aw-threat-dshield"}),
			"Change block traffic from DShield addresses rule: src-address-list → the DShield addresses"},
		{"a threat list Amberwall no longer ships",
			set("/ip/firewall/raw", "aw:fw:raw:threat-src:dshield", map[string]string{"src-address-list": "aw-threat-retired"}),
			"Change block traffic from DShield addresses rule: src-address-list → a threat list's addresses"},
		{"every network but the Internet",
			set("/ip/firewall/filter", rule, map[string]string{"in-interface-list": "!WAN"}),
			"Change protection rule 'No TikTok for kids': in-interface-list → every network but the Internet"},
		{"the Internet",
			set("/ip/firewall/filter", "aw:fw:in:wireguard", map[string]string{"in-interface-list": "WAN"}),
			"Change allow incoming remote-access connections rule: in-interface-list → the Internet"},
		{"the guest networks",
			set("/ip/firewall/filter", "aw:fw:fwd:guest-isolation", map[string]string{"in-interface-list": "GUEST"}),
			"Change guest network isolation rule: in-interface-list → the guest networks"},
		{"remote access",
			set("/ip/firewall/filter", "aw:vpn:peer:ajay-phone:no-lan", map[string]string{"in-interface-list": "VPN"}),
			"Change protection rule 'Ajay's phone': in-interface-list → remote access"},
		{"network discovery switched off",
			set("/ip/neighbor/discovery-settings", "singleton", map[string]string{"discover-interface-list": "none"}),
			"Change network discovery setting: discover-interface-list → no network"},
		{"a rule's name lookup row",
			set("/ip/dns/static", "aw:rule:no-tiktok-kids:dns", map[string]string{"address-list": "aw-dom-no-tiktok-kids", "forward-to": "aw-upstream", "type": "FWD"}),
			"Change name lookup entry 'No TikTok for kids': address-list → the addresses of the rule 'No TikTok for kids', forward-to → the name lookup provider, type → FWD"},
		{"network discovery",
			set("/ip/neighbor/discovery-settings", "singleton", map[string]string{"discover-interface-list": "LAN"}),
			"Change network discovery setting: discover-interface-list → the home network"},
		{"recovery access",
			set("/tool/mac-server/mac-winbox", "singleton", map[string]string{"allowed-interface-list": "LAN"}),
			"Change recovery access setting: allowed-interface-list → the home network"},
		{"a network group membership's group",
			set("/interface/list/member", "aw:net:member:guest:vlan-guest", map[string]string{"list": "GUEST"}),
			"Change network group membership for 'Guests': list → the guest networks"},
		{"hits logged",
			set("/ip/firewall/raw", "aw:fw:raw:threat-src:feodo", map[string]string{"log": "yes", "log-prefix": "aw-threat:feodo:in:"}),
			"Change block traffic from Feodo Tracker addresses rule: now tells you about hits"},
		{"hits no longer logged",
			set("/ip/firewall/filter", "aw:fw:fwd:block-dot", map[string]string{"log": "no", "log-prefix": ""}),
			"Change block encrypted DNS bypass rule: no longer tells you about hits"},
		{"addresses for the whole house",
			set("/ipv6/dhcp-client", "aw:wan:dhcpv6-client", map[string]string{"pool-name": "aw-pd", "request": "prefix"}),
			"Change the IPv6 internet address setup: now asks your provider for addresses for the whole house"},
		{"no addresses for the whole house",
			set("/ipv6/dhcp-client", "aw:wan:dhcpv6-client", map[string]string{"pool-name": "", "request": "address"}),
			"Change the IPv6 internet address setup: no longer asks your provider for addresses for the whole house"},
		{"printers and speakers found across two networks",
			set("/ip/dns", "singleton", map[string]string{"mdns-repeat-ifaces": "bridge,vlan-guest"}),
			"Change name lookup setting: 'Home' and 'Guests' now find printers and speakers on the other networks"},
		{"printers and speakers found from one network",
			set("/ip/dns", "singleton", map[string]string{"mdns-repeat-ifaces": "bridge"}),
			"Change name lookup setting: 'Home' now finds printers and speakers on the other networks"},
		{"printers and speakers no longer found",
			set("/ip/dns", "singleton", map[string]string{"mdns-repeat-ifaces": ""}),
			"Change name lookup setting: no network finds printers and speakers on the others any more"},
		{"printers and speakers found from a network that has since been removed",
			set("/ip/dns", "singleton", map[string]string{"mdns-repeat-ifaces": "vlan-gone"}),
			"Change name lookup setting: a network that has since been removed now finds printers and speakers on the other networks"},
		{"a service reached from one range",
			set("/ip/service", "name:www-ssl", map[string]string{"address": "192.168.88.0/24"}),
			"Change router service 'www-ssl': can be reached only from 192.168.88.0/24"},
		{"a service reached from two ranges",
			set("/ip/service", "name:www-ssl", map[string]string{"address": "192.168.88.0/24,10.73.31.0/24"}),
			"Change router service 'www-ssl': can be reached only from 192.168.88.0/24 and 10.73.31.0/24"},
		{"a service reached from three ranges",
			set("/ip/service", "name:ssh", map[string]string{"address": "192.168.88.0/24,10.73.31.0/24,10.20.40.0/24"}),
			"Change router service 'ssh': can be reached only from 192.168.88.0/24, 10.73.31.0/24 and 10.20.40.0/24"},
		{"a service reached from anywhere",
			set("/ip/service", "name:www-ssl", map[string]string{"address": ""}),
			"Change router service 'www-ssl': can be reached from any address"},
		{"a service whose addresses are cleared",
			set("/ip/service", "name:www-ssl", map[string]string{"address": render.NotSet}),
			"Change router service 'www-ssl': can be reached from any address"},
		{"a separate network's own VLAN is not a Wi-Fi placement",
			set("/interface/vlan", "aw:net:guest:vlan", map[string]string{"vlan-id": "30"}),
			"Change separate network 'Guests': vlan-id → 30"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reviewText(t, tc.op, doc); got != tc.want {
				t.Errorf("the review reads %q, want %q", got, tc.want)
			}
		})
	}
}

// TestTheCensusReadsInWords runs three of the predictor census's changes
// through Diff and reads the whole review (M5c spec §4.7; the census rows
// are the predictor report's 3, 5 and 19).
func TestTheCensusReadsInWords(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(doc *intent.Document)
		want []string
	}{
		{"a network drops its first band",
			func(doc *intent.Document) { doc.Wifi.SSIDs[0].Bands = []string{"5g"} },
			[]string{
				"Remove the 2.4 GHz radio's extra network 'MyHome-Guest'",
				"The 2.4 GHz radio now carries 'MyHome-Guest'",
				"Remove Wi-Fi network 'MyHome' on 2.4 GHz",
			}},
		{"a Wi-Fi network removed outright",
			func(doc *intent.Document) { doc.Wifi.SSIDs = doc.Wifi.SSIDs[1:] },
			[]string{
				"Remove the 2.4 GHz radio's extra network 'MyHome-Guest'",
				"The 2.4 GHz radio now carries 'MyHome-Guest'",
				"Remove the 5 GHz radio's extra network 'MyHome-Guest'",
				"The 5 GHz radio now carries 'MyHome-Guest'",
				"Remove the Wi-Fi network on 2.4 GHz no longer in your settings",
				"Remove the Wi-Fi network on 5 GHz no longer in your settings",
				"Remove the Wi-Fi network placement no longer in your settings",
				"Remove the Wi-Fi password no longer in your settings",
			}},
		{"two ports leave the main network",
			func(doc *intent.Document) { doc.Networks[0].Ports = []string{"ether2", "ether5"} },
			[]string{
				"Remove network port ether3 on 'Home'",
				"Remove network port ether4 on 'Home'",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := renderFixture(t, "hap-ax3-home.yaml")
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tc.edit(doc)
			var got []string
			for _, l := range Describe(Diff(liveOf(t, prev), mustRender(t, doc), Options{Previous: prev}), doc) {
				got = append(got, l.Text)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("the review (-want +got):\n%s", diff)
			}
		})
	}
}

// reviewFixtures loads every committed intent fixture. A fixture that no
// longer loads or validates fails the walk rather than leaving it quietly
// (M5c spec §2.6, "No more silent skips").
func reviewFixtures(t *testing.T) ([]string, map[string]*intent.Document) {
	t.Helper()
	paths, err := filepath.Glob("../intent/testdata/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]*intent.Document{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := intent.Load(data)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if problems := intent.Validate(doc); len(problems) > 0 {
			t.Fatalf("%s no longer validates: %v", p, problems)
		}
		docs[filepath.Base(p)] = doc
	}
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, docs
}

// wifiMenus are the menus whose property names a review line never shows.
var wifiMenus = map[string]bool{
	"/interface/wifi": true, "/interface/wifi/channel": true, "/interface/wifi/security": true,
	"/interface/wifi/datapath": true, "/interface/wifi/configuration": true,
}

// routerWordProps are the properties whose every value is a RouterOS word
// rather than the household's: a security type, a channel width, an
// interface's own name, an interface list.
var routerWordProps = map[string]bool{
	"authentication-types": true, "width": true, "mdns-repeat-ifaces": true,
	"in-interface-list": true, "out-interface-list": true,
	"discover-interface-list": true, "allowed-interface-list": true,
}

// TestNoReviewLineCarriesAKeyOrARouterOSWord hunts the shape rather than the
// census's instances (M5c spec §4.7). It walks every committed fixture and
// every variant intenttest makes of it. It describes each render whole, each
// variant against its base both ways and against the variant before it, each
// render onto an empty router with and without a stored version, each router
// emptied, each version diff, and every property of every rendered row read
// as a change of its own, the way a hand edit put back reads (PW-40). Then it
// reads every line.
//   - No line carries a rendered key or "aw:".
//   - No line carries a RouterOS word: a value Amberwall names ("aw-…"; the
//     router's own name aside), an interface list or its negation ("!WAN"), a
//     security type, a channel width or an interface's own name.
//   - No line about a Wi-Fi row shows one of its properties as "name → value".
//   - Only a removal says the thing is no longer in your settings.
//   - Only a property read alone is put back as your settings have it. Every
//     other read is the household's own change, a whole render, or a router
//     emptied or filled, and none of them may say so (PW-40).
//   - No line says a thing has since been removed: every value the walk reads
//     comes with the settings that rendered it, so a list, network or device
//     that reads as removed is one the review failed to name.
//
// The floors hold the walk to its size: the fixtures, the variants, every
// rendered row described at least once, and the words, properties, values,
// properties read alone and lines it measured.
func TestNoReviewLineCarriesAKeyOrARouterOSWord(t *testing.T) {
	names, docs := reviewFixtures(t)
	type seenLine struct{ kind, menu, text, where string }
	seen := map[[3]string]seenLine{}
	keys := map[string]bool{}      // every rendered aw: key
	words := map[string]bool{}     // every RouterOS word the renders hold
	wifiProps := map[string]bool{} // every property of a Wi-Fi row
	rendered := map[string]bool{}  // "menu ref" of every rendered row
	described := map[string]bool{} // "menu ref" of every row an op named
	alone := map[string]bool{}     // "menu property" of every property read alone
	misread := map[string]string{} // a put-back line any other read gave, and where
	variants, values := 0, 0
	read := func(where string, p Plan, doc *intent.Document) {
		for _, op := range p.Ops {
			described[op.Menu+" "+op.Ref] = true
		}
		for _, l := range Describe(p, doc) {
			menu, _, _ := strings.Cut(l.Detail, " ")
			k := [3]string{l.Kind, menu, l.Text}
			if _, ok := seen[k]; !ok {
				seen[k] = seenLine{l.Kind, menu, l.Text, where}
			}
			if _, ok := misread[l.Text]; !ok && strings.Contains(l.Text, "as your settings have it") &&
				!strings.HasSuffix(where, " read as a change") {
				misread[l.Text] = where
			}
		}
	}
	// collect notes what one render holds, and reads every property of every
	// row as a change of its own: a value reaches a review line only through a
	// set, most never change between two variants, and a hand edit put back is
	// a set of one property (PW-40).
	collect := func(where string, set *render.ResourceSet, doc *intent.Document) {
		for _, o := range set.Objects {
			if o.Key != "" {
				keys[o.Key] = true
			}
		}
		// desiredMenu merges the objects that make one row, as Diff does:
		// the bridge is added under its key and set again by name.
		for _, m := range render.Managed() {
			for _, d := range desiredMenu(m, set) {
				rendered[m.Script+" "+d.ref.String()] = true
				for k, v := range d.props {
					if k == "comment" {
						continue
					}
					if wifiMenus[m.Script] {
						wifiProps[k] = true
					}
					if strings.HasPrefix(v, "aw-") && v != doc.Router.Identity {
						words[v] = true
					}
					if routerWordProps[k] || m.Script == "/interface/list/member" && k == "list" {
						for _, w := range strings.Split(v, ",") {
							// "none" is also valueWords' own word for an empty
							// value; RouterOS's "none" list reads "no network",
							// which TestReviewValuesReadInWords pins.
							if w = strings.TrimPrefix(w, "!"); w != "" && w != "none" && w != render.NotSet {
								words[w] = true
							}
						}
					}
					values++
					alone[m.Script+" "+k] = true
					read(where+", "+k+" read as a change", Plan{Ops: []Op{{Kind: OpSet, Menu: m.Script, Path: m.Path,
						Ref: d.ref.String(), Props: map[string]string{k: v}}}}, doc)
				}
			}
		}
	}
	empty := liveOf(t, &render.ResourceSet{})
	for _, fx := range names {
		base := docs[fx]
		set0 := mustRender(t, base)
		read(fx+" whole", Plan{Ops: opsForWholeSet(set0)}, base)
		var prevSet *render.ResourceSet
		for i, v := range intenttest.Variants(t, base) {
			variants++
			setV := mustRender(t, v.Doc)
			where := fx + ", " + v.Name
			collect(where, setV, v.Doc)
			read(where+", from the base", Diff(liveOf(t, set0), setV, Options{Previous: set0}), v.Doc)
			read(where+", back to the base", Diff(liveOf(t, setV), set0, Options{Previous: setV}), base)
			if i > 0 {
				read(where+", from the variant before", Diff(liveOf(t, prevSet), setV, Options{Previous: prevSet}), v.Doc)
			}
			read(where+", onto an empty router", Diff(empty, setV, Options{}), v.Doc)
			read(where+", onto an emptied router", Diff(empty, setV, Options{Previous: setV}), v.Doc)
			read(where+", the router emptied", Diff(liveOf(t, setV), &render.ResourceSet{}, Options{Previous: setV}), &intent.Document{})
			read(where+", as a version diff", Diff(LiveFromRendered(set0, "b"), setV, Options{Previous: set0, Projection: true}), v.Doc)
			prevSet = setV
		}
	}
	patterns := make(map[string]*regexp.Regexp, len(words))
	for w := range words {
		patterns[w] = regexp.MustCompile(`(^|[^A-Za-z0-9-])` + regexp.QuoteMeta(w) + `($|[^A-Za-z0-9-])`)
	}
	for _, l := range seen {
		if strings.Contains(l.text, "aw:") {
			t.Errorf("%s: %q carries an aw: tag", l.where, l.text)
		}
		for k := range keys {
			if strings.Contains(l.text, k) {
				t.Errorf("%s: %q carries the key %s", l.where, l.text, k)
			}
		}
		for w, re := range patterns {
			if re.MatchString(l.text) {
				t.Errorf("%s: %q carries the RouterOS word %q", l.where, l.text, w)
			}
		}
		if wifiMenus[l.menu] {
			for p := range wifiProps {
				if strings.Contains(l.text, p+" →") {
					t.Errorf("%s: %q shows the Wi-Fi property %s", l.where, l.text, p)
				}
			}
		}
		if l.kind != string(OpRemove) && strings.Contains(l.text, "no longer in your settings") {
			t.Errorf("%s: %q is not a removal, yet says the thing is no longer in your settings", l.where, l.text)
		}
		if strings.Contains(l.text, "since been removed") {
			t.Errorf("%s: %q says a thing the settings have has since been removed", l.where, l.text)
		}
	}
	for text, where := range misread {
		t.Errorf("%s: %q is not a property read alone, yet says it is put back as your settings have it", where, text)
	}
	var missed []string
	for r := range rendered {
		if !described[r] {
			missed = append(missed, r)
		}
	}
	sort.Strings(missed)
	if len(missed) > 0 {
		t.Errorf("the walk never described %d rendered rows: %v", len(missed), missed)
	}
	// Every fixed name is met, so a name dropped from fixedNames shows up as
	// an added row that says it is no longer in your settings.
	for key := range fixedNames {
		if !keys[key] {
			t.Errorf("the walk never rendered %s, so its fixed name went unread", key)
		}
	}
	t.Logf("%d fixtures, %d variants, %d rendered rows, %d keys, %d words, %d Wi-Fi properties, %d values read alone, %d properties read alone, %d distinct lines",
		len(names), variants, len(rendered), len(keys), len(words), len(wifiProps), values, len(alone), len(seen))
	// The floors sit under what the walk measured with chr-broken.yaml gone
	// (3 fixtures, 710 variants, 201 rows, 179 keys, 70 words, 23 Wi-Fi
	// properties, 363882 values read alone, 223 properties read alone, 1603
	// lines), so they hold once Task 20 deletes it.
	if len(names) < 3 || variants < 500 || len(rendered) < 150 || len(keys) < 150 || len(words) < 50 ||
		len(wifiProps) < 15 || values < 10000 || len(alone) < 200 || len(seen) < 500 {
		t.Fatalf("the walk is too small: %d fixtures, %d variants, %d rendered rows, %d keys, %d words, %d Wi-Fi properties, %d values read alone, %d properties read alone, %d distinct lines",
			len(names), variants, len(rendered), len(keys), len(words), len(wifiProps), values, len(alone), len(seen))
	}
	// The words and properties M5c spec §4.7 names must be among what the
	// walk looked for, or the checks above could pass by never meeting them.
	for _, w := range []string{render.WANList, render.LANList, render.GuestList, "wpa2-psk", "wpa3-psk",
		"20mhz", "20/40mhz", "bridge", "aw-grp-kids", "aw-upstream", "aw-mgmt"} {
		if !words[w] {
			t.Errorf("the walk never met the RouterOS word %q", w)
		}
	}
	for _, family := range []string{"aw-dev-", "aw-dom-", "aw-grp-", "aw-kc-", "aw-net-", "aw-threat-"} {
		found := false
		for w := range words {
			found = found || strings.HasPrefix(w, family)
		}
		if !found {
			t.Errorf("the walk never met a RouterOS word starting %q", family)
		}
	}
	for _, p := range []string{"authentication-types", "client-isolation", "tx-power", "width", "country"} {
		if !wifiProps[p] {
			t.Errorf("the walk never met the Wi-Fi property %s", p)
		}
	}
}
