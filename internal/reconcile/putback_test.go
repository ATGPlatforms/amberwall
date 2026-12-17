package reconcile

import (
	"context"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

// A hand edit put back (M5c spec §4.7, PW-40). Some properties no household
// ever sets: the renderer derives them from the row's own key, such as the
// name Amberwall gives a row, the internal switch a port sits on or a Wi-Fi
// network's password profile. Only a hand edit on the router changes one on
// its own, and the set that undoes it read in the router's words: "Change
// Wi-Fi network 'MyHome-Guest' on 5 GHz: security → aw-sec-guest". The review
// now says the thing is put back as the settings have it, and names neither
// the property nor the value.

// TestAPutBackNamesNeitherThePropertyNorTheValue has a row for every property
// the walk (TestNoReviewLineCarriesAKeyOrARouterOSWord) found in the router's
// words once it read each property of each rendered row as a change of its
// own. Each value is the one the renderer writes. A radio's idle setting has a
// row of its own: its placeholder name is no network's name, so putting it
// back is no rename.
func TestAPutBackNamesNeitherThePropertyNorTheValue(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, tc := range []struct {
		menu, ref, prop, value, want string
	}{
		{"/interface/bridge", "aw:net:bridge", "name", "bridge",
			"Put back the internal switch as your settings have it"},
		{"/interface/bridge/port", "aw:net:main:port:ether2", "bridge", "bridge",
			"Put back network port ether2 on 'Home' as your settings have it"},
		{"/interface/bridge/vlan", "aw:net:guest:bridge-vlan", "bridge", "bridge",
			"Put back separate network tagging 'Guests' as your settings have it"},
		{"/interface/bridge/vlan", "aw:net:guest:bridge-vlan", "tagged", "bridge",
			"Put back separate network tagging 'Guests' as your settings have it"},
		{"/interface/list", "aw:net:list:guest", "name", "GUEST",
			"Put back the guest network group as your settings have it"},
		{"/interface/list/member", "aw:net:member:guest:vlan-guest", "interface", "vlan-guest",
			"Put back network group membership for 'Guests' as your settings have it"},
		{"/interface/vlan", "aw:net:guest:vlan", "interface", "bridge",
			"Put back separate network 'Guests' as your settings have it"},
		{"/interface/vlan", "aw:net:guest:vlan", "name", "vlan-guest",
			"Put back separate network 'Guests' as your settings have it"},
		{"/interface/wifi", "aw:wifi:if:guest:5g", "configuration", "aw-cfg-guest-5g",
			"Put back the 5 GHz radio's extra network 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi", "aw:wifi:if:guest:5g", "master-interface", "wifi1",
			"Put back the 5 GHz radio's extra network 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi", "aw:wifi:if:guest:5g", "name", "wifi1-guest",
			"Put back the 5 GHz radio's extra network 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi/channel", "aw:wifi:ch:5g", "band", "5ghz-ax",
			"Put back the 5 GHz radio as your settings have it"},
		{"/interface/wifi/channel", "aw:wifi:ch:5g", "name", "aw-ch-5g",
			"Put back the 5 GHz radio as your settings have it"},
		{"/interface/wifi/configuration", "aw:wifi:cfg:guest:5g", "channel", "aw-ch-5g",
			"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it"},
		{"/interface/wifi/configuration", "aw:wifi:cfg:guest:5g", "datapath", "aw-dp-guest",
			"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it"},
		{"/interface/wifi/configuration", "aw:wifi:cfg:guest:5g", "mode", "ap",
			"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it"},
		{"/interface/wifi/configuration", "aw:wifi:cfg:guest:5g", "name", "aw-cfg-guest-5g",
			"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it"},
		{"/interface/wifi/configuration", "aw:wifi:cfg:guest:5g", "security", "aw-sec-guest",
			"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it"},
		{"/interface/wifi/configuration", "aw:wifi:idle:5g", "ssid", "aw-idle-5g",
			"Put back the 5 GHz radio's idle setting as your settings have it"},
		{"/interface/wifi/datapath", "aw:wifi:dp:guest", "bridge", "bridge",
			"Put back Wi-Fi network placement 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi/datapath", "aw:wifi:dp:guest", "name", "aw-dp-guest",
			"Put back Wi-Fi network placement 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi/security", "aw:wifi:sec:guest", "ft", "yes",
			"Put back Wi-Fi password 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi/security", "aw:wifi:sec:guest", "ft-over-ds", "yes",
			"Put back Wi-Fi password 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi/security", "aw:wifi:sec:guest", "name", "aw-sec-guest",
			"Put back Wi-Fi password 'MyHome-Guest' as your settings have it"},
		{"/interface/wifi/security", "aw:wifi:sec:guest", "wps", "disable",
			"Put back Wi-Fi password 'MyHome-Guest' as your settings have it"},
		{"/ip/address", "aw:net:guest:address", "interface", "vlan-guest",
			"Put back router address 'Guests' as your settings have it"},
		{"/ip/dhcp-server", "aw:net:guest:dhcp", "address-pool", "aw-pool-guest",
			"Put back address handout 'Guests' as your settings have it"},
		{"/ip/dhcp-server", "aw:net:guest:dhcp", "interface", "vlan-guest",
			"Put back address handout 'Guests' as your settings have it"},
		{"/ip/dhcp-server", "aw:net:guest:dhcp", "name", "aw-dhcp-guest",
			"Put back address handout 'Guests' as your settings have it"},
		{"/ip/dhcp-server/lease", "aw:dev:old-tv:lease", "server", "aw-dhcp-main",
			"Put back fixed address 'Old TV' as your settings have it"},
		{"/ip/dns/forwarders", "aw:dns:forwarder:upstream", "name", "aw-upstream",
			"Put back the name lookup provider as your settings have it"},
		{"/ip/firewall/filter", "aw:fw:fwd:psd", "log-prefix", "aw-portscan:",
			"Put back detect port scans rule as your settings have it"},
		{"/ip/firewall/raw", "aw:fw:raw:threat-src:feodo", "log-prefix", "aw-threat:feodo:in:",
			"Put back block traffic from Feodo Tracker addresses rule as your settings have it"},
		{"/ip/kid-control", "name:aw-kc-kids-ipad", "name", "aw-kc-kids-ipad",
			"Put back screen-time schedule 'Kids iPad' as your settings have it"},
		{"/ip/kid-control/device", "name:kids-ipad", "user", "aw-kc-kids-ipad",
			"Put back screen-time device 'Kids iPad' as your settings have it"},
		{"/ip/pool", "aw:net:guest:pool", "name", "aw-pool-guest",
			"Put back address range 'Guests' as your settings have it"},
		{"/ip/service", "name:www-ssl", "certificate", "aw-rest",
			"Put back router service 'www-ssl' as your settings have it"},
		{"/ipv6/address", "aw:net:main:address6", "from-pool", "aw-pd",
			"Put back IPv6 router address 'Home' as your settings have it"},
		{"/ipv6/address", "aw:net:main:address6", "interface", "bridge",
			"Put back IPv6 router address 'Home' as your settings have it"},
		{"/ipv6/firewall/filter", "aw:fw6:fwd:block-doh", "log-prefix", "aw-bypass:doh:",
			"Put back block encrypted DNS bypass over IPv6 rule as your settings have it"},
	} {
		t.Run(strings.TrimPrefix(tc.menu, "/")+" "+tc.prop, func(t *testing.T) {
			op := Op{Kind: OpSet, Menu: tc.menu, Ref: tc.ref, Props: map[string]string{tc.prop: tc.value}}
			if got := reviewText(t, op, doc); got != tc.want {
				t.Errorf("the review reads %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAPutBackBesideTheHouseholdsOwnChange: a set of nothing but properties
// only a hand edit changes is one put-back, however many it carries. Beside a
// change the household made, that change reads as it always has, a Wi-Fi
// rename included, and the put-back follows it. A fixed address's handout
// follows its address, so a device given an address on another network is the
// household's change alone. The internet address's port is the household's
// too, and a set of nothing puts nothing back. (A radio's configuration is
// also the household's: TestARadioSetTheSentenceCannotSayReadsAsPairs holds
// it.)
func TestAPutBackBesideTheHouseholdsOwnChange(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, tc := range []struct {
		name string
		op   Op
		want string
	}{
		{"two properties only a hand edit changes",
			Op{Kind: OpSet, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:guest:5g",
				Props: map[string]string{"datapath": "aw-dp-guest", "security": "aw-sec-guest"}},
			"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it"},
		{"beside the household's change",
			Op{Kind: OpSet, Menu: "/interface/vlan", Ref: "aw:net:guest:vlan",
				Props: map[string]string{"name": "vlan-guest", "vlan-id": "30"}},
			"Change separate network 'Guests': vlan-id → 30; the rest is put back as your settings have it"},
		{"beside a rename",
			Op{Kind: OpSet, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:home:5g",
				Props: map[string]string{"security": "aw-sec-home", "ssid": "Home 2"}, Prev: map[string]string{"ssid": "MyHome"}},
			"Rename Wi-Fi network 'MyHome' to 'Home 2' on 5 GHz — devices on 'MyHome' will need to reconnect; " +
				"the rest is put back as your settings have it"},
		{"a device given an address on another network",
			Op{Kind: OpSet, Menu: "/ip/dhcp-server/lease", Ref: "aw:dev:old-tv:lease",
				Props: map[string]string{"address": "192.168.20.51", "server": "aw-dhcp-guest"}},
			"Change fixed address 'Old TV': address → 192.168.20.51"},
		{"the internet address's port",
			Op{Kind: OpSet, Menu: "/ip/address", Ref: "aw:wan:address", Props: map[string]string{"interface": "ether2"}},
			"Change the router's internet address: interface → ether2"},
		{"a set of nothing",
			Op{Kind: OpSet, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:guest:5g", Props: map[string]string{}},
			"Change Wi-Fi network 'MyHome-Guest' on 5 GHz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reviewText(t, tc.op, doc); got != tc.want {
				t.Errorf("the review reads %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAHandEditPutBackReadsInHouseholdWords is the review the household reads
// once someone has changed one of those properties on the router: the
// put-back, then the drift line that says the row was edited outside
// Amberwall. It starts from hap-ax3-home on a router that applied it and
// changes one property by hand. The idle radio's placeholder is on a copy
// whose networks are all on 2.4 GHz, so the 5 GHz radio carries its idle
// setting.
func TestAHandEditPutBackReadsInHouseholdWords(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, path, comment, prop, value string
		idle5g                           bool
		op                               string
		review                           []string
	}{
		{"a Wi-Fi network's password profile", "interface/wifi/configuration", "aw:wifi:cfg:guest:5g", "security", "default", false,
			"/interface/wifi/configuration set aw:wifi:cfg:guest:5g security=aw-sec-guest",
			[]string{"Put back Wi-Fi network 'MyHome-Guest' on 5 GHz as your settings have it",
				"Wi-Fi network 'MyHome-Guest' on 5 GHz was edited outside Amberwall"}},
		{"a fixed address's handout", "ip/dhcp-server/lease", "aw:dev:old-tv:lease", "server", "defconf", false,
			"/ip/dhcp-server/lease set aw:dev:old-tv:lease server=aw-dhcp-main",
			[]string{"Put back fixed address 'Old TV' as your settings have it",
				"fixed address 'Old TV' was edited outside Amberwall"}},
		{"a threat list rule's log prefix", "ip/firewall/raw", "aw:fw:raw:threat-src:feodo", "log-prefix", "feodo", false,
			"/ip/firewall/raw set aw:fw:raw:threat-src:feodo log-prefix=aw-threat:feodo:in:",
			[]string{"Put back block traffic from Feodo Tracker addresses rule as your settings have it",
				"block traffic from Feodo Tracker addresses rule was edited outside Amberwall"}},
		{"the idle radio's placeholder", "interface/wifi/configuration", "aw:wifi:idle:5g", "ssid", "Spare", true,
			"/interface/wifi/configuration set aw:wifi:idle:5g ssid=aw-idle-5g",
			[]string{"Put back the 5 GHz radio's idle setting as your settings have it",
				"the 5 GHz radio's idle setting was edited outside Amberwall"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			if tc.idle5g {
				for i := range doc.Wifi.SSIDs {
					doc.Wifi.SSIDs[i].Bands = []string{"2g"}
				}
			}
			set := mustRender(t, doc)
			f := routerAfter(t, doc, set)
			rowWhere(t, f, tc.path, "comment", tc.comment)[tc.prop] = tc.value
			live, err := ReadLive(ctx, f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			plan := Diff(live, set, Options{Previous: set})
			if got := opLines(plan); len(got) != 1 || got[0] != tc.op {
				t.Errorf("ops %q, want [%s]", got, tc.op)
			}
			if got := reviewOf(plan, doc); got != strings.Join(tc.review, "\n") {
				t.Errorf("review:\n%s\nwant:\n%s", got, strings.Join(tc.review, "\n"))
			}
		})
	}
}
