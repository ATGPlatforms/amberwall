package reconcile

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "rewrite golden files")

func goldenCheck(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create)", err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s mismatch (-want +got):\n%s", name, diff)
	}
}

func renderLines(lines []Line) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Kind)
		b.WriteString("\t")
		b.WriteString(l.Text)
		b.WriteString("\n\t\t")
		b.WriteString(l.Detail)
		b.WriteString("\n")
	}
	return b.String()
}

func TestDescribeGolden(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Name = "Home 2"
	doc.Wifi.SSIDs[0].Passphrase = "a-brand-new-passphrase"
	doc.Networks[1].DHCP.LeaseTime = "8h"
	next := mustRender(t, doc)
	p := Diff(live, next, Options{Previous: prev})
	goldenCheck(t, "describe-hap-ax3.txt", renderLines(Describe(p, doc)))
}

func TestDescribeDriftGolden(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	i := indexOfRow(filter.Rows, Ref{Kind: RefAW, Value: "fw:fwd:guest-isolation"})
	filter.Rows[i].Props["action"] = "accept"
	extra := Row{Ref: Ref{Kind: RefAnon}, ID: "*99",
		Props: map[string]string{"chain": "forward", "action": "accept", "dst-address": "203.0.113.9"}}
	extra.Ref.Value = Fingerprint(filter.Menu, extra.Props)
	filter.Rows = append(filter.Rows, extra)
	setLiveMenu(&live, filter)
	wifi := mustMenu(t, &live, "/interface/wifi")
	radio := indexOfRow(wifi.Rows, Ref{Kind: RefAW, Value: "wifi:radio:5g"})
	if radio < 0 {
		t.Fatal("the 5 GHz radio row is missing")
	}
	wifi.Rows[radio].Inherited = map[string]string{
		"channel.band":      "5ghz-ax",
		"channel.frequency": "5865",
		"channel.width":     "20mhz",
	}
	setLiveMenu(&live, wifi)
	p := Diff(live, prev, Options{Previous: prev})
	goldenCheck(t, "describe-drift.txt", renderLines(Describe(p, loadDoc(t, "hap-ax3-home.yaml"))))
}

// TestTheRadiosChannelWords pins how a radio's own channel settings read.
func TestTheRadiosChannelWords(t *testing.T) {
	for _, tc := range []struct {
		name  string
		props map[string]string
		want  string
	}{
		{
			name:  "the radio's own settings are cleared",
			props: map[string]string{"channel.frequency": render.NotSet, "channel.width": render.NotSet},
			want:  "the channel settings made on the radio itself are cleared, so the channel Amberwall set applies again",
		},
		{
			name:  "the radio has settings of its own",
			props: map[string]string{"channel.frequency": "5865"},
			want:  "it has channel settings of its own, which override the channel Amberwall set",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, rest := namedSummary(Op{Kind: OpSet, Menu: "/interface/wifi", Props: tc.props}, namer{})
			if got != tc.want {
				t.Errorf("summary = %q, want %q", got, tc.want)
			}
			if len(rest) != 0 {
				t.Errorf("untaken properties = %v", rest)
			}
		})
	}
}

// TestDescribeNamesEachRowSomeoneAdded is launch-safety spec O4: in every
// Exclusive menu, a row someone added outside Amberwall is named by its own
// properties when "Also remove anything that was added" removes it, and the
// drift list names it in the same words. A row with no name is named by its
// comment first. A dst-nat row reads as a port forward. A row with none of its
// menu's naming properties reads as it did.
func TestDescribeNamesEachRowSomeoneAdded(t *testing.T) {
	cases := []struct {
		menu string
		row  routeros.Object
		want string
	}{
		{"/interface/bridge", routeros.Object{"name": "lab-bridge"},
			"Remove the internal switch someone added outside Amberwall: 'lab-bridge'"},
		{"/interface/bridge/port", routeros.Object{"bridge": "bridge", "interface": "ether5", "comment": "printer"},
			"Remove the network port someone added outside Amberwall: 'printer' ether5 on bridge"},
		{"/interface/vlan", routeros.Object{"name": "vlan30", "interface": "bridge", "vlan-id": "30"},
			"Remove the separate network someone added outside Amberwall: 'vlan30'"},
		{"/interface/bridge/vlan", routeros.Object{"bridge": "bridge", "vlan-ids": "30", "tagged": "bridge", "comment": "cameras"},
			"Remove the separate network tagging someone added outside Amberwall: 'cameras' 30 on bridge"},
		{"/interface/pppoe-client", routeros.Object{"name": "pppoe-isp2", "interface": "ether1", "user": "me"},
			"Remove the internet dial-up connection someone added outside Amberwall: 'pppoe-isp2'"},
		{"/interface/wireguard", routeros.Object{"name": "wg-friends", "listen-port": "13232"},
			"Remove the remote access someone added outside Amberwall: 'wg-friends'"},
		{"/interface/wireguard/peers", routeros.Object{"name": "sam-laptop", "interface": "wg-friends",
			"allowed-address": "10.9.0.2/32", "public-key": "c2FtLWxhcHRvcA=="},
			"Remove the remote-access device someone added outside Amberwall: 'sam-laptop' at 10.9.0.2/32"},
		{"/interface/list/member", routeros.Object{"interface": "ether5", "list": "LAN", "comment": "printer"},
			"Remove the network group membership someone added outside Amberwall: 'printer' ether5 in LAN"},
		{"/ip/dhcp-client", routeros.Object{"interface": "ether3", "comment": "second line"},
			"Remove the internet address setup someone added outside Amberwall: 'second line' on ether3"},
		{"/ip/address", routeros.Object{"address": "192.168.50.1/24", "interface": "ether3", "comment": "lab"},
			"Remove the router address someone added outside Amberwall: 'lab' 192.168.50.1/24 on ether3"},
		{"/ip/route", routeros.Object{"dst-address": "10.20.0.0/16", "gateway": "192.168.88.2", "comment": "office"},
			"Remove the internet route someone added outside Amberwall: 'office' 10.20.0.0/16 through 192.168.88.2"},
		{"/ipv6/dhcp-client", routeros.Object{"interface": "ether3", "pool-name": "isp2", "comment": "second line"},
			"Remove the IPv6 internet address setup someone added outside Amberwall: 'second line' on ether3"},
		{"/ipv6/address", routeros.Object{"address": "fd00:50::1/64", "interface": "ether3", "comment": "lab"},
			"Remove the IPv6 router address someone added outside Amberwall: 'lab' fd00:50::1/64 on ether3"},
		{"/ip/pool", routeros.Object{"name": "lab-pool", "ranges": "10.50.0.10-10.50.0.20"},
			"Remove the address range someone added outside Amberwall: 'lab-pool'"},
		{"/ip/dhcp-server", routeros.Object{"name": "lab-dhcp", "interface": "ether3"},
			"Remove the address handout someone added outside Amberwall: 'lab-dhcp'"},
		{"/ip/dhcp-server/network", routeros.Object{"address": "10.50.0.0/24", "gateway": "10.50.0.1", "comment": "lab"},
			"Remove the address handout settings someone added outside Amberwall: 'lab' 10.50.0.0/24"},
		{"/ip/dhcp-server/lease", routeros.Object{"address": "192.168.88.30", "mac-address": "AA:BB:CC:00:00:30",
			"server": "aw-dhcp-main", "comment": "Sam's phone"},
			"Remove the fixed address someone added outside Amberwall: 'Sam's phone' 192.168.88.30 for AA:BB:CC:00:00:30"},
		{"/ip/dns/forwarders", routeros.Object{"name": "work-dns", "dns-servers": "10.1.1.1"},
			"Remove the name lookup provider someone added outside Amberwall: 'work-dns'"},
		{"/ip/dns/adlist", routeros.Object{"url": "https://lists.example/ads.txt", "comment": "ads"},
			"Remove the blocklist someone added outside Amberwall: 'ads' https://lists.example/ads.txt"},
		{"/ip/dns/static", routeros.Object{"name": "nas.home", "address": "192.168.88.5"},
			"Remove the name lookup entry someone added outside Amberwall: 'nas.home' to 192.168.88.5"},
		{"/ip/firewall/address-list", routeros.Object{"list": "friends", "address": "203.0.113.7", "comment": "Sam"},
			"Remove the address list entry someone added outside Amberwall: 'Sam' 203.0.113.7 in friends"},
		{"/ipv6/firewall/address-list", routeros.Object{"list": "friends6", "address": "2001:db8::7", "comment": "Sam"},
			"Remove the IPv6 address list entry someone added outside Amberwall: 'Sam' 2001:db8::7 in friends6"},
		{"/ip/firewall/raw", routeros.Object{"chain": "prerouting", "action": "drop", "src-address-list": "bad-guys",
			"comment": "drop bad guys"},
			"Remove the early protection rule someone added outside Amberwall: 'drop bad guys' from list bad-guys"},
		{"/ip/firewall/filter", routeros.Object{"chain": "forward", "action": "drop", "protocol": "tcp", "dst-port": "22",
			"src-address": "10.0.0.5", "dst-address": "203.0.113.9", "comment": "no ssh out"},
			"Remove the protection rule someone added outside Amberwall: 'no ssh out' TCP 22 from 10.0.0.5 to 203.0.113.9"},
		{"/ip/firewall/nat", routeros.Object{"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "25565",
			"in-interface-list": "WAN", "to-addresses": "192.168.88.20", "to-ports": "25565"},
			"Remove the port forward someone added outside Amberwall: TCP 25565 to 192.168.88.20"},
		{"/ip/firewall/nat", routeros.Object{"chain": "dstnat", "action": "dst-nat", "protocol": "udp", "dst-port": "3478",
			"to-addresses": "192.168.88.21", "comment": "game"},
			"Remove the port forward someone added outside Amberwall: 'game' UDP 3478 to 192.168.88.21"},
		{"/ip/firewall/nat", routeros.Object{"chain": "srcnat", "action": "masquerade", "out-interface-list": "WAN"},
			"Remove the address translation rule someone added outside Amberwall"},
		{"/ipv6/firewall/filter", routeros.Object{"chain": "forward", "action": "accept", "protocol": "tcp", "dst-port": "443",
			"src-address": "2001:db8::9", "comment": "web"},
			"Remove the IPv6 protection rule someone added outside Amberwall: 'web' TCP 443 from 2001:db8::9"},
		{"/ip/kid-control", routeros.Object{"name": "homework", "mon": "16:00-18:00"},
			"Remove the screen-time schedule someone added outside Amberwall: 'homework'"},
		{"/ip/kid-control/device", routeros.Object{"name": "tablet", "user": "homework", "mac-address": "AA:BB:CC:00:00:44"},
			"Remove the screen-time device someone added outside Amberwall: 'tablet' with AA:BB:CC:00:00:44"},
		{"/interface/wifi/channel", routeros.Object{"name": "lab-ch", "band": "5ghz-ax"},
			"Remove the Wi-Fi radio setting someone added outside Amberwall: 'lab-ch'"},
		{"/interface/wifi/security", routeros.Object{"name": "lab-sec", "authentication-types": "wpa2-psk"},
			"Remove the Wi-Fi password someone added outside Amberwall: 'lab-sec'"},
		{"/interface/wifi/datapath", routeros.Object{"name": "lab-dp", "bridge": "bridge"},
			"Remove the Wi-Fi network placement someone added outside Amberwall: 'lab-dp'"},
		{"/interface/wifi/configuration", routeros.Object{"name": "lab-cfg", "ssid": "Lab", "security": "lab-sec"},
			"Remove the Wi-Fi network someone added outside Amberwall: 'lab-cfg' called 'Lab'"},
	}
	named := map[string]bool{}
	for i, tc := range cases {
		named[tc.menu] = true
		t.Run(fmt.Sprintf("%02d %s", i, tc.menu), func(t *testing.T) {
			m, _ := render.MenuFor(tc.menu)
			row := routeros.Object{".id": "*hand"}
			for k, v := range tc.row {
				row[k] = v
			}
			f := routeros.NewFake()
			f.Tables[m.Path] = []routeros.Object{row}
			live, err := ReadLive(context.Background(), f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			plan := Diff(live, &render.ResourceSet{}, Options{RemoveUntagged: true})
			lines := Describe(plan, nil)
			if len(plan.Ops) != 1 || len(lines) != 2 {
				t.Fatalf("plan = %+v, lines = %+v: want the removal and its drift line", plan, lines)
			}
			if lines[0].Text != tc.want {
				t.Errorf("review line = %q\nwant %q", lines[0].Text, tc.want)
			}
			// The drift list's words: "Someone added a <what> outside
			// Amberwall", then the same name.
			what, name, _ := strings.Cut(strings.TrimPrefix(tc.want, "Remove the "), " someone added outside Amberwall")
			if want := "Someone added " + article(what) + " " + what + " outside Amberwall" + name; lines[1].Text != want {
				t.Errorf("drift line = %q\nwant %q", lines[1].Text, want)
			}
		})
	}
	exclusive := 0
	for _, m := range render.Managed() {
		if !m.Exclusive {
			continue
		}
		exclusive++
		if !named[m.Script] {
			t.Errorf("%s: no case names a row someone added there", m.Script)
		}
	}
	if exclusive < 32 {
		t.Fatalf("walked %d Exclusive menus, want at least 32", exclusive)
	}
}

// TestDescribeNamesAVirtualAPSomeoneAdded: the bench's virtual AP on wifi2,
// the 2.4 GHz radio Amberwall sets up, is no "Wi-Fi radio". The removal and
// the drift list both name it as an extra Wi-Fi network or connection, by
// its own name and its radio's.
func TestDescribeNamesAVirtualAPSomeoneAdded(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"], routeros.Object{
		".id": "*F", "disabled": "true", "master-interface": "wifi2", "name": "aw-lab-h1"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range Describe(Diff(live, set, Options{Previous: set, RemoveUntagged: true}), loadDoc(t, "hap-ax3-home.yaml")) {
		got = append(got, l.Text)
	}
	want := []string{
		"Remove the extra Wi-Fi network or connection someone added outside Amberwall: 'aw-lab-h1' on radio wifi2",
		"Someone added an extra Wi-Fi network or connection outside Amberwall: 'aw-lab-h1' on radio wifi2",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("lines (-want +got):\n%s", diff)
	}
}

// TestDescribeNamesASecondCopyOfAnAmberwallRow is launch-safety spec O4: a
// row carrying the comment of a row the router already has, as an apply run
// twice leaves one, reads as the second copy it is. So it does where the
// router was never given the row, which otherwise reads as left on the router.
func TestDescribeNamesASecondCopyOfAnAmberwallRow(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	for _, tc := range []struct {
		name     string
		previous *render.ResourceSet
	}{
		{"the router was given the row", prev},
		{"the router was never given the row", &render.ResourceSet{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			live := liveOf(t, prev)
			filter := mustMenu(t, &live, "/ip/firewall/filter")
			i := indexOfRow(filter.Rows, Ref{Kind: RefAW, Value: "fw:fwd:guest-isolation"})
			filter.Rows = append(filter.Rows, Row{Ref: filter.Rows[i].Ref, ID: "*copy", Props: maps.Clone(filter.Rows[i].Props)})
			setLiveMenu(&live, filter)
			rems := opsOf(Diff(live, prev, Options{Previous: tc.previous}), OpRemove)
			if len(rems) != 1 || rems[0].ID != "*copy" || rems[0].Why != WhySecondCopy {
				t.Fatalf("removes = %+v, want the copy alone, as a second copy", rems)
			}
			got := Describe(Plan{Ops: rems}, loadDoc(t, "hap-ax3-home.yaml"))[0].Text
			if want := "Remove a second copy of guest network isolation rule"; got != want {
				t.Errorf("review line = %q, want %q", got, want)
			}
		})
	}
}

func TestDescribeNamesTheSSIDAndWarnsAboutReconnects(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	old := doc.Wifi.SSIDs[0].Name
	doc.Wifi.SSIDs[0].Name = "Renamed"
	lines := Describe(Diff(live, mustRender(t, doc), Options{Previous: prev}), doc)
	var rename *Line
	for i := range lines {
		if strings.Contains(lines[i].Text, "Renamed") {
			rename = &lines[i]
		}
	}
	if rename == nil {
		t.Fatalf("no line mentions the new name: %v", lines)
	}
	if !strings.Contains(rename.Text, "devices on '"+old+"' will need to reconnect") {
		t.Errorf("rename line = %q, want the reconnect warning", rename.Text)
	}
	for _, l := range lines {
		for _, jargon := range []string{"/interface/wifi", "proplist", "aw:"} {
			if strings.Contains(l.Text, jargon) {
				t.Errorf("RouterOS jargon in a primary label: %q", l.Text)
			}
		}
	}
}

// A household that renames an SSID and hides it in the same save must read
// both changes. renameText used to claim the Op whole the moment Props
// carried "ssid" — no solo guard, unlike wifiToggleText — so the visibility
// change was silently absent from the surface being approved (Wave D
// review; SSIDForm saves name and hidden together, and diff.go puts every
// changed property of a row into one Op).
func TestDescribeRenameAndHideNamesBothChanges(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	old := doc.Wifi.SSIDs[0].Name
	doc.Wifi.SSIDs[0].Name = "Renamed"
	doc.Wifi.SSIDs[0].Hidden = true
	lines := Describe(Diff(live, mustRender(t, doc), Options{Previous: prev}), doc)
	var rename *Line
	for i := range lines {
		if strings.Contains(lines[i].Text, "Renamed") {
			rename = &lines[i]
		}
	}
	if rename == nil {
		t.Fatalf("no line mentions the new name: %v", lines)
	}
	if !strings.Contains(rename.Text, "devices on '"+old+"' will need to reconnect") {
		t.Errorf("rename line lost the reconnect warning: %q", rename.Text)
	}
	if !strings.Contains(rename.Text, "the network is now hidden") {
		t.Errorf("rename+hide line = %q, want the visibility change named", rename.Text)
	}
}

// The un-hide direction of the same fix, and the pairs fallback for a
// property no case phrases: the rename sentence leads, the rest follows.
func TestRenameTextNamesRemainingProperties(t *testing.T) {
	got := renameText(Op{Menu: "/interface/wifi/configuration",
		Props: map[string]string{"ssid": "B", "hide-ssid": "no"},
		Prev:  map[string]string{"ssid": "A"}}, namer{})
	want := "Rename Wi-Fi network 'A' to 'B' — devices on 'A' will need to reconnect; the network is visible again"
	if got != want {
		t.Errorf("renameText(un-hide) = %q, want %q", got, want)
	}
	got = renameText(Op{Menu: "/interface/wifi/configuration",
		Props: map[string]string{"ssid": "B", "hide-ssid": "yes", "some-future": "on"},
		Prev:  map[string]string{"ssid": "A"}}, namer{})
	if !strings.Contains(got, "the network is now hidden") || !strings.Contains(got, "some-future → on") {
		t.Errorf("renameText(three props) = %q, want the hidden phrasing and the pairs fallback", got)
	}
}

// TestDescribeSwitchingOffAVirtualSSIDReadsAsANetworkToggle is Task 16 fix
// round 1, item 3: before this, ANY /interface/wifi change — physical radio
// or virtual SSID interface alike — read through the generic "Wi-Fi radio
// 'X'" label, which is simply wrong for a virtual network riding on someone
// else's radio. "guest" never holds the master slot (render.MasterSSIDs:
// "home" is first in document order), so switching it off must read as
// switching off the Wi-Fi *network*, not the radio.
func TestDescribeSwitchingOffAVirtualSSIDReadsAsANetworkToggle(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	no := false
	doc.Wifi.SSIDs[1].Enabled = &no // "guest" — never the master
	lines := Describe(Diff(live, mustRender(t, doc), Options{Previous: prev}), doc)
	var texts []string
	found := false
	for _, l := range lines {
		texts = append(texts, l.Text)
		if l.Text == "Switch off the Wi-Fi network 'MyHome-Guest'" {
			found = true
		}
		if strings.Contains(l.Text, "Wi-Fi radio") {
			t.Errorf("a virtual SSID's own toggle must not read as the radio: %q", l.Text)
		}
	}
	if !found {
		t.Errorf("no line read the expected network-toggle sentence: %v", texts)
	}
}

// TestDescribeSwitchingOffTheMasterSSIDKeepsRadioWording is the flip side:
// switching off the network a radio carries turns the radio off, and that
// line reads as the radio, never as a network switch. "home" is first in
// document order, so it holds both radios.
func TestDescribeSwitchingOffTheMasterSSIDKeepsRadioWording(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	no := false
	doc.Wifi.SSIDs[0].Enabled = &no // "home" — holds the master slot on both bands
	lines := Describe(Diff(live, mustRender(t, doc), Options{Previous: prev}), doc)
	var texts []string
	for _, l := range lines {
		texts = append(texts, l.Text)
		if strings.Contains(l.Text, "Switch off the Wi-Fi network") {
			t.Errorf("the physical radio's own toggle must not read as a network switch: %q", l.Text)
		}
	}
	for _, want := range []string{"Switch off the 2.4 GHz radio", "Switch off the 5 GHz radio"} {
		if !slices.Contains(texts, want) {
			t.Errorf("no line reads %q: %v", want, texts)
		}
	}
}

// TestDescribeTheRemoteAddressServiceInTheHousesWords is finding 44: with
// remote access off, the router's remote address service goes back to "auto"
// (it refuses "no"; render/vpn.go), and the review read "Change remote
// address service: ddns-enabled → auto". It reads as the switch it is, both
// ways. The fixture has remote access on, with the router's own address.
func TestDescribeTheRemoteAddressServiceInTheHousesWords(t *testing.T) {
	for _, c := range []struct {
		name       string
		fromOn, on bool
		want       string
	}{
		{"remote access switched off", true, false, "Change remote address service: turn off"},
		{"remote access switched on", false, true, "Change remote address service: turn on"},
	} {
		t.Run(c.name, func(t *testing.T) {
			from, to := loadDoc(t, "hap-ax3-home.yaml"), loadDoc(t, "hap-ax3-home.yaml")
			from.VPN.WireGuard.Enabled, to.VPN.WireGuard.Enabled = c.fromOn, c.on
			prev := mustRender(t, from)
			lines := Describe(Diff(liveOf(t, prev), mustRender(t, to), Options{Previous: prev}), to)
			var texts []string
			for _, l := range lines {
				texts = append(texts, l.Text)
				if strings.Contains(l.Text, "ddns-enabled") {
					t.Errorf("a line names the router's own setting: %q", l.Text)
				}
			}
			if !slices.Contains(texts, c.want) {
				t.Errorf("no line reads %q: %v", c.want, texts)
			}
		})
	}
}

// TestDescribeAFirstNetworksOldInterfaceReadsAsTheNetwork: a network's own
// interface switched off reads as the network, even the band's first network
// (M5b spec §5.3). Synthetic: only an older Amberwall rendered the first
// network's interface, so only a version diff between two of its versions
// meets this op.
func TestDescribeAFirstNetworksOldInterfaceReadsAsTheNetwork(t *testing.T) {
	p := Plan{Ops: []Op{{Kind: OpSet, Menu: "/interface/wifi", Ref: "aw:wifi:if:home:2g", ID: "*1",
		Props: map[string]string{"disabled": "yes"}}}}
	lines := Describe(p, loadDoc(t, "hap-ax3-home.yaml"))
	if want := "Switch off the Wi-Fi network 'MyHome'"; len(lines) != 1 || lines[0].Text != want {
		t.Errorf("lines = %+v, want one reading %q", lines, want)
	}
}

func TestDescribeNeverLeaksASecret(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Passphrase = "hunter2-hunter2-hunter2"
	lines := Describe(Diff(live, mustRender(t, doc), Options{Previous: prev}), doc)
	for _, l := range lines {
		if strings.Contains(l.Text+l.Detail, "hunter2") {
			t.Fatalf("a passphrase reached the preview: %+v", l)
		}
	}
}

func TestSummaryIsTheTextColumn(t *testing.T) {
	lines := []Line{{Text: "a", Detail: "x"}, {Text: "b", Detail: "y"}}
	got := Summary(lines)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("Summary = %v", got)
	}
}

// TestSummaryReadsEachSentenceOnce: the history shows Summary's column, and two
// lines that read the same are one sentence to the household (bench
// 2026-09-27 finding 40c), kept where it first appears. Describe's own lines
// are never merged: each is joined to its op by index.
func TestSummaryReadsEachSentenceOnce(t *testing.T) {
	lines := []Line{{Text: "a", Detail: "x"}, {Text: "b", Detail: "y"}, {Text: "a", Detail: "z"}, {Text: "c"}, {Text: "b"}}
	if got, want := Summary(lines), []string{"a", "b", "c"}; !slices.Equal(got, want) {
		t.Errorf("Summary = %q, want %q", got, want)
	}
	op := Op{Kind: OpSet, Menu: "/ip/service", Ref: "name:telnet", ID: "*1", Props: map[string]string{"disabled": "yes"}}
	if got := Describe(Plan{Ops: []Op{op, op}}, nil); len(got) != 2 {
		t.Errorf("Describe gave %d lines for two ops, want one for each: %+v", len(got), got)
	}
}

func TestDescribeCoversEveryMenuTheRendererEmits(t *testing.T) {
	// Every managed menu must have a human phrasing: an unphrased menu falls
	// back to its raw path, which is exactly the jargon leak the copy rules ban.
	for _, m := range render.Managed() {
		if phraseFor(m.Script) == "" {
			t.Errorf("no plain-language phrasing for %s", m.Script)
		}
	}
}

// TestChangeSummaryFallbackShowsSortedMaskedValues pins changeSummary's last
// resort — for a property not specially named (passphrase/ssid/lease-time/
// solely-disabled) — to "name → value" pairs, sorted by name, values masked:
// a bare property name told a parent nothing about what was actually
// changing (fix round 1, item 2).
func TestChangeSummaryFallbackShowsSortedMaskedValues(t *testing.T) {
	op := Op{Menu: "/interface/wireguard", Props: map[string]string{
		"private-key": "should-never-appear", "listen-port": "13231",
	}}
	got := changeSummary(op, namer{})
	want := "listen-port → 13231, private-key → ***"
	if got != want {
		t.Errorf("changeSummary fallback = %q, want %q", got, want)
	}
	if strings.Contains(got, "should-never-appear") {
		t.Fatalf("a secret value reached the fallback: %q", got)
	}
}

// TestChangeSummaryNamesEveryChangedProperty pins the two-property case the
// whole-branch review found: a set carrying both frequency and channel-width
// took changeSummary's frequency early return and read "now on channel 36" —
// the width change was silently absent from the review surface a household
// approves from (Wave D item 5). The named phrasings lead and every
// remaining property follows as a sorted, masked pair; a lone property
// keeps its whole-sentence phrasing, and the passphrase case still yields
// to the label only when the passphrase is alone.
func TestChangeSummaryNamesEveryChangedProperty(t *testing.T) {
	cases := []struct {
		name string
		op   Op
		want string
	}{
		{
			name: "a two-property radio change names the channel and the width",
			op: Op{Menu: "/interface/wifi", Props: map[string]string{
				"frequency": "2437", "channel-width": "20/40MHz",
			}},
			want: "now on channel 6, channel-width → 20/40MHz",
		},
		{
			name: "lease-time with company names both",
			op: Op{Menu: "/ip/dhcp-server", Props: map[string]string{
				"lease-time": "30m", "authoritative": "yes",
			}},
			want: "addresses now last 30m, authoritative → yes",
		},
		{
			name: "a security set with more than the passphrase says the rest",
			op: Op{Menu: "/interface/wifi/security", Props: map[string]string{
				"passphrase": "hunt-quietly", "mode": "dynamic-keys",
			}},
			want: "the password changes, mode → dynamic-keys",
		},
		{
			name: "a lone property keeps its whole-sentence phrasing",
			op:   Op{Menu: "/interface/wifi", Props: map[string]string{"frequency": "5180"}},
			want: "now on channel 36",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := changeSummary(tc.op, namer{})
			if got != tc.want {
				t.Errorf("changeSummary = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDescribeChangedDriftShowsLiveArrowWant pins the changed-drift detail
// line to "key: live → want" pairs: the previous format showed only the
// drifted (live) value, never what Amberwall actually wants there, which is
// exactly the other half a parent needs to judge the drift (fix round 1,
// item 2).
func TestDescribeChangedDriftShowsLiveArrowWant(t *testing.T) {
	p := Plan{Drift: []DriftItem{{
		Menu: "/ip/firewall/filter", Kind: DriftChanged, Key: "fw:fwd:guest-isolation",
		Live: map[string]string{"action": "accept"}, Want: map[string]string{"action": "drop"},
	}}}
	lines := Describe(p, nil)
	if len(lines) != 1 {
		t.Fatalf("expected one line, got %d: %+v", len(lines), lines)
	}
	if !strings.Contains(lines[0].Detail, "action: accept → drop") {
		t.Errorf("changed drift detail = %q, want it to contain %q", lines[0].Detail, "action: accept → drop")
	}
}

// TestAnEditedRowSaysWhatItIsNow: a row someone edited on the router says
// what it is now, in the review's own words for the properties that differ,
// read from the router's values (bench 2026-09-27 finding 40d). Nothing is put
// back until the household presses re-assert, so the line never says so: a
// property only a hand edit changes goes unsaid, and a row switched off by
// hand is "switched off", never the review's "turn on".
func TestAnEditedRowSaysWhatItIsNow(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	const network = "Wi-Fi network 'MyHome' on 5 GHz was edited outside Amberwall"
	for _, tc := range []struct {
		name       string
		live, want map[string]string
		ignored    bool
		text       string
	}{
		{"the network hidden by hand", map[string]string{"hide-ssid": "yes"}, map[string]string{"hide-ssid": "no"}, false,
			network + ": the network is now hidden"},
		{"switched off by hand", map[string]string{"disabled": "yes"}, map[string]string{"disabled": "no"}, false,
			network + ": it is now switched off"},
		{"switched off beside another change", map[string]string{"disabled": "yes", "hide-ssid": "yes"},
			map[string]string{"disabled": "no", "hide-ssid": "no"}, false,
			network + ": it is now switched off, the network is now hidden"},
		{"renamed by hand", map[string]string{"ssid": "Neighbour"}, map[string]string{"ssid": "MyHome"}, false,
			network + ": it is now called 'Neighbour'"},
		{"a property only a hand edit changes", map[string]string{"security": "default"},
			map[string]string{"security": "aw-sec-home"}, false,
			network},
		{"that property beside a change", map[string]string{"security": "default", "tx-power": "17"},
			map[string]string{"security": "aw-sec-home", "tx-power": ""}, false,
			network + ": transmit power is now 17 dBm"},
		{"a property cleared by hand", map[string]string{"tx-power": ""}, map[string]string{"tx-power": "17"}, false,
			network + ": transmit power is now as strong as the country allows"},
		{"an ignored edit", map[string]string{"disabled": "yes"}, map[string]string{"disabled": "no"}, true,
			network + ": it is now switched off (ignored)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := DriftItem{Menu: "/interface/wifi/configuration", Kind: DriftChanged, Key: "wifi:cfg:home:5g",
				Live: tc.live, Want: tc.want, Ignored: tc.ignored}
			lines := Describe(Plan{Drift: []DriftItem{item}}, doc)
			if len(lines) != 1 {
				t.Fatalf("expected one line, got %d: %+v", len(lines), lines)
			}
			if lines[0].Text != tc.text {
				t.Errorf("drift text = %q, want %q", lines[0].Text, tc.text)
			}
			if strings.Contains(lines[0].Text, "put back") || strings.Contains(lines[0].Text, "turn ") {
				t.Errorf("the drift line says what an apply would do, not what the row is now: %q", lines[0].Text)
			}
		})
	}
}

// TestAHandEditedRemoteAddressServiceSaysWhatItIsNow: the remote address
// service is switched by ddns-enabled, not disabled, and the review's words
// for it are the instruction "turn on" or "turn off" (finding 44). A drift
// line says the state the router is in instead, as for any row switched by
// hand (finding 40d): on only as "yes", off as "auto", the way Amberwall
// writes off.
func TestAHandEditedRemoteAddressServiceSaysWhatItIsNow(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	const service = "remote address service was edited outside Amberwall"
	for _, tc := range []struct {
		name, live, want, text string
	}{
		{"switched on by hand", "yes", "auto", service + ": it is now switched on"},
		{"switched off by hand", "auto", "yes", service + ": it is now switched off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := DriftItem{Menu: "/ip/cloud", Kind: DriftChanged,
				Live: map[string]string{"ddns-enabled": tc.live}, Want: map[string]string{"ddns-enabled": tc.want}}
			lines := Describe(Plan{Drift: []DriftItem{item}}, doc)
			if len(lines) != 1 {
				t.Fatalf("expected one line, got %d: %+v", len(lines), lines)
			}
			if lines[0].Text != tc.text {
				t.Errorf("drift text = %q, want %q", lines[0].Text, tc.text)
			}
			if strings.Contains(lines[0].Text, "put back") || strings.Contains(lines[0].Text, "turn ") {
				t.Errorf("the drift line says what an apply would do, not what the row is now: %q", lines[0].Text)
			}
		})
	}
}

// TestDescribeNamesANameIdentifiedDriftRow pins D24's copy: a drift item with
// no aw: key but a row name reads "router service 'telnet' was edited outside
// Amberwall: it is now switched on". The empty-parens form the bench recorded
// — the label falling back to a key that does not exist — is the defect, and
// it is stored in the version history for good, so the sentence has to be
// right when it is written.
func TestDescribeNamesANameIdentifiedDriftRow(t *testing.T) {
	p := Plan{Drift: []DriftItem{{
		Menu: "/ip/service", Kind: DriftChanged, Name: "telnet",
		Live: map[string]string{"disabled": "no"}, Want: map[string]string{"disabled": "yes"},
	}}}
	lines := Describe(p, nil)
	if len(lines) != 1 {
		t.Fatalf("expected one line, got %d: %+v", len(lines), lines)
	}
	want := "router service 'telnet' was edited outside Amberwall: it is now switched on"
	if lines[0].Text != want {
		t.Errorf("drift text = %q, want %q", lines[0].Text, want)
	}
}

// TestDescribeNamesAKidControlRowAfterItsDevice pins fix round 1's ruling for
// the two menus that cannot carry a comment, and fix round 2's for the second of
// them, whose rows are named bare: /ip/kid-control names its rows
// "aw-kc-<device key>", while /ip/kid-control/device names them that same bare
// key and keeps the marker on `user`. A sentence must show the household's own
// name for the device — through the same namer every other device-scoped line
// uses — the bare key when the document has no such device, and never the
// marker. A menu with no OwnedBy is untouched: /ip/service keeps its plain name.
func TestDescribeNamesAKidControlRowAfterItsDevice(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	cases := []struct {
		what string
		item DriftItem
		want string
	}{
		{"a schedule row is named after its device",
			DriftItem{Menu: "/ip/kid-control", Kind: DriftChanged, Name: "aw-kc-kids-ipad"},
			"screen-time schedule 'Kids iPad' was edited outside Amberwall"},
		{"a device row's bare name is named after its device",
			DriftItem{Menu: "/ip/kid-control/device", Kind: DriftChanged, Name: "kids-ipad"},
			"screen-time device 'Kids iPad' was edited outside Amberwall"},
		{"a device the document does not know falls back to its bare key",
			DriftItem{Menu: "/ip/kid-control", Kind: DriftChanged, Name: "aw-kc-nobody"},
			"screen-time schedule 'nobody' was edited outside Amberwall"},
		{"a device row the document does not know keeps its bare name",
			DriftItem{Menu: "/ip/kid-control/device", Kind: DriftChanged, Name: "nobody"},
			"screen-time device 'nobody' was edited outside Amberwall"},
		{"a menu with no marker keeps the row's own name",
			DriftItem{Menu: "/ip/service", Kind: DriftChanged, Name: "telnet"},
			"router service 'telnet' was edited outside Amberwall"},
	}
	for _, c := range cases {
		lines := Describe(Plan{Drift: []DriftItem{c.item}}, doc)
		if len(lines) != 1 {
			t.Fatalf("%s: expected one line, got %d: %+v", c.what, len(lines), lines)
		}
		if lines[0].Text != c.want {
			t.Errorf("%s: drift text = %q, want %q", c.what, lines[0].Text, c.want)
		}
		if strings.Contains(lines[0].Text, "aw-kc-") {
			t.Errorf("%s: an internal marker reached the sentence: %q", c.what, lines[0].Text)
		}
	}
}

// TestDescribeNamesASingletonRowWithoutEmptyParentheses pins fix round 2's
// minor: a Singleton menu's row is that menu's one settings object — it has no
// aw: key and no name property at all — so its sentence is the phrase alone
// ("clock setting was edited outside Amberwall"), never the "clock setting ()"
// the label's last fallback renders for an empty key. That blank is D24's defect
// on the rows that never had a name to show.
func TestDescribeNamesASingletonRowWithoutEmptyParentheses(t *testing.T) {
	cases := []struct {
		what string
		item DriftItem
		want string
	}{
		{"a changed settings row", DriftItem{Menu: "/system/clock", Kind: DriftChanged},
			"clock setting was edited outside Amberwall"},
		{"a missing settings row", DriftItem{Menu: "/system/clock", Kind: DriftMissing},
			"clock setting is missing from the router"},
	}
	for _, c := range cases {
		lines := Describe(Plan{Drift: []DriftItem{c.item}}, nil)
		if len(lines) != 1 {
			t.Fatalf("%s: expected one line, got %d: %+v", c.what, len(lines), lines)
		}
		if lines[0].Text != c.want {
			t.Errorf("%s: drift text = %q, want %q", c.what, lines[0].Text, c.want)
		}
		if strings.Contains(lines[0].Text, "(") {
			t.Errorf("%s: an empty-key label reached the sentence: %q", c.what, lines[0].Text)
		}
	}
}

// TestDescribeNamesKnownFirewallRules pins plain names for the renderer's
// built-in, unnamed firewall rules (fix round 1, item 2): these have no
// corresponding intent object, so before this they always fell back to
// label's "phrase (key)" form, e.g. "protection rule (fw:fwd:guest-isolation)"
// — an internal key leaking into the primary line. A threat list's rule reads
// as its list, and a key nothing resolves says the thing is gone, never the
// key (M5c spec §4.7).
func TestDescribeNamesKnownFirewallRules(t *testing.T) {
	n := namer{}
	cases := []struct{ menu, ref, want string }{
		{"/ip/firewall/filter", "aw:fw:fwd:guest-isolation", "guest network isolation rule"},
		{"/ip/firewall/nat", "aw:fw:nat:masquerade", "Internet sharing rule"},
		{"/ip/firewall/nat", "aw:fw:nat:dns-tcp", "force local DNS rule"},
		{"/ip/firewall/filter", "aw:fw:in:drop", "block unwanted Internet traffic rule"},
	}
	for _, c := range cases {
		if got := n.label(c.menu, c.ref); got != c.want {
			t.Errorf("label(%s, %s) = %q, want %q", c.menu, c.ref, got, c.want)
		}
	}
	if got := n.label("/ip/firewall/raw", "aw:fw:raw:threat-src:firehol-level1"); got != "block traffic from FireHOL level 1 addresses rule" {
		t.Errorf("a threat list's rule must read as its list, got %q", got)
	}
	if got := n.label("/ip/firewall/filter", "aw:fw:fwd:retired"); got != "the protection rule no longer in your settings" {
		t.Errorf("a key nothing resolves must say the thing is gone, never the key, got %q", got)
	}
}

// TestDescribeNamesTheICloudPrivateRelayRows pins the sentence the two D17
// relay rows read as (bench-2026-09-19 finding 29). Like the built-in
// firewall rules, nothing in the intent document names them, so without a
// fixed name a review line would read "name lookup entry
// (dns:relay:mask.icloud.com)" — an internal key at the household.
func TestDescribeNamesTheICloudPrivateRelayRows(t *testing.T) {
	n := namer{}
	cases := []struct {
		key, want string
	}{
		{"dns:relay:mask.icloud.com", "iCloud Private Relay block (mask.icloud.com)"},
		{"dns:relay:mask-h2.icloud.com", "iCloud Private Relay block (mask-h2.icloud.com)"},
	}
	for _, c := range cases {
		if got := n.label("/ip/dns/static", "aw:"+c.key); got != c.want {
			t.Errorf("label(%s) = %q, want %q", c.key, got, c.want)
		}
	}
	// The two paths a row reaches a screen by, both of which build the ref
	// themselves: a plan line ("Add …") and a drift line.
	p := Plan{
		Ops:   []Op{{Kind: OpAdd, Menu: "/ip/dns/static", Ref: "aw:dns:relay:mask.icloud.com"}},
		Drift: []DriftItem{{Menu: "/ip/dns/static", Kind: DriftMissing, Key: "dns:relay:mask-h2.icloud.com"}},
	}
	lines := Describe(p, nil)
	if len(lines) != 2 {
		t.Fatalf("expected two lines, got %d: %+v", len(lines), lines)
	}
	if want := "Add iCloud Private Relay block (mask.icloud.com)"; lines[0].Text != want {
		t.Errorf("plan line = %q, want %q", lines[0].Text, want)
	}
	if want := "iCloud Private Relay block (mask-h2.icloud.com) is missing from the router"; lines[1].Text != want {
		t.Errorf("drift line = %q, want %q", lines[1].Text, want)
	}
}

// TestPhraseForSSHIsPlainLanguage pins /ip/ssh's phrase (fix round 1, item 3):
// "secure shell setting" is RouterOS/networking jargon a household member
// would not recognise; "SSH" never appears in the intent schema or the UI
// elsewhere, so there is no user-facing vocabulary to stay consistent with.
func TestPhraseForSSHIsPlainLanguage(t *testing.T) {
	if got := phraseFor("/ip/ssh"); got != "remote command-line access setting" {
		t.Errorf("phraseFor(/ip/ssh) = %q, want a plain-language phrase", got)
	}
}

// TestChannelChangesReadInHouseholdWords pins both halves of the channel
// sentence (Task 7 fix round 1, concern 1). namer.name can never match a
// wifi:ch:<band> key — it searches doc.Wifi.SSIDs for "ch" and "2g" — so the
// label degraded to the "(wifi:ch:2g)" fallback, and changeSummary's
// fallback rendered a bare property name over a raw MHz figure. The channel
// row's sentence is the ENTIRE content the review surface shows for a radio
// change, so the degradation was the whole sentence. Both halves fixed: the
// key gets a household name, and the frequency becomes the channel number a
// household reads off the router's own display.
func TestChannelChangesReadInHouseholdWords(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, c := range []struct{ ref, frequency, want string }{
		{"aw:wifi:ch:2g", "2437", "Change the 2.4 GHz radio: now on channel 6"},
		{"aw:wifi:ch:5g", "5180", "Change the 5 GHz radio: now on channel 36"},
		// The allowed-frequency list RouterOS itself writes (wifi_test's
		// 5 GHz auto fixture): every entry in words, never a raw figure.
		{"aw:wifi:ch:5g", "5180,5200", "Change the 5 GHz radio: now on channels 36, 40"},
		{"aw:wifi:ch:5g", "auto", "Change the 5 GHz radio: now on any channel the router picks (auto)"},
		// A figure that is not on the channel grid comes back as megahertz
		// rather than a wrong channel number: 2.4 GHz channels sit every
		// 5 MHz from 2412 (2417 is channel 2), so 2420 is between them.
		{"aw:wifi:ch:2g", "2420", "Change the 2.4 GHz radio: now on 2420 MHz"},
	} {
		p := Plan{Ops: []Op{{Kind: OpSet, Menu: "/interface/wifi/channel", Ref: c.ref,
			Props: map[string]string{"frequency": c.frequency}}}}
		lines := Describe(p, doc)
		if len(lines) != 1 {
			t.Fatalf("%s %s: lines = %+v, want one", c.ref, c.frequency, lines)
		}
		if lines[0].Text != c.want {
			t.Errorf("channel line for %s %s = %q, want %q", c.ref, c.frequency, lines[0].Text, c.want)
		}
		if strings.Contains(lines[0].Text, "wifi:ch") || strings.Contains(lines[0].Text, "frequency") {
			t.Errorf("channel line for %s %s still carries jargon: %q", c.ref, c.frequency, lines[0].Text)
		}
	}
}

// keyIn is the first key hap-ax3-home renders on menu that starts with
// prefix: a row the fixture's own document can label.
func keyIn(t *testing.T, set *render.ResourceSet, menu, prefix string) string {
	t.Helper()
	for _, o := range set.Objects {
		if o.Menu == menu && strings.HasPrefix(o.Key, prefix) {
			return o.Key
		}
	}
	t.Fatalf("hap-ax3-home renders no %s key on %s", prefix, menu)
	return ""
}

// markerFree reports whether s reads as household words: no not-set marker,
// in either spelling, and no "!".
func markerFree(s string) bool {
	return !strings.ContainsAny(s, "!\x1f") && !strings.Contains(s, "aw:not-set")
}

func TestEveryUnsettablePropertyHasAHouseholdPhrase(t *testing.T) {
	visited := 0
	for _, m := range render.Managed() {
		for _, prop := range m.Unsettable {
			visited++
			phrase := clearedPhrases[prop]
			if prop == "frequency" {
				phrase = channelName("auto")
			}
			if phrase == "" || !markerFree(phrase) {
				t.Errorf("%s %s: the cleared phrase is %q. Give it household words in clearedPhrases (M5b spec §3.8)",
					m.Script, prop, phrase)
			}
		}
	}
	if visited < 11 {
		t.Fatalf("visited %d Unsettable properties, want at least 11", visited)
	}
}

func TestAClearedPropertyReadsInWords(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	keys := map[string]string{
		"/ip/firewall/filter":           keyIn(t, set, "/ip/firewall/filter", "rule:"),
		"/ip/dns/static":                keyIn(t, set, "/ip/dns/static", "dns:"),
		"/interface/wifi/channel":       keyIn(t, set, "/interface/wifi/channel", "wifi:ch:2g"),
		"/interface/wifi/datapath":      keyIn(t, set, "/interface/wifi/datapath", "wifi:dp:"),
		"/interface/wifi/configuration": keyIn(t, set, "/interface/wifi/configuration", "wifi:cfg:"),
	}
	words := map[string]string{
		"time":              "time → at any time",
		"dst-port":          "dst-port → any port",
		"protocol":          "protocol → any protocol",
		"dst-address":       "dst-address → any address",
		"dst-address-list":  "dst-address-list → any address",
		"src-address-list":  "src-address-list → every device",
		"in-interface-list": "in-interface-list → any network",
		"forward-to":        "forward-to → nowhere",
		"tx-power":          "transmit power is now as strong as the country allows",
		"vlan-id":           "devices on it now join 'Home'",
		"frequency":         "now on any channel the router picks (auto)",
	}
	visited := 0
	for _, m := range render.Managed() {
		for _, prop := range m.Unsettable {
			visited++
			key, ok := keys[m.Script]
			want, known := words[prop]
			if !ok || !known {
				t.Errorf("%s %s: this test has no row or no words for it; add them", m.Script, prop)
				continue
			}
			op := Op{Kind: OpSet, Menu: m.Script, Ref: "aw:" + key, Props: map[string]string{prop: render.NotSet}}
			lines := Describe(Plan{Ops: []Op{op}}, doc)
			if len(lines) != 1 {
				t.Fatalf("%s %s: lines = %+v, want one", m.Script, prop, lines)
			}
			if !strings.Contains(lines[0].Text, want) || !markerFree(lines[0].Text) {
				t.Errorf("%s %s: the review reads %q, want it to say %q and nothing of the marker",
					m.Script, prop, lines[0].Text, want)
			}
			if lines[0].Detail != op.Line() || !strings.Contains(lines[0].Detail, " !"+prop) {
				t.Errorf("%s %s: Detail = %q, want the command line with !%s", m.Script, prop, lines[0].Detail, prop)
			}
		}
	}
	if visited < 11 {
		t.Fatalf("visited %d Unsettable properties, want at least 11", visited)
	}
}

func TestAnEmptyValueReadsAsNone(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, c := range []struct{ menu, key, prop string }{
		{"/ip/dns/static", keyIn(t, set, "/ip/dns/static", "dns:"), "address-list"},
		{"/ip/dhcp-server/lease", keyIn(t, set, "/ip/dhcp-server/lease", "dev:"), "address-lists"},
	} {
		lines := Describe(Plan{Ops: []Op{{Kind: OpSet, Menu: c.menu, Ref: "aw:" + c.key,
			Props: map[string]string{c.prop: ""}}}}, doc)
		text := lines[0].Text
		if !strings.Contains(text, c.prop+" → none") || strings.HasSuffix(text, "→ ") || strings.Contains(text, "→ ,") {
			t.Errorf("%s: the review reads %q, want %q", c.menu, text, c.prop+" → none")
		}
	}
}

func TestHidingAndShowingANetworkReadInWords(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	ref := "aw:" + keyIn(t, set, "/interface/wifi/configuration", "wifi:cfg:home:")
	for _, c := range []struct {
		props map[string]string
		want  string
	}{
		{map[string]string{"hide-ssid": "yes"}, "Change Wi-Fi network 'MyHome' on 2.4 GHz: the network is now hidden"},
		{map[string]string{"hide-ssid": "no"}, "Change Wi-Fi network 'MyHome' on 2.4 GHz: the network is visible again"},
		{map[string]string{"hide-ssid": "no", "tx-power": render.NotSet},
			"Change Wi-Fi network 'MyHome' on 2.4 GHz: the network is visible again, transmit power is now as strong as the country allows"},
	} {
		lines := Describe(Plan{Ops: []Op{{Kind: OpSet, Menu: "/interface/wifi/configuration", Ref: ref,
			Props: c.props}}}, doc)
		if lines[0].Text != c.want {
			t.Errorf("%v: the review reads %q, want %q", c.props, lines[0].Text, c.want)
		}
	}
}

func TestADriftedClearReadsInWords(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	for _, c := range []struct {
		menu, key  string
		live, want map[string]string
		reads      string
	}{
		{"/ip/firewall/filter", keyIn(t, set, "/ip/firewall/filter", "rule:"),
			map[string]string{"time": "9h-17h,mon"}, map[string]string{"time": ""}, "time: 9h-17h,mon → at any time"},
		// address-list is not Unsettable: its empty value is an off value,
		// not a clear.
		{"/ip/dns/static", keyIn(t, set, "/ip/dns/static", "dns:"),
			map[string]string{"address-list": "aw-dom-x"}, map[string]string{"address-list": ""},
			"address-list: aw-dom-x → none"},
	} {
		lines := Describe(Plan{Drift: []DriftItem{{Menu: c.menu, Kind: DriftChanged, Key: c.key,
			Live: c.live, Want: c.want}}}, nil)
		if !strings.Contains(lines[0].Detail, c.reads) {
			t.Errorf("%s: the drift detail reads %q, want it to contain %q", c.menu, lines[0].Detail, c.reads)
		}
	}
}

// TestAValueClearedByHandSaysItIsNoLongerSet: a drift line used to end on a
// dangling phrase — "…edited outside Amberwall: security is now " — when
// someone cleared one of four values on the router, because each phrase
// appended the router's value as it found it (the 2026-09-30 fix round's
// final review). Each now says the value is no longer set, and claims
// nothing about what the router does without it. None of the four is
// Unsettable, so driftNow hands each phrase the bare "" and never the
// clear's marker. /ip/service's address is not Unsettable either, and its
// empty value has words of its own, which a drift line about a service
// opened to every address by hand must keep.
func TestAValueClearedByHandSaysItIsNoLongerSet(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, c := range []struct {
		menu, prop, want, now string
	}{
		{"/interface/wifi/configuration", "ssid", "MyHome", "its name is no longer set"},
		{"/ip/dhcp-server", "lease-time", "1d", "how long addresses last is no longer set"},
		{"/interface/wifi/configuration", "country", "United Kingdom", "the country is no longer set"},
		{"/interface/wifi/security", "authentication-types", "wpa2-psk,wpa3-psk", "the security type is no longer set"},
		{"/ip/service", "address", "192.168.88.0/24", "can be reached from any address"},
	} {
		got := driftNow(DriftItem{Menu: c.menu, Kind: DriftChanged, Key: "walk",
			Live: map[string]string{c.prop: ""}, Want: map[string]string{c.prop: c.want}}, namer{doc: doc})
		if got != c.now {
			t.Errorf("%s %s cleared by hand reads %q, want %q", c.menu, c.prop, got, c.now)
		}
	}
}

// TestNoDriftLineGivesAnInstructionOrDangles walks every managed menu's
// readable properties through driftNow with the values a hand edit leaves
// most often — cleared, yes, no, auto — and holds two things true of every
// line: it says what the row is now, never what an apply would do ("turn on"
// and "turn off" are namedSummary's review words for a switch, which driftNow
// takes out by name for disabled and ddns-enabled), and no part of it ends on
// a value that is not there (a trailing space, or a name in quotes with
// nothing between them). It guards the next switch or phrase namedSummary
// gains (the 2026-09-30 fix round's final review).
func TestNoDriftLineGivesAnInstructionOrDangles(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	instruction := regexp.MustCompile(`\bturn (on|off)\b`)
	walked := 0
	for _, m := range render.Managed() {
		for _, k := range m.Props {
			if m.IsWriteOnly(k) {
				continue
			}
			for _, v := range []string{"", "yes", "no", "auto"} {
				walked++
				got := driftNow(DriftItem{Menu: m.Script, Kind: DriftChanged, Key: "walk",
					Live: map[string]string{k: v}, Want: map[string]string{k: "x"}}, namer{doc: doc})
				if instruction.MatchString(got) {
					t.Errorf("%s %s = %q reads %q: an instruction, not what the row is now", m.Script, k, v, got)
				}
				for _, part := range strings.Split(got, ", ") {
					if strings.HasSuffix(part, " ") || strings.HasSuffix(part, "''") {
						t.Errorf("%s %s = %q reads %q: %q ends on a value that is not there", m.Script, k, v, got, part)
					}
				}
			}
		}
	}
	if walked < 1000 {
		t.Fatalf("walked %d values, want at least 1000: the walk lost its menus", walked)
	}
}

// TestDescribeTheLogTarget: the operation that points the router's log back
// at Amberwall reads as a sentence, not as the command, and keeps the command
// as its detail.
func TestDescribeTheLogTarget(t *testing.T) {
	op := Op{Kind: OpSet, Menu: "/system/logging/action", Path: "system/logging/action", Ref: "name:awremote", ID: "*AW",
		Props: map[string]string{"remote": "192.168.88.61", "remote-port": "514", "src-address": "192.168.88.1"}}
	want := []Line{{Kind: "set", Text: "Send the router's log to Amberwall at 192.168.88.61, port 514", Detail: op.Line()}}
	if diff := cmp.Diff(want, Describe(Plan{Ops: []Op{op}}, loadDoc(t, "hap-ax3-home.yaml"))); diff != "" {
		t.Errorf("Describe (-want +got):\n%s", diff)
	}
}
