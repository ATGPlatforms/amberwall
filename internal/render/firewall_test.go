package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

func TestFirewallManagementFromWan(t *testing.T) {
	const lan = "/ip/firewall/filter add chain=input action=accept disabled=no in-interface-list=LAN src-address-list=aw-mgmt comment=aw:fw:in:mgmt"
	const wan = "/ip/firewall/filter add chain=input action=accept disabled=no dst-port=22,443 in-interface-list=WAN protocol=tcp src-address-list=aw-mgmt comment=aw:fw:in:mgmt-wan"
	for _, tc := range []struct {
		name    string
		enabled bool
	}{{"off", false}, {"on", true}} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			b.doc.Security.ManagementFromWan = tc.enabled
			b.earlyGuard()
			lines := b.set.Lines()
			i := slices.Index(lines, lan)
			if i < 0 {
				t.Fatal("LAN management rule missing")
			}
			if got := slices.Contains(lines, wan); got != tc.enabled {
				t.Errorf("WAN management rule present = %v, want %v", got, tc.enabled)
			}
			if tc.enabled && lines[i+1] != wan {
				t.Errorf("WAN management rule must directly follow the LAN one; got %q", lines[i+1])
			}
		})
	}
}

// TestTheSourcesGoIntoAwMgmtOnlyWithManagementFromWan is launch-safety spec
// T4's render row: while managementFromWan is on, each place the router may
// be managed from joins aw-mgmt, directly after Amberwall's own address, so
// fw:in:mgmt-wan lets it in. Each row is keyed by its source written from the
// first address. Without managementFromWan, aw-mgmt holds Amberwall's address
// alone, as before. One address is written bare, as Amberwall's own row is,
// and RouterOS refuses a second entry for an address a list already holds,
// so Amberwall's own address and a network named twice add no row. An IPv4
// list can't hold an IPv6 range, which only the strict tier refuses.
func TestTheSourcesGoIntoAwMgmtOnlyWithManagementFromWan(t *testing.T) {
	const host = "/ip/firewall/address-list add address=192.168.88.10 disabled=no list=aw-mgmt comment=aw:fw:mgmt:host"
	source := func(address, cidr string) string {
		return "/ip/firewall/address-list add address=" + address + " disabled=no list=aw-mgmt comment=aw:fw:mgmt:source:" + cidr
	}
	for _, tc := range []struct {
		name    string
		fromWan bool
		sources []string
		want    []string
	}{
		{"a private upstream network, with managementFromWan", true, []string{"10.0.2.0/24"},
			[]string{source("10.0.2.0/24", "10.0.2.0/24")}},
		{"the same network, without managementFromWan", false, []string{"10.0.2.0/24"}, nil},
		{"two sources, in the settings' order", true, []string{"10.0.2.0/24", "203.0.113.0/24"},
			[]string{source("10.0.2.0/24", "10.0.2.0/24"), source("203.0.113.0/24", "203.0.113.0/24")}},
		{"a network written from an address inside it", true, []string{"10.0.2.15/24"},
			[]string{source("10.0.2.0/24", "10.0.2.0/24")}},
		{"one address", true, []string{"203.0.113.7/32"},
			[]string{source("203.0.113.7", "203.0.113.7/32")}},
		{"Amberwall's own address", true, []string{"192.168.88.10/32"}, nil},
		{"the same network twice", true, []string{"10.0.2.0/24", "10.0.2.9/24"},
			[]string{source("10.0.2.0/24", "10.0.2.0/24")}},
		{"an IPv6 range", true, []string{"2001:db8::/32"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			b.doc.Security.ManagementFromWan = tc.fromWan
			b.doc.Security.ManagementSources = tc.sources
			b.earlyGuard()
			lines := b.set.Lines()
			i := slices.Index(lines, host)
			if i < 0 {
				t.Fatal("Amberwall's own address is missing from aw-mgmt")
			}
			var got []string
			for _, l := range lines {
				if strings.HasPrefix(l, "/ip/firewall/address-list ") && strings.Contains(l, " list=aw-mgmt ") && l != host {
					got = append(got, l)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("aw-mgmt holds, beside Amberwall's own address:\n%q\nwant\n%q", got, tc.want)
			}
			if after := lines[i+1:]; len(tc.want) > 0 && !slices.Equal(after[:min(len(after), len(tc.want))], tc.want) {
				t.Errorf("the sources must directly follow Amberwall's own address; it is followed by %q", after[:min(len(after), len(tc.want))])
			}
		})
	}
}

func TestFirewallSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.firewall()
	assertLines(t, b, []string{
		"/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-dev-kids-ipad comment=aw:dev:kids-ipad:member",
		"/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-grp-kids comment=aw:dev:kids-ipad:group",
		"/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-dev-old-tv comment=aw:dev:old-tv:member",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:feodo:in: src-address-list=aw-threat-feodo comment=aw:fw:raw:threat-src:feodo",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-feodo in-interface-list=!WAN log=yes log-prefix=aw-threat:feodo:out: comment=aw:fw:raw:threat-dst:feodo",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:spamhaus-drop:in: src-address-list=aw-threat-spamhaus-drop comment=aw:fw:raw:threat-src:spamhaus-drop",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-spamhaus-drop in-interface-list=!WAN log=yes log-prefix=aw-threat:spamhaus-drop:out: comment=aw:fw:raw:threat-dst:spamhaus-drop",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:dshield:in: src-address-list=aw-threat-dshield comment=aw:fw:raw:threat-src:dshield",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-dshield in-interface-list=!WAN log=yes log-prefix=aw-threat:dshield:out: comment=aw:fw:raw:threat-dst:dshield",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:firehol-level1:in: src-address-list=aw-threat-firehol-level1 comment=aw:fw:raw:threat-src:firehol-level1",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-firehol-level1 in-interface-list=!WAN log=yes log-prefix=aw-threat:firehol-level1:out: comment=aw:fw:raw:threat-dst:firehol-level1",
		"/ip/firewall/filter add chain=forward action=reject disabled=no reject-with=icmp-network-unreachable src-mac-address=AA:BB:CC:DD:EE:01 comment=aw:pause:old-tv",
		"/ip/firewall/filter add chain=forward action=fasttrack-connection connection-mark=no-mark connection-state=established,related disabled=no comment=aw:fw:fwd:fasttrack",
		"/ip/firewall/filter add chain=forward action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:fwd:established",
		"/ip/firewall/filter add chain=forward action=drop connection-state=invalid disabled=no comment=aw:fw:fwd:invalid",
		"/ip/firewall/filter add chain=forward action=drop connection-nat-state=!dstnat disabled=no in-interface-list=WAN comment=aw:fw:fwd:wan-nodstnat",
		"/ip/firewall/filter add chain=forward action=add-src-to-address-list address-list=aw-portscan address-list-timeout=1d disabled=no in-interface-list=!WAN log=yes log-prefix=aw-portscan: protocol=tcp psd=21,3s,3,1 comment=aw:fw:fwd:psd",
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=853 in-interface-list=!WAN log=yes log-prefix=aw-bypass:dot: protocol=tcp comment=aw:fw:fwd:block-dot",
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-doh-resolvers in-interface-list=!WAN log=yes log-prefix=aw-bypass:doh: comment=aw:fw:fwd:block-doh",
		"/ip/dns/static add name=tiktok.com address-list=aw-dom-no-tiktok-kids disabled=no forward-to=aw-upstream match-subdomain=yes type=FWD comment=aw:rule:no-tiktok-kids:dns",
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-dom-no-tiktok-kids src-address-list=aw-grp-kids comment=aw:rule:no-tiktok-kids",
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=23 in-interface-list=!WAN protocol=tcp time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:no-telnet",
		"/ip/firewall/filter add chain=forward action=drop disabled=no in-interface-list=GUEST out-interface-list=!WAN comment=aw:fw:fwd:guest-isolation",
		"/ip/firewall/nat add chain=srcnat action=masquerade disabled=no ipsec-policy=out,none out-interface-list=WAN comment=aw:fw:nat:masquerade",
		"/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=udp to-ports=53 comment=aw:fw:nat:dns-udp",
		"/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=tcp to-ports=53 comment=aw:fw:nat:dns-tcp",
		"/ip/kid-control add name=aw-kc-kids-ipad mon=7h-20h tue=7h-20h wed=7h-20h thu=7h-20h fri=7h-20h sat=8h-21h sun=8h-21h disabled=no",
		"/ip/kid-control/device add name=kids-ipad disabled=no mac-address=AA:BB:CC:DD:EE:FF user=aw-kc-kids-ipad",
	})
}

// The membership loop is a second copy of the lease loop's condition, and this
// is the term Render() hides: Validate rejects a reservation outside every
// network, but newBuilder never validates and firewall() is reachable on its
// own (fixtureBuilder + b.firewall(), as TestFirewallSection does). Dropping
// the networkFor term would put the device in a list at an address no DHCP
// server of Amberwall's will ever hand out.
func TestAReservationOutsideEveryNetworkRendersNoMembershipRows(t *testing.T) {
	b := fixtureBuilder(t)
	// kids-ipad keeps its group: the :group row is the second thing the
	// networkFor term has to stop.
	b.doc.Device("kids-ipad").ReservedIP = "10.99.0.5"
	b.firewall()
	for _, o := range b.set.Objects {
		if strings.HasPrefix(o.Key, "dev:kids-ipad:") {
			t.Errorf("%s renders %s, want nothing: this address is in no configured network", o.Key, o.Line())
		}
	}
	mustContain(t, b.set.Lines(),
		"/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-dev-old-tv comment=aw:dev:old-tv:member",
	)
}

// A pause matches the device's MAC in forward, and a row below fasttrack and
// established-accept never sees a packet of a connection that is already
// open: the evening bench measured a 40 KB/s download and a ping running
// through two pauses untouched (finding 12). RouterOS puts its own Kid-Control
// jump at the top of forward, which is why a bedtime does cut open flows.
func TestPauseRowsLeadTheForwardChain(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Device("kids-ipad").Paused = true // two paused devices, in document order
	set, err := Render(doc, testParams)
	if err != nil {
		t.Fatal(err)
	}
	var filter []string
	for _, o := range set.Objects {
		if o.Menu == "/ip/firewall/filter" {
			filter = append(filter, o.Key)
		}
	}
	at := func(key string) int {
		for i, k := range filter {
			if k == key {
				return i
			}
		}
		t.Fatalf("no %s in /ip/firewall/filter: %v", key, filter)
		return -1
	}
	drop := at("fw:in:drop")
	want := []string{"pause:kids-ipad", "pause:old-tv", "fw:fwd:fasttrack"}
	if got := filter[drop+1 : drop+1+len(want)]; !slices.Equal(got, want) {
		t.Fatalf("after fw:in:drop: got %v, want %v", got, want)
	}
}

func TestRuleVariants(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.Protect.ThreatFeeds = nil
	b.doc.Protect.PortScanDetection = false
	b.doc.DNS.BlockDNSBypass = false
	b.doc.WAN.IPv6.Enabled = false
	b.doc.Networks = b.doc.Networks[:1]
	b.doc.Wifi.SSIDs = b.doc.Wifi.SSIDs[:1]
	b.doc.VPN.WireGuard.Enabled = false
	b.doc.Devices[1].Paused = false
	b.doc.Rules = []intent.Rule{
		{Key: "g-dom", Enabled: true, Action: "block", Target: intent.Target{Type: "domain", Value: "bad.example", IncludeSubdomains: true}, Scope: intent.Scope{Type: "all"}, Direction: "outbound"},
		{Key: "a-dom", Enabled: true, Action: "allow", Target: intent.Target{Type: "domain", Value: "ok.example"}, Scope: intent.Scope{Type: "device", Ref: "kids-ipad"}, Direction: "outbound"},
		{Key: "d-ip", Enabled: false, Action: "block", Target: intent.Target{Type: "ip", Value: "198.51.100.7"}, Scope: intent.Scope{Type: "device", Ref: "kids-ipad"}, Direction: "outbound"},
		{Key: "c-cidr", Enabled: true, Action: "allow", Target: intent.Target{Type: "cidr", Value: "203.0.113.0/24"}, Scope: intent.Scope{Type: "group", Ref: "kids"}, Direction: "outbound"},
		{Key: "l-list", Enabled: true, Action: "block", Target: intent.Target{Type: "list", Value: "gambling"}, Scope: intent.Scope{Type: "all"}, Direction: "outbound", Schedule: &intent.RuleSchedule{Days: []string{"sat", "sun"}, From: "00:00", To: "06:30"}},
		{Key: "p-udp", Enabled: true, Action: "block", Target: intent.Target{Type: "port", Value: "5000-5100,6000", Protocol: "udp"}, Scope: intent.Scope{Type: "device", Ref: "kids-ipad"}, Direction: "outbound"},
	}
	b.firewall()
	got := b.set.Lines()
	want := []string{
		"/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-dev-kids-ipad comment=aw:dev:kids-ipad:member",
		"/ip/firewall/address-list add address=192.168.88.50 disabled=no list=aw-grp-kids comment=aw:dev:kids-ipad:group",
		"/ip/firewall/address-list add address=192.168.88.51 disabled=no list=aw-dev-old-tv comment=aw:dev:old-tv:member",
		"/ip/firewall/filter add chain=forward action=fasttrack-connection connection-mark=no-mark connection-state=established,related disabled=no comment=aw:fw:fwd:fasttrack",
		"/ip/firewall/filter add chain=forward action=accept connection-state=established,related,untracked disabled=no comment=aw:fw:fwd:established",
		"/ip/firewall/filter add chain=forward action=drop connection-state=invalid disabled=no comment=aw:fw:fwd:invalid",
		"/ip/firewall/filter add chain=forward action=drop connection-nat-state=!dstnat disabled=no in-interface-list=WAN comment=aw:fw:fwd:wan-nodstnat",
		"/ip/dns/static add name=bad.example address-list=\"\" disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:rule:g-dom:dns",
		"/ip/firewall/filter add chain=forward action=drop disabled=yes dst-address=198.51.100.7 src-address-list=aw-dev-kids-ipad comment=aw:rule:d-ip",
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-list-gambling in-interface-list=!WAN time=0s-6h30m,sun,sat comment=aw:rule:l-list",
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=5000-5100,6000 protocol=udp src-address-list=aw-dev-kids-ipad comment=aw:rule:p-udp",
		"/ip/dns/static add name=ok.example address-list=\"\" disabled=no forward-to=aw-upstream match-subdomain=no type=FWD comment=aw:rule:a-dom:dns",
		"/ip/firewall/filter add chain=forward action=accept disabled=no dst-address=203.0.113.0/24 src-address-list=aw-grp-kids comment=aw:rule:c-cidr",
		"/ip/firewall/nat add chain=srcnat action=masquerade disabled=no ipsec-policy=out,none out-interface-list=WAN comment=aw:fw:nat:masquerade",
		"/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=udp to-ports=53 comment=aw:fw:nat:dns-udp",
		"/ip/firewall/nat add chain=dstnat action=redirect disabled=no dst-address-type=!local dst-port=53 in-interface-list=!WAN protocol=tcp to-ports=53 comment=aw:fw:nat:dns-tcp",
		"/ip/kid-control add name=aw-kc-kids-ipad mon=7h-20h tue=7h-20h wed=7h-20h thu=7h-20h fri=7h-20h sat=8h-21h sun=8h-21h disabled=no",
		"/ip/kid-control/device add name=kids-ipad disabled=no mac-address=AA:BB:CC:DD:EE:FF user=aw-kc-kids-ipad",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Error(diff)
	}
}

// A paused rule is a disabled rule (D8), and for a domain target that was
// only ever true of the firewall row. The /ip/dns/static rows were emitted
// first and unconditionally, so pausing a block scoped to a group disabled
// the drop and left the forward row resolving the name past the blocklists —
// more permissive than if the rule had never existed. Green since M4a because
// the pause test asserts the document and never the rendered tables.
func TestADisabledDomainRuleRendersNoLookupRow(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule intent.Rule
		want []string
	}{
		{
			// []string{}, not nil: Lines() answers the empty slice for a rule
			// that renders no row, and cmp.Diff distinguishes the two.
			name: "an allow renders nothing at all",
			rule: intent.Rule{Key: "probe", Enabled: false, Action: "allow",
				Target:    intent.Target{Type: "domain", Value: "allow.example"},
				Scope:     intent.Scope{Type: "device", Ref: "kids-ipad"},
				Direction: "outbound"},
			want: []string{},
		},
		{
			name: "a block for every device renders nothing at all",
			rule: intent.Rule{Key: "probe", Enabled: false, Action: "block",
				Target:    intent.Target{Type: "domain", Value: "block-all.example"},
				Scope:     intent.Scope{Type: "all"},
				Direction: "outbound"},
			want: []string{},
		},
		{
			name: "a block scoped to a group renders only the disabled drop",
			rule: intent.Rule{Key: "probe", Enabled: false, Action: "block",
				Target:    intent.Target{Type: "domain", Value: "block-group.example"},
				Scope:     intent.Scope{Type: "group", Ref: "kids"},
				Direction: "outbound"},
			want: []string{
				"/ip/firewall/filter add chain=forward action=drop disabled=yes " +
					"dst-address-list=aw-dom-probe src-address-list=aw-grp-kids comment=aw:rule:probe",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// b.rule, not b.firewall: the assertion is the exact line set
			// this one rule contributes, and firewall() renders the whole
			// section (chains, raw drops, NAT, Kid-Control) around it.
			b := fixtureBuilder(t)
			b.rule(&tc.rule)
			if diff := cmp.Diff(tc.want, b.set.Lines()); diff != "" {
				t.Errorf("lines mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNoResolverRowIsEverRendered(t *testing.T) {
	// The list sync owns aw-doh-resolvers (spec §5, D4). The drop rules are
	// still rendered and still reference the list — a rule against a list the
	// sync has not filled yet simply matches nothing, and DNS over TLS is
	// dropped by its own rule regardless (spec §12). The early guard holds
	// the IPv6 firewall (launch-safety spec T2), so it runs too.
	b := fixtureBuilder(t)
	b.earlyGuard()
	b.firewall()
	lines := b.set.Lines()
	mustContain(t, lines,
		"/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-doh-resolvers in-interface-list=!WAN log=yes log-prefix=aw-bypass:doh: comment=aw:fw:fwd:block-doh")
	for _, line := range lines {
		if strings.Contains(line, "aw:fw:doh:") || strings.Contains(line, "aw:fw6:doh:") ||
			strings.Contains(line, "/address-list add address=1.1.1.1") {
			t.Errorf("a resolver row was rendered: %s", line)
		}
	}
}

func TestThreatPrefixesCarryTheDirectionAndTheBypassDropsAreLoggedUnderTheSwitch(t *testing.T) {
	// D11: direction is read from the log prefix, not the interface name, so
	// a PPPoE WAN whose packets arrive on pppoe-wan rather than the intent's
	// physical interface is not a special case.
	b := fixtureBuilder(t)
	b.firewall()
	mustContain(t, b.set.Lines(),
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no in-interface-list=WAN log=yes log-prefix=aw-threat:feodo:in: src-address-list=aw-threat-feodo comment=aw:fw:raw:threat-src:feodo",
		"/ip/firewall/raw add chain=prerouting action=drop disabled=no dst-address-list=aw-threat-feodo in-interface-list=!WAN log=yes log-prefix=aw-threat:feodo:out: comment=aw:fw:raw:threat-dst:feodo")

	// With logHits off, neither the threat rules nor the bypass drops log (one
	// switch, both places, D8), and each row says so: a row that left its log
	// out would leave a router that logs still logging (M5b spec §4.3).
	b = fixtureBuilder(t)
	b.doc.Protect.LogHits = false
	b.earlyGuard() // the IPv6 bypass drops are in the early guard's IPv6 firewall
	b.firewall()
	governed := 0
	for _, line := range b.set.Lines() {
		if strings.Contains(line, "aw:fw:raw:threat-") || strings.Contains(line, "block-do") {
			governed++
			if !strings.Contains(line, ` log=no log-prefix="" `) {
				t.Errorf("logHits is off and this line does not stop the log: %s", line)
			}
		}
	}
	// Two raw drops for each of the fixture's four enabled feeds, and the DoT
	// and DoH drops for IPv4 and IPv6.
	if governed != 12 {
		t.Errorf("found %d rows the switch governs, want 12", governed)
	}
	// The port-scan rule keeps its own prefix and its own log, which logHits
	// does not govern: it is what fills aw-portscan, and its own switch is
	// portScanDetection (spec §6).
	mustContain(t, b.set.Lines(),
		"/ip/firewall/filter add chain=forward action=add-src-to-address-list address-list=aw-portscan address-list-timeout=1d disabled=no in-interface-list=!WAN log=yes log-prefix=aw-portscan: protocol=tcp psd=21,3s,3,1 comment=aw:fw:fwd:psd")
}

func TestTimeHelpers(t *testing.T) {
	for in, want := range map[string]string{"09:00": "9h", "17:30": "17h30m", "00:00": "0s", "00:45": "45m", "23:59": "23h59m"} {
		if got := rosTime(in); got != want {
			t.Errorf("rosTime(%q) = %q, want %q", in, got, want)
		}
	}
	days := kidControlDays(&intent.Schedule{Enabled: true, Allow: map[string][]string{"mon-fri": {"07:00-20:00"}, "sat": {"10:00-22:00"}}})
	if days["mon"] != "7h-20h" || days["sat"] != "10h-22h" || days["sun"] != "0s-1d" {
		t.Errorf("kidControlDays = %v", days)
	}
}

// TestOverlappingDayKeysRenderTheSameEveryTime is the M5b final review's I1.
// intent.Validate lets mon-sun sit beside mon-fri, sat-sun and single days,
// and the Bedtime card writes mon-fri and sat-sun beside whatever keys a
// schedule already has. Where two keys name a day, the narrower wins: mon-sun,
// then mon-fri or sat-sun, then the day itself. Read in map order, a day two
// keys named took either window at random, and the leftovers pass found the
// current version older at random (spec §6.1). Map order changes from one read
// to the next, so each case renders a hundred times.
func TestOverlappingDayKeysRenderTheSameEveryTime(t *testing.T) {
	for _, c := range []struct {
		name  string
		allow map[string][]string
		want  map[string]string
	}{
		{"mon-sun and mon-fri",
			map[string][]string{"mon-sun": {"08:00-20:00"}, "mon-fri": {"07:00-21:00"}},
			map[string]string{"mon": "7h-21h", "tue": "7h-21h", "wed": "7h-21h", "thu": "7h-21h", "fri": "7h-21h",
				"sat": "8h-20h", "sun": "8h-20h"}},
		{"mon-sun and sat-sun",
			map[string][]string{"mon-sun": {"08:00-20:00"}, "sat-sun": {"09:00-22:00"}},
			map[string]string{"mon": "8h-20h", "tue": "8h-20h", "wed": "8h-20h", "thu": "8h-20h", "fri": "8h-20h",
				"sat": "9h-22h", "sun": "9h-22h"}},
		{"mon-sun, mon-fri and a single day",
			map[string][]string{"mon-sun": {"08:00-20:00"}, "mon-fri": {"07:00-21:00"}, "wed": {"10:00-11:00"}},
			map[string]string{"mon": "7h-21h", "tue": "7h-21h", "wed": "10h-11h", "thu": "7h-21h", "fri": "7h-21h",
				"sat": "8h-20h", "sun": "8h-20h"}},
		{"sat-sun and a single day",
			map[string][]string{"sat-sun": {"09:00-22:00"}, "sun": {"10:00-12:00"}},
			map[string]string{"mon": "0s-1d", "tue": "0s-1d", "wed": "0s-1d", "thu": "0s-1d", "fri": "0s-1d",
				"sat": "9h-22h", "sun": "10h-12h"}},
	} {
		for i := 1; i <= 100; i++ {
			got := kidControlDays(&intent.Schedule{Enabled: true, Allow: c.allow})
			if diff := cmp.Diff(c.want, got); diff != "" {
				t.Errorf("%s, render %d (-want +got):\n%s", c.name, i, diff)
				break
			}
		}
	}
}

// TestAScheduledDomainBlockForEveryoneKeepsItsSchedule is M5b spec §4.2. A
// scheduled domain block for everyone takes the group form with the
// everyone scope, and gets an IPv6 twin while IPv6 is on. Each term of the
// twin's condition (a block, of a domain, for everyone, on a schedule) has
// its own case, and so does IPv6.
func TestAScheduledDomainBlockForEveryoneKeepsItsSchedule(t *testing.T) {
	week := &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}
	domain := intent.Target{Type: "domain", Value: "homework.example", IncludeSubdomains: true}
	port := intent.Target{Type: "port", Value: "8443", Protocol: "tcp"}
	everyone, kids := intent.Scope{Type: "all"}, intent.Scope{Type: "group", Ref: "kids"}
	rule := func(enabled bool, action string, target intent.Target, scope intent.Scope, s *intent.RuleSchedule) intent.Rule {
		return intent.Rule{Key: "hw", Name: "Homework hours", Enabled: enabled, Action: action,
			Target: target, Scope: scope, Schedule: s, Direction: "outbound"}
	}
	const (
		lookup = "/ip/dns/static add name=homework.example address-list=aw-dom-hw disabled=no forward-to=aw-upstream match-subdomain=yes type=FWD comment=aw:rule:hw:dns"
		drop   = "/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-dom-hw in-interface-list=!WAN time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:hw"
		drop6  = "/ipv6/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-dom-hw in-interface-list=!WAN time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:hw:v6"
	)
	for _, c := range []struct {
		name string
		rule intent.Rule
		ipv6 bool
		want []string
	}{
		{"scheduled, with IPv6 on", rule(true, "block", domain, everyone, week), true, []string{drop6, lookup, drop}},
		{"scheduled, with IPv6 off", rule(true, "block", domain, everyone, week), false, []string{lookup, drop}},
		{"scheduled and switched off", rule(false, "block", domain, everyone, week), true, []string{
			strings.Replace(drop6, "disabled=no", "disabled=yes", 1),
			strings.Replace(drop, "disabled=no", "disabled=yes", 1)}},
		{"at any time", rule(true, "block", domain, everyone, nil), true, []string{
			`/ip/dns/static add name=homework.example address-list="" disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:rule:hw:dns`}},
		{"scheduled, for a group", rule(true, "block", domain, kids, week), true, []string{lookup,
			"/ip/firewall/filter add chain=forward action=drop disabled=no dst-address-list=aw-dom-hw src-address-list=aw-grp-kids time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:hw"}},
		{"scheduled, an allow", rule(true, "allow", domain, everyone, week), true, []string{
			`/ip/dns/static add name=homework.example address-list="" disabled=no forward-to=aw-upstream match-subdomain=yes type=FWD comment=aw:rule:hw:dns`}},
		{"scheduled, a port", rule(true, "block", port, everyone, week), true, []string{
			"/ip/firewall/filter add chain=forward action=drop disabled=no dst-port=8443 in-interface-list=!WAN protocol=tcp time=9h-17h,mon,tue,wed,thu,fri comment=aw:rule:hw"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			b.doc.WAN.IPv6.Enabled = c.ipv6
			b.doc.Rules = []intent.Rule{c.rule}
			b.earlyGuard() // the twin is in the early guard's IPv6 firewall
			b.firewall()
			var got []string
			for _, l := range b.set.Lines() {
				if strings.Contains(l, "comment=aw:rule:hw") {
					got = append(got, l)
				}
			}
			if diff := cmp.Diff(c.want, got); diff != "" {
				t.Error(diff)
			}
		})
	}
}

// TestTheIPv6TwinSitsWhereTheIPv4RuleDoes: in the forward chain after the
// DNS bypass drops, or after the bad-address drops when there are none, and
// before the rest of the chain, as the IPv4 rule sits after its own.
func TestTheIPv6TwinSitsWhereTheIPv4RuleDoes(t *testing.T) {
	for _, c := range []struct {
		bypass bool
		after  string
	}{{true, "fw6:fwd:block-doh"}, {false, "fw6:fwd:bad-dst"}} {
		b := fixtureBuilder(t)
		b.doc.DNS.BlockDNSBypass = c.bypass
		b.doc.Rules = []intent.Rule{{Key: "hw", Name: "Homework hours", Enabled: true, Action: "block",
			Target: intent.Target{Type: "domain", Value: "homework.example"}, Scope: intent.Scope{Type: "all"},
			Schedule:  &intent.RuleSchedule{Days: []string{"mon"}, From: "09:00", To: "17:00"},
			Direction: "outbound"}}
		b.earlyGuard()
		var chain []string
		for _, o := range b.set.Objects {
			if o.Menu == "/ipv6/firewall/filter" && o.Props["chain"] == "forward" {
				chain = append(chain, o.Key)
			}
		}
		i := slices.Index(chain, "rule:hw:v6")
		if i < 1 || i+1 >= len(chain) || chain[i-1] != c.after || chain[i+1] != "fw6:fwd:bad-hop" {
			t.Errorf("bypass drops %v: the IPv6 forward chain is %v; want rule:hw:v6 between %s and fw6:fwd:bad-hop",
				c.bypass, chain, c.after)
		}
	}
}

// TestRuleTimeKeepsTheDaysAsRouterOSDoes: RouterOS keeps a time= matcher's
// days Sunday first, each day once, whatever order they were written in
// (CHR 7.24.1, M5b probes 11 to 14). A rule's schedule is written that way,
// so its row reads back as it was written.
func TestRuleTimeKeepsTheDaysAsRouterOSDoes(t *testing.T) {
	for _, c := range []struct {
		name string
		days []string
		want string
	}{
		{"weekdays", []string{"mon", "tue", "wed", "thu", "fri"}, "9h-17h,mon,tue,wed,thu,fri"},
		{"the weekend", []string{"sat", "sun"}, "9h-17h,sun,sat"},
		{"every day", []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, "9h-17h,sun,mon,tue,wed,thu,fri,sat"},
		{"school nights", []string{"mon", "tue", "wed", "thu", "sun"}, "9h-17h,sun,mon,tue,wed,thu"},
		{"days out of order", []string{"fri", "mon", "wed"}, "9h-17h,mon,wed,fri"},
		{"a day twice", []string{"sat", "sat"}, "9h-17h,sat"},
		{"Sunday alone", []string{"sun"}, "9h-17h,sun"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := ruleTime(&intent.RuleSchedule{Days: c.days, From: "09:00", To: "17:00"}); got != c.want {
				t.Errorf("ruleTime = %q, want %q", got, c.want)
			}
		})
	}
}

// TestCanonicalTimeReadsAStoredScheduleAsRouterOSKeepsIt: what an older
// Amberwall stored, as the router has held it since. A value with no days,
// and NotSet, pass through unchanged.
func TestCanonicalTimeReadsAStoredScheduleAsRouterOSKeepsIt(t *testing.T) {
	for in, want := range map[string]string{
		"0s-6h30m,sat,sun":                  "0s-6h30m,sun,sat",
		"0s-1d,mon,tue,wed,thu,fri,sat,sun": "0s-1d,sun,mon,tue,wed,thu,fri,sat",
		"8h-9h,fri,mon":                     "8h-9h,mon,fri",
		"8h-9h,sun,sat,sun":                 "8h-9h,sun,sat",
		"9h-17h,mon,tue,wed,thu,fri":        "9h-17h,mon,tue,wed,thu,fri",
		"9h-17h":                            "9h-17h",
		NotSet:                              NotSet,
	} {
		if got := CanonicalTime(in); got != want {
			t.Errorf("CanonicalTime(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRuleHasFilterRowIsWhatTheBuilderRenders holds RuleHasFilterRow to the
// builder it describes. For every kind of target, both actions, the three
// kinds of scope, with and without a schedule, on and off, its answer is
// whether b.rule rendered "rule:<key>" on /ip/firewall/filter: the row the
// counters poller reads a rule's hits from (internal/collect/counters.go). A
// rule the builder gives no filter row has no count, however many lookups it
// answers (bench 2026-09-27 finding 40i).
func TestRuleHasFilterRowIsWhatTheBuilderRenders(t *testing.T) {
	targets := []intent.Target{
		{Type: "domain", Value: "example.com"},
		{Type: "ip", Value: "198.51.100.7"},
		{Type: "cidr", Value: "203.0.113.0/24"},
		{Type: "port", Value: "8080", Protocol: "tcp"},
		{Type: "list", Value: "gambling"},
	}
	scopes := []intent.Scope{{Type: "all"}, {Type: "device", Ref: "kids-ipad"}, {Type: "group", Ref: "kids"}}
	schedules := []*intent.RuleSchedule{nil, {Days: []string{"mon"}, From: "09:00", To: "17:00"}}
	visited, with, without := 0, 0, 0
	for _, target := range targets {
		for _, action := range []string{"block", "allow"} {
			for _, scope := range scopes {
				for _, schedule := range schedules {
					for _, enabled := range []bool{true, false} {
						r := intent.Rule{Key: "probe", Enabled: enabled, Action: action, Target: target,
							Scope: scope, Direction: "outbound", Schedule: schedule}
						b := fixtureBuilder(t)
						b.rule(&r)
						rendered := slices.ContainsFunc(b.set.Objects, func(o Object) bool {
							return o.Menu == "/ip/firewall/filter" && o.Key == "rule:probe"
						})
						if got := RuleHasFilterRow(&r); got != rendered {
							t.Errorf("RuleHasFilterRow(%s, target %s, scope %s, scheduled %v, enabled %v) = %v, "+
								"but the builder rendered a filter row: %v",
								action, target.Type, scope.Type, schedule != nil, enabled, got, rendered)
						}
						visited++
						if rendered {
							with++
						} else {
							without++
						}
					}
				}
			}
		}
	}
	// 5 targets × 2 actions × 3 scopes × 2 schedules × on and off. On a
	// website name, the 12 allows and the 2 unscheduled blocks for every
	// device render no filter row; every other rule renders one.
	if visited != 120 || with != 106 || without != 14 {
		t.Fatalf("visited %d rules, %d with a filter row and %d without; want 120, 106 and 14",
			visited, with, without)
	}
}
