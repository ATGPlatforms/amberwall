package reconcile

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Settings that are stated both ways (M5b spec §4.4, §4.6, §4.7). Each test
// starts from hap-ax3-home on a router that applied it, applies the
// household's edits the way the engine does, and reads the router back.

// settingsRow is the row f holds at path whose name is name, or the menu's
// only row when name is "" (a singleton such as /ip/dns). It fails the test
// when there is no such row.
func settingsRow(t *testing.T, f *routeros.Fake, path, name string) routeros.Object {
	t.Helper()
	for _, row := range f.Tables[path] {
		if name == "" || row["name"] == name {
			return row
		}
	}
	t.Fatalf("the router has no %s row named %q", path, name)
	return nil
}

// checkSettings asserts that row carries each property in want, with its value.
func checkSettings(t *testing.T, what string, row routeros.Object, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got, ok := row[k]; !ok || got != v {
			t.Errorf("%s: %s = %q (present %v), want %q", what, k, got, ok, v)
		}
	}
}

// checkEdit asserts the plan's command lines and its review lines, in order,
// and that Describe gives no other line.
func checkEdit(t *testing.T, what string, plan Plan, doc *intent.Document, lines, texts []string) {
	t.Helper()
	if got := opLines(plan); strings.Join(got, "\n") != strings.Join(lines, "\n") {
		t.Errorf("%s: ops:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(lines, "\n"))
	}
	var got []string
	for _, l := range Describe(plan, doc) {
		got = append(got, l.Text)
	}
	if strings.Join(got, "\n") != strings.Join(texts, "\n") {
		t.Errorf("%s: review:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(texts, "\n"))
	}
}

// TestSwitchingToPlainDNSClearsDoH is case 3: encrypted DNS switched back to
// plain takes the DoH server off the resolver and the forwarder, where
// leaving them out left the router using DoH, and switched on again puts
// them back.
func TestSwitchingToPlainDNSClearsDoH(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	const quad9 = "https://dns.quad9.net/dns-query"
	for _, step := range []struct {
		upstream        intent.Upstream
		servers, doh    string
		verify, dohText string
	}{
		{intent.Upstream{Mode: "plain", Servers: []string{"192.0.2.53"}}, "192.0.2.53", "", "no", "none"},
		{intent.Upstream{Mode: "doh", Provider: "quad9"}, "9.9.9.9,149.112.112.112", quad9, "yes", quad9},
	} {
		next := intenttest.Clone(t, doc)
		next.DNS.Upstream = step.upstream
		var plan Plan
		set, plan = applyDocument(t, f, next, set)
		doc = next
		checkEdit(t, step.upstream.Mode, plan, doc, []string{
			"/ip/dns set singleton servers=" + step.servers + " use-doh-server=" + step.doh + " verify-doh-cert=" + step.verify,
			"/ip/dns/forwarders set aw:dns:forwarder:upstream dns-servers=" + step.servers + " doh-servers=" + step.doh + " verify-doh-cert=" + step.verify,
		}, []string{
			"Change name lookup setting: servers → " + step.servers + ", use-doh-server → " + step.dohText + ", verify-doh-cert → " + step.verify,
			"Change the name lookup provider: dns-servers → " + step.servers + ", doh-servers → " + step.dohText + ", verify-doh-cert → " + step.verify,
		})
		checkSettings(t, step.upstream.Mode+": /ip/dns", settingsRow(t, f, "ip/dns", ""),
			map[string]string{"use-doh-server": step.doh, "verify-doh-cert": step.verify})
		checkSettings(t, step.upstream.Mode+": the forwarder", routerRow(f, "ip/dns/forwarders", "aw:dns:forwarder:upstream"),
			map[string]string{"doh-servers": step.doh, "verify-doh-cert": step.verify})
	}
}

// TestMDNSRelayOffOnTheLastNetworkClearsTheRelay is case 5: the relay list
// always followed a network that stopped relaying while another still did,
// and the last one to stop left the router relaying on it.
func TestMDNSRelayOffOnTheLastNetworkClearsTheRelay(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Networks[0].MDNSRelay, doc.Networks[1].MDNSRelay = true, true
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	for _, step := range []struct {
		network int
		list    string
		text    string
	}{
		{1, "bridge", "'Home' now finds printers and speakers on the other networks"},
		{0, "", "no network finds printers and speakers on the others any more"},
	} {
		next := intenttest.Clone(t, doc)
		next.Networks[step.network].MDNSRelay = false
		var plan Plan
		set, plan = applyDocument(t, f, next, set)
		doc = next
		what := "relay off on " + next.Networks[step.network].Key
		checkEdit(t, what, plan, doc,
			[]string{"/ip/dns set singleton mdns-repeat-ifaces=" + step.list},
			[]string{"Change name lookup setting: " + step.text})
		checkSettings(t, what+": /ip/dns", settingsRow(t, f, "ip/dns", ""),
			map[string]string{"mdns-repeat-ifaces": step.list})
	}
}

// TestPrefixDelegationOffTakesThePoolOffTheClient is case 10's DHCPv6 half:
// with prefix delegation off, the client asks for an address and names no
// pool, where leaving pool-name out left it naming aw-pd; switched back on,
// it asks for a prefix into aw-pd again.
func TestPrefixDelegationOffTakesThePoolOffTheClient(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	for _, step := range []struct {
		on          bool
		lines       []string
		texts       []string
		pool, reqst string
	}{
		{false, []string{
			"/ipv6/dhcp-client set aw:wan:dhcpv6-client pool-name= request=address",
			"/ipv6/address remove aw:net:main:address6",
		}, []string{
			"Change the IPv6 internet address setup: no longer asks your provider for addresses for the whole house",
			"Remove IPv6 router address 'Home'",
		}, "", "address"},
		{true, []string{
			"/ipv6/dhcp-client set aw:wan:dhcpv6-client pool-name=aw-pd request=prefix",
			"/ipv6/address add aw:net:main:address6 address=::1/64 advertise=yes comment=aw:net:main:address6 disabled=no from-pool=aw-pd interface=bridge",
		}, []string{
			"Change the IPv6 internet address setup: now asks your provider for addresses for the whole house",
			"Add IPv6 router address 'Home'",
		}, "aw-pd", "prefix"},
	} {
		next := intenttest.Clone(t, doc)
		next.WAN.IPv6.PrefixDelegation = step.on
		var plan Plan
		set, plan = applyDocument(t, f, next, set)
		doc = next
		what := fmt.Sprintf("prefix delegation on=%v", step.on)
		checkEdit(t, what, plan, doc, step.lines, step.texts)
		checkRows(t, f, []rowAfter{
			{path: "ipv6/dhcp-client", comment: "aw:wan:dhcpv6-client", has: map[string]string{"pool-name": step.pool, "request": step.reqst}},
			{path: "ipv6/address", comment: "aw:net:main:address6", gone: !step.on},
		})
	}
}

// TestASwitchedOffServiceFollowsTheManagementAddresses is §4.7: a service the
// household switched off keeps the management addresses, and follows them
// when they change, so one someone switches back on by hand is reachable
// only from them. Before, the off row stated disabled alone and the service
// kept whatever it last had.
func TestASwitchedOffServiceFollowsTheManagementAddresses(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)

	next := intenttest.Clone(t, doc)
	next.Security.Services["winbox"] = "off"
	set, plan := applyDocument(t, f, next, set)
	doc = next
	checkEdit(t, "winbox off", plan, doc,
		[]string{"/ip/service set name:winbox disabled=yes"},
		[]string{"Change router service 'winbox': turn off"})

	next = intenttest.Clone(t, doc)
	next.Security.ManagementSources = []string{"10.9.9.0/24"}
	_, plan = applyDocument(t, f, next, set)
	doc = next
	const mgmt = "192.168.88.0/24,10.9.9.0/24"
	var lines, texts []string
	for _, svc := range []string{"ssh", "winbox", "www-ssl"} {
		lines = append(lines, "/ip/service set name:"+svc+" address="+mgmt)
		texts = append(texts, "Change router service '"+svc+"': can be reached only from 192.168.88.0/24 and 10.9.9.0/24")
	}
	checkEdit(t, "a management source added", plan, doc, lines, texts)
	// A real router reports address under its REST name (RESTAlias).
	checkSettings(t, "winbox", settingsRow(t, f, "ip/service", "winbox"),
		map[string]string{"available-from": mgmt, "disabled": "yes"})
}

// TestHandEditsToStatedSettingsAreDrift: once the off values are stated, a
// hand edit to one is drift, and the next apply puts the off value back. A
// row that left them out saw neither (M5b spec §3.5).
func TestHandEditsToStatedSettingsAreDrift(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		edit       func(*intent.Document)
		path, row  string
		prop, hand string
		op, drift  string
	}{
		{
			name: "a DoH server on plain DNS",
			edit: func(d *intent.Document) {
				d.DNS.Upstream = intent.Upstream{Mode: "plain", Servers: []string{"192.0.2.53"}}
			},
			path: "ip/dns", prop: "use-doh-server", hand: "https://doh.example/dns-query",
			op:    "/ip/dns set singleton use-doh-server=",
			drift: `changed /ip/dns "": live map[use-doh-server:https://doh.example/dns-query], want map[use-doh-server:]`,
		},
		{
			name: "a switched-off service opened to anyone",
			edit: func(d *intent.Document) { d.Security.Services["winbox"] = "off" },
			path: "ip/service", row: "winbox", prop: "available-from", hand: "",
			op:    "/ip/service set name:winbox address=192.168.88.0/24",
			drift: `changed /ip/service "winbox": live map[address:], want map[address:192.168.88.0/24]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tc.edit(doc)
			set := mustRender(t, doc)
			f := routerAfter(t, doc, set)
			settingsRow(t, f, tc.path, tc.row)[tc.prop] = tc.hand
			live, err := ReadLive(ctx, f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			plan := Diff(live, set, Options{Previous: set})
			if got := opLines(plan); len(got) != 1 || got[0] != tc.op {
				t.Errorf("ops %q, want [%s]", got, tc.op)
			}
			var drift []string
			for _, d := range plan.Drift {
				drift = append(drift, fmt.Sprintf("%s %s %q: live %v, want %v", d.Kind, d.Menu, d.Name, d.Live, d.Want))
			}
			if len(drift) != 1 || drift[0] != tc.drift {
				t.Errorf("drift %q, want [%s]", drift, tc.drift)
			}
		})
	}
}
