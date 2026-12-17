package reconcile

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Rows that say whether they are switched off (M5b spec §10, Q1). Each test
// starts from hap-ax3-home on a router that applied it, switches one row off
// by hand, and reads the router back.

// rowWhere is the row f holds at path whose prop is value. It fails the test
// when there is none.
func rowWhere(t *testing.T, f *routeros.Fake, path, prop, value string) routeros.Object {
	t.Helper()
	for _, row := range f.Tables[path] {
		if row[prop] == value {
			return row
		}
	}
	t.Fatalf("the router has no %s row with %s=%s", path, prop, value)
	return nil
}

// driftRow names a drift item's row: its key, or its name on a Kid-Control
// menu, whose rows carry no comment and so no key.
func driftRow(d DriftItem) string {
	if d.Key != "" {
		return d.Key
	}
	return d.Name
}

// TestARowSwitchedOffByHandIsDrift: a row someone switches off on the router
// is drift, the review says the apply switches it back on, the drift line says
// it is now switched off, and the apply switches it back on.
// Before, only a row the household could switch off stated disabled, so the
// rest could be switched off unseen. There is a case for each kind of row:
// menus that always read disabled, menus that gained it with Q1, and the two
// Kid-Control menus that carry no comment. The review names the row in words,
// never by its key or its marker (M5c spec §4.7).
func TestARowSwitchedOffByHandIsDrift(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, path, prop, value string
		op, drift               string
		review                  []string
	}{
		{"the input chain's last drop", "ip/firewall/filter", "comment", "aw:fw:in:drop",
			"/ip/firewall/filter set aw:fw:in:drop disabled=no",
			"changed /ip/firewall/filter fw:in:drop: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change block unwanted Internet traffic rule: turn on",
				"block unwanted Internet traffic rule was edited outside Amberwall: it is now switched off"}},
		{"the internet connection's masquerade", "ip/firewall/nat", "comment", "aw:fw:nat:masquerade",
			"/ip/firewall/nat set aw:fw:nat:masquerade disabled=no",
			"changed /ip/firewall/nat fw:nat:masquerade: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change Internet sharing rule: turn on",
				"Internet sharing rule was edited outside Amberwall: it is now switched off"}},
		{"a blocked name", "ip/dns/static", "comment", "aw:dns:block:example.com",
			"/ip/dns/static set aw:dns:block:example.com disabled=no",
			"changed /ip/dns/static dns:block:example.com: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change blocked name 'example.com': turn on",
				"blocked name 'example.com' was edited outside Amberwall: it is now switched off"}},
		{"a wired port", "interface/bridge/port", "comment", "aw:net:main:port:ether2",
			"/interface/bridge/port set aw:net:main:port:ether2 disabled=no",
			"changed /interface/bridge/port net:main:port:ether2: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change network port ether2 on 'Home': turn on",
				"network port ether2 on 'Home' was edited outside Amberwall: it is now switched off"}},
		{"a device's place in its group", "ip/firewall/address-list", "comment", "aw:dev:kids-ipad:group",
			"/ip/firewall/address-list set aw:dev:kids-ipad:group disabled=no",
			"changed /ip/firewall/address-list dev:kids-ipad:group: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change address list entry 'Kids iPad': turn on",
				"address list entry 'Kids iPad' was edited outside Amberwall: it is now switched off"}},
		{"the encrypted DNS forwarder", "ip/dns/forwarders", "comment", "aw:dns:forwarder:upstream",
			"/ip/dns/forwarders set aw:dns:forwarder:upstream disabled=no",
			"changed /ip/dns/forwarders dns:forwarder:upstream: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change the name lookup provider: turn on",
				"the name lookup provider was edited outside Amberwall: it is now switched off"}},
		{"a Wi-Fi configuration", "interface/wifi/configuration", "comment", "aw:wifi:cfg:home:2g",
			"/interface/wifi/configuration set aw:wifi:cfg:home:2g disabled=no",
			"changed /interface/wifi/configuration wifi:cfg:home:2g: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change Wi-Fi network 'MyHome' on 2.4 GHz: turn on",
				"Wi-Fi network 'MyHome' on 2.4 GHz was edited outside Amberwall: it is now switched off"}},
		{"a bedtime", "ip/kid-control", "name", "aw-kc-kids-ipad",
			"/ip/kid-control set name:aw-kc-kids-ipad disabled=no",
			"changed /ip/kid-control aw-kc-kids-ipad: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change screen-time schedule 'Kids iPad': turn on",
				"screen-time schedule 'Kids iPad' was edited outside Amberwall: it is now switched off"}},
		{"a device's bedtime entry", "ip/kid-control/device", "user", "aw-kc-kids-ipad",
			"/ip/kid-control/device set name:kids-ipad disabled=no",
			"changed /ip/kid-control/device kids-ipad: live map[disabled:yes], want map[disabled:no]",
			[]string{"Change screen-time device 'Kids iPad': turn on",
				"screen-time device 'Kids iPad' was edited outside Amberwall: it is now switched off"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			set := mustRender(t, doc)
			f := routerAfter(t, doc, set)
			rowWhere(t, f, tc.path, tc.prop, tc.value)["disabled"] = "true"
			live, err := ReadLive(ctx, f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			plan := Diff(live, set, Options{Previous: set})
			if got := opLines(plan); len(got) != 1 || got[0] != tc.op {
				t.Errorf("ops %q, want [%s]", got, tc.op)
			}
			var texts []string
			for _, l := range Describe(plan, doc) {
				texts = append(texts, l.Text)
			}
			if strings.Join(texts, "\n") != strings.Join(tc.review, "\n") {
				t.Errorf("review:\n%s\nwant:\n%s", strings.Join(texts, "\n"), strings.Join(tc.review, "\n"))
			}
			var drift []string
			for _, d := range plan.Drift {
				drift = append(drift, fmt.Sprintf("%s %s %s: live %v, want %v", d.Kind, d.Menu, driftRow(d), d.Live, d.Want))
			}
			if len(drift) != 1 || drift[0] != tc.drift {
				t.Errorf("drift %q, want [%s]", drift, tc.drift)
			}
			if res := Apply(ctx, f, plan, &recordingGuard{kind: GuardSafeMode}, okProbe, nil); !res.OK {
				t.Fatalf("apply: %+v", res)
			}
			if got := rowWhere(t, f, tc.path, tc.prop, tc.value)["disabled"]; got != "no" {
				t.Errorf("after the apply the row reads disabled=%q, want it switched back on", got)
			}
		})
	}
}

// TestARuleSwitchedOffByHandFailsTheAudit: the audit's firewall item reads
// the drift report, so a rule switched off by hand now fails it (M5b spec
// §10, Q1). Before, the report was empty and the item passed.
func TestARuleSwitchedOffByHandFailsTheAudit(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	rowWhere(t, f, "ip/firewall/filter", "comment", "aw:fw:in:drop")["disabled"] = "true"
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	in := hardenedInput(t)
	in.Drift = DriftReport{CheckedAt: time.Now(), Items: Diff(live, set, Options{Previous: set}).Drift}
	it := itemOf(AuditChecks(in, doc, "192.168.88.10"), "firewall-matches")
	if it.Level != "fail" || it.Reason != "1 rule changed outside Amberwall: fw:in:drop." {
		t.Errorf("firewall-matches = %s: %q", it.Level, it.Reason)
	}
}
