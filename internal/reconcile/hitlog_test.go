package reconcile

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
)

// TestSwitchingHitLoggingOffStopsTheRouterLogging is M5b spec §4.3 end to
// end, on hap-ax3-home: "Tell me about hits" switched off takes the log off
// every row the switch governs, where leaving log out left the router
// logging, and switched back on puts each row's prefix back.
func TestSwitchingHitLoggingOffStopsTheRouterLogging(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	// Two raw drops for each enabled feed, and the DoT and DoH drops for
	// IPv4 and IPv6: each row, how the review names it, and the prefix it
	// logs under while the switch is on.
	governed := []struct{ path, comment, subject, prefix string }{
		{"ip/firewall/raw", "aw:fw:raw:threat-src:feodo", "block traffic from Feodo Tracker addresses rule", "aw-threat:feodo:in:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-dst:feodo", "block traffic to Feodo Tracker addresses rule", "aw-threat:feodo:out:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-src:spamhaus-drop", "block traffic from Spamhaus DROP addresses rule", "aw-threat:spamhaus-drop:in:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-dst:spamhaus-drop", "block traffic to Spamhaus DROP addresses rule", "aw-threat:spamhaus-drop:out:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-src:dshield", "block traffic from DShield addresses rule", "aw-threat:dshield:in:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-dst:dshield", "block traffic to DShield addresses rule", "aw-threat:dshield:out:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-src:firehol-level1", "block traffic from FireHOL level 1 addresses rule", "aw-threat:firehol-level1:in:"},
		{"ip/firewall/raw", "aw:fw:raw:threat-dst:firehol-level1", "block traffic to FireHOL level 1 addresses rule", "aw-threat:firehol-level1:out:"},
		{"ip/firewall/filter", "aw:fw:fwd:block-dot", "block encrypted DNS bypass rule", "aw-bypass:dot:"},
		{"ip/firewall/filter", "aw:fw:fwd:block-doh", "block encrypted DNS bypass rule", "aw-bypass:doh:"},
		{"ipv6/firewall/filter", "aw:fw6:fwd:block-dot", "block encrypted DNS bypass over IPv6 rule", "aw-bypass:dot:"},
		{"ipv6/firewall/filter", "aw:fw6:fwd:block-doh", "block encrypted DNS bypass over IPv6 rule", "aw-bypass:doh:"},
	}
	for _, on := range []bool{false, true} {
		next := intenttest.Clone(t, doc)
		next.Protect.LogHits = on
		var plan Plan
		set, plan = applyDocument(t, f, next, set)
		doc = next
		var lines, texts []string
		var rows []rowAfter
		for _, g := range governed {
			log, prefix, said := "no", "", "no longer tells you about hits"
			if on {
				log, prefix, said = "yes", g.prefix, "now tells you about hits"
			}
			lines = append(lines, "/"+g.path+" set "+g.comment+" log="+log+" log-prefix="+prefix)
			texts = append(texts, "Change "+g.subject+": "+said)
			rows = append(rows, rowAfter{path: g.path, comment: g.comment, has: map[string]string{"log": log, "log-prefix": prefix}})
		}
		if got := opLines(plan); strings.Join(got, "\n") != strings.Join(lines, "\n") {
			t.Errorf("hits on=%v: ops:\n%s\nwant:\n%s", on, strings.Join(got, "\n"), strings.Join(lines, "\n"))
		}
		var got []string
		for _, l := range Describe(plan, doc) {
			got = append(got, l.Text)
		}
		if strings.Join(got, "\n") != strings.Join(texts, "\n") {
			t.Errorf("hits on=%v: review:\n%s\nwant:\n%s", on, strings.Join(got, "\n"), strings.Join(texts, "\n"))
		}
		checkRows(t, f, rows)
	}
}

// TestALogTurnedBackOnByHandIsDrift: with hit logging off, a log someone
// turns back on at the router is drift, and the next apply takes it off
// again. A row that left its log out while the switch was off saw neither
// (M5b spec §3.5, §4.3).
func TestALogTurnedBackOnByHandIsDrift(t *testing.T) {
	ctx := context.Background()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Protect.LogHits = false
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	row := routerRow(f, "ip/firewall/raw", "aw:fw:raw:threat-src:feodo")
	if row == nil {
		t.Fatal("the router has no raw drop for feodo")
	}
	row["log"], row["log-prefix"] = "yes", "by-hand:"
	live, err := ReadLive(ctx, f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	plan := Diff(live, set, Options{Previous: set})
	const want = "/ip/firewall/raw set aw:fw:raw:threat-src:feodo log=no log-prefix="
	if got := opLines(plan); len(got) != 1 || got[0] != want {
		t.Errorf("ops %q, want [%s]", got, want)
	}
	var drift []string
	for _, d := range plan.Drift {
		drift = append(drift, fmt.Sprintf("%s %s: live %v, want %v", d.Kind, d.Ident(), d.Live, d.Want))
	}
	const wantDrift = "changed /ip/firewall/raw|fw:raw:threat-src:feodo: live map[log:yes log-prefix:by-hand:], want map[log:no log-prefix:]"
	if len(drift) != 1 || drift[0] != wantDrift {
		t.Errorf("drift %q, want [%s]", drift, wantDrift)
	}
}
