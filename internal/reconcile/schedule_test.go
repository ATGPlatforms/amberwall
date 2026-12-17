package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestARuleOnSundayAndAnotherDaySettles: RouterOS keeps a schedule's days
// Sunday first, each day once (M5b probes 11 to 14, which the Fake copies).
// A rule is written that way, so it settles after one apply: editRule's
// applyDocument proves the router converged. Weekdays are the control: they
// settled before Task 9a too.
func TestARuleOnSundayAndAnotherDaySettles(t *testing.T) {
	for _, c := range []struct {
		name string
		days []string
		time string
	}{
		{"weekdays", []string{"mon", "tue", "wed", "thu", "fri"}, "9h-17h,mon,tue,wed,thu,fri"},
		{"the weekend", []string{"sat", "sun"}, "9h-17h,sun,sat"},
		{"every day", []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, "9h-17h,sun,mon,tue,wed,thu,fri,sat"},
		{"school nights", []string{"mon", "tue", "wed", "thu", "sun"}, "9h-17h,sun,mon,tue,wed,thu"},
		{"days out of order", []string{"fri", "mon", "wed"}, "9h-17h,mon,wed,fri"},
		{"a day twice", []string{"sat", "sat"}, "9h-17h,sat"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, doc, set := ruleRouter(t, testRule("block", rulePort, ruleEveryone, nil))
			days := &intent.RuleSchedule{Days: c.days, From: "09:00", To: "17:00"}
			_, _, plan := editRule(t, f, doc, set, testRule("block", rulePort, ruleEveryone, days))
			if got := opLines(plan); len(got) != 1 || got[0] != "/ip/firewall/filter set aw:rule:x time="+c.time {
				t.Errorf("ops %q, want the one set of time=%s", got, c.time)
			}
			checkRows(t, f, []rowAfter{{path: "ip/firewall/filter", comment: ruleRow, has: map[string]string{"time": c.time}}})
		})
	}
}

// TestAWeekendRuleAnOlderAmberwallSetUpIsNotDrift: an older Amberwall stored
// the weekend as "sat,sun", and RouterOS has kept it as "sun,sat" ever since.
// Every reader of a stored version reads it as the router keeps it, so before
// the household applies anything the drift check finds nothing, the history
// across the upgrade is quiet, and the next review reports no outside edit.
func TestAWeekendRuleAnOlderAmberwallSetUpIsNotDrift(t *testing.T) {
	ctx := context.Background()
	weekend := &intent.RuleSchedule{Days: []string{"sat", "sun"}, From: "09:00", To: "17:00"}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Rules = []intent.Rule{testRule("block", rulePort, ruleEveryone, weekend)}
	older := mustRender(t, doc)
	found := 0
	for i, o := range older.Objects {
		if o.Menu == "/ip/firewall/filter" && o.Key == "rule:x" {
			older.Objects[i].Props["time"] = "9h-17h,sat,sun" // as the older Amberwall wrote it
			found++
		}
	}
	f := routerAfter(t, doc, older)
	for i, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == ruleRow {
			f.Tables["ip/firewall/filter"][i]["time"] = "9h-17h,sun,sat" // as RouterOS kept it
			found++
		}
	}
	if found != 2 {
		t.Fatalf("found the weekend rule %d times in the stored set and on the router, want 2", found)
	}
	m, st := testManager(t, f)
	old := storeRenderedVersion(ctx, t, st, m.cfg.Now().Add(-time.Hour), "network", doc, older)
	if err := st.Versions.SetCurrent(ctx, old); err != nil {
		t.Fatal(err)
	}
	// An older Amberwall set this router up, so Amberwall manages it, and the
	// drift check reads it (launch-safety spec O1).
	if err := st.Settings.Set(ctx, SettingManaged, "1"); err != nil {
		t.Fatal(err)
	}

	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range rep.Items {
		t.Errorf("drift on the router an older Amberwall set up: %s %s: live %v, want %v", d.Kind, d.Ident(), d.Live, d.Want)
	}

	cur := storeRenderedVersion(ctx, t, st, m.cfg.Now(), "network", doc, mustRender(t, doc)) // not made current
	lines, err := m.VersionDiff(ctx, cur, old)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		t.Errorf("history across the upgrade: %s", l.Text)
	}

	// The next review. A review renders with what an adoption records.
	if err := st.Settings.Set(ctx, SettingHostIP, "192.168.88.10"); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, SettingRouterPassword, "router-password"); err != nil {
		t.Fatal(err)
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Drafts.Put(ctx, store.Draft{At: m.cfg.Now(), User: "ajay", Source: "rules", BaseVersion: old, Intent: raw}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range p.Drift {
		t.Errorf("the next review, on the router an older Amberwall set up: %s %s: live %v, want %v", d.Kind, d.Ident(), d.Live, d.Want)
	}
}
