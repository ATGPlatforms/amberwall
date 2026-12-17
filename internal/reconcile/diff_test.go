package reconcile

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// liveOf turns a rendered set straight into the Live view it would produce on
// a router that applied it exactly, so a test can start from "already
// converged" and introduce one difference at a time. It delegates entirely to
// LiveFromRendered (Task 18: the same projection now backs VersionDiff's
// offline diffing, so the production code carries this logic and liveOf no
// longer needs its own copy). Live .ids are synthetic but unique, which is
// the point: nothing may depend on their value.
func liveOf(t *testing.T, set *render.ResourceSet) Live {
	t.Helper()
	return LiveFromRendered(set, "x")
}

func opsOf(p Plan, kind OpKind) []Op {
	var out []Op
	for _, o := range p.Ops {
		if o.Kind == kind {
			out = append(out, o)
		}
	}
	return out
}

func TestDiffConvergedIsEmpty(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	p := Diff(liveOf(t, set), set, Options{Previous: set})
	if p.OpCount() != 0 {
		for _, o := range p.Ops {
			t.Logf("unexpected op: %s", o.Line())
		}
		t.Fatalf("converged diff produced %d ops", p.OpCount())
	}
	if len(p.Drift) != 0 {
		t.Fatalf("converged diff produced drift: %+v", p.Drift)
	}
}

func TestDiffAddSetRemoveAndOrdering(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	// (a) a tagged rule was deleted on the router → add it back, with its comment
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	dropIdx := indexOfRow(filter.Rows, Ref{Kind: RefAW, Value: "fw:in:drop"})
	filter.Rows = append(filter.Rows[:dropIdx], filter.Rows[dropIdx+1:]...)
	// (b) a tagged rule's property was edited
	estIdx := indexOfRow(filter.Rows, Ref{Kind: RefAW, Value: "fw:in:established"})
	filter.Rows[estIdx].Props["action"] = "drop"
	// (c) an untagged rule was added by hand
	filter.Rows = append(filter.Rows, Row{Ref: Ref{Kind: RefAnon, Value: "deadbeef"}, ID: "*99",
		Props: map[string]string{"chain": "forward", "action": "accept", "dst-address": "203.0.113.9", "comment": "typed in winbox"}})
	setLiveMenu(&live, filter)

	p := Diff(live, set, Options{Previous: set})

	adds, sets := opsOf(p, "add"), opsOf(p, "set")
	if len(adds) != 1 || adds[0].Ref != "aw:fw:in:drop" || adds[0].Props["comment"] != "aw:fw:in:drop" {
		t.Fatalf("adds = %+v", adds)
	}
	if len(sets) != 1 || sets[0].Ref != "aw:fw:in:established" {
		t.Fatalf("sets = %+v", sets)
	}
	// only the changed property is set — never the whole object
	if len(sets[0].Props) != 1 || sets[0].Props["action"] != "accept" {
		t.Errorf("set props = %v, want only action=accept", sets[0].Props)
	}
	if sets[0].ID == "" {
		t.Error("a set must carry the live .id it operates on")
	}
	// the untagged rule is drift in an exclusive menu, and is NOT removed
	// unless the caller asks (spec §6: re-assert preserves additions by default)
	if len(opsOf(p, "remove")) != 0 {
		t.Errorf("untagged additions must not be removed by default: %+v", opsOf(p, "remove"))
	}
	var untagged *DriftItem
	for i := range p.Drift {
		if p.Drift[i].Kind == "untagged" {
			untagged = &p.Drift[i]
		}
	}
	if untagged == nil || untagged.Menu != "/ip/firewall/filter" || untagged.Fingerprint == "" {
		t.Fatalf("drift = %+v", p.Drift)
	}
	if untagged.Live["comment"] != "typed in winbox" {
		t.Errorf("drift must carry the live properties: %v", untagged.Live)
	}
	// with removeAdditions, the same untagged rule becomes a remove op
	p2 := Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	rems := opsOf(p2, "remove")
	if len(rems) != 1 || rems[0].ID != "*99" {
		t.Fatalf("removes = %+v", rems)
	}
}

func TestDiffRemovesObjectsWhoseKeyIsNoLongerRendered(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	// The router still has a rule from an older version of the intent.
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	filter.Rows = append(filter.Rows, Row{Ref: Ref{Kind: RefAW, Value: "rule:old-rule"}, ID: "*77",
		Props: map[string]string{"chain": "forward", "action": "drop", "comment": "aw:rule:old-rule"}})
	setLiveMenu(&live, filter)
	p := Diff(live, set, Options{Previous: set})
	rems := opsOf(p, "remove")
	if len(rems) != 1 || rems[0].Ref != "aw:rule:old-rule" || rems[0].ID != "*77" {
		t.Fatalf("removes = %+v", rems)
	}
}

// TestDiffKeepsAWiFiProfileSomeoneAddedWhileAnInterfaceUsesIt is
// launch-safety spec O4's Wi-Fi rule. "Also remove anything that was added"
// keeps a Wi-Fi configuration someone added while a Wi-Fi interface the plan
// keeps uses it, and the channel, security and datapath that configuration
// uses, and reports each as drift only: removing one leaves the interface
// pointing at nothing (bench 2026-09-27, A4.7). One no remaining interface
// uses goes, and so does one with no name, which nothing can name. The
// interfaces someone added are on wifi3, a radio Amberwall leaves as it is,
// so the plan keeps them: one on a radio Amberwall sets up is an addition
// itself, which the same choice removes.
func TestDiffKeepsAWiFiProfileSomeoneAddedWhileAnInterfaceUsesIt(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	add := func(path string, rows ...routeros.Object) { f.Tables[path] = append(f.Tables[path], rows...) }
	add("interface/wifi",
		// A Wi-Fi interface someone added, which uses lab-cfg.
		routeros.Object{".id": "*w1", "name": "lab-v", "master-interface": "wifi3", "configuration": "lab-cfg"},
		// One someone added that uses no configuration.
		routeros.Object{".id": "*w3", "name": "lab-bare", "master-interface": "wifi3"},
		// An Amberwall interface the settings no longer have, pointed at
		// old-cfg by hand: the plan removes it.
		routeros.Object{".id": "*w2", "name": "wifi1-old", "master-interface": "wifi1", "configuration": "old-cfg",
			"comment": "aw:wifi:if:old:5g"})
	add("interface/wifi/configuration",
		routeros.Object{".id": "*c1", "name": "lab-cfg", "ssid": "Lab", "channel": "lab-ch", "security": "lab-sec", "datapath": "lab-dp"},
		routeros.Object{".id": "*c2", "name": "spare-cfg", "ssid": "Spare", "security": "spare-sec"},
		routeros.Object{".id": "*c3", "name": "old-cfg", "ssid": "Old"},
		routeros.Object{".id": "*c4", "ssid": "Nameless"})
	add("interface/wifi/channel", routeros.Object{".id": "*h1", "name": "lab-ch", "band": "5ghz-ax"})
	add("interface/wifi/security",
		routeros.Object{".id": "*s1", "name": "lab-sec", "authentication-types": "wpa2-psk"},
		routeros.Object{".id": "*s2", "name": "spare-sec", "authentication-types": "wpa2-psk"})
	add("interface/wifi/datapath", routeros.Object{".id": "*d1", "name": "lab-dp", "bridge": "bridge"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}

	p := Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	removed := map[string]bool{}
	for _, op := range opsOf(p, OpRemove) {
		removed[op.ID] = true
	}
	drift := map[string]bool{}
	for _, d := range p.Drift {
		if d.Kind == DriftUntagged {
			drift[d.Name] = true
		}
	}
	for _, tc := range []struct {
		id, name, what string
		removed        bool
	}{
		{"*c1", "lab-cfg", "a configuration an interface the plan keeps uses", false},
		{"*h1", "lab-ch", "the channel that configuration uses", false},
		{"*s1", "lab-sec", "the security that configuration uses", false},
		{"*d1", "lab-dp", "the datapath that configuration uses", false},
		{"*c2", "spare-cfg", "a configuration no interface uses", true},
		{"*s2", "spare-sec", "a security only a configuration that goes uses", true},
		{"*c3", "old-cfg", "a configuration only an interface the plan removes uses", true},
		{"*c4", "", "a configuration with no name", true},
	} {
		if removed[tc.id] != tc.removed {
			t.Errorf("%s (%s): removed = %v, want %v", tc.what, tc.name, removed[tc.id], tc.removed)
		}
		if !drift[tc.name] {
			t.Errorf("%s (%s): not reported as drift", tc.what, tc.name)
		}
	}
	if !removed["*w2"] {
		t.Error("the Amberwall interface the settings no longer have must still go")
	}
	if n := len(opsOf(p, OpRemove)); n != 5 {
		t.Errorf("removes = %+v, want five: spare-cfg, spare-sec, old-cfg, the one with no name and wifi1-old",
			opsOf(p, OpRemove))
	}

	// The rule keeps only rows someone added: Amberwall's own configuration
	// goes when the settings stop asking for it, though the live radio still
	// names it. Taking the 5 GHz band off the home network moves wifi1 to the
	// guest network's configuration, and aw-cfg-home-5g goes.
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Bands = []string{"2g"}
	p = Diff(live, mustRender(t, doc), Options{Previous: set, RemoveUntagged: true})
	gone := false
	for _, op := range opsOf(p, OpRemove) {
		gone = gone || op.Ref == "aw:wifi:cfg:home:5g"
	}
	if !gone {
		t.Errorf("removes = %+v, want Amberwall's aw-cfg-home-5g among them", opsOf(p, OpRemove))
	}
}

// TestDiffKeepsAWiFiProfileAnInterfaceNamesDirectly is O4's other half: an
// /interface/wifi row can name its security, channel or datapath itself,
// with no configuration between them. "Also remove anything that was added"
// keeps such a profile while a remaining interface names it, as it keeps one
// a remaining configuration names, and reports it as drift only. One case
// per property: each fails when only that property leaves the rule. The
// interface is on wifi3, a radio Amberwall leaves as it is, so it remains.
func TestDiffKeepsAWiFiProfileAnInterfaceNamesDirectly(t *testing.T) {
	for _, tc := range []struct{ menu, prop, extra string }{
		{"/interface/wifi/security", "security", "authentication-types"},
		{"/interface/wifi/channel", "channel", "band"},
		{"/interface/wifi/datapath", "datapath", "bridge"},
	} {
		t.Run(tc.prop, func(t *testing.T) {
			set := renderFixture(t, "hap-ax3-home.yaml")
			f := fakeFromSet(t, set)
			// An interface someone added that names the profile directly
			// and uses no configuration.
			f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"],
				routeros.Object{".id": "*w9", "name": "lab-direct", "master-interface": "wifi3", tc.prop: "lab-" + tc.prop})
			profile := routeros.Object{".id": "*p9", "name": "lab-" + tc.prop, tc.extra: "x"}
			path := strings.TrimPrefix(tc.menu, "/")
			f.Tables[path] = append(f.Tables[path], profile)
			live, err := ReadLive(context.Background(), f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			p := Diff(live, set, Options{Previous: set, RemoveUntagged: true})
			for _, op := range opsOf(p, OpRemove) {
				if op.Menu == tc.menu {
					t.Errorf("%s: removed the profile a remaining interface names directly (%s)", tc.prop, op.ID)
				}
			}
			drift := false
			for _, d := range p.Drift {
				if d.Kind == DriftUntagged && d.Name == "lab-"+tc.prop {
					drift = true
				}
			}
			if !drift {
				t.Errorf("%s: the kept profile was not reported as drift", tc.prop)
			}
		})
	}
}

// TestADirectlyNamedProfileGoesWhenOnlyARemovedInterfaceNamesIt pins the
// other side: "remaining" means no removal takes the row, so a profile only
// an interface the plan removes names still goes.
func TestADirectlyNamedProfileGoesWhenOnlyARemovedInterfaceNamesIt(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	// An Amberwall interface the settings no longer have, naming a security
	// profile someone added directly — the plan removes the interface, so
	// the profile goes with it.
	f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"],
		routeros.Object{".id": "*w2", "name": "wifi1-old", "master-interface": "wifi1", "security": "gone-sec",
			"comment": "aw:wifi:if:old:5g"})
	f.Tables["interface/wifi/security"] = append(f.Tables["interface/wifi/security"],
		routeros.Object{".id": "*s9", "name": "gone-sec", "authentication-types": "wpa2-psk"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	p := Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	removed := false
	for _, op := range opsOf(p, OpRemove) {
		if op.Menu == "/interface/wifi/security" && op.ID == "*s9" {
			removed = true
		}
	}
	if !removed {
		t.Error("a security profile only a removed interface names directly must still go")
	}
}

// TestDiffKeepsAProfileBothAConfigurationAndAnInterfaceName is the
// review-focus pin for the union: both sources name the same profile — the
// interface names the configuration, the configuration names the profile —
// so each source alone would keep it, and together they keep it once. The
// interface must name the configuration, or the configuration is itself
// removed (an untagged row in an Exclusive menu) and only the direct term
// is exercised. The interface is on wifi3, a radio Amberwall leaves as it
// is, so it remains.
func TestDiffKeepsAProfileBothAConfigurationAndAnInterfaceName(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"],
		routeros.Object{".id": "*w9", "name": "lab-direct", "master-interface": "wifi3", "configuration": "lab-cfg", "security": "shared-sec"})
	f.Tables["interface/wifi/configuration"] = append(f.Tables["interface/wifi/configuration"],
		routeros.Object{".id": "*c9", "name": "lab-cfg", "ssid": "Lab", "security": "shared-sec"})
	f.Tables["interface/wifi/security"] = append(f.Tables["interface/wifi/security"],
		routeros.Object{".id": "*s9", "name": "shared-sec", "authentication-types": "wpa2-psk"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	p := Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	for _, op := range opsOf(p, OpRemove) {
		if op.Menu == "/interface/wifi/security" {
			t.Errorf("removed the security both a configuration and an interface name (%s)", op.ID)
		}
	}
}

func TestDiffOpOrderIsAddsThenMovesThenRemovesInMenuOrder(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	// delete one address (early menu) and one filter rule (late menu), and leave
	// a stale object in an early menu so a remove must come last overall.
	addr := mustMenu(t, &live, "/ip/address")
	addr.Rows = addr.Rows[1:]
	addr.Rows = append(addr.Rows, Row{Ref: Ref{Kind: RefAW, Value: "net:gone:address"}, ID: "*88",
		Props: map[string]string{"address": "10.9.9.1/24", "interface": "bridge", "comment": "aw:net:gone:address"}})
	setLiveMenu(&live, addr)
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	filter.Rows = filter.Rows[1:]
	setLiveMenu(&live, filter)

	p := Diff(live, set, Options{Previous: set})
	var kinds []string
	var menus []string
	for _, o := range p.Ops {
		kinds = append(kinds, string(o.Kind))
		menus = append(menus, o.Menu)
	}
	lastAdd, firstRemove := -1, len(kinds)
	for i, k := range kinds {
		if k == "add" {
			lastAdd = i
		}
		if k == "remove" && i < firstRemove {
			firstRemove = i
		}
	}
	if lastAdd > firstRemove {
		t.Errorf("removes must follow every add: %v", kinds)
	}
	// adds run in menu order: /ip/address (order %d) before /ip/firewall/filter
	if render.Order(menus[0]) > render.Order("/ip/firewall/filter") {
		t.Errorf("adds are not in menu order: %v", menus)
	}
}

func TestDiffMovesFixOrderWithRefs(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	// swap the first two rules on the router
	filter.Rows[0], filter.Rows[1] = filter.Rows[1], filter.Rows[0]
	for i := range filter.Rows {
		filter.Rows[i].Index = i
	}
	setLiveMenu(&live, filter)
	p := Diff(live, set, Options{Previous: set})
	moves := opsOf(p, "move")
	if len(moves) != 1 {
		t.Fatalf("moves = %+v", moves)
	}
	if moves[0].Ref != "aw:fw:in:mgmt" || moves[0].BeforeRef != "aw:fw:in:established" {
		t.Errorf("move = %+v, want fw:in:mgmt before fw:in:established", moves[0])
	}
	if moves[0].ID != "" || moves[0].Before != "" {
		t.Error("the differ must leave .id resolution to the applier")
	}
	// order is also reported as drift, once per menu
	orders := 0
	for _, d := range p.Drift {
		if d.Kind == "order" {
			orders++
			if d.Menu != "/ip/firewall/filter" {
				t.Errorf("order drift on %s", d.Menu)
			}
		}
	}
	if orders != 1 {
		t.Errorf("order drift items = %d, want 1", orders)
	}
}

// pausedAndNot renders hap-ax3-home twice: old-tv paused and not.
func pausedAndNot(t *testing.T) (on, off *render.ResourceSet) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Device("old-tv").Paused = true
	on = mustRender(t, doc)
	doc.Device("old-tv").Paused = false
	off = mustRender(t, doc)
	return on, off
}

func TestPauseIsOneAddAndOneMove(t *testing.T) {
	on, off := pausedAndNot(t)
	p := Diff(liveOf(t, off), on, Options{Previous: off})
	if len(p.Ops) != 2 {
		for _, o := range p.Ops {
			t.Logf("op: %s", o.Line())
		}
		t.Fatalf("pause: %d ops, want an add and one move", len(p.Ops))
	}
	add, mv := p.Ops[0], p.Ops[1]
	if add.Kind != OpAdd || add.Ref != "aw:pause:old-tv" {
		t.Errorf("first op = %s %s, want add aw:pause:old-tv", add.Kind, add.Ref)
	}
	if mv.Kind != OpMove || mv.Ref != "aw:pause:old-tv" || mv.BeforeRef != "aw:fw:fwd:fasttrack" {
		t.Errorf("second op = %s %s before %s, want move aw:pause:old-tv before aw:fw:fwd:fasttrack",
			mv.Kind, mv.Ref, mv.BeforeRef)
	}
}

func TestResumeIsOneRemove(t *testing.T) {
	on, off := pausedAndNot(t)
	p := Diff(liveOf(t, on), off, Options{Previous: on})
	if len(p.Ops) != 1 || p.Ops[0].Kind != OpRemove || p.Ops[0].Ref != "aw:pause:old-tv" {
		for _, o := range p.Ops {
			t.Logf("op: %s", o.Line())
		}
		t.Fatalf("resume: want exactly one remove of aw:pause:old-tv")
	}
}

// A router a previous build paused has its row after fw:fwd:block-doh. The
// first apply after the upgrade moves it once, and nothing else.
func TestAPauseRowFromTheOldPlaceMovesOnce(t *testing.T) {
	on, _ := pausedAndNot(t)
	live := liveOf(t, on)
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	from := indexOfRow(filter.Rows, Ref{Kind: RefAW, Value: "pause:old-tv"})
	row := filter.Rows[from]
	rows := append(append([]Row{}, filter.Rows[:from]...), filter.Rows[from+1:]...)
	to := indexOfRow(rows, Ref{Kind: RefAW, Value: "fw:fwd:block-doh"}) + 1
	rows = append(rows[:to], append([]Row{row}, rows[to:]...)...)
	filter.Rows = rows
	setLiveMenu(&live, filter)
	p := Diff(live, on, Options{Previous: on})
	if len(p.Ops) != 1 || p.Ops[0].Kind != OpMove || p.Ops[0].BeforeRef != "aw:fw:fwd:fasttrack" {
		for _, o := range p.Ops {
			t.Logf("op: %s", o.Line())
		}
		t.Fatalf("want exactly one move of the pause row before aw:fw:fwd:fasttrack")
	}
}

func TestDiffWriteOnlyPropertiesComeFromThePreviousRenderedSet(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev) // live never reports a passphrase
	// same intent → no set, even though live has no passphrase at all
	if p := Diff(live, prev, Options{Previous: prev}); p.OpCount() != 0 {
		t.Fatalf("write-only props must not diff against live: %+v", p.Ops)
	}
	// change the passphrase → exactly one set carrying it
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Passphrase = "a-brand-new-passphrase"
	next := mustRender(t, doc)
	p := Diff(live, next, Options{Previous: prev})
	sets := opsOf(p, "set")
	if len(sets) != 1 || sets[0].Menu != "/interface/wifi/security" {
		t.Fatalf("sets = %+v", sets)
	}
	if sets[0].Props["passphrase"] != "a-brand-new-passphrase" {
		t.Errorf("set props = %v", sets[0].Props)
	}
	// and the RouterOS-level line never shows it
	if strings.Contains(sets[0].Line(), "a-brand-new-passphrase") {
		t.Errorf("Op.Line must mask secrets: %s", sets[0].Line())
	}
	// without a previous set (adoption), write-only props are never emitted
	if p := Diff(live, next, Options{}); p.OpCount() != 0 {
		t.Errorf("adoption must not push write-only props: %+v", p.Ops)
	}
}

func TestDiffNeverSetsAUserPassword(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	next := mustRenderWith(t, doc, render.Params{HostIP: "192.168.88.10", SyslogPort: 514,
		AmberwallPassword: "a-different-amberwall-password", AdminPassword: "a-different-admin-password"})
	p := Diff(live, next, Options{Previous: prev})
	for _, o := range p.Ops {
		if o.Menu == "/user" && o.Kind == "set" {
			t.Errorf("/user password is NeverSet, but an op carries it: %+v", o.Props)
		}
	}
}

func TestDiffSetOnlyObjectsAreNeverAdded(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	// the physical radio row disappears (e.g. the wifi package was removed)
	wifi := mustMenu(t, &live, "/interface/wifi")
	wifi.Rows = nil
	setLiveMenu(&live, wifi)
	p := Diff(live, set, Options{Previous: set})
	for _, o := range p.Ops {
		if o.Menu == "/interface/wifi" && o.Kind == "add" && o.Props["master-interface"] == "" {
			t.Errorf("a set-only radio must never be added: %+v", o)
		}
	}
	found := false
	for _, d := range p.Drift {
		if d.Kind == "missing" && d.Menu == "/interface/wifi" {
			found = true
		}
	}
	if !found {
		t.Errorf("a missing set-only object must be reported as drift: %+v", p.Drift)
	}
}

// TestDiffNamesANameIdentifiedDriftRow pins D24: a drifted row on a menu whose
// rows are identified by a property (/ip/service's "name") has no aw: key for
// a summary to interpolate, so the item carries the row's own name — the one a
// real router's GET reports, patched in here exactly as fakeFromSet does for
// the same reason. Describe's sentence then reads "router service 'telnet' was
// edited outside Amberwall: it is now switched on", never the bench's "router
// service ()".
func TestDiffNamesANameIdentifiedDriftRow(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	svc := mustMenu(t, &live, "/ip/service")
	i := indexOfRow(svc.Rows, Ref{Kind: RefName, Value: "telnet"})
	if i < 0 {
		t.Fatal("telnet missing from the fixture's /ip/service live view")
	}
	svc.Rows[i].Props["name"] = "telnet" // a real read reports the row's own name
	svc.Rows[i].Props["disabled"] = "no" // switched back on in WinBox
	setLiveMenu(&live, svc)

	p := Diff(live, prev, Options{Previous: prev})
	var item *DriftItem
	for j := range p.Drift {
		if p.Drift[j].Menu == "/ip/service" && p.Drift[j].Kind == DriftChanged {
			item = &p.Drift[j]
		}
	}
	if item == nil {
		t.Fatalf("no changed drift for /ip/service: %+v", p.Drift)
	}
	if item.Key != "" {
		t.Errorf("a service row carries no aw: key, got %q", item.Key)
	}
	if item.Name != "telnet" {
		t.Errorf("drift item Name = %q, want %q", item.Name, "telnet")
	}
}

// TestDiffNamesAMissingNameIdentifiedRowFromItsDesiredSide pins D24's "or,
// failing that, its desired value": a set-only row that is gone from the
// router has no live properties left to read a name from, and the live
// projection never carries the menu's NameProp anyway (see fakeFromSet's own
// comment) — the desired row's identity is the only name left.
func TestDiffNamesAMissingNameIdentifiedRowFromItsDesiredSide(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	svc := mustMenu(t, &live, "/ip/service")
	i := indexOfRow(svc.Rows, Ref{Kind: RefName, Value: "telnet"})
	if i < 0 {
		t.Fatal("telnet missing from the fixture's /ip/service live view")
	}
	svc.Rows = append(svc.Rows[:i], svc.Rows[i+1:]...)
	setLiveMenu(&live, svc)

	p := Diff(live, prev, Options{Previous: prev})
	var item *DriftItem
	for j := range p.Drift {
		if p.Drift[j].Menu == "/ip/service" && p.Drift[j].Kind == DriftMissing {
			item = &p.Drift[j]
		}
	}
	if item == nil {
		t.Fatalf("no missing drift for /ip/service: %+v", p.Drift)
	}
	if item.Name != "telnet" {
		t.Errorf("drift item Name = %q, want %q", item.Name, "telnet")
	}
}

// TestDriftNameOnlyNamesNameIdentifiedRows pins driftName, one term per
// mutation: a name comes from a RefName and from nothing else — a tagged row
// already has its key, and a RefAnon's value is a live fingerprint, which must
// never end up in a sentence as if it were what the row is called.
func TestDriftNameOnlyNamesNameIdentifiedRows(t *testing.T) {
	cases := []struct {
		what string
		ref  Ref
		want string
	}{
		{"a tagged row is named by its key, not by a Name", Ref{Kind: RefAW, Value: "user:amberwall"}, ""},
		{"a row identified by its name property", Ref{Kind: RefName, Value: "telnet"}, "telnet"},
		{"a live fingerprint is never a name", Ref{Kind: RefAnon, Value: "9f2c1b4e"}, ""},
		{"a singleton has no name", Ref{Kind: RefSingleton}, ""},
	}
	for _, c := range cases {
		if got := driftName(c.ref); got != c.want {
			t.Errorf("%s: driftName = %q, want %q", c.what, got, c.want)
		}
	}
}

// TestDiffMatchesSetOnlyRowsByNameBeforeFirstApply pins match()'s fallback:
// before Amberwall's first apply, a set-only physical object like wifi2 (the
// hap-ax3's 2g radio, per profile.go's Radios map) carries no aw: comment
// yet, so live identifies it the same way RouterOS's own /interface/wifi/print
// does — by its interface name — not by the aw:-keyed ref the renderer wants
// for it. The differ must still find that row by name (never re-add it, never
// call it missing), and the resulting set must itself carry the comment= that
// makes every later diff match directly by ref.
func TestDiffMatchesSetOnlyRowsByNameBeforeFirstApply(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	wifi := mustMenu(t, &live, "/interface/wifi")
	idx := indexOfRow(wifi.Rows, Ref{Kind: RefAW, Value: "wifi:radio:2g"})
	if idx < 0 {
		t.Fatal("wifi2 row missing from the fixture's live view")
	}
	wifi.Rows[idx].Ref = Ref{Kind: RefName, Value: "wifi2"}
	wifi.Rows[idx].Props["name"] = "wifi2"
	delete(wifi.Rows[idx].Props, "comment")
	setLiveMenu(&live, wifi)

	p := Diff(live, set, Options{Previous: set})
	for _, o := range p.Ops {
		if o.Menu == "/interface/wifi" && o.Kind == "add" {
			t.Errorf("a pre-existing radio matched by name must never be re-added: %+v", o)
		}
	}
	for _, d := range p.Drift {
		if d.Menu == "/interface/wifi" && d.Kind == "missing" {
			t.Errorf("a radio matched by name must not be reported missing: %+v", d)
		}
	}
	var adopted *Op
	for _, o := range opsOf(p, "set") {
		if o.Menu == "/interface/wifi" && o.Ref == "aw:wifi:radio:2g" {
			adopted = &o
		}
	}
	if adopted == nil {
		t.Fatalf("expected a set op adopting wifi2 by name, ops = %+v", p.Ops)
	}
	if adopted.Props["comment"] != "aw:wifi:radio:2g" {
		t.Errorf("adoption must (re)assert the aw: comment: %+v", adopted.Props)
	}
}

// TestDiffDisablingTheNonMasterSSIDIsExactlyOnePropertyFlip is a Task 16 fix
// round 1 regression guard: "home" holds the master slot on every band in
// hap-ax3-home.yaml (render.MasterSSIDs — first in document order), so
// disabling "guest" — which never does — must be exactly the one safe thing:
// a lone disabled=yes flip on guest's own virtual interface, never a rename,
// a master-interface rewrite, or an add/remove. Guest is trimmed to a single
// band here so the count is a precise, literal "exactly one", rather than
// one per band.
func TestDiffDisablingTheNonMasterSSIDIsExactlyOnePropertyFlip(t *testing.T) {
	base := loadDoc(t, "hap-ax3-home.yaml")
	base.Wifi.SSIDs[1].Bands = []string{"5g"}
	prev := mustRender(t, base)
	live := liveOf(t, prev)

	next := loadDoc(t, "hap-ax3-home.yaml")
	next.Wifi.SSIDs[1].Bands = []string{"5g"}
	no := false
	next.Wifi.SSIDs[1].Enabled = &no // "guest" — never the master
	desired := mustRender(t, next)

	p := Diff(live, desired, Options{Previous: prev})
	var wifiOps []Op
	for _, o := range p.Ops {
		if o.Menu == "/interface/wifi" {
			wifiOps = append(wifiOps, o)
		}
	}
	if len(wifiOps) != 1 {
		t.Fatalf("expected exactly one /interface/wifi op, got %+v", wifiOps)
	}
	op := wifiOps[0]
	if op.Kind != OpSet {
		t.Fatalf("expected a set (guest's virtual interface already exists live), got %+v", op)
	}
	if op.Ref != "aw:wifi:if:guest:5g" {
		t.Errorf("expected the change on guest's own virtual interface, got ref %q", op.Ref)
	}
	if len(op.Props) != 1 || op.Props["disabled"] != "yes" {
		t.Errorf("expected only disabled=yes to change (no rename, no master-interface rewrite): %+v", op.Props)
	}
}

// docWithRuleEnabled loads the named fixture and flips one rule's Enabled, so
// a test can hold the same document on both sides of a resume. Each call
// loads its own copy: the two sides must not share one document.
func docWithRuleEnabled(t *testing.T, fixture, key string, enabled bool) *intent.Document {
	t.Helper()
	doc := loadDoc(t, fixture)
	for i := range doc.Rules {
		if doc.Rules[i].Key == key {
			doc.Rules[i].Enabled = enabled
			return doc
		}
	}
	t.Fatalf("%s has no rule %q", fixture, key)
	return nil
}

// Resuming a paused rule has to reach the router. rule() used to set
// "disabled" only when a rule was OFF and leave the key absent when it was
// on, and changedProps walks the DESIRED side's keys — so a row that is
// live-disabled and desired-enabled had nothing to compare and the diff came
// back empty. The rule went on being disabled for ever while the document
// said otherwise, which is the same shape as the defect above it: the
// document and the router disagreeing, with every test asking the document.
func TestDiffResumingARuleClearsItOnTheRouter(t *testing.T) {
	// The live router still has the rule disabled; the document says it is on.
	live := liveOf(t, mustRender(t, docWithRuleEnabled(t, "hap-ax3-home.yaml", "no-tiktok-kids", false)))
	want := mustRender(t, docWithRuleEnabled(t, "hap-ax3-home.yaml", "no-tiktok-kids", true))

	p := Diff(live, want, Options{Previous: nil})
	found := false
	for _, op := range p.Ops {
		if op.Menu == "/ip/firewall/filter" && strings.Contains(op.Ref, "no-tiktok-kids") {
			if op.Props["disabled"] != "no" {
				t.Fatalf("the resume op does not clear disabled: %+v", op.Props)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("resuming the rule produced no operation on its filter row: the router keeps it disabled for ever")
	}
}

// TestDiffAndPredictWarnWhenTheMasterSSIDIsSwitchedOff is the red case Task
// 16 fix round 1 exists for. "home" holds the master slot on 5g (first in
// document order). Under the pre-fix, enabled-aware masterSSIDs, disabling it
// reassigned the master to "guest", which renamed the live physical row and
// wired a self-referential master-interface. The binding is stable (kept by
// M5b spec §5.3): home stays first, disabled=yes lands on each radio's own
// row, nothing is renamed, and Predict must warn about the collateral damage
// to guest.
func TestDiffAndPredictWarnWhenTheMasterSSIDIsSwitchedOff(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	no := false
	doc.Wifi.SSIDs[0].Enabled = &no // "home" — first in document order, holds the master slot
	desired := mustRender(t, doc)

	p := Diff(live, desired, Options{Previous: prev})
	var wifiOps []Op
	for _, o := range p.Ops {
		if o.Menu == "/interface/wifi" {
			wifiOps = append(wifiOps, o)
		}
	}
	// home is master on both 2g and 5g in this fixture, so both flip.
	if len(wifiOps) != 2 {
		t.Fatalf("expected exactly the two physical-interface flips (2g and 5g), got %+v", wifiOps)
	}
	for _, o := range wifiOps {
		if o.Kind != OpSet {
			t.Errorf("switching off a master SSID must never add/remove a Wi-Fi interface: %+v", o)
		}
		if !strings.HasPrefix(o.Ref, "aw:wifi:radio:") {
			t.Errorf("expected the change on the radio's own row, got %+v", o)
		}
		if _, renamed := o.Props["name"]; renamed {
			t.Errorf("must never rename the live physical interface: %+v", o)
		}
		if _, moved := o.Props["master-interface"]; moved {
			t.Errorf("a physical radio must never gain a master-interface property: %+v", o)
		}
		if len(o.Props) != 1 || o.Props["disabled"] != "yes" {
			t.Errorf("expected only disabled=yes to change: %+v", o.Props)
		}
	}

	f := Predict(PredictInput{Doc: doc, Desired: desired, Live: live, Plan: p, HostIP: testParams.HostIP})
	r := findRule(f, "ssid-master-off")
	if r == nil || r.Level != "risky" {
		t.Fatalf("ssid-master-off = %+v (all: %+v)", r, f)
	}
}

func TestDiffKidControlIsIdentifiedByName(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	kc := mustMenu(t, &live, "/ip/kid-control")
	if len(kc.Rows) == 0 || kc.Rows[0].Ref.Kind != RefName {
		t.Fatalf("kid-control rows = %+v", kc.Rows)
	}
	if _, ok := kc.Rows[0].Props["comment"]; ok {
		t.Error("kid-control rows must never carry a comment (RouterOS rejects it)")
	}
	kc.Rows[0].Props["mon"] = "0s-1d"
	setLiveMenu(&live, kc)
	p := Diff(live, set, Options{Previous: set})
	sets := opsOf(p, "set")
	if len(sets) != 1 || sets[0].Menu != "/ip/kid-control" || sets[0].Ref != "name:aw-kc-kids-ipad" {
		t.Fatalf("sets = %+v", sets)
	}
	if _, ok := sets[0].Props["comment"]; ok {
		t.Error("a kid-control set must never carry comment=")
	}
}

// TestDiffRemovesOwnedKidControlRowsNoLongerRendered pins the fix for the
// Task 3 review finding: /ip/kid-control and /ip/kid-control/device can carry
// no aw: comment at all, so their rows are RefName, never RefAW. Before this
// fix, an Amberwall-rendered schedule dropped from the intent fell into the
// generic "unclaimed row in an exclusive menu" branch and was reported as
// untagged drift instead of removed — the router never converged, and the
// leftover was indistinguishable from a family member's own schedule. The
// renderer names its own rows recognisably even without a comment
// (/ip/kid-control name=aw-kc-<key>, /ip/kid-control/device user=aw-kc-<key>;
// firewall.go's Kid-Control loop), so the differ must recognise that marker
// and remove the row instead.
func TestDiffRemovesOwnedKidControlRowsNoLongerRendered(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Devices[0].Schedule.Enabled = false // kids-ipad's schedule is dropped from intent
	doc.Wifi.SSIDs[0].Name = "NewName"      // an unrelated, ordinary change elsewhere
	next := mustRender(t, doc)

	p := Diff(live, next, Options{Previous: prev})

	rems := opsOf(p, "remove")
	var sawSchedule, sawDevice bool
	for _, o := range rems {
		if o.Menu == "/ip/kid-control" && o.Ref == "name:aw-kc-kids-ipad" {
			sawSchedule = true
		}
		if o.Menu == "/ip/kid-control/device" && o.Ref == "name:kids-ipad" {
			sawDevice = true
		}
	}
	if !sawSchedule {
		t.Errorf("expected a remove of the dropped kid-control schedule, removes = %+v", rems)
	}
	if !sawDevice {
		t.Errorf("expected a remove of the dropped kid-control device binding, removes = %+v", rems)
	}
	for _, d := range p.Drift {
		if (d.Menu == "/ip/kid-control" || d.Menu == "/ip/kid-control/device") && d.Kind == "untagged" {
			t.Errorf("an Amberwall-owned kid-control row must never be reported as untagged drift: %+v", d)
		}
	}
	// removes still run after every add/set, per the fixed op ordering (spec §4.2)
	lastAddSet, firstKCRemove := -1, len(p.Ops)
	for i, o := range p.Ops {
		if o.Kind == OpAdd || o.Kind == OpSet {
			lastAddSet = i
		}
		if o.Kind == OpRemove && (o.Menu == "/ip/kid-control" || o.Menu == "/ip/kid-control/device") && i < firstKCRemove {
			firstKCRemove = i
		}
	}
	if lastAddSet < 0 {
		t.Fatal("test setup did not produce a comparison add/set op")
	}
	if firstKCRemove <= lastAddSet {
		t.Errorf("kid-control removes must follow every add/set: ops = %+v", p.Ops)
	}
}

// TestDiffForeignKidControlRowIsUntaggedDrift is the mirror of
// TestDiffRemovesOwnedKidControlRowsNoLongerRendered: a schedule a family
// member entered by hand — no aw-kc- marker — must keep today's behaviour
// exactly (untagged drift, removed only on request), never be confused with
// an Amberwall-owned row just because the menu can carry no comment.
func TestDiffForeignKidControlRowIsUntaggedDrift(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	kc := mustMenu(t, &live, "/ip/kid-control")
	kc.Rows = append(kc.Rows, Row{Ref: Ref{Kind: RefName, Value: "bedtime"}, ID: "*kc9",
		Props: map[string]string{"name": "bedtime", "mon": "0s-1d"}})
	setLiveMenu(&live, kc)

	p := Diff(live, set, Options{Previous: set})
	var item *DriftItem
	for i := range p.Drift {
		if p.Drift[i].Menu == "/ip/kid-control" && p.Drift[i].Kind == "untagged" {
			item = &p.Drift[i]
		}
	}
	if item == nil {
		t.Fatalf("a family member's own schedule must be reported as untagged drift: %+v", p.Drift)
	}
	if item.Name != "bedtime" {
		t.Errorf("untagged drift on a menu identified by name must carry the row's own name, got %q", item.Name)
	}
	if len(opsOf(p, "remove")) != 0 {
		t.Errorf("a foreign kid-control row must not be removed by default: %+v", opsOf(p, "remove"))
	}
	p2 := Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	rems := opsOf(p2, "remove")
	if len(rems) != 1 || rems[0].ID != "*kc9" {
		t.Fatalf("removes = %+v", rems)
	}
}

func TestDiffUntaggedRowsAreOnlyDriftInExclusiveMenus(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	// /user is not exclusive: a household's own extra account is not drift.
	users := mustMenu(t, &live, "/user")
	users.Rows = append(users.Rows, Row{Ref: Ref{Kind: RefName, Value: "sam"}, ID: "*u9",
		Props: map[string]string{"name": "sam", "group": "read"}})
	setLiveMenu(&live, users)
	p := Diff(live, set, Options{Previous: set})
	for _, d := range p.Drift {
		if d.Menu == "/user" {
			t.Errorf("an extra user in a non-exclusive menu must not be drift: %+v", d)
		}
	}
}

// TestDiffReportsAVirtualAPSomeoneAddedOnAnAmberwallRadio: the bench's own
// row, read back as the router gave it. Someone added a virtual AP, with no
// comment, on wifi2, the 2.4 GHz radio Amberwall sets up. It is drift as if
// /interface/wifi were Exclusive: it is listed, it stays unless "Also remove
// anything that was added" asks, and once ignored it stays then too.
func TestDiffReportsAVirtualAPSomeoneAddedOnAnAmberwallRadio(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"], routeros.Object{
		".id": "*F", "disabled": "true", "master-interface": "wifi2", "name": "aw-lab-h1"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}

	p := Diff(live, set, Options{Previous: set})
	if len(p.Drift) != 1 {
		t.Fatalf("drift = %+v, want the virtual AP aw-lab-h1 alone", p.Drift)
	}
	item := p.Drift[0]
	wantLive := map[string]string{"disabled": "yes", "master-interface": "wifi2", "name": "aw-lab-h1"}
	if item.Menu != "/interface/wifi" || item.Kind != DriftUntagged || item.Name != "aw-lab-h1" ||
		!reflect.DeepEqual(item.Live, wantLive) || item.Ignored {
		t.Errorf("drift = %+v, want an addition on /interface/wifi named aw-lab-h1 with %v", item, wantLive)
	}
	if len(p.Ops) != 0 {
		t.Errorf("ops = %+v, want none until the household asks", p.Ops)
	}

	p = Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	if rems := opsOf(p, OpRemove); len(rems) != 1 || rems[0].ID != "*F" || rems[0].Ref != "name:aw-lab-h1" {
		t.Errorf("removes = %+v, want the virtual AP aw-lab-h1 alone", rems)
	}

	ignores := []Ignore{{ID: 1, Menu: "/interface/wifi", Fingerprint: item.Fingerprint, Note: "the neighbour's hotspot"}}
	p = Diff(live, set, Options{Previous: set, Ignores: ignores, RemoveUntagged: true})
	if len(p.Drift) != 1 || !p.Drift[0].Ignored {
		t.Errorf("drift = %+v, want the virtual AP listed as ignored", p.Drift)
	}
	if rems := opsOf(p, OpRemove); len(rems) != 0 {
		t.Errorf("removes = %+v, want none for an ignored addition", rems)
	}
}

// TestDiffLeavesTheRadiosAmberwallDoesNotSetUpAlone: a router can have a
// radio Amberwall leaves as it is, such as a 6 GHz radio or a second radio on
// a band. That radio has no comment, and neither does a virtual AP someone
// put on it. Neither is drift, and "Also remove anything that was added"
// removes neither.
func TestDiffLeavesTheRadiosAmberwallDoesNotSetUpAlone(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"],
		routeros.Object{".id": "*9", "disabled": "false", "name": "wifi3"},
		routeros.Object{".id": "*A", "disabled": "false", "master-interface": "wifi3", "name": "lab-6g-guest"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	for _, remove := range []bool{false, true} {
		p := Diff(live, set, Options{Previous: set, RemoveUntagged: remove})
		if len(p.Drift) != 0 || len(p.Ops) != 0 {
			t.Errorf("RemoveUntagged=%v: drift = %+v, ops = %+v, want neither", remove, p.Drift, p.Ops)
		}
	}
}

func TestDiffIgnoresAreListedButFlagged(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	extra := Row{Ref: Ref{Kind: RefAnon}, ID: "*99",
		Props: map[string]string{"chain": "forward", "action": "accept", "dst-address": "203.0.113.9"}}
	extra.Ref.Value = Fingerprint(filter.Menu, extra.Props)
	filter.Rows = append(filter.Rows, extra)
	setLiveMenu(&live, filter)
	opts := Options{Previous: set, Ignores: []Ignore{{ID: 1, Menu: "/ip/firewall/filter", Fingerprint: extra.Ref.Value, Note: "my VPN box"}}}
	p := Diff(live, set, opts)
	var item *DriftItem
	for i := range p.Drift {
		if p.Drift[i].Kind == "untagged" {
			item = &p.Drift[i]
		}
	}
	if item == nil || !item.Ignored {
		t.Fatalf("ignored drift must still be listed, flagged: %+v", p.Drift)
	}
	// an ignored item never contributes to the alarm dedupe key
	if DriftHash(p.Drift) != DriftHash(nil) {
		t.Error("ignored items must not change the drift hash")
	}
	// and removeAdditions must not remove it
	p2 := Diff(live, set, Options{Previous: set, Ignores: opts.Ignores, RemoveUntagged: true})
	if len(opsOf(p2, "remove")) != 0 {
		t.Error("an ignored addition must survive re-assert with removeAdditions")
	}
}

func TestDiffReportsForeignChangesButNotIntendedOnes(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	// someone edited a rule in WinBox …
	filter := mustMenu(t, &live, "/ip/firewall/filter")
	i := indexOfRow(filter.Rows, Ref{Kind: RefAW, Value: "fw:in:established"})
	filter.Rows[i].Props["action"] = "drop"
	setLiveMenu(&live, filter)
	// … while the user is previewing an unrelated SSID rename
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Name = "NewName"
	next := mustRender(t, doc)
	p := Diff(live, next, Options{Previous: prev})
	changed := 0
	for _, d := range p.Drift {
		if d.Kind == "changed" {
			changed++
			if d.Key != "fw:in:established" {
				t.Errorf("unexpected drift: %+v", d)
			}
		}
	}
	if changed != 1 {
		t.Errorf("changed drift items = %d, want exactly the foreign edit", changed)
	}
	// the SSID rename itself is an op, never drift
	renames := 0
	for _, o := range opsOf(p, "set") {
		if o.Menu == "/interface/wifi/configuration" && o.Props["ssid"] == "NewName" {
			renames++
		}
	}
	if renames == 0 {
		t.Error("the intended rename must appear as a set op")
	}
}

// TestDiffMissingDriftNeverCarriesAWriteOnlyProp pins P7's "never in a drift
// item" half for the one live case of a set-only row with a write-only
// property: /user admin (WriteOnly password, allowAdd false because it is
// only ever `set`, never `add`ed). If it ever vanished from live, the
// resulting "missing" drift must still never leak the admin password —
// unlike a set Op's Props, which must carry the real value for the applier.
func TestDiffMissingDriftNeverCarriesAWriteOnlyProp(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	users := mustMenu(t, &live, "/user")
	idx := indexOfRow(users.Rows, Ref{Kind: RefName, Value: "admin"})
	if idx < 0 {
		t.Fatal("admin row missing from the fixture's live view")
	}
	users.Rows = append(users.Rows[:idx], users.Rows[idx+1:]...)
	setLiveMenu(&live, users)
	p := Diff(live, set, Options{Previous: set})
	var item *DriftItem
	for i := range p.Drift {
		if p.Drift[i].Menu == "/user" && p.Drift[i].Kind == "missing" {
			item = &p.Drift[i]
		}
	}
	if item == nil {
		t.Fatalf("expected a missing drift item for /user, got %+v", p.Drift)
	}
	if _, ok := item.Want["password"]; ok {
		t.Errorf("a missing drift item must never carry a write-only property: %+v", item.Want)
	}
	if item.Want["disabled"] != "yes" {
		t.Errorf("filtering write-only props must not drop the rest: %+v", item.Want)
	}
}

// TestDiffReportsARowRemovedByHandAsMissing: a row the version added, which
// someone then removed on the router by hand, is drift as well as an add that
// puts it back. The drift check keeps only the drift, so without the item a
// lease, a network port or a local name removed by hand read as a router that
// matches its settings. On an ordered menu the move that puts the row back in
// its place still reads as a different order, after the missing item.
func TestDiffReportsARowRemovedByHandAsMissing(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	for _, tc := range []struct {
		path, key string
		want      map[string]string // the rendered row, as the item reports it
		drift     []string          // every drift item, in order
		line      string
	}{
		{"ip/dhcp-server/lease", "dev:old-tv:lease",
			map[string]string{"address": "192.168.88.51", "address-lists": "", "comment": "aw:dev:old-tv:lease",
				"disabled": "no", "mac-address": "AA:BB:CC:DD:EE:01", "server": "aw-dhcp-main"},
			[]string{"missing /ip/dhcp-server/lease dev:old-tv:lease"},
			"fixed address 'Old TV' is missing from the router"},
		{"interface/bridge/port", "net:main:port:ether2",
			map[string]string{"bridge": "bridge", "comment": "aw:net:main:port:ether2", "disabled": "no",
				"interface": "ether2", "pvid": "1"},
			[]string{"missing /interface/bridge/port net:main:port:ether2"},
			"network port ether2 on 'Home' is missing from the router"},
		{"ip/firewall/filter", "fw:in:drop",
			map[string]string{"action": "drop", "chain": "input", "comment": "aw:fw:in:drop", "disabled": "no"},
			[]string{"missing /ip/firewall/filter fw:in:drop", "order /ip/firewall/filter"},
			"block unwanted Internet traffic rule is missing from the router"},
		{"ip/dns/static", "dns:local:nas.home",
			map[string]string{"address": "192.168.88.10", "comment": "aw:dns:local:nas.home", "disabled": "no",
				"name": "nas.home"},
			[]string{"missing /ip/dns/static dns:local:nas.home"},
			"local name 'nas.home' is missing from the router"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			f := routerAfter(t, doc, set)
			dropRow(t, f, tc.path, "aw:"+tc.key)
			p := Diff(readLive(t, f), set, Options{Previous: set})
			var drift []string
			var missing []DriftItem
			for _, d := range p.Drift {
				drift = append(drift, strings.TrimSpace(string(d.Kind)+" "+d.Menu+" "+d.Key))
				if d.Kind == DriftMissing {
					missing = append(missing, d)
				}
			}
			if strings.Join(drift, "\n") != strings.Join(tc.drift, "\n") {
				t.Fatalf("drift:\n%s\nwant:\n%s", strings.Join(drift, "\n"), strings.Join(tc.drift, "\n"))
			}
			if !reflect.DeepEqual(missing[0].Want, tc.want) || len(missing[0].Live) != 0 {
				t.Errorf("the missing item wants %v and read %v, want %v and nothing read", missing[0].Want, missing[0].Live, tc.want)
			}
			var marks []string
			for _, op := range p.Ops {
				if op.Kind == OpAdd && op.Ref == "aw:"+tc.key {
					marks = append(marks, string(op.Why))
				}
			}
			if len(marks) != 1 || marks[0] != string(WhyRemovedByHand) {
				t.Errorf("the row's adds are marked %q, want one marked %q", marks, WhyRemovedByHand)
			}
			if lines := Describe(Plan{Drift: missing}, doc); len(lines) != 1 || lines[0].Text != tc.line {
				t.Errorf("drift lines = %+v, want %q", lines, tc.line)
			}
		})
	}
}

// TestAMissingRowIsReportedAsTheRouterWasGivenIt: a review whose draft also
// edits the removed row puts back the edited row, and reports the row the
// router was given, as the drift check does, so the two items share a
// fingerprint.
func TestAMissingRowIsReportedAsTheRouterWasGivenIt(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	dropRow(t, f, "ip/dhcp-server/lease", "aw:dev:old-tv:lease")
	live := readLive(t, f)
	draft := cloneSet(set)
	objectIn(t, draft, "/ip/dhcp-server/lease", "dev:old-tv:lease").Props["address"] = "192.168.88.52"
	card := Diff(live, set, Options{Previous: set}).Drift
	review := Diff(live, draft, Options{Previous: set})
	if len(card) != 1 || len(review.Drift) != 1 || review.Drift[0].Fingerprint != card[0].Fingerprint ||
		review.Drift[0].Want["address"] != "192.168.88.51" {
		t.Errorf("the review's drift = %+v, want the drift check's %+v", review.Drift, card)
	}
	if ops := opLines(review); len(ops) != 1 || !strings.Contains(ops[0], " address=192.168.88.52 ") {
		t.Errorf("ops = %q, want the edited row put back", ops)
	}
}

// TestDiffReportsNoMissingRowWithoutARouterOrAVersion: the item needs both. An
// adoption has no version, so nothing says the router was given the row; a
// version diff has no router in the room, so nothing was removed from one.
func TestDiffReportsNoMissingRowWithoutARouterOrAVersion(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	for _, tc := range []struct {
		name string
		live func(t *testing.T) Live
		opts Options
	}{
		{"an adoption", func(t *testing.T) Live {
			f := routerAfter(t, doc, set)
			dropRow(t, f, "ip/dhcp-server/lease", "aw:dev:old-tv:lease")
			return readLive(t, f)
		}, Options{}},
		{"a version diff", func(*testing.T) Live {
			return LiveFromRendered(withoutObjects(set, "/ip/dhcp-server/lease", "dev:old-tv:lease", ""), "b")
		}, Options{Previous: set, Projection: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Diff(tc.live(t), set, tc.opts)
			if len(p.Drift) != 0 {
				t.Errorf("drift = %+v, want none", p.Drift)
			}
			if ops := opLines(p); len(ops) != 1 || !strings.HasPrefix(ops[0], "/ip/dhcp-server/lease add aw:dev:old-tv:lease ") {
				t.Errorf("ops = %q, want the one add of Old TV's fixed address", ops)
			}
		})
	}
}

// TestDiffReportsNoMissingRowForANewRow: a row the version never had is the
// household's new row, never one the router lost.
func TestDiffReportsNoMissingRowForANewRow(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	before := withoutObjects(set, "/ip/dhcp-server/lease", "dev:old-tv:lease", "")
	p := Diff(readLive(t, routerAfter(t, doc, before)), set, Options{Previous: before})
	if len(p.Ops) != 1 || p.Ops[0].Kind != OpAdd || p.Ops[0].Ref != "aw:dev:old-tv:lease" || p.Ops[0].Why != "" {
		t.Errorf("ops = %+v, want one unmarked add of Old TV's fixed address", p.Ops)
	}
	if len(p.Drift) != 0 {
		t.Errorf("drift = %+v, want none", p.Drift)
	}
}

// TestOpLineFormatsEachKindAndMasksSecrets pins Op.Line's format for the
// preview's collapsed "RouterOS operations" list (used by Tasks 4/6), across
// every op kind including move, whose "before" form is otherwise untested.
func TestOpLineFormatsEachKindAndMasksSecrets(t *testing.T) {
	cases := []struct {
		op   Op
		want string
	}{
		{Op{Kind: OpAdd, Menu: "/ip/firewall/filter", Ref: "aw:fw:in:drop", Props: map[string]string{"chain": "input", "action": "drop"}},
			"/ip/firewall/filter add aw:fw:in:drop action=drop chain=input"},
		{Op{Kind: OpSet, Menu: "/ip/firewall/filter", Ref: "aw:fw:in:established", Props: map[string]string{"action": "accept"}},
			"/ip/firewall/filter set aw:fw:in:established action=accept"},
		{Op{Kind: OpRemove, Menu: "/ip/firewall/filter", Ref: "aw:rule:old-rule"},
			"/ip/firewall/filter remove aw:rule:old-rule"},
		{Op{Kind: OpMove, Menu: "/ip/firewall/filter", Ref: "aw:fw:in:mgmt", BeforeRef: "aw:fw:in:established"},
			"/ip/firewall/filter move aw:fw:in:mgmt before aw:fw:in:established"},
		{Op{Kind: OpSet, Menu: "/interface/wifi/security", Ref: "aw:wifi:sec:home", Props: map[string]string{"passphrase": "super-secret"}},
			"/interface/wifi/security set aw:wifi:sec:home passphrase=***"},
		// I2, whole-branch review: the old mask was a regex applied to the
		// already-assembled, unquoted "key=value" text, so it only ever
		// matched up to the first space in the value — a passphrase
		// containing whitespace ("correct horse battery") masked only its
		// first word, leaking the rest into every surface this line reaches
		// (the apply SSE stream, the preview detail, the apply_failed
		// notification, the stored version summary). Masking by key, before
		// any text is assembled, must hide the whole value regardless of
		// what it contains.
		{Op{Kind: OpSet, Menu: "/interface/wifi/security", Ref: "aw:wifi:sec:home", Props: map[string]string{"passphrase": "correct horse battery"}},
			"/interface/wifi/security set aw:wifi:sec:home passphrase=***"},
	}
	for _, c := range cases {
		if got := c.op.Line(); got != c.want {
			t.Errorf("Line() = %q, want %q", got, c.want)
		}
	}
}

// TestWhitespaceSecretNeverAppearsUnmaskedInAnyDerivedOutput is I2's
// end-to-end proof: a passphrase/key containing whitespace must not appear
// in clear in any of the outputs that derive from Op.Line()/Describe() —
// the apply SSE stream's "op" field, the preview's Line.Text/Detail, the
// stored version's summary (Summary(lines) is exactly what recordVersion
// persists), or the apply_failed alarm's payload (built from the failing
// op's own Line(), then marshalled to JSON exactly as finishApply's
// m.raise/notify.Format path does).
func TestWhitespaceSecretNeverAppearsUnmaskedInAnyDerivedOutput(t *testing.T) {
	const secret = "correct horse battery staple"
	leak := func(s string) bool { return strings.Contains(s, secret) || strings.Contains(s, "battery") }

	op := Op{Kind: OpSet, Menu: "/interface/wireguard", Ref: "aw:vpn:wg0", ID: "*1",
		Props: map[string]string{"private-key": secret, "listen-port": "13231"}}
	plan := Plan{Ops: []Op{op}}

	if leak(op.Line()) {
		t.Fatalf("Op.Line leaked the secret: %q", op.Line())
	}

	lines := Describe(plan, nil)
	for i, l := range lines {
		if leak(l.Text) || leak(l.Detail) {
			t.Fatalf("Describe line %d leaked the secret: %+v", i, l)
		}
	}
	for _, s := range Summary(lines) {
		if leak(s) {
			t.Fatalf("the stored version summary leaked the secret: %q", s)
		}
	}

	// manager_apply.go's finishApply builds the apply_failed payload from
	// the failing op's own Line(); reproduce that exactly and marshal it the
	// same way store.NewAlarm.Payload/notify.Format's caller does.
	payload := map[string]string{"operation": op.Line()}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if leak(string(raw)) {
		t.Fatalf("the marshalled apply_failed payload leaked the secret: %s", raw)
	}
}

// TestPrevOfSkipsWriteOnlyProperties is a direct unit test of prevOf's own
// guard: given a menu, prevOf must never copy a WriteOnly property's live
// value into the result, even when the caller's live map (deliberately, here)
// has one — belt to ReadLive's braces (TestReadLiveNeverReturnsAWriteOnlyProperty
// pins the other layer, that live never carries one in the first place).
func TestPrevOfSkipsWriteOnlyProperties(t *testing.T) {
	m, ok := render.MenuFor("/interface/wifi/security")
	if !ok {
		t.Fatal("menu not found")
	}
	changed := map[string]string{"passphrase": "new-value", "authentication-types": "wpa3-psk"}
	live := map[string]string{"passphrase": "leaked-old-value", "authentication-types": "wpa2-psk"}
	got := prevOf(m, changed, live)
	if v, ok := got["passphrase"]; ok {
		t.Errorf("prevOf must never carry a write-only property, got passphrase=%q", v)
	}
	if got["authentication-types"] != "wpa2-psk" {
		t.Errorf("prevOf must still carry a non-write-only changed property: %+v", got)
	}
}

// TestDiffOpPrevNeverCarriesAWriteOnlyValueEvenIfLiveDid is the integration
// half of the same guard, built by hand rather than through liveOf (which
// already filters WriteOnly properties out — that would hide the bug this
// pins). It simulates the one way a write-only value can reach Row.Props
// despite ReadLive's own filter: a hand-built Live, standing in for a future
// caller of Diff that does not go through ReadLive at all. Prev must stay
// clean regardless of what live carries, entirely from prevOf's own guard.
func TestDiffOpPrevNeverCarriesAWriteOnlyValueEvenIfLiveDid(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Passphrase = "a-new-passphrase"
	next := mustRender(t, doc)

	live := liveOf(t, prev)
	sec := mustMenu(t, &live, "/interface/wifi/security")
	idx := indexOfRow(sec.Rows, Ref{Kind: RefAW, Value: "wifi:sec:home"})
	if idx < 0 {
		t.Fatal("security row for the home SSID missing from the live fixture")
	}
	sec.Rows[idx].Props["passphrase"] = "leaked-secret-value"
	setLiveMenu(&live, sec)

	p := Diff(live, next, Options{Previous: prev})
	var found bool
	for _, o := range opsOf(p, "set") {
		if o.Menu != "/interface/wifi/security" {
			continue
		}
		found = true
		if v, ok := o.Prev["passphrase"]; ok {
			t.Errorf("Op.Prev must never carry a write-only property even when live did, got %q", v)
		}
	}
	if !found {
		t.Fatal("expected a set op for the passphrase change")
	}
}

func TestDriftHashIsOrderIndependentAndChangesWithContent(t *testing.T) {
	a := DriftItem{Menu: "/ip/firewall/filter", Kind: "untagged", Fingerprint: "aaa"}
	b := DriftItem{Menu: "/ip/dns/static", Kind: "changed", Key: "dns:local:nas.home"}
	if DriftHash([]DriftItem{a, b}) != DriftHash([]DriftItem{b, a}) {
		t.Error("drift hash must not depend on item order")
	}
	if DriftHash([]DriftItem{a}) == DriftHash([]DriftItem{a, b}) {
		t.Error("drift hash must change when the item set changes")
	}
	if DriftHash(nil) == "" {
		t.Error("the empty drift hash must still be a hash")
	}
}

// TestDriftIdentIgnoresName pins D24's boundary: Name is a label, never an
// identity. Existing ignores and the config_drift alarm's dedupe key are both
// keyed off Ident(), so filling a row's name in must move neither.
func TestDriftIdentIgnoresName(t *testing.T) {
	base := DriftItem{Menu: "/ip/service", Kind: DriftChanged, Fingerprint: "fp"}
	named := base
	named.Name = "telnet"
	if base.Ident() != named.Ident() {
		t.Errorf("Ident with Name = %q, want %q", named.Ident(), base.Ident())
	}
	if DriftHash([]DriftItem{base}) != DriftHash([]DriftItem{named}) {
		t.Error("DriftHash must not read Name")
	}
}

// TestDiffShowsAddsForAMenuThatWasEntirelyAbsentBefore is fix round 1, item 1
// (part a): the older side of a version diff can legitimately have zero
// objects for one whole managed menu (no blocklists configured yet, VPN not
// enabled, no extra VLANs …) while the newer side adds its first ones. Before
// this fix, LiveFromRendered only kept a menu in Live.Menus when it had at
// least one row (or was a Singleton), so Diff's "the device does not have
// this menu" skip — meant for hardware Wi-Fi is absent on an RB5009, not "the
// prior version happened to configure zero of these" — silently dropped the
// whole menu, and the new objects never appeared as adds at all.
func TestDiffShowsAddsForAMenuThatWasEntirelyAbsentBefore(t *testing.T) {
	docA := loadDoc(t, "hap-ax3-home.yaml")
	docA.DNS.Adlists = nil // version A: no blocklists at all — /ip/dns/adlist is entirely empty
	a := mustRender(t, docA)

	b := renderFixture(t, "hap-ax3-home.yaml") // version B: the fixture's own blocklist

	live := liveOf(t, a)
	if _, present := live.Menu("/ip/dns/adlist"); !present {
		t.Fatal("LiveFromRendered must keep a managed menu present even with zero rows")
	}
	p := Diff(live, b, Options{Previous: a})
	var adds []Op
	for _, o := range p.Ops {
		if o.Menu == "/ip/dns/adlist" && o.Kind == OpAdd {
			adds = append(adds, o)
		}
	}
	if len(adds) == 0 {
		t.Fatalf("a menu with zero objects in the older version must still diff its new entries as adds: ops = %+v", p.Ops)
	}
}

// TestDiffOrdersAddsSoEveryInterfaceExistsBeforeItIsReferenced is a real
// router finding (Task 22 fix round 1). The differ's plan order is exactly
// the managed catalogue's own declared order (render.Managed()) — that order
// governs what a from-scratch bulk apply (an adopt-converge, or the
// reconcile engine's own forced-converge fallback against a router with
// nothing on it yet) actually sends to the router, in that sequence. A
// property that names another interface Amberwall itself creates —
// interface, bridge, master-interface, tagged, untagged — must always be
// applied after the add that creates it, or RouterOS refuses the later add
// outright: confirmed against a real CHR 7.24.1, "input does not match any
// value of interface" on /interface/list/member's LAN entry, which referenced
// "bridge" before /interface/bridge existed at the catalogue's old position.
//
// Diff(LiveFromRendered(&render.ResourceSet{}, "e"), set, Options{}) is
// exactly that from-scratch scenario with no router in the room: every
// managed menu is present with zero rows (LiveFromRendered's own contract),
// so match() never claims anything and every addable desired object becomes
// a plain OpAdd, in catalogue order — precisely the sequence a real from-
// scratch apply would send.
func TestDiffOrdersAddsSoEveryInterfaceExistsBeforeItIsReferenced(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	empty := LiveFromRendered(&render.ResourceSet{}, "e")
	p := Diff(empty, set, Options{})

	createdAt := map[string]int{}
	for i, op := range p.Ops {
		if op.Kind == OpAdd && op.Props["name"] != "" {
			createdAt[op.Props["name"]] = i
		}
	}
	refProps := []string{"interface", "bridge", "master-interface", "tagged", "untagged"}
	var violations []string
	for i, op := range p.Ops {
		if op.Kind != OpAdd {
			continue
		}
		for _, prop := range refProps {
			val := op.Props[prop]
			if val == "" {
				continue
			}
			for _, ref := range strings.Split(val, ",") {
				if createdIdx, known := createdAt[ref]; known && createdIdx >= i {
					violations = append(violations, fmt.Sprintf(
						"op %d (%s %s=%q, key %s) references %q, which is not created until op %d",
						i, op.Menu, prop, val, op.Ref, ref, createdIdx))
				}
			}
		}
	}
	if len(violations) != 0 {
		t.Fatalf("%d catalogue-ordering violation(s) — an interface is referenced before it is created:\n%s",
			len(violations), strings.Join(violations, "\n"))
	}
}

// TestDiffUnreportedDNSPropertiesNeverDiffAgainstLive covers a real bench
// finding (M2a acceptance, spare hAP ax3, RouterOS 7.24.1): the take-over
// script's "verify-doh-cert=yes" on /ip/dns/forwarders and "ssl-verify=yes"
// on /ip/dns/adlist are accepted by the router but never reported back — not
// by REST, not by print detail, and ":put [... get 0 verify-doh-cert]" prints
// an empty value. Compared against live they were two phantom sets on every
// diff: a non-empty adoption, and permanent drift after it. They are
// compared against the previous rendered set instead, like a passphrase.
func TestDiffUnreportedDNSPropertiesNeverDiffAgainstLive(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	for menu, prop := range map[string]string{"/ip/dns/forwarders": "verify-doh-cert", "/ip/dns/adlist": "ssl-verify"} {
		st := mustMenu(t, &live, menu)
		if len(st.Rows) == 0 {
			t.Fatalf("%s: the fixture must render at least one row", menu)
		}
		for i := range st.Rows {
			delete(st.Rows[i].Props, prop) // what the router actually answers
		}
		setLiveMenu(&live, st)
	}
	if p := Diff(live, set, Options{}); p.OpCount() != 0 {
		t.Errorf("adoption must be empty when the router matches its intent: %+v", p.Ops)
	}
	p := Diff(live, set, Options{Previous: set})
	if p.OpCount() != 0 {
		t.Errorf("steady state must be empty: %+v", p.Ops)
	}
	for _, d := range p.Drift {
		if d.Menu == "/ip/dns/forwarders" || d.Menu == "/ip/dns/adlist" {
			t.Errorf("an unreported property must never be drift: %+v", d)
		}
	}
}

// ── Task 27: vlan-filtering is the last thing a from-scratch apply does ────

// freshLive is the live view of a router that has every managed menu and
// nothing at all in any of them — the from-scratch starting point of an
// adopt-converge, or of a forced apply against an unconfigured router.
//
// It is deliberately not Live{}: an empty Live reports every menu as *absent*
// ("the device does not have this menu"), so Diff skips all of them and
// produces no ops at all, which would make every ordering assertion below
// pass vacuously.
func freshLive() Live { return LiveFromRendered(nil, "fresh") }

// TestVlanFilteringIsSetAfterTheVlanTableExists closes the first M2a
// carry-forward, a known gap carried into M2b. A from-scratch
// apply emits both the bridge and its VLAN rows. The renderer already orders
// vlan-filtering last (render/network.go's bridgeVLANFiltering, master §6.2
// step 17); the differ ordered by menu and undid that, because
// /interface/bridge sorts before /interface/bridge/vlan. Enabling filtering on
// a bridge whose VLAN table is still empty drops every frame on it until the
// rows land.
func TestVlanFilteringIsSetAfterTheVlanTableExists(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	plan := Diff(freshLive(), set, Options{})
	bridgeAdd, filtering, firstPort, lastVLAN := -1, -1, -1, -1
	for i, op := range plan.Ops {
		switch op.Menu {
		case "/interface/bridge":
			if op.Kind == OpAdd {
				bridgeAdd = i
			}
			if op.Props["vlan-filtering"] == "yes" {
				filtering = i
			}
		case "/interface/bridge/port":
			if firstPort == -1 {
				firstPort = i
			}
		case "/interface/bridge/vlan":
			lastVLAN = i
		}
	}
	if filtering == -1 || lastVLAN == -1 {
		t.Fatalf("expected both a vlan-filtering set and vlan rows: %d/%d", filtering, lastVLAN)
	}
	if filtering < lastVLAN {
		t.Errorf("vlan-filtering at %d, last VLAN row at %d — filtering must come last", filtering, lastVLAN)
	}
	// The deferral must move the property, not the bridge: every port and VLAN
	// row names the bridge, so it still has to be created before any of them.
	if bridgeAdd == -1 || (firstPort != -1 && bridgeAdd > firstPort) {
		t.Errorf("the bridge is added at %d and its first port at %d — the bridge itself must still be created first",
			bridgeAdd, firstPort)
	}
}

// TestAnOrdinaryBridgeSetIsNotDeferred: only the vlan-filtering property
// moves. A bridge comment put back must not be reordered behind the VLAN table
// for no reason. The live VLAN table is emptied too, so there is a VLAN table
// to be deferred behind — against a fully converged router there are no VLAN
// ops at all and the assertion would be vacuous.
func TestAnOrdinaryBridgeSetIsNotDeferred(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	st := mustMenu(t, &live, "/interface/bridge")
	st.Rows[0].Props["comment"] = "renamed outside Amberwall"
	setLiveMenu(&live, st)
	vl := mustMenu(t, &live, "/interface/bridge/vlan")
	vl.Rows = nil
	setLiveMenu(&live, vl)
	plan := Diff(live, set, Options{})
	comment, filtering, firstVLAN := -1, -1, -1
	for i, op := range plan.Ops {
		if op.Menu == "/interface/bridge" {
			if _, ok := op.Props["comment"]; ok {
				comment = i
			}
			if _, ok := op.Props["vlan-filtering"]; ok {
				filtering = i
			}
		}
		if op.Menu == "/interface/bridge/vlan" && firstVLAN == -1 {
			firstVLAN = i
		}
	}
	if comment == -1 {
		t.Fatal("expected the comment to be re-asserted")
	}
	if firstVLAN == -1 {
		t.Fatal("expected the emptied VLAN table to be rebuilt")
	}
	if comment > firstVLAN {
		t.Errorf("the comment at %d was deferred behind the VLAN table at %d", comment, firstVLAN)
	}
	if filtering != -1 && comment == filtering {
		t.Error("an op carrying both a deferred and an ordinary property must be split, not deferred whole")
	}
}

// TestABridgeSetCarryingBothPropertiesIsSplit is the mixed case the rule is
// property-level for: a Set that carries vlan-filtering *and* an ordinary
// property is split in two, so the ordinary half still lands early and only
// vlan-filtering waits for the VLAN table.
func TestABridgeSetCarryingBothPropertiesIsSplit(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	st := mustMenu(t, &live, "/interface/bridge")
	st.Rows[0].Props["comment"] = "renamed outside Amberwall"
	st.Rows[0].Props["vlan-filtering"] = "no"
	setLiveMenu(&live, st)
	vl := mustMenu(t, &live, "/interface/bridge/vlan")
	vl.Rows = nil
	setLiveMenu(&live, vl)
	plan := Diff(live, set, Options{})
	comment, filtering, firstVLAN, lastVLAN := -1, -1, -1, -1
	for i, op := range plan.Ops {
		if op.Menu == "/interface/bridge" {
			if _, ok := op.Props["comment"]; ok {
				comment = i
			}
			if _, ok := op.Props["vlan-filtering"]; ok {
				filtering = i
			}
		}
		if op.Menu == "/interface/bridge/vlan" {
			if firstVLAN == -1 {
				firstVLAN = i
			}
			lastVLAN = i
		}
	}
	if comment == -1 || filtering == -1 || firstVLAN == -1 {
		t.Fatalf("expected a comment set, a vlan-filtering set and vlan rows: %d/%d/%d", comment, filtering, firstVLAN)
	}
	if comment == filtering {
		t.Fatal("an op carrying both a deferred and an ordinary property must be split, not deferred whole")
	}
	if comment > firstVLAN {
		t.Errorf("the comment at %d was deferred behind the VLAN table at %d", comment, firstVLAN)
	}
	if filtering < lastVLAN {
		t.Errorf("vlan-filtering at %d, last VLAN row at %d — filtering must come last", filtering, lastVLAN)
	}
	// Both halves still address the same live row, so the deferred one keeps
	// the id the differ read; only a from-scratch split has no id to keep.
	for _, op := range plan.Ops {
		if op.Menu == "/interface/bridge" && op.Kind == OpSet && op.ID == "" {
			t.Errorf("a split half lost the .id of the row it edits: %s", op.Line())
		}
	}
}

// ── Task 27 (ruling R46): MaskSecrets' gaps ───────────────────────────────

// TestMaskSecretsCoversEveryKnownSecretProperty is the table behind
// MaskSecrets, the last free-text masking surface (the masked /export and the
// snapshot downloads of Task 17, and every take-over step message). Every
// value below is an obvious dummy.
//
// Three gaps this pins closed: `secret=` (an IPsec identity's, a RADIUS
// server's), the legacy wireless `wpa2-pre-shared-key=`, and a quoted value
// containing RouterOS's own escaped `\"`, which the old `"[^"]*"` alternative
// stopped at — leaving the rest of the secret in clear.
//
// Launch-safety spec S6d adds RouterOS's other secret names, and the
// properties that are secret on one menu only: a script's body, which often
// holds a DDNS token or a /tool fetch password, and an SNMP community's name.
func TestMaskSecretsCoversEveryKnownSecretProperty(t *testing.T) {
	const masked = "••••••••"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"user password, quoted", `/user add name=amberwall password="dummy-value" group=full`,
			`/user add name=amberwall password=` + masked + ` group=full`},
		{"wifi passphrase with spaces", `/interface/wifi/security add passphrase="dummy value here" wps=disable`,
			`/interface/wifi/security add passphrase=` + masked + ` wps=disable`},
		{"wireguard private key", `/interface/wireguard add name=wireguard1 private-key="ZHVtbXk="`,
			`/interface/wireguard add name=wireguard1 private-key=` + masked},
		{"wireguard preshared key", `/interface/wireguard/peers add preshared-key="ZHVtbXk=" comment=aw:vpn`,
			`/interface/wireguard/peers add preshared-key=` + masked + ` comment=aw:vpn`},
		{"ipsec identity secret", `/ip/ipsec/identity add peer=aw secret="dummy-value" comment=aw:vpn`,
			`/ip/ipsec/identity add peer=aw secret=` + masked + ` comment=aw:vpn`},
		{"radius secret, unquoted", `/radius add address=192.0.2.1 secret=dummy-value service=login`,
			`/radius add address=192.0.2.1 secret=` + masked + ` service=login`},
		{"legacy wpa2 pre-shared key", `/interface/wireless/security-profiles set default wpa2-pre-shared-key="dummy-value"`,
			`/interface/wireless/security-profiles set default wpa2-pre-shared-key=` + masked},
		{"legacy wpa pre-shared key", `/interface/wireless/security-profiles set default wpa-pre-shared-key="dummy-value"`,
			`/interface/wireless/security-profiles set default wpa-pre-shared-key=` + masked},
		{"quoted value containing an escaped quote", `/user add password="dummy\"value" group=full`,
			`/user add password=` + masked + ` group=full`},
		{"quoted value ending in an escaped backslash", `/user add password="dummy\\" group=full`,
			`/user add password=` + masked + ` group=full`},
		{"empty quoted value", `/certificate import file-name=aw-cacerts.pem passphrase=""`,
			`/certificate import file-name=aw-cacerts.pem passphrase=` + masked},
		{"two secrets on one line", `/user add password="dummy-one" comment=x passphrase="dummy-two"`,
			`/user add password=` + masked + ` comment=x passphrase=` + masked},
		{"nothing to mask", `/ip/address add address=192.168.88.1/24 interface=bridge`,
			`/ip/address add address=192.168.88.1/24 interface=bridge`},
		// A non-terse /export wraps long lines with a trailing backslash and
		// indents the continuation. Left as it arrived, the regex matches
		// `passphrase=\` — an unquoted value one character long — and returns
		// text that *looks* masked with the secret sitting in clear on the
		// next line. The continuation is joined before anything is matched.
		{"a value continued onto the next line",
			"/interface/wifi/security add name=aw-home wps=disable passphrase=\\\n    \"dummy value here\"",
			`/interface/wifi/security add name=aw-home wps=disable passphrase=` + masked},
		{"a line wrapped before the secret",
			"/user add name=amberwall group=full \\\n    password=\"dummy-value\"",
			`/user add name=amberwall group=full password=` + masked},
		{"a quoted value split across the wrap",
			"/interface/wireguard add name=wireguard1 private-key=\"ZHVt\\\n    bXk=\"",
			`/interface/wireguard add name=wireguard1 private-key=` + masked},
		// An export a dropped session cut short (launch-safety spec S5). With
		// no closing quote, `\S+` masked the first word only and left the rest
		// of the secret in clear.
		{"a quoted value cut off before its closing quote",
			"/interface/wifi/security\nadd name=aw-home passphrase=\"dummy value here",
			"/interface/wifi/security\nadd name=aw-home passphrase=" + masked},
		{"a quoted value cut off straight after a backslash",
			`/user add name=amberwall password="dummy value\`,
			`/user add name=amberwall password=` + masked},
		// launch-safety spec S6d: RouterOS's other secret names, each line as
		// /export terse writes it.
		{"romon secrets", `/tool romon set enabled=yes secrets=dummy-one,dummy-two`,
			`/tool romon set enabled=yes secrets=` + masked},
		{"ospf auth key", `/routing ospf interface-template add area=backbone auth=md5 auth-id=1 auth-key=dummy-value`,
			`/routing ospf interface-template add area=backbone auth=md5 auth-id=1 auth-key=` + masked},
		{"bgp tcp md5 key", `/routing bgp connection add name=peer1 remote.address=192.0.2.1 tcp-md5-key=dummy-value`,
			`/routing bgp connection add name=peer1 remote.address=192.0.2.1 tcp-md5-key=` + masked},
		{"legacy wireless static keys",
			`/interface wireless security-profiles add mode=static-keys-required name=wep static-key-0=dummy-zero static-key-1=dummy-one static-key-2=dummy-two static-key-3=dummy-three`,
			`/interface wireless security-profiles add mode=static-keys-required name=wep static-key-0=` + masked +
				` static-key-1=` + masked + ` static-key-2=` + masked + ` static-key-3=` + masked},
		{"legacy wireless management protection key",
			`/interface wireless security-profiles set [ find default=yes ] management-protection=allowed management-protection-key=dummy-value`,
			`/interface wireless security-profiles set [ find default=yes ] management-protection=allowed management-protection-key=` + masked},
		{"legacy wireless private pre-shared key", `/interface wireless access-list add mac-address=AA:BB:CC:DD:EE:FF private-pre-shared-key=dummy-value`,
			`/interface wireless access-list add mac-address=AA:BB:CC:DD:EE:FF private-pre-shared-key=` + masked},
		{"snmp trap community", `/snmp set enabled=yes trap-community=dummy-value trap-version=2`,
			`/snmp set enabled=yes trap-community=` + masked + ` trap-version=2`},
		// And the properties that are secret on one menu only. Elsewhere a
		// name is a row's name, and it stays.
		{"snmp community name, and its passwords",
			`/snmp community set [ find default=yes ] authentication-password="dummy-one" encryption-password="dummy-two" name=dummy-three security=private`,
			`/snmp community set [ find default=yes ] authentication-password=` + masked + ` encryption-password=` + masked +
				` name=` + masked + ` security=private`},
		{"a name off the community menu", `/ip pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.254`,
			`/ip pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.254`},
		{"script source, terse",
			`/system script add dont-require-permissions=no name=ddns owner=admin policy=read,write,test source=":local token \"dummy-value\"\r\n/tool fetch url=\"https://example.com/update\?token=\$token\" keep-result=no"`,
			`/system script add dont-require-permissions=no name=ddns owner=admin policy=read,write,test source=` + masked},
		// The same script as a non-terse /export writes it: a header line,
		// and the item wrapped inside its quoted body.
		{"script source, non-terse", "/system script\n" +
			`add dont-require-permissions=no name=ddns owner=admin policy=read,write,test \` + "\n" +
			`    source=":local token \"dummy-value\"\r\` + "\n" +
			`    \n/tool fetch url=\"https://example.com/update\?token=\$token\" keep-resu\` + "\n" +
			`    lt=no"`,
			"/system script\n" + `add dont-require-permissions=no name=ddns owner=admin policy=read,write,test source=` + masked},
		{"scheduler on-event",
			`/system scheduler add interval=1d name=ddns on-event="/tool fetch url=\"https://example.com/update\?token=dummy-value\" keep-result=no" policy=read,write,test start-time=startup`,
			`/system scheduler add interval=1d name=ddns on-event=` + masked + ` policy=read,write,test start-time=startup`},
		// Amberwall's own guard wrote this one (guard.go) until its restore
		// point had a password: the empty one /system/backup load insists on.
		// Here the menu is written with slashes. The body is one value, masked
		// whole, and the properties after it keep theirs.
		{"scheduler on-event holding a password, menu written with slashes",
			`/system/scheduler add comment=aw:guard:restore interval=0s name=aw-restore on-event="/system/backup load name=aw-pre-1759374900 password=\"\"" policy=read,write,policy,test,password,sensitive start-date=2026-10-02 start-time=03:15:00`,
			`/system/scheduler add comment=aw:guard:restore interval=0s name=aw-restore on-event=` + masked +
				` policy=read,write,policy,test,password,sensitive start-date=2026-10-02 start-time=03:15:00`},
		// What the guard writes now: its restore point's own password.
		{"the scheduler guard's on-event, with its restore point's password",
			`/system/scheduler add comment=aw:guard:restore interval=0s name=aw-restore on-event="/system/backup load name=aw-pre-1759374900 password=\"q3Zr8L0xY2bN5vT7wK9mP1cH4jD6fG8s\"" policy=read,write,policy,test,password,sensitive start-date=2026-10-02 start-time=03:15:00`,
			`/system/scheduler add comment=aw:guard:restore interval=0s name=aw-restore on-event=` + masked +
				` policy=read,write,policy,test,password,sensitive start-date=2026-10-02 start-time=03:15:00`},
		{"netwatch scripts",
			`/tool netwatch add down-script="/tool fetch url=\"https://example.com/down\?token=dummy-one\"" host=192.0.2.1 test-script=":return \"dummy-two\"" up-script="/tool fetch url=\"https://example.com/up\?token=dummy-three\""`,
			`/tool netwatch add down-script=` + masked + ` host=192.0.2.1 test-script=` + masked + ` up-script=` + masked},
		{"dhcp server lease script", `/ip dhcp-server add address-pool=dhcp interface=bridge lease-script=":log info \"dummy-value\"" name=defconf`,
			`/ip dhcp-server add address-pool=dhcp interface=bridge lease-script=` + masked + ` name=defconf`},
		{"dhcp client script", `/ip dhcp-client add interface=ether1 script=":log info \"dummy-value\""`,
			`/ip dhcp-client add interface=ether1 script=` + masked},
		{"ipv6 dhcp client script", `/ipv6 dhcp-client add interface=ether1 pool-name=pd request=prefix script=":log info \"dummy-value\""`,
			`/ipv6 dhcp-client add interface=ether1 pool-name=pd request=prefix script=` + masked},
		{"ppp profile scripts", `/ppp profile set *0 on-down=":log info \"dummy-one\"" on-up=":log info \"dummy-two\""`,
			`/ppp profile set *0 on-down=` + masked + ` on-up=` + masked},
		{"container env value", `/container envs add key=TOKEN name=app value=dummy-value`,
			`/container envs add key=TOKEN name=app value=` + masked},
		{"ntp key", `/system ntp key add key=dummy-value`,
			`/system ntp key add key=` + masked},
		// The menu is a terse line's own, and a non-terse section's header's
		// until the next header.
		{"each terse line names its own menu", "/snmp community set [ find default=yes ] name=dummy-value\n" +
			`/ip pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.254`,
			"/snmp community set [ find default=yes ] name=" + masked + "\n" +
				`/ip pool add name=aw-pool-main ranges=192.168.88.100-192.168.88.254`},
		{"a non-terse section ends at the next header", "/snmp community\nset [ find default=yes ] name=dummy-value\n/ip pool\n" +
			`add name=aw-pool-main ranges=192.168.88.100-192.168.88.254`,
			"/snmp community\nset [ find default=yes ] name=" + masked + "\n/ip pool\n" +
				`add name=aw-pool-main ranges=192.168.88.100-192.168.88.254`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MaskSecrets(tc.in); got != tc.want {
				t.Errorf("MaskSecrets(%q)\n = %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestSecretPropNamesAndTheRegexAgree holds the two halves of "what counts as
// a secret" in step: maskProp masks by key (every structured surface) and
// MaskSecrets by regex (the free-text ones). A property only one of them knows
// about is a secret the other prints in clear.
func TestSecretPropNamesAndTheRegexAgree(t *testing.T) {
	for name := range secretPropNames {
		if maskProp(name, "dummy-value") == "dummy-value" {
			t.Errorf("maskProp left %q in clear", name)
		}
		for _, line := range []string{
			"/menu add " + name + `="dummy-value" other=x`,
			"/menu add " + name + `=dummy-value other=x`,
		} {
			got := MaskSecrets(line)
			if strings.Contains(got, "dummy-value") {
				t.Errorf("maskProp treats %q as a secret but MaskSecrets left it in clear: %q", name, got)
			}
			if !strings.Contains(got, "other=x") {
				t.Errorf("MaskSecrets(%q) = %q — it swallowed the rest of the line", line, got)
			}
		}
	}
}

// TestEveryNamedSecretIsMaskedByKey holds secretPropNames to every name, one
// by one, through maskProp. TestSecretPropNamesAndTheRegexAgree walks the set
// itself, so a name dropped from it is a name that test no longer visits.
// private-pre-shared-key is the name the text masker would still catch by its
// suffix, pre-shared-key; maskProp looks a key up exactly (launch-safety spec
// S6d).
func TestEveryNamedSecretIsMaskedByKey(t *testing.T) {
	for _, name := range []string{
		"password", "passphrase", "private-key", "preshared-key", "secret",
		"wpa-pre-shared-key", "wpa2-pre-shared-key",
		"secrets", "auth-key", "tcp-md5-key", "static-key-0", "static-key-1", "static-key-2",
		"static-key-3", "management-protection-key", "pre-shared-key", "private-pre-shared-key",
		"trap-community",
	} {
		if got := maskProp(name, "dummy-value"); got != "***" {
			t.Errorf("maskProp(%q, \"dummy-value\") = %q, want ***", name, got)
		}
	}
}

// TestEveryMenuScopedSecretIsMaskedOnItsMenuOnly walks menuSecretProps, so a
// menu added to it later is held to the same lines: the menu written with
// slashes, as Amberwall writes it, and with spaces, as /export does; a terse
// line, and a non-terse section under its header line. On another menu the
// same property is an ordinary one, and its line comes back unchanged.
func TestEveryMenuScopedSecretIsMaskedOnItsMenuOnly(t *testing.T) {
	const masked = "••••••••"
	walked := 0
	for menu, props := range menuSecretProps {
		spaced := "/" + strings.ReplaceAll(strings.TrimPrefix(menu, "/"), "/", " ")
		for _, prop := range props {
			walked++
			item := prop + `="dummy \"value\"" comment=x`
			for _, in := range []string{
				menu + " add " + item,
				spaced + " add " + item,
				spaced + "\nadd " + item,
			} {
				if got := MaskSecrets(in); strings.Contains(got, "dummy") || !strings.Contains(got, prop+"="+masked+" comment=x") {
					t.Errorf("MaskSecrets(%q)\n = %q\nwant %s masked and comment=x kept", in, got, prop)
				}
			}
			if in := "/ip pool add " + item; MaskSecrets(in) != in {
				t.Errorf("MaskSecrets(%q) = %q: %s is a secret on %s only", in, MaskSecrets(in), prop, menu)
			}
		}
	}
	if walked < 13 {
		t.Errorf("walked %d menu-scoped properties, want at least the 13 of launch-safety spec S6d", walked)
	}
}

// copyProps is the test's own props clone: an Object's map is shared with
// whatever built the set, and the migration fixture below edits one.
func copyProps(p map[string]string) map[string]string {
	out := make(map[string]string, len(p))
	for k, v := range p {
		out[k] = v
	}
	return out
}

// An install rendered before this change holds leases carrying
// "aw-dev-<key>,aw-grp-<group>" and no membership rows. RouterOS refuses a
// static address-list row that duplicates a lease-filled one ("failure:
// already have such entry"), and clearing a bound lease's lists removes its
// rows at once (bench 2026-09-19, probe 2) — so the lease sets must reach the
// router before the row adds, in the same apply.
func TestMembershipMovesOffTheLeaseInTheRightOrder(t *testing.T) {
	newSet := renderFixture(t, "hap-ax3-home.yaml")
	old := &render.ResourceSet{}
	for _, o := range newSet.Objects {
		if o.Menu == "/ip/firewall/address-list" && strings.HasPrefix(o.Key, "dev:") {
			continue // the old renderer had no membership rows
		}
		o.Props = copyProps(o.Props)
		switch o.Key {
		case "dev:kids-ipad:lease":
			o.Props["address-lists"] = "aw-dev-kids-ipad,aw-grp-kids"
		case "dev:old-tv:lease":
			o.Props["address-lists"] = "aw-dev-old-tv"
		}
		old.Objects = append(old.Objects, o)
	}
	p := Diff(liveOf(t, old), newSet, Options{Previous: old})
	var sets, adds []int
	for i, o := range p.Ops {
		switch {
		case o.Kind == OpSet && o.Menu == "/ip/dhcp-server/lease":
			if o.Props["address-lists"] != "" {
				t.Errorf("%s: sets address-lists=%q, want empty", o.Ref, o.Props["address-lists"])
			}
			sets = append(sets, i)
		case o.Kind == OpAdd && o.Menu == "/ip/firewall/address-list":
			adds = append(adds, i)
		default:
			t.Errorf("unexpected op: %s", o.Line())
		}
	}
	if len(sets) != 2 || len(adds) != 3 {
		t.Fatalf("got %d lease sets and %d row adds, want 2 and 3", len(sets), len(adds))
	}
	if sets[len(sets)-1] > adds[0] {
		t.Errorf("a membership row is added before a lease's lists are cleared: ops %v then %v", sets, adds)
	}
}

// --- Task 6 (m5a-hearth): Preview.Changes --------------------------------

// TestPreviewChangesNeverCarryAWriteOnlyProperty is the test that matters for
// Preview.Changes (spec §5.2): this is the first path in the product that
// carries live router values toward a browser. The amberwall service account
// holds RouterOS's "sensitive" policy, so the router genuinely returns a real
// passphrase on a read, and a set op's Props must keep carrying it for the
// applier — prevOf guards Prev alone, so the derivation's own IsWriteOnly
// check is the only thing between Props and the household's screen. The
// fixture is the change a household actually makes: one set op on
// /interface/wifi/security that changes the passphrase and the WPA mode
// together; Changes must carry the mode and never the passphrase.
func TestPreviewChangesNeverCarryAWriteOnlyProperty(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Passphrase = "a-brand-new-passphrase"
	doc.Wifi.SSIDs[0].Security = "wpa3"
	next := mustRender(t, doc)
	p := Diff(live, next, Options{Previous: prev})

	// The fixture must genuinely contain the danger: a set op whose Props
	// carries the real new passphrase. Without this pin a vacuous guard —
	// one that dropped every property — would pass for the wrong reason.
	var sec *Op
	for i := range p.Ops {
		if p.Ops[i].Kind == OpSet && p.Ops[i].Menu == "/interface/wifi/security" {
			sec = &p.Ops[i]
		}
	}
	if sec == nil {
		t.Fatal("fixture must produce a set op on /interface/wifi/security")
	}
	if sec.Props["passphrase"] != "a-brand-new-passphrase" {
		t.Fatalf("fixture broken — the op must carry the real passphrase for the applier: %+v", sec)
	}
	if _, ok := sec.Props["authentication-types"]; !ok {
		t.Fatalf("fixture broken — the same op must change a non-write-only property: %+v", sec)
	}

	pv := buildPreview(p, doc, "hash", nil)
	if len(pv.Changes) != 1 {
		t.Fatalf("Changes = %+v, want exactly the one non-write-only property of the security op", pv.Changes)
	}
	c := pv.Changes[0]
	if c.Prop == "passphrase" {
		t.Fatalf("a write-only property reached Preview.Changes: %+v", c)
	}
	if c.Menu != "/interface/wifi/security" || c.Key != "aw:wifi:sec:home" || c.Prop != "authentication-types" {
		t.Fatalf("change = %+v, want authentication-types on aw:wifi:sec:home", c)
	}
	if c.Op != 0 {
		t.Errorf("change.Op = %d, want the security op's index into Lines/Ops (the join key to its sentence)", c.Op)
	}
	if c.From != "wpa2-psk,wpa3-psk" || c.To != "wpa3-psk" {
		t.Errorf("authentication-types = %q → %q, want \"wpa2-psk,wpa3-psk\" → \"wpa3-psk\"", c.From, c.To)
	}
}

// TestChangesOfSkipsNonPropertyOps pins what remove, move and command ops
// look like on the review surface: no Change rows at all. A removal is not a
// property change — the renderer says the row itself will be removed, from
// the sentence line it already has; a move changes no value — the renderer
// says the row moves before <BeforeRef>, likewise from its existing line. The
// command ops pin BOTH guards that skip them: /certificate/import is on an
// unmanaged menu (the menu guard), while the Wi-Fi configuration command is
// on a managed menu and is skipped by the kind guard alone — without it, a
// relaxed kind check would read a row edit's Props off a command op.
// Also fail-closed on a menu the renderer does not manage: without the menu
// there is no IsWriteOnly to consult, so the derivation emits nothing rather
// than an unconsulted property.
func TestChangesOfSkipsNonPropertyOps(t *testing.T) {
	plan := Plan{Ops: []Op{
		{Kind: OpRemove, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:guest:2g",
			Props: map[string]string{"ssid": "bye"}, Prev: map[string]string{"ssid": "MyHome-Guest"}},
		{Kind: OpMove, Menu: "/ip/firewall/filter", Ref: "aw:fw:in:mgmt", BeforeRef: "aw:fw:in:established",
			Props: map[string]string{"ssid": "moved?"}, Prev: map[string]string{"ssid": "old"}},
		{Kind: OpCommand, Menu: "/certificate/import",
			Props: map[string]string{"file-name": "ca.crt", "passphrase": ""}},
		{Kind: OpCommand, Menu: "/interface/wifi/configuration", Ref: "aw:x:1",
			Props: map[string]string{"ssid": "leak"}},
		{Kind: OpSet, Menu: "/no/such/menu", Ref: "aw:x:1",
			Props: map[string]string{"passphrase": "leak"}},
	}}
	if got := changesOf(plan); len(got) != 0 {
		t.Fatalf("changesOf = %+v, want none", got)
	}
}

// TestChangesOfDerivationRules pins the per-property rules the end-to-end
// fixtures cannot isolate: an unchanged property is not a change; a property
// the previous state did not carry reads as From "" ("did not previously
// exist"); a write-only property is checked on both source maps even when a
// hand-built op carries one in Prev (prevOf would never produce that, but the
// derivation must not depend on its caller); and one op's properties come out
// sorted by name, so the API's order is stable for whoever renders it.
func TestChangesOfDerivationRules(t *testing.T) {
	plan := Plan{Ops: []Op{
		{Kind: OpSet, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:home:2g",
			Props: map[string]string{"ssid": "Home 2", "country": "United Kingdom"},
			Prev:  map[string]string{"ssid": "MyHome"}},
		{Kind: OpSet, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:home:2g",
			Props: map[string]string{"ssid": "Home 2"},
			Prev:  map[string]string{"ssid": "Home 2"}},
		{Kind: OpSet, Menu: "/interface/wifi/security", Ref: "aw:wifi:sec:home",
			Props: map[string]string{"passphrase": "new", "authentication-types": "wpa3-psk"},
			Prev:  map[string]string{"passphrase": "old", "authentication-types": "wpa2-psk,wpa3-psk"}},
	}}
	got := changesOf(plan)
	want := []Change{
		{Op: 0, Menu: "/interface/wifi/configuration", Key: "aw:wifi:cfg:home:2g", Prop: "country", To: "United Kingdom"},
		{Op: 0, Menu: "/interface/wifi/configuration", Key: "aw:wifi:cfg:home:2g", Prop: "ssid", From: "MyHome", To: "Home 2"},
		{Op: 2, Menu: "/interface/wifi/security", Key: "aw:wifi:sec:home", Prop: "authentication-types", From: "wpa2-psk,wpa3-psk", To: "wpa3-psk"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changesOf:\n got %+v\nwant %+v", got, want)
	}
}

// TestNewObjectYieldsChangesWithoutFrom proves the newly-created half of the
// contract against a real Diff: the guest SSID's rows do not exist on live,
// so every Change is a first setting — From "" in Go, "from" omitted in JSON,
// which §5.2 renders differently from a struck-through old value — and the
// add ops' Props, which carry the real new passphrase for the applier, still
// never reach Changes.
func TestNewObjectYieldsChangesWithoutFrom(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	without := *doc
	without.Wifi.SSIDs = doc.Wifi.SSIDs[:1]
	live := liveOf(t, mustRender(t, &without))
	next := mustRender(t, doc)
	p := Diff(live, next, Options{})
	pv := buildPreview(p, doc, "hash", nil)

	var sawGuestSec bool
	for _, c := range pv.Changes {
		if c.Prop == "passphrase" {
			t.Fatalf("a write-only property reached Preview.Changes: %+v", c)
		}
		if c.From != "" {
			t.Fatalf("a newly-created object must yield From \"\", got %+v", c)
		}
		if c.Menu == "/interface/wifi/security" && c.Key == "aw:wifi:sec:guest" && c.Prop == "authentication-types" {
			sawGuestSec = true
			if c.To != "wpa2-psk" {
				t.Errorf("guest security = %q, want wpa2-psk", c.To)
			}
		}
	}
	if !sawGuestSec {
		t.Fatalf("expected a first-setting change for aw:wifi:sec:guest, got %+v", pv.Changes)
	}
	data, err := json.Marshal(pv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"from":`) {
		t.Fatalf("from must be omitted for every newly-created property: %s", data)
	}
}

// --- Task 6 fix round 1 ---------------------------------------------------

// TestEveryManagedSecretPropIsWriteOnly ties the two independent definitions
// of "secret" together. secretPropNames is what Op.Line and everything
// describe.go derives mask by; Menu.WriteOnly is what prevOf, dropWriteOnly
// and changesOf filter by — and nothing else kept them in step. The concrete
// failure: a later milestone brings a new menu under management, declares the
// secret in Props, forgets WriteOnly — Preview.Ops still looks right (Line
// masks it) while changesOf puts the plaintext in Change.To and it renders on
// a household's screen. With the consistency pinned here, and changesOf
// skipping both sets, two independent filters must both fail before a secret
// can move.
func TestEveryManagedSecretPropIsWriteOnly(t *testing.T) {
	for _, m := range render.Managed() {
		for _, p := range m.Props {
			if secretPropNames[p] && !m.IsWriteOnly(p) {
				t.Errorf("%s declares secret prop %q but it is not WriteOnly — changesOf would serialise it", m.Script, p)
			}
		}
	}
}

// TestChangeJSONOmitsAnAbsentFrom: From "" means the property did not
// previously exist, and the renderer must see the field's absence, not an
// empty string — §5.2 draws those differently ("—" versus a struck value).
// Op is pinned too: it is the join key between a change and its sentence
// (Lines[op], Ops[op]) — without it a renderer can only group by
// (Menu, Key), which two ops on one row (a deferred split) share.
func TestChangeJSONOmitsAnAbsentFrom(t *testing.T) {
	b, err := json.Marshal(Change{Menu: "/interface/wifi/configuration", Key: "aw:wifi:cfg:home:2g", Prop: "ssid", To: "Home 2"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"from"`) {
		t.Fatalf("from must be omitted when the property did not previously exist: %s", b)
	}
	if !strings.Contains(string(b), `"op":0`) {
		t.Fatalf("op must reach the wire: %s", b)
	}
	b, err = json.Marshal(Change{Menu: "/interface/wifi/configuration", Key: "aw:wifi:cfg:home:2g", Prop: "ssid", From: "MyHome", To: "Home 2"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"from":"MyHome"`) {
		t.Fatalf("a real previous value must survive the round-trip: %s", b)
	}
}
