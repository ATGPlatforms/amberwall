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

// The two silences (M5c spec §4.7, B3). Diff puts back a row someone removed
// on the router by hand, and removes an Amberwall row that no saved settings
// have. The review said only "Add …" and "Remove …", as if the household had
// asked for either. Diff now marks both from Options.Previous, the set the
// router was last given, and the review says what happened.

// handEdited is hap-ax3-home on a router that applied it, then edited by
// hand: Kids iPad's place in its group removed, and two Amberwall rows that
// no saved settings have left behind, as an apply that failed partway leaves
// them. One is a blocked name, whose key names it. The other is the list row
// of a device the settings never had.
func handEdited(t *testing.T) (*routeros.Fake, *intent.Document, *render.ResourceSet) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	editByHand(t, f)
	return f, doc, set
}

// editByHand makes handEdited's three changes on f.
func editByHand(t *testing.T, f *routeros.Fake) {
	t.Helper()
	ctx := context.Background()
	group := rowWhere(t, f, "ip/firewall/address-list", "comment", "aw:dev:kids-ipad:group")
	if err := f.Remove(ctx, "ip/firewall/address-list", group[".id"]); err != nil {
		t.Fatal(err)
	}
	for _, left := range []struct {
		path  string
		props map[string]string
	}{
		{"ip/dns/static", map[string]string{"comment": "aw:dns:block:ads.example", "name": "ads.example",
			"type": "NXDOMAIN", "match-subdomain": "yes", "disabled": "no"}},
		{"ip/firewall/address-list", map[string]string{"comment": "aw:dev:tablet:member", "list": "aw-dev-tablet",
			"address": "192.168.88.60", "disabled": "no"}},
	} {
		if _, err := f.Add(ctx, left.path, left.props); err != nil {
			t.Fatal(err)
		}
	}
}

// reviewOf is every line Describe gives the plan, drift lines included.
func reviewOf(plan Plan, doc *intent.Document) string {
	var texts []string
	for _, l := range Describe(plan, doc) {
		texts = append(texts, l.Text)
	}
	return strings.Join(texts, "\n")
}

// TestDiffMarksWhatTheRouterDid: an add for a row the previous set added is the
// router having lost it, and a remove for an Amberwall row the previous set
// lacks is the router having kept it. An add or a remove the household's own
// edit asked for is neither. Each of Diff's callers is here with the options
// it passes: an apply, a pause and Put back measure against the version the
// router was given; an adoption has no version, so nothing tells the two
// apart and neither is marked; a rollback's preview has no router in the
// room, only the older version's own rows.
func TestDiffMarksWhatTheRouterDid(t *testing.T) {
	f, doc, set := handEdited(t)
	next := intenttest.Clone(t, doc)
	next.DNS.BlockedDomains = []intent.DomainRef{{Domain: "games.example", IncludeSubdomains: true}}
	desired := mustRender(t, next)
	for _, tc := range []struct {
		name string
		live Live
		opts Options
		ops  []string
		want []string
	}{
		{"an apply", readLive(t, f), Options{Previous: set}, []string{
			"add aw:dns:block:games.example ",
			"add aw:dev:kids-ipad:group removed-by-hand",
			"remove aw:dev:tablet:member left-on-router",
			"remove aw:dns:block:example.com ",
			"remove aw:dns:block:ads.example left-on-router",
		}, []string{
			"Add blocked name 'games.example'",
			"Put back address list entry 'Kids iPad', which was removed on the router by hand",
			"Remove an address list entry, left on the router and not in your settings",
			"Remove blocked name 'example.com'",
			"Remove blocked name 'ads.example', left on the router and not in your settings",
			"address list entry 'Kids iPad' is missing from the router",
		}},
		{"an adoption", readLive(t, f), Options{}, []string{
			"add aw:dns:block:games.example ",
			"add aw:dev:kids-ipad:group ",
			"remove aw:dev:tablet:member ",
			"remove aw:dns:block:example.com ",
			"remove aw:dns:block:ads.example ",
		}, []string{
			"Add blocked name 'games.example'",
			"Add address list entry 'Kids iPad'",
			"Remove the address list entry no longer in your settings",
			"Remove blocked name 'example.com'",
			"Remove blocked name 'ads.example'",
		}},
		{"a rollback's preview", LiveFromRendered(set, "b"), Options{Previous: set, Projection: true}, []string{
			"add aw:dns:block:games.example ",
			"remove aw:dns:block:example.com ",
		}, []string{
			"Add blocked name 'games.example'",
			"Remove blocked name 'example.com'",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := Diff(tc.live, desired, tc.opts)
			var ops []string
			for _, op := range plan.Ops {
				ops = append(ops, string(op.Kind)+" "+op.Ref+" "+string(op.Why))
			}
			if strings.Join(ops, "\n") != strings.Join(tc.ops, "\n") {
				t.Errorf("ops:\n%s\nwant:\n%s", strings.Join(ops, "\n"), strings.Join(tc.ops, "\n"))
			}
			if got := reviewOf(plan, next); got != strings.Join(tc.want, "\n") {
				t.Errorf("review:\n%s\nwant:\n%s", got, strings.Join(tc.want, "\n"))
			}
		})
	}
}

// TestTheReviewSaysWhatTheRouterDid is the review the household reads before
// an apply: the draft's own change, then the row put back and the rows taken
// off, each saying why (M5c spec §4.7). The version the router was given
// reaches Diff as Options.Previous through buildDraftPlan and planFor.
func TestTheReviewSaysWhatTheRouterDid(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	editByHand(t, f)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, l := range p.Lines {
		texts = append(texts, l.Text)
	}
	want := []string{
		"Change address handout 'Home': addresses now last 12h",
		"Put back address list entry 'Kids iPad', which was removed on the router by hand",
		"Remove an address list entry, left on the router and not in your settings",
		"Remove blocked name 'ads.example', left on the router and not in your settings",
	}
	if strings.Join(texts, "\n") != strings.Join(want, "\n") {
		t.Errorf("review:\n%s\nwant:\n%s", strings.Join(texts, "\n"), strings.Join(want, "\n"))
	}
	if len(p.Drift) != 1 || p.Drift[0].Menu != "/ip/firewall/address-list" || p.Drift[0].Kind != DriftMissing ||
		p.Drift[0].Key != "dev:kids-ipad:group" {
		t.Errorf("drift %+v, want Kids iPad's list entry missing: it is the one row someone else changed that the version has", p.Drift)
	}
}

// TestAnOpIsMarkedOnlyForWhatTheRouterDid hunts the shape rather than
// TestDiffMarksWhatTheRouterDid's instances. It walks every committed fixture
// and every variant intenttest makes of it, and diffs each the ways Diff's
// callers do:
//   - the household's edit on a router that runs the version, and the edit
//     undone: the settings asked for every op, so none is marked;
//   - a router emptied by hand: every add puts back a row the version wrote;
//   - the settings emptied on a router that runs the version: every remove
//     takes off a row the version wrote, so none is marked;
//   - a router that kept the variant while the version is the base: every
//     add puts back a row the router lost, and every remove takes off a row
//     no saved settings have;
//   - an adoption, with no previous set, and a version diff, with no router
//     in the room: nothing is marked.
//
// So a mark never depends on a menu: a row whose identity Diff reads one way
// on the router and another in the previous set would be marked wrongly
// here. The floors hold the walk to its size: the fixtures, the variants, the
// ops each diff gave, and the menus each mark met, among them Kid-Control's
// two, whose rows carry no comment.
func TestAnOpIsMarkedOnlyForWhatTheRouterDid(t *testing.T) {
	names, docs := reviewFixtures(t)
	none := func(Op) OpWhy { return "" }
	putBack := func(op Op) OpWhy {
		if op.Kind == OpAdd {
			return WhyRemovedByHand
		}
		return ""
	}
	both := func(op Op) OpWhy {
		switch op.Kind {
		case OpAdd:
			return WhyRemovedByHand
		case OpRemove:
			return WhyLeftOnRouter
		}
		return ""
	}
	empty := &render.ResourceSet{}
	// The ops each way of diffing gave, the menus each mark met, and the ops
	// marked wrongly.
	ops := map[string]int{}
	met := map[OpWhy]map[string]bool{WhyRemovedByHand: {}, WhyLeftOnRouter: {}}
	wrong := map[string][]string{}
	variants := 0
	for _, fx := range names {
		base := docs[fx]
		set0 := mustRender(t, base)
		for _, v := range intenttest.Variants(t, base) {
			variants++
			setV := mustRender(t, v.Doc)
			for _, c := range []struct {
				name    string
				live    Live
				desired *render.ResourceSet
				opts    Options
				want    func(Op) OpWhy
			}{
				{"an edit", liveOf(t, set0), setV, Options{Previous: set0}, none},
				{"the edit undone", liveOf(t, setV), set0, Options{Previous: setV}, none},
				{"the router emptied by hand", liveOf(t, empty), setV, Options{Previous: setV}, putBack},
				{"the settings emptied", liveOf(t, setV), empty, Options{Previous: setV}, none},
				{"the router kept the variant", liveOf(t, setV), set0, Options{Previous: set0}, both},
				{"an adoption", liveOf(t, set0), setV, Options{}, none},
				{"a version diff", LiveFromRendered(set0, "b"), setV, Options{Previous: set0, Projection: true}, none},
			} {
				for _, op := range Diff(c.live, c.desired, c.opts).Ops {
					ops[c.name]++
					if want := c.want(op); op.Why != want {
						wrong[c.name] = append(wrong[c.name],
							fmt.Sprintf("%s, %s: %s is marked %q, want %q", fx, v.Name, op.Line(), op.Why, want))
					} else if op.Why != "" {
						met[op.Why][op.Menu] = true
					}
				}
			}
		}
	}
	for name, lines := range wrong {
		t.Errorf("%s: %d ops marked wrongly, among them:\n%s", name, len(lines), strings.Join(lines[:min(3, len(lines))], "\n"))
	}
	t.Logf("%d fixtures, %d variants, ops %v, the put-back mark met %d menus, the left-on-router mark %d",
		len(names), variants, ops, len(met[WhyRemovedByHand]), len(met[WhyLeftOnRouter]))
	// The floors sit under what the walk measured with chr-broken.yaml gone
	// (3 fixtures, 710 variants; 1444 ops for an edit, an adoption and a
	// version diff, 1028 for the edit undone and for the router that kept
	// the variant, 72972 for the router emptied, 72774 for the settings
	// emptied; the put-back mark met 35 menus, the left-on-router mark 18),
	// so they hold once Task 20 deletes it.
	if len(names) < 3 || variants < 500 || len(met[WhyRemovedByHand]) < 30 || len(met[WhyLeftOnRouter]) < 15 {
		t.Fatalf("the walk is too small: %d fixtures, %d variants, the put-back mark met %d menus, the left-on-router mark %d",
			len(names), variants, len(met[WhyRemovedByHand]), len(met[WhyLeftOnRouter]))
	}
	for name, floor := range map[string]int{"an edit": 1000, "the edit undone": 700,
		"the router emptied by hand": 50000, "the settings emptied": 50000,
		"the router kept the variant": 700, "an adoption": 1000, "a version diff": 1000} {
		if ops[name] < floor {
			t.Errorf("%s gave %d ops, want at least %d", name, ops[name], floor)
		}
	}
	for _, menu := range []string{"/ip/kid-control", "/ip/kid-control/device"} {
		for why, menus := range met {
			if !menus[menu] {
				t.Errorf("the %s mark never met %s", why, menu)
			}
		}
	}
}
