package reconcile

import (
	"context"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Rule edits clear what they drop (M5b spec §4.1). Each test starts from a
// router that applied one rule, applies the household's edit the way the
// engine does, and reads the router back: whatever the edit dropped is gone
// from the router, and the review said so in words.

var (
	ruleWeekdays = &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}
	ruleEveryone = intent.Scope{Type: "all"}
	ruleKids     = intent.Scope{Type: "group", Ref: "kids"}
	rulePort     = intent.Target{Type: "port", Value: "8443", Protocol: "tcp"}
	ruleIP       = intent.Target{Type: "ip", Value: "203.0.113.9"}
	ruleCIDR     = intent.Target{Type: "cidr", Value: "198.51.100.0/24"}
	ruleDomain   = intent.Target{Type: "domain", Value: "m5b.example", IncludeSubdomains: true}
	ruleList     = intent.Target{Type: "list", Value: "m5b-list"}
)

// testRule is rule x, "Homework hours", switched on.
func testRule(action string, target intent.Target, scope intent.Scope, schedule *intent.RuleSchedule) intent.Rule {
	return intent.Rule{Key: "x", Name: "Homework hours", Enabled: true, Action: action, Direction: "outbound",
		Target: target, Scope: scope, Schedule: schedule}
}

// ruleRouter is hap-ax3-home with its rules replaced by r, on a router that
// applied it: the router, the document, and the set it was applied from.
func ruleRouter(t *testing.T, r intent.Rule) (*routeros.Fake, *intent.Document, *render.ResourceSet) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Rules = []intent.Rule{r}
	set := mustRender(t, doc)
	return routerAfter(t, doc, set), doc, set
}

// editRule saves the household's edit, r in place of rule x, and applies it.
func editRule(t *testing.T, f *routeros.Fake, doc *intent.Document, prev *render.ResourceSet, r intent.Rule) (*intent.Document, *render.ResourceSet, Plan) {
	t.Helper()
	next := intenttest.Clone(t, doc)
	next.Rules = []intent.Rule{r}
	set, plan := applyDocument(t, f, next, prev)
	return next, set, plan
}

// applyDocument applies doc to f the way the engine does: read the router,
// diff against the set applied before, apply. It fails the test on any
// error, then proves the router converged: a fresh read diffs to no
// operation and no drift against the set just applied. It returns that set,
// for the next edit's prev, and the plan it ran.
func applyDocument(t *testing.T, f *routeros.Fake, doc *intent.Document, prev *render.ResourceSet) (*render.ResourceSet, Plan) {
	t.Helper()
	ctx := context.Background()
	set := mustRender(t, doc)
	live, err := ReadLive(ctx, f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	plan := Diff(live, set, Options{Previous: prev})
	if res := Apply(ctx, f, plan, &recordingGuard{kind: GuardSafeMode}, okProbe, nil); !res.OK {
		t.Fatalf("apply: %+v", res)
	}
	after, err := ReadLive(ctx, f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	if again := Diff(after, set, Options{Previous: set}); len(again.Ops) != 0 || len(again.Drift) != 0 {
		t.Fatalf("the router did not converge: ops %q, drift %+v", opLines(again), again.Drift)
	}
	return set, plan
}

// opLines is every op's RouterOS command text, in plan order.
func opLines(p Plan) []string {
	out := make([]string, len(p.Ops))
	for i, o := range p.Ops {
		out[i] = o.Line()
	}
	return out
}

// routerRow is the row f holds at path whose comment is comment, or nil.
func routerRow(f *routeros.Fake, path, comment string) routeros.Object {
	for _, row := range f.Tables[path] {
		if row["comment"] == comment {
			return row
		}
	}
	return nil
}

// rowAfter is what one of the rule's rows must be once the edit is applied.
type rowAfter struct {
	path, comment string
	has           map[string]string // properties it carries, with these values
	lacks         []string          // properties it must not carry at all
	gone          bool              // the row itself must be gone
}

// checkRows asserts each row, and names the property that is wrong.
func checkRows(t *testing.T, f *routeros.Fake, rows []rowAfter) {
	t.Helper()
	for _, w := range rows {
		row := routerRow(f, w.path, w.comment)
		if w.gone {
			if row != nil {
				t.Errorf("%s %s is still on the router: %v", w.path, w.comment, row)
			}
			continue
		}
		if row == nil {
			t.Errorf("%s %s is not on the router", w.path, w.comment)
			continue
		}
		for k, v := range w.has {
			if row[k] != v {
				t.Errorf("%s %s: %s = %q, want %q", w.path, w.comment, k, row[k], v)
			}
		}
		for _, k := range w.lacks {
			if v, ok := row[k]; ok {
				t.Errorf("%s %s still carries %s=%q: the edit dropped it", w.path, w.comment, k, v)
			}
		}
	}
}

const (
	ruleRow   = "aw:rule:x"
	lookupRow = "aw:rule:x:dns"
)

// TestRuleEditsClearWhatTheyDrop pins every disjunct of spec §4.1 with its
// own edit: the schedule, each matcher, both scope matchers, and every
// property of the rule's DNS row.
func TestRuleEditsClearWhatTheyDrop(t *testing.T) {
	noSubdomains := ruleDomain
	noSubdomains.IncludeSubdomains = false
	for _, e := range []struct {
		name          string
		before, after intent.Rule
		lines, texts  []string
		rows          []rowAfter
	}{{
		name:   "a schedule set back to any time",
		before: testRule("block", rulePort, ruleEveryone, ruleWeekdays),
		after:  testRule("block", rulePort, ruleEveryone, nil),
		lines:  []string{"/ip/firewall/filter set aw:rule:x !time"},
		texts:  []string{"Change protection rule 'Homework hours': time → at any time"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"protocol": "tcp", "dst-port": "8443"}, lacks: []string{"time"}}},
	}, {
		name:   "a port rule moved to an address",
		before: testRule("block", rulePort, ruleEveryone, nil),
		after:  testRule("block", ruleIP, ruleEveryone, nil),
		lines:  []string{"/ip/firewall/filter set aw:rule:x dst-address=203.0.113.9 !dst-port !protocol"},
		texts:  []string{"Change protection rule 'Homework hours': dst-address → 203.0.113.9, dst-port → any port, protocol → any protocol"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"dst-address": "203.0.113.9"}, lacks: []string{"dst-port", "protocol"}}},
	}, {
		name:   "a domain rule moved to an address",
		before: testRule("block", ruleDomain, ruleKids, nil),
		after:  testRule("block", ruleIP, ruleKids, nil),
		lines: []string{"/ip/firewall/filter set aw:rule:x dst-address=203.0.113.9 !dst-address-list",
			"/ip/dns/static remove aw:rule:x:dns"},
		texts: []string{"Change protection rule 'Homework hours': dst-address → 203.0.113.9, dst-address-list → any address",
			"Remove name lookup entry 'Homework hours'"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"dst-address": "203.0.113.9", "src-address-list": "aw-grp-kids"}, lacks: []string{"dst-address-list"}},
			{path: "ip/dns/static", comment: lookupRow, gone: true}},
	}, {
		name:   "a group rule moved to everyone",
		before: testRule("block", ruleCIDR, ruleKids, nil),
		after:  testRule("block", ruleCIDR, ruleEveryone, nil),
		lines:  []string{"/ip/firewall/filter set aw:rule:x in-interface-list=!WAN !src-address-list"},
		texts:  []string{"Change protection rule 'Homework hours': in-interface-list → every network but the Internet, src-address-list → every device"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"in-interface-list": "!WAN", "dst-address": "198.51.100.0/24"}, lacks: []string{"src-address-list"}}},
	}, {
		name:   "an everyone rule moved to a group",
		before: testRule("block", ruleCIDR, ruleEveryone, nil),
		after:  testRule("block", ruleCIDR, ruleKids, nil),
		lines:  []string{"/ip/firewall/filter set aw:rule:x !in-interface-list src-address-list=aw-grp-kids"},
		texts:  []string{"Change protection rule 'Homework hours': in-interface-list → any network, src-address-list → the group 'Kids'"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"src-address-list": "aw-grp-kids"}, lacks: []string{"in-interface-list"}}},
	}, {
		name:   "a list rule moved to a port",
		before: testRule("block", ruleList, ruleEveryone, nil),
		after:  testRule("block", rulePort, ruleEveryone, nil),
		lines:  []string{"/ip/firewall/filter set aw:rule:x !dst-address-list dst-port=8443 protocol=tcp"},
		texts:  []string{"Change protection rule 'Homework hours': dst-address-list → any address, dst-port → 8443, protocol → tcp"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"dst-port": "8443", "protocol": "tcp"}, lacks: []string{"dst-address-list"}}},
	}, {
		name:   "an address rule moved to a domain",
		before: testRule("block", ruleIP, ruleKids, nil),
		after:  testRule("block", ruleDomain, ruleKids, nil),
		lines: []string{"/ip/dns/static add aw:rule:x:dns address-list=aw-dom-x comment=aw:rule:x:dns disabled=no forward-to=aw-upstream match-subdomain=yes name=m5b.example type=FWD",
			"/ip/firewall/filter set aw:rule:x !dst-address dst-address-list=aw-dom-x"},
		texts: []string{"Add name lookup entry 'Homework hours'",
			"Change protection rule 'Homework hours': dst-address → any address, dst-address-list → the addresses of the rule 'Homework hours'"},
		rows: []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
			has: map[string]string{"dst-address-list": "aw-dom-x"}, lacks: []string{"dst-address"}},
			{path: "ip/dns/static", comment: lookupRow,
				has: map[string]string{"type": "FWD", "forward-to": "aw-upstream", "address-list": "aw-dom-x"}}},
	}, {
		name:   "a group domain block moved to everyone",
		before: testRule("block", ruleDomain, ruleKids, nil),
		after:  testRule("block", ruleDomain, ruleEveryone, nil),
		lines: []string{"/ip/dns/static set aw:rule:x:dns address-list= !forward-to type=NXDOMAIN",
			"/ip/firewall/filter remove aw:rule:x"},
		texts: []string{"Change name lookup entry 'Homework hours': address-list → none, forward-to → nowhere, type → NXDOMAIN",
			"Remove protection rule 'Homework hours'"},
		rows: []rowAfter{{path: "ip/dns/static", comment: lookupRow,
			has: map[string]string{"type": "NXDOMAIN", "address-list": ""}, lacks: []string{"forward-to"}},
			{path: "ip/firewall/filter", comment: ruleRow, gone: true}},
	}, {
		name:   "an everyone domain block moved to a group",
		before: testRule("block", ruleDomain, ruleEveryone, nil),
		after:  testRule("block", ruleDomain, ruleKids, nil),
		lines: []string{"/ip/dns/static set aw:rule:x:dns address-list=aw-dom-x forward-to=aw-upstream type=FWD",
			"/ip/firewall/filter add aw:rule:x action=drop chain=forward comment=aw:rule:x disabled=no dst-address-list=aw-dom-x src-address-list=aw-grp-kids",
			"/ip/firewall/filter move aw:rule:x before aw:fw:fwd:guest-isolation"},
		texts: []string{"Change name lookup entry 'Homework hours': address-list → the addresses of the rule 'Homework hours', forward-to → the name lookup provider, type → FWD",
			"Add protection rule 'Homework hours'",
			"Move protection rule 'Homework hours' before guest network isolation rule",
			// The order drift an add in the middle of a filter menu brings
			// with it: M5b's midChainOrder, out of M5c's scope (spec §8).
			"protection rules are in a different order on the router"},
		rows: []rowAfter{{path: "ip/dns/static", comment: lookupRow,
			has: map[string]string{"type": "FWD", "forward-to": "aw-upstream", "address-list": "aw-dom-x"}},
			{path: "ip/firewall/filter", comment: ruleRow,
				has: map[string]string{"dst-address-list": "aw-dom-x", "src-address-list": "aw-grp-kids"}}},
	}, {
		name:   "a group domain block turned into an allow",
		before: testRule("block", ruleDomain, ruleKids, nil),
		after:  testRule("allow", ruleDomain, ruleKids, nil),
		lines:  []string{"/ip/dns/static set aw:rule:x:dns address-list=", "/ip/firewall/filter remove aw:rule:x"},
		texts:  []string{"Change name lookup entry 'Homework hours': address-list → none", "Remove protection rule 'Homework hours'"},
		rows: []rowAfter{{path: "ip/dns/static", comment: lookupRow,
			has: map[string]string{"type": "FWD", "forward-to": "aw-upstream", "address-list": ""}},
			{path: "ip/firewall/filter", comment: ruleRow, gone: true}},
	}, {
		name:   "a domain rule's subdomains switched off",
		before: testRule("block", ruleDomain, ruleKids, nil),
		after:  testRule("block", noSubdomains, ruleKids, nil),
		lines:  []string{"/ip/dns/static set aw:rule:x:dns match-subdomain=no"},
		texts:  []string{"Change name lookup entry 'Homework hours': match-subdomain → no"},
		rows: []rowAfter{{path: "ip/dns/static", comment: lookupRow,
			has: map[string]string{"match-subdomain": "no"}}},
	}} {
		t.Run(e.name, func(t *testing.T) {
			f, doc, set := ruleRouter(t, e.before)
			next, _, plan := editRule(t, f, doc, set, e.after)
			if got := opLines(plan); strings.Join(got, "\n") != strings.Join(e.lines, "\n") {
				t.Errorf("ops:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(e.lines, "\n"))
			}
			// Every line Describe gives the plan: the op lines and, after
			// them, a line for each drift item, of which a router that
			// applied the last set has none. So an extra line fails here.
			var texts []string
			for _, l := range Describe(plan, next) {
				texts = append(texts, l.Text)
			}
			if strings.Join(texts, "\n") != strings.Join(e.texts, "\n") {
				t.Errorf("review:\n%s\nwant:\n%s", strings.Join(texts, "\n"), strings.Join(e.texts, "\n"))
			}
			checkRows(t, f, e.rows)
		})
	}
}

// TestADomainListEntrysSubdomainsSwitchOff is the same fix on the household's
// own blocked and allowed names: match-subdomain is stated both ways, so
// switching subdomains off reaches the router.
func TestADomainListEntrysSubdomainsSwitchOff(t *testing.T) {
	for _, c := range []struct {
		name string
		list func(*intent.Document) *[]intent.DomainRef
		key  string
	}{
		{"blocked", func(d *intent.Document) *[]intent.DomainRef { return &d.DNS.BlockedDomains }, "aw:dns:block:m5b.example"},
		{"allowed", func(d *intent.Document) *[]intent.DomainRef { return &d.DNS.AllowedDomains }, "aw:dns:allow:m5b.example"},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			*c.list(doc) = append(*c.list(doc), intent.DomainRef{Domain: "m5b.example", IncludeSubdomains: true})
			set := mustRender(t, doc)
			f := routerAfter(t, doc, set)
			next := intenttest.Clone(t, doc)
			entries := *c.list(next)
			entries[len(entries)-1].IncludeSubdomains = false
			_, plan := applyDocument(t, f, next, set)
			if got, want := strings.Join(opLines(plan), "\n"), "/ip/dns/static set "+c.key+" match-subdomain=no"; got != want {
				t.Errorf("ops:\n%s\nwant:\n%s", got, want)
			}
			checkRows(t, f, []rowAfter{{path: "ip/dns/static", comment: c.key, has: map[string]string{"match-subdomain": "no"}}})
		})
	}
}

// TestARuleEditedWhileOffStaysEditedWhenSwitchedOn is Review Focus 2: the
// household switches a scheduled rule off, sets it to "at any time" while it
// is off, and switches it back on later. The edit reaches the router while
// the rule is off, so switching it on brings no old schedule back.
func TestARuleEditedWhileOffStaysEditedWhenSwitchedOn(t *testing.T) {
	on := testRule("block", rulePort, ruleEveryone, ruleWeekdays)
	f, doc, set := ruleRouter(t, on)
	off := on
	off.Enabled = false
	anyTime := off
	anyTime.Schedule = nil
	back := anyTime
	back.Enabled = true
	for _, step := range []struct {
		name string
		rule intent.Rule
		line string
		text string
	}{
		{"switched off", off, "/ip/firewall/filter set aw:rule:x disabled=yes", "Change protection rule 'Homework hours': turn off"},
		{"set to any time while off", anyTime, "/ip/firewall/filter set aw:rule:x !time", "Change protection rule 'Homework hours': time → at any time"},
		{"switched back on", back, "/ip/firewall/filter set aw:rule:x disabled=no", "Change protection rule 'Homework hours': turn on"},
	} {
		var plan Plan
		doc, set, plan = editRule(t, f, doc, set, step.rule)
		if got := strings.Join(opLines(plan), "\n"); got != step.line {
			t.Fatalf("%s: ops %q, want %q", step.name, got, step.line)
		}
		if got := Describe(plan, doc)[0].Text; got != step.text {
			t.Fatalf("%s: review %q, want %q", step.name, got, step.text)
		}
	}
	checkRows(t, f, []rowAfter{{path: "ip/firewall/filter", comment: ruleRow,
		has: map[string]string{"disabled": "no", "dst-port": "8443"}, lacks: []string{"time"}}})
}

// TestRuleEditsClearWhatAnOlderAmberwallLeft is spec §1's first case on a
// router an older Amberwall set up: the household edits Task 1's five rules
// from their before form to their after form under this build, and each
// property the edit dropped leaves the router.
func TestRuleEditsClearWhatAnOlderAmberwallLeft(t *testing.T) {
	visited := 0
	for _, fx := range preM5bFixtures {
		visited++
		t.Run(fx, func(t *testing.T) {
			f := preM5bRouter(t, fx, "before")
			doc := preM5bIntent(t, fx, "before")
			doc.Rules = preM5bIntent(t, fx, "after").Rules
			applyDocument(t, f, doc, preM5bSet(t, fx, "before"))
			checkRows(t, f, []rowAfter{
				{path: "ip/firewall/filter", comment: "aw:rule:m5b-time",
					has: map[string]string{"protocol": "tcp", "dst-port": "8443"}, lacks: []string{"time"}},
				{path: "ip/firewall/filter", comment: "aw:rule:m5b-port",
					has: map[string]string{"dst-address": "198.51.100.0/24"}, lacks: []string{"dst-port", "protocol"}},
				{path: "ip/firewall/filter", comment: "aw:rule:m5b-domain",
					has: map[string]string{"dst-address": "203.0.113.0/24"}, lacks: []string{"dst-address-list"}},
				{path: "ip/dns/static", comment: "aw:rule:m5b-domain:dns", gone: true},
				{path: "ip/firewall/filter", comment: "aw:rule:m5b-scope",
					has: map[string]string{"in-interface-list": "!WAN"}, lacks: []string{"src-address-list"}},
				{path: "ip/dns/static", comment: "aw:rule:m5b-everyone:dns",
					has: map[string]string{"type": "NXDOMAIN", "match-subdomain": "no"}},
			})
		})
	}
	if visited != 3 {
		t.Fatalf("visited %d fixtures, want 3", visited)
	}
}

// TestADomainBlockForEveryoneGainsAndLosesASchedule is M5b spec §4.2 end to
// end, on a router with IPv6 on. Given a schedule, a domain block for
// everyone becomes the group form, and its IPv6 twin arrives with it.
// Switched off and on, the twin follows the rule. Set back to any time, it
// is the refusal alone again, and nothing of the scheduled form is left.
func TestADomainBlockForEveryoneGainsAndLosesASchedule(t *testing.T) {
	anyTime := testRule("block", ruleDomain, ruleEveryone, nil)
	scheduled := testRule("block", ruleDomain, ruleEveryone, ruleWeekdays)
	off := scheduled
	off.Enabled = false
	const twinRow = "aw:rule:x:v6"
	week := "9h-17h,mon,tue,wed,thu,fri"
	f, doc, set := ruleRouter(t, anyTime)
	for _, step := range []struct {
		name         string
		rule         intent.Rule
		lines, texts []string
		rows         []rowAfter
	}{{
		name: "given a schedule",
		rule: scheduled,
		lines: []string{
			"/ip/dns/static set aw:rule:x:dns address-list=aw-dom-x forward-to=aw-upstream type=FWD",
			"/ip/firewall/filter add aw:rule:x action=drop chain=forward comment=aw:rule:x disabled=no dst-address-list=aw-dom-x in-interface-list=!WAN time=" + week,
			"/ipv6/firewall/filter add aw:rule:x:v6 action=drop chain=forward comment=aw:rule:x:v6 disabled=no dst-address-list=aw-dom-x in-interface-list=!WAN time=" + week,
			"/ip/firewall/filter move aw:rule:x before aw:fw:fwd:guest-isolation",
			"/ipv6/firewall/filter move aw:rule:x:v6 before aw:fw6:fwd:bad-hop",
		},
		texts: []string{
			"Change name lookup entry 'Homework hours': address-list → the addresses of the rule 'Homework hours', forward-to → the name lookup provider, type → FWD",
			"Add protection rule 'Homework hours'",
			"Add IPv6 protection rule 'Homework hours'",
			"Move protection rule 'Homework hours' before guest network isolation rule",
			"Move IPv6 protection rule 'Homework hours' before drop expiring IPv6 diagnostics rule",
			// The order drift an add in the middle of a filter menu brings
			// with it: M5b's midChainOrder, out of M5c's scope (spec §8).
			"protection rules are in a different order on the router",
			"IPv6 protection rules are in a different order on the router",
		},
		rows: []rowAfter{
			{path: "ip/dns/static", comment: lookupRow,
				has: map[string]string{"type": "FWD", "forward-to": "aw-upstream", "address-list": "aw-dom-x"}},
			{path: "ip/firewall/filter", comment: ruleRow,
				has: map[string]string{"dst-address-list": "aw-dom-x", "in-interface-list": "!WAN", "time": week}},
			{path: "ipv6/firewall/filter", comment: twinRow,
				has: map[string]string{"dst-address-list": "aw-dom-x", "in-interface-list": "!WAN", "time": week, "disabled": "no"}},
		},
	}, {
		name: "switched off",
		rule: off,
		lines: []string{
			"/ip/firewall/filter set aw:rule:x disabled=yes",
			"/ipv6/firewall/filter set aw:rule:x:v6 disabled=yes",
			"/ip/dns/static remove aw:rule:x:dns",
		},
		texts: []string{
			"Change protection rule 'Homework hours': turn off",
			"Change IPv6 protection rule 'Homework hours': turn off",
			"Remove name lookup entry 'Homework hours'",
		},
		rows: []rowAfter{
			{path: "ip/dns/static", comment: lookupRow, gone: true},
			{path: "ipv6/firewall/filter", comment: twinRow, has: map[string]string{"disabled": "yes", "time": week}},
		},
	}, {
		name: "switched back on",
		rule: scheduled,
		lines: []string{
			"/ip/dns/static add aw:rule:x:dns address-list=aw-dom-x comment=aw:rule:x:dns disabled=no forward-to=aw-upstream match-subdomain=yes name=m5b.example type=FWD",
			"/ip/firewall/filter set aw:rule:x disabled=no",
			"/ipv6/firewall/filter set aw:rule:x:v6 disabled=no",
		},
		texts: []string{
			"Add name lookup entry 'Homework hours'",
			"Change protection rule 'Homework hours': turn on",
			"Change IPv6 protection rule 'Homework hours': turn on",
		},
		rows: []rowAfter{{path: "ipv6/firewall/filter", comment: twinRow, has: map[string]string{"disabled": "no"}}},
	}, {
		name: "set back to any time",
		rule: anyTime,
		lines: []string{
			"/ip/dns/static set aw:rule:x:dns address-list= !forward-to type=NXDOMAIN",
			"/ipv6/firewall/filter remove aw:rule:x:v6",
			"/ip/firewall/filter remove aw:rule:x",
		},
		texts: []string{
			"Change name lookup entry 'Homework hours': address-list → none, forward-to → nowhere, type → NXDOMAIN",
			"Remove IPv6 protection rule 'Homework hours'",
			"Remove protection rule 'Homework hours'",
		},
		rows: []rowAfter{
			{path: "ip/dns/static", comment: lookupRow,
				has: map[string]string{"type": "NXDOMAIN", "address-list": ""}, lacks: []string{"forward-to"}},
			{path: "ip/firewall/filter", comment: ruleRow, gone: true},
			{path: "ipv6/firewall/filter", comment: twinRow, gone: true},
		},
	}} {
		var plan Plan
		doc, set, plan = editRule(t, f, doc, set, step.rule)
		if got := opLines(plan); strings.Join(got, "\n") != strings.Join(step.lines, "\n") {
			t.Errorf("%s: ops:\n%s\nwant:\n%s", step.name, strings.Join(got, "\n"), strings.Join(step.lines, "\n"))
		}
		var texts []string
		for _, l := range Describe(plan, doc) {
			texts = append(texts, l.Text)
		}
		if strings.Join(texts, "\n") != strings.Join(step.texts, "\n") {
			t.Errorf("%s: review:\n%s\nwant:\n%s", step.name, strings.Join(texts, "\n"), strings.Join(step.texts, "\n"))
		}
		checkRows(t, f, step.rows)
	}
}
