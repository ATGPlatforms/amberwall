package render

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
)

// The variants guard (M5b spec §3.1, §7.3). A row's set of property names must
// never depend on the household's choices: a property that a row states in one
// state and leaves out in another is one that no later change can clear. Every
// committed fixture that validates is rendered in every variant
// intenttest.Variants makes, and a row seen in two variants with a different op
// or a different set of property names fails the guard. render.NotSet counts as
// a name: a property stated as NotSet is stated.

// shapeRow identifies a rendered row across a fixture's variants the way the
// differ does: by its Amberwall key, else by its target for a keyless set, else
// by its menu alone for a singleton. Keyless adds and menus Amberwall does not
// manage are take-over only; nothing reconciles them, so they are skipped.
type shapeRow struct{ fixture, menu, id string }

func shapeRowOf(fixture string, o Object) (shapeRow, bool) {
	if o.Op == "raw" {
		return shapeRow{}, false
	}
	if _, managed := MenuFor(o.Menu); !managed {
		return shapeRow{}, false
	}
	switch {
	case o.Key != "":
		return shapeRow{fixture, o.Menu, o.Key}, true
	case o.Op == "set" && o.Target != "":
		return shapeRow{fixture, o.Menu, "target=" + o.Target}, true
	case o.Op == "set":
		return shapeRow{fixture, o.Menu, "(singleton)"}, true
	}
	return shapeRow{}, false
}

// shape is a row's op and its sorted, comma-joined property names.
type shape struct{ op, names string }

func shapeOf(o Object) shape {
	names := make([]string, 0, len(o.Props))
	for k := range o.Props {
		names = append(names, k)
	}
	sort.Strings(names)
	return shape{o.Op, strings.Join(names, ",")}
}

// observedRow is everything the walk saw of one row.
type observedRow struct {
	shapes   map[shape][]string // shape → the variants that rendered it
	contents map[string]bool    // every distinct property map, "k=v" lines
	seen     int                // how many variants rendered the row
}

type walkStats struct{ fixtures, variants, rows, pairs int }

// fixtureReporter is what fixturesIn reports through: the test's own
// *testing.T in every walk, and a recorder in the test that holds the loader
// to naming what it refuses.
type fixtureReporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// fixturesThatValidate returns every committed intent fixture, by file name,
// and fails the test by name for any that does not load or does not pass
// Validate (M5c spec §2.6). A fixture that stopped used to drop out of every
// walk below without a word, and the walks went on passing over the rest.
func fixturesThatValidate(t *testing.T) map[string]*intent.Document {
	t.Helper()
	return fixturesIn(t, "../intent/testdata/*.yaml")
}

// fixturesIn is fixturesThatValidate over the files pattern matches.
func fixturesIn(r fixtureReporter, pattern string) map[string]*intent.Document {
	r.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil {
		r.Errorf("%s: %v", pattern, err)
		return nil
	}
	out := map[string]*intent.Document{}
	for _, p := range paths {
		name := filepath.Base(p)
		data, err := os.ReadFile(p)
		if err != nil {
			r.Errorf("%s: %v", name, err)
			continue
		}
		doc, err := intent.Load(data)
		if err != nil {
			r.Errorf("%s does not load, so no walk would visit it: %v", name, err)
			continue
		}
		if problems := intent.Validate(doc); len(problems) > 0 {
			r.Errorf("%s does not pass Validate, so no walk would visit it: %v", name, problems)
			continue
		}
		out[name] = doc
	}
	return out
}

func sortedFixtureNames(docs map[string]*intent.Document) []string {
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// reportedErrors stands in for a *testing.T when fixturesIn is the subject: it
// records what the loader reports instead of failing the test.
type reportedErrors struct{ errs []string }

func (r *reportedErrors) Helper() {}

func (r *reportedErrors) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

// naming is how many of the reports name file.
func (r *reportedErrors) naming(file string) int {
	n := 0
	for _, e := range r.errs {
		if strings.Contains(e, file) {
			n++
		}
	}
	return n
}

// TestAFixtureThatStopsValidatingFailsByName holds the walks' loader to M5c
// spec §2.6: a fixture that no longer loads, and one that loads and no longer
// passes Validate, each fail the test by name and reach no walk. The committed
// fixtures all pass, so this test makes the two that don't.
func TestAFixtureThatStopsValidatingFailsByName(t *testing.T) {
	good, err := os.ReadFile("../intent/testdata/chr-ci.yaml")
	if err != nil {
		t.Fatal(err)
	}
	noPorts := strings.Replace(string(good), "ports: [ether1, ether2]", "ports: []", 1)
	if noPorts == string(good) {
		t.Fatal("chr-ci.yaml no longer says ports: [ether1, ether2], so this test cannot make a copy Validate refuses")
	}
	dir := t.TempDir()
	for name, data := range map[string]string{
		"good.yaml":             string(good),
		"stops-loading.yaml":    "schemaVersion: 99\n",
		"stops-validating.yaml": noPorts,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var r reportedErrors
	docs := fixturesIn(&r, filepath.Join(dir, "*.yaml"))
	if got := sortedFixtureNames(docs); !reflect.DeepEqual(got, []string{"good.yaml"}) {
		t.Errorf("the walks would visit %v; want good.yaml alone", got)
	}
	for _, name := range []string{"stops-loading.yaml", "stops-validating.yaml"} {
		if r.naming(name) != 1 {
			t.Errorf("%s dropped out of the walks without one failure that names it; the loader reported %q", name, r.errs)
		}
	}
	if len(r.errs) != 2 {
		t.Errorf("the loader reported %d failures, want 2: %q", len(r.errs), r.errs)
	}
}

// renderEveryVariant calls visit with every variant of every fixture that
// validates, rendered. A variant that fails to render is an error.
func renderEveryVariant(t *testing.T, visit func(fixture string, v intenttest.Variant, set *ResourceSet)) walkStats {
	t.Helper()
	var st walkStats
	docs := fixturesThatValidate(t)
	for _, fixture := range sortedFixtureNames(docs) {
		st.fixtures++
		for _, v := range intenttest.Variants(t, docs[fixture]) {
			set, err := Render(v.Doc, testParams)
			if err != nil {
				t.Errorf("%s, variant %q: %v", fixture, v.Name, err)
				continue
			}
			st.variants++
			visit(fixture, v, set)
		}
	}
	return st
}

// walkShapes renders every variant and records each row's shapes. A keyless
// set may take more than one line, as admin's does: its password straight
// after the service user's key, and disabled=yes in the script's last line.
// The differ merges those lines into one row, so the walk merges them too,
// and a property such a set states twice is an error. Any other row rendered
// twice is an error.
func walkShapes(t *testing.T) (map[shapeRow]*observedRow, walkStats) {
	t.Helper()
	rows := map[shapeRow]*observedRow{}
	pairs := 0
	st := renderEveryVariant(t, func(fixture string, v intenttest.Variant, set *ResourceSet) {
		var order []shapeRow
		inVariant := map[shapeRow]Object{}
		for _, o := range set.Objects {
			r, ok := shapeRowOf(fixture, o)
			if !ok {
				continue
			}
			first, seen := inVariant[r]
			switch {
			case !seen:
				order = append(order, r)
				inVariant[r] = Object{Op: o.Op, Props: copyProps(o.Props)}
			case o.Key == "": // a keyless set: shapeRowOf skips keyless adds
				for k, val := range o.Props {
					if _, twice := first.Props[k]; twice {
						t.Errorf("%s, variant %q: %s %s states %s twice", fixture, v.Name, r.menu, r.id, k)
					}
					first.Props[k] = val
				}
			default:
				t.Errorf("%s, variant %q: %s %s is rendered twice", fixture, v.Name, r.menu, r.id)
			}
		}
		for _, r := range order {
			o := inVariant[r]
			ob := rows[r]
			if ob == nil {
				ob = &observedRow{shapes: map[shape][]string{}, contents: map[string]bool{}}
				rows[r] = ob
			}
			pairs += ob.seen
			ob.seen++
			s := shapeOf(o)
			ob.shapes[s] = append(ob.shapes[s], v.Name)
			ob.contents[s.op+"\n"+strings.Join(sortedPairLines(o.Props), "\n")] = true
		}
	})
	st.rows, st.pairs = len(rows), pairs
	return rows, st
}

func sortedPairLines(props map[string]string) []string {
	out := make([]string, 0, len(props))
	for k, v := range props {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// shapeFinding is one property that a row states in some variants and leaves
// out in others, or "(op)" when the row's op differs. with and without name a
// variant on each side.
type shapeFinding struct{ menu, id, prop, with, without string }

// shapeFindings lists every finding once, by menu, id and property, across
// fixtures, sorted.
func shapeFindings(rows map[shapeRow]*observedRow) []shapeFinding {
	byKey := map[[3]string]shapeFinding{}
	note := func(r shapeRow, prop, with, without string) {
		k := [3]string{r.menu, r.id, prop}
		if _, dup := byKey[k]; !dup {
			byKey[k] = shapeFinding{r.menu, r.id, prop, r.fixture + " " + with, r.fixture + " " + without}
		}
	}
	for r, ob := range rows {
		if len(ob.shapes) < 2 {
			continue
		}
		shapes := make([]shape, 0, len(ob.shapes))
		for s := range ob.shapes {
			shapes = append(shapes, s)
		}
		sort.Slice(shapes, func(i, j int) bool { return shapes[i].op+shapes[i].names < shapes[j].op+shapes[j].names })
		for _, a := range shapes {
			for _, b := range shapes {
				if a.op != b.op {
					note(r, "(op)", ob.shapes[a][0], ob.shapes[b][0])
				}
				for _, name := range strings.Split(a.names, ",") {
					if !containsString(strings.Split(b.names, ","), name) {
						note(r, name, ob.shapes[a][0], ob.shapes[b][0])
					}
				}
			}
		}
	}
	out := make([]shapeFinding, 0, len(byKey))
	for _, f := range byKey {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.menu+"\x00"+a.id+"\x00"+a.prop < b.menu+"\x00"+b.id+"\x00"+b.prop
	})
	return out
}

func TestEveryRowStatesTheSamePropertiesInEveryVariant(t *testing.T) {
	rows, st := walkShapes(t)
	t.Logf("%d fixtures, %d variants, %d rows, %d compared pairs", st.fixtures, st.variants, st.rows, st.pairs)
	if st.fixtures < 3 || st.variants < 700 || st.rows < 450 || st.pairs < 10_000_000 {
		t.Fatalf("the guard visited too little: %+v; want at least 3 fixtures, 700 variants, 450 rows and 10000000 compared pairs", st)
	}
	for _, f := range shapeFindings(rows) {
		if f.prop == "(op)" {
			t.Errorf("%s %s: rendered with one op in %q and another in %q. A row keeps one op in every variant (M5b spec §5.5)",
				f.menu, f.id, f.with, f.without)
			continue
		}
		t.Errorf("%s %s: %s is stated in %q and left out in %q. State it in every variant, as a value, "+
			"its off value or NotSet (M5b spec §3.1)", f.menu, f.id, f.prop, f.with, f.without)
	}
}

// TestEveryVariantRendersTheSameEveryTime guards what the leftovers pass rests
// on (M5b spec §6.1, §6.7): a version is older only when this Amberwall
// renders its choices differently, so a render may follow from nothing but
// the choices and the inputs. One that followed map order found the current
// version older at random (the M5b final review's I1). Map order changes from
// one read to the next, so each variant renders eight more times.
func TestEveryVariantRendersTheSameEveryTime(t *testing.T) {
	st := renderEveryVariant(t, func(fixture string, v intenttest.Variant, set *ResourceSet) {
		for i := 0; i < 8; i++ {
			again, err := Render(v.Doc, testParams)
			if err != nil {
				t.Fatalf("%s, variant %q: %v", fixture, v.Name, err)
			}
			if !reflect.DeepEqual(set, again) {
				t.Errorf("%s, variant %q renders differently from one time to the next", fixture, v.Name)
				return
			}
		}
	})
	if st.fixtures < 3 || st.variants < 700 {
		t.Fatalf("the guard visited too little: %+v; want at least 3 fixtures and 700 variants", st)
	}
}

// sectionFourRows are the row families M5b spec §4 and §5 name. The guard must
// render each one with at least two different contents, or it is not testing
// the choices that shape it.
var sectionFourRows = []struct{ menu, id string }{
	{"/ip/firewall/filter", "rule:*"},
	{"/ip/dns/static", "rule:*:dns"},
	{"/ip/firewall/raw", "fw:raw:threat-src:*"},
	{"/ip/firewall/raw", "fw:raw:threat-dst:*"},
	{"/ip/firewall/filter", "fw:fwd:block-dot"},
	{"/ip/firewall/filter", "fw:fwd:block-doh"},
	{"/ipv6/firewall/filter", "fw6:fwd:block-dot"},
	{"/ipv6/firewall/filter", "fw6:fwd:block-doh"},
	{"/ipv6/firewall/filter", "rule:*:v6"},
	{"/ip/dns", "(singleton)"},
	{"/ip/dns/forwarders", "dns:forwarder:upstream"},
	{"/ip/dns/static", "dns:block:*"},
	{"/ip/dns/static", "dns:allow:*"},
	{"/ipv6/dhcp-client", "wan:dhcpv6-client"},
	{"/ip/service", "target=ssh"},
	{"/ip/service", "target=winbox"},
	{"/interface/wifi/channel", "wifi:ch:*"},
	{"/interface/wifi/configuration", "wifi:cfg:*"},
	{"/interface/wifi/datapath", "wifi:dp:*"},
	{"/interface/wifi", "wifi:if:*"},
	{"/interface/wifi", "wifi:radio:*"},
}

func TestTheVariantsGuardCoversEverySectionFourRow(t *testing.T) {
	rows, _ := walkShapes(t)
	for _, want := range sectionFourRows {
		best := 0
		for r, ob := range rows {
			if ok, _ := path.Match(want.id, r.id); ok && r.menu == want.menu && len(ob.contents) > best {
				best = len(ob.contents)
			}
		}
		if best < 2 {
			t.Errorf("%s %s: rendered with %d distinct contents across the variants; want at least 2, or the guard tests none of its choices",
				want.menu, want.id, best)
		}
	}
}

// The marker guard (M5b spec §7.3). In every variant NotSet sits only on a
// property its menu can clear, and never reaches a line of the take-over
// script. Render refuses a misplaced marker itself (checkMarkers); this walks
// what Render returned, so it holds even if that refusal were lost.
func TestNotSetOnlyWhereItCanBeCleared(t *testing.T) {
	rendered := map[string]bool{} // "menu prop" of every NotSet seen
	st := renderEveryVariant(t, func(fixture string, v intenttest.Variant, set *ResourceSet) {
		for _, o := range set.Objects {
			for k, val := range o.Props {
				if !strings.Contains(val, NotSet) && !strings.Contains(k, NotSet) {
					continue
				}
				m, managed := MenuFor(o.Menu)
				if val != NotSet || !managed || m.Identity == Singleton || !m.IsUnsettable(k) {
					t.Errorf("%s, variant %q: %s aw:%s: %s carries the marker, and only an Unsettable property of a managed row may be NotSet",
						fixture, v.Name, o.Menu, o.Key, k)
					continue
				}
				rendered[o.Menu+" "+k] = true
			}
		}
		if s := set.Script(Header(v.Doc)); strings.Contains(s, "\x1f") || strings.Contains(s, "aw:not-set") {
			t.Errorf("%s, variant %q: the take-over script carries the marker", fixture, v.Name)
		}
	})
	if st.fixtures < 3 || st.variants < 700 {
		t.Fatalf("the guard visited too little: %+v; want at least 3 fixtures and 700 variants", st)
	}
	for _, m := range Managed() {
		for _, p := range m.Unsettable {
			if !rendered[m.Script+" "+p] {
				t.Errorf("%s %s is Unsettable, but no variant renders it as NotSet: the variants never clear it", m.Script, p)
			}
		}
	}
}

// TestEveryRowThatCanBeSwitchedOffSaysWhetherItIs is Q1's guard (M5b spec
// §10): in every variant of every fixture, each row in a menu that lists
// disabled states it, as "no" or "yes". A row that leaves it out can be
// switched off by hand without the differ seeing it. A keyless set that
// targets a row the same render adds is part of that row (the differ merges
// them), so the add speaks for it. A set that leaves it out is part of a
// row that another set on the same target states it on, as the script's
// last line does for admin's password line. Only a set names a target: an
// add that leaves disabled out is never excused by another add's.
func TestEveryRowThatCanBeSwitchedOffSaysWhetherItIs(t *testing.T) {
	menus := map[string]bool{}
	rows := 0
	reported := map[string]bool{}
	st := renderEveryVariant(t, func(fixture string, v intenttest.Variant, set *ResourceSet) {
		added := map[string]bool{}
		statedOn := map[string]bool{}
		for _, o := range set.Objects {
			if m, ok := MenuFor(o.Menu); ok && o.Op == "add" && m.NameProp != "" {
				added[o.Menu+" "+o.Props[m.NameProp]] = true
			}
			if _, stated := o.Props["disabled"]; stated && o.Target != "" {
				statedOn[o.Menu+" "+o.Target] = true
			}
		}
		for _, o := range set.Objects {
			m, ok := MenuFor(o.Menu)
			if !ok || o.Op == "raw" || !containsString(m.Props, "disabled") {
				continue
			}
			if o.Op == "set" && o.Key == "" && added[o.Menu+" "+o.Target] {
				continue
			}
			rows++
			menus[o.Menu] = true
			if _, stated := o.Props["disabled"]; stated {
				continue
			}
			if statedOn[o.Menu+" "+o.Target] {
				continue
			}
			id := o.Menu + " " + o.Key
			if o.Key == "" {
				id = o.Menu + " target=" + o.Target
			}
			if !reported[id] {
				reported[id] = true
				t.Errorf("%s, variant %q: %s states no disabled, so it can be switched off by hand unseen. "+
					"State it on every row of a menu that lists it (M5b spec §10, Q1)", fixture, v.Name, id)
			}
		}
	})
	t.Logf("%d fixtures, %d variants, %d rows in %d menus", st.fixtures, st.variants, rows, len(menus))
	if st.fixtures < 3 || st.variants < 700 || rows < 72_000 {
		t.Fatalf("the guard visited too little: %d fixtures, %d variants, %d rows; want at least 3, 700 and 72000",
			st.fixtures, st.variants, rows)
	}
	for _, m := range Managed() {
		if containsString(m.Props, "disabled") && !menus[m.Script] {
			t.Errorf("no variant renders a row in %s, so the guard never checks it", m.Script)
		}
	}
}
