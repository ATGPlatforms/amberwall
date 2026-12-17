package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The pre-M5b captures (spec §7.2): what main's renderer (957564b) produced,
// and the router tables it left, for three sets of choices per fixture — plus
// the "stale" router an older Amberwall left after moving a household from
// before to after, and a corpus of hand-made rows with main's fingerprints.
// Written ONCE by -capture-pre-m5b on the first commit of m5b/clearing, and
// frozen: every later test measures today's code against them.
var capturePreM5b = flag.Bool("capture-pre-m5b", false,
	"write testdata/pre-m5b from this build's renderer; once, before any M5b renderer change")

const preM5bDir = "testdata/pre-m5b"

var (
	preM5bFixtures = []string{"hap-ax3-home", "rb5009-home", "chr-ci"}
	preM5bStages   = []string{"base", "before", "after"}
)

// scheduledEveryone is what the before stage plans on purpose, on every
// fixture (M5b spec §4.2, Task 9). Main dropped the schedule of m5b-everyone,
// a domain block for everyone, so a router an older Amberwall set up lacks
// the group form and its IPv6 twin until its next apply. The IPv4 rule's move
// names the row after it, which differs by fixture, so that line is a prefix.
var scheduledEveryone = []string{
	"/ip/dns/static set aw:rule:m5b-everyone:dns address-list=aw-dom-m5b-everyone forward-to=aw-upstream type=FWD",
	"/ip/firewall/filter add aw:rule:m5b-everyone action=drop chain=forward comment=aw:rule:m5b-everyone disabled=no dst-address-list=aw-dom-m5b-everyone in-interface-list=!WAN time=9h-17h,mon,tue,wed,thu,fri",
	"/ipv6/firewall/filter add aw:rule:m5b-everyone:v6 action=drop chain=forward comment=aw:rule:m5b-everyone:v6 disabled=no dst-address-list=aw-dom-m5b-everyone in-interface-list=!WAN time=9h-17h,mon,tue,wed,thu,fri",
	"/ip/firewall/filter move aw:rule:m5b-everyone before ",
	"/ipv6/firewall/filter move aw:rule:m5b-everyone:v6 before aw:fw6:fwd:bad-hop",
}

// radioRetags is what a router an older Amberwall set up with Wi-Fi plans on
// purpose in every stage (M5b spec §5.6, ⚑4): each radio takes its new tag,
// and nothing on the air changes.
var radioRetags = []string{
	"/interface/wifi set aw:wifi:radio:2g comment=aw:wifi:radio:2g",
	"/interface/wifi set aw:wifi:radio:5g comment=aw:wifi:radio:5g",
}

// managementSource is what a router an older Amberwall set up from chr-ci
// plans on purpose in every stage (launch-safety spec T4): chr-ci lets
// Amberwall in from the internet side, so its management source joins
// aw-mgmt.
const managementSource = "/ip/firewall/address-list add aw:fw:mgmt:source:10.0.2.0/24 address=10.0.2.0/24 comment=aw:fw:mgmt:source:10.0.2.0/24 disabled=no list=aw-mgmt"

// ntpUpgrade is what every router an older Amberwall set up plans on purpose
// in every stage: the time servers start with Cloudflare's two numeric
// addresses, so the router can set its clock without a lookup.
const ntpUpgrade = "/system/ntp/client set singleton servers=162.159.200.123,162.159.200.1,time.cloudflare.com,pool.ntp.org"

// expectedUpgradeLines is every line a fixture's stage plans on purpose, in
// plan order: the before stage's scheduled block for everyone, the radio
// re-tags on the Wi-Fi fixture, chr-ci's management source and everyone's
// time servers. The re-tags, the source and the time servers run with the
// block's first three lines, its rows, in menu order (the source after the
// block's name lookup row, the re-tags after its filter rows, the time
// servers last), and before its two moves.
func expectedUpgradeLines(fx, stage string) []string {
	var rows, moves []string
	if stage == "before" {
		rows, moves = scheduledEveryone[:3], scheduledEveryone[3:]
	}
	if fx == "chr-ci" {
		rows = slices.Insert(slices.Clone(rows), min(1, len(rows)), managementSource)
	}
	if fx == "hap-ax3-home" {
		rows = append(slices.Clone(rows), radioRetags...)
	}
	rows = append(slices.Clone(rows), ntpUpgrade)
	return append(rows, moves...)
}

// upgradeLineMatches: a want line ending in " before " matches as a prefix.
func upgradeLineMatches(got, want string) bool {
	if strings.HasSuffix(want, " before ") {
		return strings.HasPrefix(got, want)
	}
	return got == want
}

// midChainOrder is the order report an add in the middle of a filter menu
// brings with it (ledger follow-up). Allowed in the before stage, never
// required.
func midChainOrder(kind, menu string) bool {
	return kind == "order" && (menu == "/ip/firewall/filter" || menu == "/ipv6/firewall/filter")
}

// checkUpgradeLines fails on every line beyond want and on every want line
// missing, so the change the upgrade makes on purpose is pinned, not only
// allowed.
func checkUpgradeLines(t *testing.T, what string, got, want []string) {
	t.Helper()
	for i, g := range got {
		if i >= len(want) || !upgradeLineMatches(g, want[i]) {
			t.Errorf("phantom %s: %s", what, g)
		}
	}
	for i := len(got); i < len(want); i++ {
		t.Errorf("the upgrade planned no %s: %s", what, want[i])
	}
}

// preM5bSeed is one hand-made row in an Exclusive menu, and the fingerprint
// main gave it. The row is frozen with the fingerprint: a later Props change
// must not change what is being fingerprinted, only how.
type preM5bSeed struct {
	Menu        string          `json:"menu"`
	Seed        string          `json:"seed"`
	Row         routeros.Object `json:"row"`
	Fingerprint string          `json:"fingerprint"`
}

func writePreM5b(t *testing.T, name string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(preM5bDir, name), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readPreM5b(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(preM5bDir, name))
	if err != nil {
		t.Fatalf("%v (the pre-M5b captures are written once, by M5b Task 1)", err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func preM5bIntent(t *testing.T, fixture, stage string) *intent.Document {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(preM5bDir, fixture+"-"+stage+".intent.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data) // JSON is YAML
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func preM5bSet(t *testing.T, fixture, stage string) *render.ResourceSet {
	t.Helper()
	var set render.ResourceSet
	readPreM5b(t, fixture+"-"+stage+".rendered.json", &set)
	return &set
}

func preM5bRouter(t *testing.T, fixture, stage string) *routeros.Fake {
	t.Helper()
	var tables map[string][]routeros.Object
	readPreM5b(t, fixture+"-"+stage+".router.json", &tables)
	f := routeros.NewFake()
	f.Tables = tables
	return f
}

func preM5bLiveHash(t *testing.T, fixture, stage string) string {
	t.Helper()
	var hashes map[string]string
	readPreM5b(t, "livehash.json", &hashes)
	h, ok := hashes[fixture+"-"+stage]
	if !ok {
		t.Fatalf("livehash.json has no %s-%s", fixture, stage)
	}
	return h
}

func preM5bSeeds(t *testing.T) []preM5bSeed {
	t.Helper()
	var seeds []preM5bSeed
	readPreM5b(t, "fingerprints.json", &seeds)
	return seeds
}

// routerAfter is the router an older Amberwall left once it had applied set:
// fakeFromSet's rows, each physical radio carrying its name (a set-only row's
// projection never does; managedManager patches it the same way), and every
// radio the part has present whether or not the render touched it, because a
// real hAP always has both.
func routerAfter(t *testing.T, doc *intent.Document, set *render.ResourceSet) *routeros.Fake {
	t.Helper()
	f := fakeFromSet(t, set)
	byComment := map[string]string{}
	for _, o := range set.Objects {
		if o.Menu == "/interface/wifi" && o.Key != "" && o.Target != "" {
			byComment["aw:"+o.Key] = o.Target
		}
	}
	named := map[string]bool{}
	for i, row := range f.Tables["interface/wifi"] {
		if row["name"] == "" {
			if name, ok := byComment[row["comment"]]; ok {
				f.Tables["interface/wifi"][i]["name"] = name
			}
		}
		named[f.Tables["interface/wifi"][i]["name"]] = true
	}
	bands := make([]string, 0, len(doc.Router.Hardware.Radios))
	for band := range doc.Router.Hardware.Radios {
		bands = append(bands, band)
	}
	sort.Strings(bands)
	for _, band := range bands {
		if name := doc.Router.Hardware.Radios[band].Interface; !named[name] {
			f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"],
				routeros.Object{".id": "*radio-" + band, "name": name})
		}
	}
	return f
}

// fingerprintSeeds builds three hand-made rows per Exclusive menu. A carries
// every property the menu reads today, disabled, and on /ipv6/firewall/filter
// a time, whether or not Props lists them yet: that is how a router reports a
// row. B is the least a hand-made row can be. C is A switched off. Used only
// by the capture; the rows it builds are frozen with their fingerprints.
func fingerprintSeeds() []preM5bSeed {
	var out []preM5bSeed
	for _, m := range render.Managed() {
		if !m.Exclusive {
			continue
		}
		a := routeros.Object{".id": "*A"}
		for _, p := range m.Props {
			a[p] = "hand-" + p
		}
		for _, p := range m.BoolProps {
			a[p] = "true"
		}
		a["disabled"] = "false"
		if m.Script == "/ipv6/firewall/filter" {
			a["time"] = "9h-17h,mon,tue,wed,thu,fri"
		}
		b := routeros.Object{".id": "*B"}
		if m.Identity == render.ByComment {
			a["comment"], b["comment"] = "made by hand", "also made by hand"
		}
		if m.NameProp != "" {
			a[m.NameProp], b[m.NameProp] = "hand-a", "hand-b"
		}
		if m.OwnedBy != nil && m.OwnedBy.Prop != m.NameProp {
			b[m.OwnedBy.Prop] = "hand-owner"
		}
		c := routeros.Object{}
		for k, v := range a {
			c[k] = v
		}
		c[".id"], c["disabled"] = "*C", "true"
		out = append(out,
			preM5bSeed{Menu: m.Script, Seed: "A", Row: a},
			preM5bSeed{Menu: m.Script, Seed: "B", Row: b},
			preM5bSeed{Menu: m.Script, Seed: "C", Row: c})
	}
	return out
}

// seedDrift reads one hand-made row through the Fake, which trims it to the
// menu's proplist exactly as a router does, and returns the one untagged
// drift item an empty desired set reports for it.
func seedDrift(t *testing.T, s preM5bSeed, ignores []Ignore) DriftItem {
	t.Helper()
	m, ok := render.MenuFor(s.Menu)
	if !ok {
		t.Fatalf("%s is no longer a managed menu", s.Menu)
	}
	row := routeros.Object{}
	for k, v := range s.Row {
		row[k] = v
	}
	f := routeros.NewFake()
	f.Tables[m.Path] = []routeros.Object{row}
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	plan := Diff(live, &render.ResourceSet{}, Options{Ignores: ignores})
	if len(plan.Drift) != 1 || plan.Drift[0].Kind != DriftUntagged || plan.OpCount() != 0 {
		t.Fatalf("%s seed %s: want exactly one untagged drift item and no ops, got %+v and %d op(s)",
			s.Menu, s.Seed, plan.Drift, plan.OpCount())
	}
	return plan.Drift[0]
}

// storeRenderedVersion stores an applied version carrying exactly this
// rendered set — a set an older renderer produced — and returns its id.
func storeRenderedVersion(ctx context.Context, t *testing.T, st *store.Store, at time.Time,
	source string, doc *intent.Document, set *render.ResourceSet) int64 {
	t.Helper()
	rendered, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Versions.Create(ctx, store.NewVersion{At: at, User: "ajay", Source: source,
		State: "applied", Intent: raw, Rendered: rendered})
	if err != nil {
		t.Fatal(err)
	}
	return v.ID
}

func TestCapturePreM5b(t *testing.T) {
	if !*capturePreM5b {
		t.Skip("run with -capture-pre-m5b, once, before any M5b renderer change")
	}
	if entries, err := os.ReadDir(preM5bDir); err == nil && len(entries) > 0 {
		t.Fatalf("%s already holds %d files: the pre-M5b captures are frozen and are never re-captured",
			preM5bDir, len(entries))
	}
	if err := os.MkdirAll(preM5bDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	hashes := map[string]string{}
	for _, fx := range preM5bFixtures {
		base := loadDoc(t, fx+".yaml")
		docs := map[string]*intent.Document{
			"base": base, "before": intenttest.Before(t, base), "after": intenttest.After(t, base)}
		sets := map[string]*render.ResourceSet{}
		for _, stage := range preM5bStages {
			doc := docs[stage]
			raw, err := doc.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(preM5bDir, fx+"-"+stage+".intent.json"), append(raw, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			set := mustRender(t, doc)
			sets[stage] = set
			f := routerAfter(t, doc, set)
			writePreM5b(t, fx+"-"+stage+".rendered.json", set)
			writePreM5b(t, fx+"-"+stage+".router.json", f.Tables)
			live, err := ReadLive(ctx, f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			hashes[fx+"-"+stage] = live.Hash()
			if p := Diff(live, set, Options{Previous: set}); p.OpCount() != 0 || len(p.Drift) != 0 {
				t.Fatalf("%s %s: the capturing build does not see its own router as converged: %d op(s), %d drift",
					fx, stage, p.OpCount(), len(p.Drift))
			}
		}
		// The stale router: the older Amberwall moves the household from
		// before to after, and believes it has converged.
		f := routerAfter(t, docs["before"], sets["before"])
		live, err := ReadLive(ctx, f, render.Managed())
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]string{}
		for _, op := range Diff(live, sets["after"], Options{Previous: sets["before"]}).Ops {
			if err := execOp(ctx, f, op, ids, nil); err != nil {
				t.Fatalf("%s stale: %s: %v", fx, op.Line(), err)
			}
		}
		if live, err = ReadLive(ctx, f, render.Managed()); err != nil {
			t.Fatal(err)
		}
		if p := Diff(live, sets["after"], Options{Previous: sets["after"]}); p.OpCount() != 0 || len(p.Drift) != 0 {
			t.Fatalf("%s stale: the capturing build does not see the moved router as converged: %d op(s), %d drift",
				fx, p.OpCount(), len(p.Drift))
		}
		writePreM5b(t, fx+"-stale.router.json", f.Tables)
	}
	writePreM5b(t, "livehash.json", hashes)
	seeds := fingerprintSeeds()
	for i := range seeds {
		seeds[i].Fingerprint = seedDrift(t, seeds[i], nil).Fingerprint
	}
	writePreM5b(t, "fingerprints.json", seeds)
}

// TestNoPhantomChangesOnARouterAnOlderAmberwallSetUp is spec §7.2: for every
// fixture and every stage, today's render of the same choices, against the
// router main left and with main's rendered set as the previous version,
// plans nothing and reports no drift. Four exceptions are planned on
// purpose: the before stage's scheduled block for everyone, which main
// blocked all day (scheduledEveryone), on the Wi-Fi fixture the radios' new
// tags (radioRetags), on chr-ci its management source (managementSource),
// and everywhere the new time servers (ntpUpgrade).
func TestNoPhantomChangesOnARouterAnOlderAmberwallSetUp(t *testing.T) {
	ctx := context.Background()
	visited := 0
	for _, fx := range preM5bFixtures {
		for _, stage := range preM5bStages {
			visited++
			t.Run(fx+"/"+stage, func(t *testing.T) {
				live, err := ReadLive(ctx, preM5bRouter(t, fx, stage), render.Managed())
				if err != nil {
					t.Fatal(err)
				}
				plan := Diff(live, mustRender(t, preM5bIntent(t, fx, stage)),
					Options{Previous: preM5bSet(t, fx, stage)})
				checkUpgradeLines(t, "operation", opLines(plan), expectedUpgradeLines(fx, stage))
				for _, d := range plan.Drift {
					if stage == "before" && midChainOrder(string(d.Kind), d.Menu) {
						continue
					}
					t.Errorf("phantom drift: %s %s", d.Kind, d.Ident())
				}
			})
		}
	}
	if visited != 9 {
		t.Fatalf("visited %d fixture stages, want 9", visited)
	}
}

// TestTheUpgradeLeavesOnlyTheScheduledBlockUnfinished is spec §7.2's "zero
// leftovers" as Task 9 refines it (the M5b final review's M1). On a router an
// older Amberwall set up, the leftovers pass finds nothing in the base and
// after stages. In the before stage it finds the three rows of the scheduled
// block for everyone, which that Amberwall never wrote, and not their moves.
// For a version saved before M5b, which recorded no inputs, the DNS row's
// type is not among them: that version stated it, differently (spec §6.2).
// On chr-ci it finds the management source too, in every stage: a row no
// older Amberwall wrote (managementSource). For a version that recorded its
// inputs it finds the new time servers in every stage (ntpUpgrade): the
// stored row stated the old list, the router still holds it, and this
// Amberwall states it differently.
func TestTheUpgradeLeavesOnlyTheScheduledBlockUnfinished(t *testing.T) {
	checked := 0
	for _, fx := range preM5bFixtures {
		for _, stage := range preM5bStages {
			live := readLive(t, preM5bRouter(t, fx, stage))
			fresh := mustRender(t, preM5bIntent(t, fx, stage))
			stored := preM5bSet(t, fx, stage)
			for _, recorded := range []bool{true, false} {
				checked++
				var want []string
				if stage == "before" {
					want = slices.Clone(scheduledEveryone[:3])
					if !recorded {
						want[0] = "/ip/dns/static set aw:rule:m5b-everyone:dns address-list=aw-dom-m5b-everyone forward-to=aw-upstream"
					}
				}
				if recorded {
					want = append(want, ntpUpgrade)
				}
				if fx == "chr-ci" {
					want = append(want, managementSource)
					slices.Sort(want)
				}
				got := leftoverLines(Leftovers(live, fresh, stored, recorded))
				if !slices.Equal(got, want) {
					t.Errorf("%s/%s, recorded=%v: leftovers\n got %q\nwant %q", fx, stage, recorded, got, want)
				}
			}
		}
	}
	if checked != 18 {
		t.Fatalf("checked %d fixture stages, want 18: nine, with inputs and without", checked)
	}
}

// TestAdoptingARouterAnOlderAmberwallSetUpPlansOnlyTheRadioTags: the first
// apply on a router an older Amberwall set up writes the new time servers
// (ntpUpgrade). On one with radios it also re-tags each
// radio (M5b spec §5.6, ⚑4), and on chr-ci it adds the management source
// (managementSource), so Adopt parks that for review, and the review holds
// nothing else. Its operation-free path (manager.go's OpCount() == 0
// branch) is TestAdoptConvergedRouterRecordsVersionOne's.
func TestAdoptingARouterAnOlderAmberwallSetUpPlansOnlyTheRadioTags(t *testing.T) {
	visited := 0
	for _, fx := range preM5bFixtures {
		visited++
		t.Run(fx, func(t *testing.T) {
			// The frozen pre-M5b tables hold only the menus Amberwall
			// manages; the facts menus Adopt now reads before anything else
			// (Any MikroTik spec D1) are seeded from the fixture the test
			// adopts, so the fit is against the router those tables stand for.
			f := preM5bRouter(t, fx, "base")
			seedFacts(t, f, loadDoc(t, fx+".yaml"))
			m, _ := testManager(t, f)
			res, err := m.Adopt(context.Background(), "ajay", adoptRequest(t, fx+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			want := expectedUpgradeLines(fx, "base")
			if len(want) == 0 {
				if !res.Managed || res.Preview != nil {
					t.Fatalf("adopting %s planned a change: %+v", fx, res.Preview)
				}
				return
			}
			if res.Managed || res.Preview == nil {
				t.Fatalf("adopting %s: %+v, want a review of %q", fx, res, want)
			}
			checkUpgradeLines(t, "operation", res.Preview.Ops, want)
		})
	}
	if visited != 3 {
		t.Fatalf("visited %d fixtures, want 3", visited)
	}
}

// TestVersionHistoryAcrossTheUpgradeIsQuiet: a version saved by main, diffed
// against this build's render of the same choices, describes nothing but the
// before stage's scheduled block for everyone (scheduledEveryone), on the
// Wi-Fi fixture the radios' new tags (radioRetags), on chr-ci its management
// source (managementSource), and everywhere the new time servers (ntpUpgrade).
func TestVersionHistoryAcrossTheUpgradeIsQuiet(t *testing.T) {
	ctx := context.Background()
	visited := 0
	for _, fx := range preM5bFixtures {
		for _, stage := range preM5bStages {
			visited++
			t.Run(fx+"/"+stage, func(t *testing.T) {
				m, st := testManager(t, routeros.NewFake())
				doc := preM5bIntent(t, fx, stage)
				at := m.cfg.Now()
				old := storeRenderedVersion(ctx, t, st, at.Add(-time.Hour), "network", doc, preM5bSet(t, fx, stage))
				cur := storeRenderedVersion(ctx, t, st, at, "network", doc, mustRender(t, doc))
				lines, err := m.VersionDiff(ctx, cur, old)
				if err != nil {
					t.Fatal(err)
				}
				var details []string
				for _, l := range lines {
					if stage == "before" && midChainOrder(l.Kind, strings.TrimSuffix(l.Detail, " order")) {
						continue
					}
					details = append(details, l.Detail)
				}
				checkUpgradeLines(t, "history line", details, expectedUpgradeLines(fx, stage))
			})
		}
	}
	if visited != 9 {
		t.Fatalf("visited %d fixture stages, want 9", visited)
	}
}

// TestPreM5bFingerprintsHold is spec §3.4: an ignored hand-made row stays
// ignored across the upgrade. Each frozen row, read today, has the fingerprint
// main gave it, and an ignore built from that fingerprint still matches it.
func TestPreM5bFingerprintsHold(t *testing.T) {
	seeds := preM5bSeeds(t)
	if len(seeds) < 90 {
		t.Fatalf("the frozen corpus holds %d rows; main had 32 Exclusive menus × 3 seeds", len(seeds))
	}
	for _, s := range seeds {
		item := seedDrift(t, s, []Ignore{{Menu: s.Menu, Fingerprint: s.Fingerprint}})
		if item.Fingerprint != s.Fingerprint {
			t.Errorf("%s seed %s: the fingerprint moved (%s → %s)", s.Menu, s.Seed, s.Fingerprint, item.Fingerprint)
		}
		if !item.Ignored {
			t.Errorf("%s seed %s: an ignore made before the upgrade no longer matches", s.Menu, s.Seed)
		}
	}
}

// TestAPortForwardKeepsItsFingerprint is launch-safety spec O4: a port
// forward's review line names the address it forwards to, so the router's NAT
// menu now reads to-addresses, and a port forward someone added keeps the
// fingerprint it had before, so an Ignore this made on it still holds.
func TestAPortForwardKeepsItsFingerprint(t *testing.T) {
	const before = "6e5530bdb2bfb9cab6b3e4808ff4ca287b4a08af121488452f8b8895a485ee35"
	s := preM5bSeed{Menu: "/ip/firewall/nat", Seed: "port forward", Row: routeros.Object{".id": "*hand",
		"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "25565",
		"in-interface-list": "WAN", "to-addresses": "192.168.88.20", "to-ports": "25565"}}
	item := seedDrift(t, s, []Ignore{{Menu: s.Menu, Fingerprint: before}})
	if got := item.Live["to-addresses"]; got != "192.168.88.20" {
		t.Errorf("to-addresses read = %q, want 192.168.88.20", got)
	}
	if item.Fingerprint != before {
		t.Errorf("the fingerprint moved (%s → %s)", before, item.Fingerprint)
	}
	if !item.Ignored {
		t.Error("an ignore made before no longer matches")
	}
}

// TestADraftSavedBeforeTheUpgradeReviewsAsItsOwnChange is Review Focus 1: the
// household saved a change under an older Amberwall and reviews it after
// upgrading. The review holds their change, then on the Wi-Fi fixture the
// radios' new tags (radioRetags), on chr-ci its management source
// (managementSource) and everywhere the new time servers (ntpUpgrade), and
// nothing else; a review page opened
// before the upgrade is refused as out of date; the fresh one applies.
func TestADraftSavedBeforeTheUpgradeReviewsAsItsOwnChange(t *testing.T) {
	noProbeWaits(t)
	visited := 0
	for _, fx := range preM5bFixtures {
		visited++
		t.Run(fx, func(t *testing.T) {
			ctx := context.Background()
			f := preM5bRouter(t, fx, "base")
			probeReady(f)
			m, st := testManager(t, f)
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
			// The older Amberwall adopted this router, with the settings
			// adoptRequest carries, and its own version is the current one.
			// Adopt is not called: it plans with today's renderer, so any
			// row that renderer changes would be parked for review first.
			for k, v := range map[string]string{SettingManaged: "1", SettingHostIP: "192.168.88.10",
				SettingCertName: "aw-rest", SettingSSHKeyFile: "amberwall.pub"} {
				if err := st.Settings.Set(ctx, k, v); err != nil {
					t.Fatal(err)
				}
			}
			id := storeRenderedVersion(ctx, t, st, m.cfg.Now().Add(-time.Hour), "import",
				preM5bIntent(t, fx, "base"), preM5bSet(t, fx, "base"))
			if err := st.Versions.SetCurrent(ctx, id); err != nil {
				t.Fatal(err)
			}
			doc := preM5bIntent(t, fx, "base")
			doc.Networks[0].DHCP.LeaseTime = "12h"
			yaml, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
				t.Fatal(err)
			}
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Ops) == 0 || !strings.HasPrefix(p.Ops[0], "/ip/dhcp-server set ") ||
				!strings.HasSuffix(p.Ops[0], " lease-time=12h") {
				t.Fatalf("the review does not start with the household's change: %q", p.Ops)
			}
			checkUpgradeLines(t, "operation", p.Ops[1:], expectedUpgradeLines(fx, "base"))
			if len(p.Drift) != 0 {
				t.Fatalf("the review reports drift on an untouched router: %+v", p.Drift)
			}
			calls := len(f.Calls)
			if err := m.StartApply(ctx, "ajay", preM5bLiveHash(t, fx, "base"), false); !errors.Is(err, ErrStaleHash) {
				t.Fatalf("a review page opened before the upgrade: StartApply = %v, want ErrStaleHash", err)
			}
			for _, c := range f.Calls[calls:] {
				if !strings.HasPrefix(c, "print ") {
					t.Fatalf("the refused apply wrote to the router: %q", c)
				}
			}
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			if st := waitForApply(t, m); st.Result == nil || st.Result.Error != "" {
				t.Fatalf("apply: %+v", st.Result)
			}
			report, err := m.CheckDrift(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Items) != 0 {
				t.Fatalf("after the apply the router reports drift: %+v", report.Items)
			}
		})
	}
	if visited != 3 {
		t.Fatalf("visited %d fixtures, want 3", visited)
	}
}

// probeReady adds what the post-apply probe reads and no renderer writes, as
// managedManager does: a resource row, a default route, the device mode, and
// every Wi-Fi interface running.
func probeReady(f *routeros.Fake) {
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "uptime": "1d", "version": "7.24.1 (stable)"}}
	f.Tables["ip/route"] = append(f.Tables["ip/route"], routeros.Object{".id": "*r0", "dst-address": "0.0.0.0/0",
		"gateway": "10.0.0.1", "active": "true", "disabled": "false", "dynamic": "true"})
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "advanced"}}
	for i := range f.Tables["interface/wifi"] {
		f.Tables["interface/wifi"][i]["running"] = "true"
	}
}
