package reconcile

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// readRows is ReadLive of one menu from a Fake holding rows.
func readRows(t *testing.T, m render.Menu, rows ...routeros.Object) []Row {
	t.Helper()
	f := routeros.NewFake()
	f.Tables[m.Path] = rows
	live, err := ReadLive(context.Background(), f, []render.Menu{m})
	if err != nil {
		t.Fatal(err)
	}
	return mustMenu(t, &live, m.Script).Rows
}

func menuOf(t *testing.T, script string) render.Menu {
	t.Helper()
	m, ok := render.MenuFor(script)
	if !ok {
		t.Fatalf("no managed menu %s", script)
	}
	return m
}

// rowWithRef finds the one row whose ref reads ref.
func rowWithRef(t *testing.T, rows []Row, ref string) Row {
	t.Helper()
	for _, r := range rows {
		if r.Ref.String() == ref {
			return r
		}
	}
	t.Fatalf("no row %s in %+v", ref, rows)
	return Row{}
}

func TestReadLiveFillsWhatAnOwnedRowLeavesOut(t *testing.T) {
	rows := readRows(t, menuOf(t, "/ip/firewall/filter"),
		routeros.Object{".id": "*1", "comment": "aw:rule:x", "chain": "forward", "action": "drop"},
		routeros.Object{".id": "*2", "comment": "aw:rule:y", "chain": "forward", "action": "drop", "disabled": "true"})
	x := rowWithRef(t, rows, "aw:rule:x")
	if x.Props["disabled"] != "no" || x.Props["log"] != "no" {
		t.Errorf("aw:rule:x reads disabled=%q log=%q, want no and no", x.Props["disabled"], x.Props["log"])
	}
	if y := rowWithRef(t, rows, "aw:rule:y"); y.Props["disabled"] != "yes" {
		t.Errorf("aw:rule:y reads disabled=%q, want yes: a filled value never replaces one the router reported",
			y.Props["disabled"])
	}
}

func TestReadLiveFillsASingleton(t *testing.T) {
	rows := readRows(t, menuOf(t, "/ip/dns"), routeros.Object{"servers": "9.9.9.9", "allow-remote-requests": "true"})
	if len(rows) != 1 || rows[0].Props["verify-doh-cert"] != "no" {
		t.Errorf("rows = %+v, want one reading verify-doh-cert=no", rows)
	}
}

func TestReadLiveNeverFillsAWriteOnlyProperty(t *testing.T) {
	m := menuOf(t, "/ip/dns/forwarders")
	if m.AbsentMeans["verify-doh-cert"] == "" {
		t.Fatal("the forwarders menu means nothing by an absent verify-doh-cert, so this test would pass for the wrong reason")
	}
	rows := readRows(t, m,
		routeros.Object{".id": "*1", "comment": "aw:dns:fwd:x", "name": "x", "dns-servers": "9.9.9.9"})
	if v, ok := rows[0].Props["verify-doh-cert"]; ok {
		t.Errorf("the row reads verify-doh-cert=%q: Row.Props never carries a write-only property", v)
	}
}

// TestReadLiveLeavesAHandMadeRowAsRead is spec §3.4's "Fingerprints must not
// move": a hand-made row is identified by its fingerprint, so filling it would
// break every ignore made for it.
func TestReadLiveLeavesAHandMadeRowAsRead(t *testing.T) {
	filter := menuOf(t, "/ip/firewall/filter")
	if filter.AbsentMeans["disabled"] != "no" {
		t.Fatal("the filter menu means nothing by an absent disabled, so this test would pass for the wrong reason")
	}
	rows := readRows(t, filter,
		routeros.Object{".id": "*1", "comment": "made by hand", "chain": "forward", "action": "drop"})
	if rows[0].Ref.Kind != RefAnon {
		t.Fatalf("the row's ref is %s, want an anonymous one", rows[0].Ref)
	}
	for _, k := range []string{"disabled", "log"} {
		if v, ok := rows[0].Props[k]; ok {
			t.Errorf("the hand-made filter row reads %s=%q, want it left out as read", k, v)
		}
	}
	rows = readRows(t, menuOf(t, "/ip/dns/static"),
		routeros.Object{".id": "*1", "name": "printer.lan", "address": "192.168.88.9"})
	for _, k := range []string{"disabled", "match-subdomain"} {
		if v, ok := rows[0].Props[k]; ok {
			t.Errorf("the hand-made DNS row reads %s=%q, want it left out as read", k, v)
		}
	}
}

func TestReadLiveFillsOnlyWhatAMarkerOwns(t *testing.T) {
	kc := menuOf(t, "/ip/kid-control/device")
	rows := readRows(t, kc,
		routeros.Object{".id": "*1", "name": "a", "user": "aw-kc-a"},
		routeros.Object{".id": "*2", "name": "b", "user": "hand-owner"})
	if len(rows) != 2 {
		t.Fatalf("want two rows, got %+v", rows)
	}
	if rows[0].Props["disabled"] != "no" {
		t.Errorf("Amberwall's device row reads disabled=%q, want no", rows[0].Props["disabled"])
	}
	if v, ok := rows[1].Props["disabled"]; ok {
		t.Errorf("the hand-owned device row reads disabled=%q, want it left out as read", v)
	}
}

// TestReadLiveKeepsOnlyItsOwnPartOfAPooledAddress: on Amberwall's own
// from-pool row, the live reader keeps the part of the address the renderer
// writes, the interface ID and the length, and drops the delegated prefix
// RouterOS reports in front of it. A hand edit of the interface ID still
// reads as one. An own row with no pool, a hand-made row and a menu that
// names no pooled address read as read: a hand-made row is known by its
// fingerprint, which must not move.
func TestReadLiveKeepsOnlyItsOwnPartOfAPooledAddress(t *testing.T) {
	m := menuOf(t, "/ipv6/address")
	own := func(address string) routeros.Object {
		return routeros.Object{".id": "*1", "comment": "aw:net:main:address6", "address": address,
			"from-pool": "aw-pd", "interface": "bridge", "advertise": "true"}
	}
	for _, c := range []struct {
		name string
		row  routeros.Object
		want string
	}{
		{"a delegated local prefix", own("fd00:7700::1/64"), "::1/64"},
		{"a delegated global prefix", own("2001:db8:200::1/64"), "::1/64"},
		{"an empty pool", own("::1/64"), "::1/64"},
		{"a hand edit of the interface ID", own("fd00:7700::2/64"), "::2/64"},
		{"an own row with no pool", routeros.Object{".id": "*1", "comment": "aw:net:main:address6",
			"address": "2001:db8::1/64", "interface": "bridge", "advertise": "true"}, "2001:db8::1/64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := readRows(t, m, c.row)[0].Props["address"]; got != c.want {
				t.Errorf("the row reads address=%q, want %q", got, c.want)
			}
		})
	}
	t.Run("a hand-made row", func(t *testing.T) {
		row := readRows(t, m, routeros.Object{".id": "*1", "comment": "made by hand", "address": "fd00:7700::5/64",
			"from-pool": "aw-pd", "interface": "bridge"})[0]
		if got := row.Props["address"]; got != "fd00:7700::5/64" {
			t.Errorf("the hand-made row reads address=%q, want it as read", got)
		}
		if row.Ref.Kind != RefAnon || row.Ref.Value != Fingerprint(m, row.Props) {
			t.Errorf("the hand-made row's ref is %s, want the fingerprint of the row as read", row.Ref)
		}
	})
	t.Run("a menu that names no pooled address", func(t *testing.T) {
		bare := m
		bare.PooledAddress = ""
		want := map[string]string{"comment": "aw:net:main:address6", "address": "fd00:7700::1/64",
			"from-pool": "aw-pd", "interface": "bridge", "advertise": "yes", "disabled": "no"}
		if got := readRows(t, bare, own("fd00:7700::1/64"))[0].Props; !maps.Equal(got, want) {
			t.Errorf("the row reads %v, want %v", got, want)
		}
	})
}

// TestLiveFromRenderedFillsEachRowOnce: a row built from two objects is filled
// after they merge, so an object that leaves disabled out never replaces
// another object's yes with the filled no, in either order.
func TestLiveFromRenderedFillsEachRowOnce(t *testing.T) {
	add := render.Object{Menu: "/ip/firewall/filter", Op: "add", Key: "rule:x",
		Props: map[string]string{"chain": "forward", "action": "drop"}}
	set := render.Object{Menu: "/ip/firewall/filter", Op: "set", Key: "rule:x",
		Props: map[string]string{"disabled": "yes"}}
	for _, objects := range [][]render.Object{{add, set}, {set, add}} {
		live := LiveFromRendered(&render.ResourceSet{Objects: objects}, "x")
		rows := mustMenu(t, &live, "/ip/firewall/filter").Rows
		if len(rows) != 1 {
			t.Fatalf("%s then %s: want one row, got %d", objects[0].Op, objects[1].Op, len(rows))
		}
		if got := rows[0].Props; got["disabled"] != "yes" || got["log"] != "no" {
			t.Errorf("%s then %s: the row reads disabled=%q log=%q, want yes and no",
				objects[0].Op, objects[1].Op, got["disabled"], got["log"])
		}
	}
	live := LiveFromRendered(&render.ResourceSet{Objects: []render.Object{{Menu: "/ip/dns/forwarders", Op: "add",
		Key: "dns:fwd:x", Props: map[string]string{"name": "x", "dns-servers": "9.9.9.9"}}}}, "x")
	if v, ok := mustMenu(t, &live, "/ip/dns/forwarders").Rows[0].Props["verify-doh-cert"]; ok {
		t.Errorf("the projected forwarder reads verify-doh-cert=%q: a projection never carries a write-only property", v)
	}
}

// forwarder is one Amberwall forwarders row, with extra properties.
func forwarder(extra map[string]string) *render.ResourceSet {
	props := map[string]string{"name": "x", "dns-servers": "9.9.9.9"}
	maps.Copy(props, extra)
	return &render.ResourceSet{Objects: []render.Object{
		{Menu: "/ip/dns/forwarders", Op: "add", Key: "dns:fwd:x", Props: props},
	}}
}

// TestAStoredRowFromBeforeAWriteOnlyPropertyWasStated is spec §3.4's stored
// side: without it, every plain-DNS household would see a phantom
// verify-doh-cert=no at its first apply after upgrading.
func TestAStoredRowFromBeforeAWriteOnlyPropertyWasStated(t *testing.T) {
	for _, c := range []struct {
		name       string
		prev, want *render.ResourceSet
		sends      map[string]string
	}{
		{"stored without it, desired no", forwarder(nil), forwarder(map[string]string{"verify-doh-cert": "no"}), nil},
		{"stored without it, desired yes", forwarder(nil), forwarder(map[string]string{"verify-doh-cert": "yes"}),
			map[string]string{"verify-doh-cert": "yes"}},
		{"stored yes, desired no", forwarder(map[string]string{"verify-doh-cert": "yes"}),
			forwarder(map[string]string{"verify-doh-cert": "no"}), map[string]string{"verify-doh-cert": "no"}},
	} {
		plan := Diff(liveOf(t, c.prev), c.want, Options{Previous: c.prev})
		if c.sends == nil {
			for _, op := range plan.Ops {
				t.Errorf("%s: unexpected operation: %s", c.name, op.Line())
			}
			continue
		}
		if len(plan.Ops) != 1 || plan.Ops[0].Kind != OpSet || !reflect.DeepEqual(plan.Ops[0].Props, c.sends) {
			t.Errorf("%s: want exactly one set sending %q, got %+v", c.name, c.sends, plan.Ops)
		}
	}
}

// TestVersionHistoryShowsANetworkHiddenSinceAnOlderVersion: an older renderer
// left hide-ssid out while a network was visible, so a version it saved never
// states it. Hiding the network since then is a change, and history says so.
// That version also predates the new time servers (ntpUpgrade) and the
// radios' new tags, so history shows those too
// (radioRetags, M5b spec §5.6, ⚑4), and nothing else.
func TestVersionHistoryShowsANetworkHiddenSinceAnOlderVersion(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	doc := preM5bIntent(t, "hap-ax3-home", "base")
	doc.Wifi.SSIDs[0].Hidden = true
	at := m.cfg.Now()
	old := storeRenderedVersion(ctx, t, st, at.Add(-time.Hour), "network", preM5bIntent(t, "hap-ax3-home", "base"),
		preM5bSet(t, "hap-ax3-home", "base"))
	cur := storeRenderedVersion(ctx, t, st, at, "network", doc, mustRender(t, doc))
	lines, err := m.VersionDiff(ctx, cur, old)
	if err != nil {
		t.Fatal(err)
	}
	hides, ntp := 0, 0
	var retags []string
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l.Detail, "/interface/wifi/configuration set ") && strings.HasSuffix(l.Detail, " hide-ssid=yes"):
			hides++
		case slices.Contains(radioRetags, l.Detail):
			retags = append(retags, l.Detail)
		case l.Detail == ntpUpgrade:
			ntp++
		default:
			t.Errorf("history line %q, want only the configurations that hide the network and the radios' new tags", l.Detail)
		}
	}
	if hides == 0 {
		t.Error("hiding a network since an older version reads as no change")
	}
	if !slices.Equal(retags, radioRetags) {
		t.Errorf("the radios' new tags in history: %q, want %q", retags, radioRetags)
	}
	if ntp != 1 {
		t.Errorf("history shows the new time servers %d times, want once", ntp)
	}
}

// fpMenu is a hand-built menu that fingerprints a and holds t out.
var fpMenu = render.Menu{Script: "/test", Props: []string{"a", "t"}, NotFingerprinted: []string{"t"}}

func TestFingerprintLeavesNotFingerprintedOut(t *testing.T) {
	x := Fingerprint(fpMenu, map[string]string{"a": "1", "t": "x"})
	y := Fingerprint(fpMenu, map[string]string{"a": "1", "t": "y"})
	none := Fingerprint(fpMenu, map[string]string{"a": "1"})
	if x != y || y != none {
		t.Errorf("t moved the fingerprint: %s, %s and %s, want one value", x, y, none)
	}
}

func TestLiveHashSeesWhatAFingerprintLeavesOut(t *testing.T) {
	liveWith := func(props map[string]string) Live {
		return Live{Menus: []MenuState{{Menu: fpMenu,
			Rows: []Row{{Ref: Ref{Kind: RefAW, Value: "x"}, ID: "*1", Props: props}}}}}
	}
	x, y := map[string]string{"a": "1", "t": "x"}, map[string]string{"a": "1", "t": "y"}
	if Fingerprint(fpMenu, x) != Fingerprint(fpMenu, y) {
		t.Fatal("Fingerprint reads t, so this test cannot tell what Hash records from a fingerprint")
	}
	if liveWith(x).Hash() == liveWith(y).Hash() {
		t.Error("two routers that differ in t hash the same: a review of one would apply to the other")
	}
	if liveWith(map[string]string{"a": "1", "zz": "1"}).Hash() != liveWith(map[string]string{"a": "1", "zz": "2"}).Hash() {
		t.Error("a key outside Props moved the hash")
	}
}

func TestLiveHashNamesItsFormat(t *testing.T) {
	// SHA-256 of no input: every earlier build's hash of an empty read.
	const unnamed = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := (Live{}).Hash(); got == unnamed {
		t.Errorf("Hash() of an empty read is %s, what every earlier build computes: the format goes first", got)
	}
}
