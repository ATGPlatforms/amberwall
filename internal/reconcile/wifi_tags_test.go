package reconcile

import (
	"context"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestReadLiveTreatsAWiFiTagFromAnotherMenuAsForeign is bench finding 31.
// RouterOS reports a Wi-Fi row that uses a profile with that profile's
// comment when the row has none of its own, and gives no sign that it did:
// a household's own configuration on Amberwall's channel profile read back
// as comment=aw:wifi:ch:2g (bench 2026-09-27, A4). Each Wi-Fi menu's own
// rows use their own key namespaces, so a key from another menu's namespace
// is a profile's, never the row's, and the row is read by its name.
func TestReadLiveTreatsAWiFiTagFromAnotherMenuAsForeign(t *testing.T) {
	own := map[string][]string{
		"/interface/wifi/channel":       {"wifi:ch:"},
		"/interface/wifi/security":      {"wifi:sec:"},
		"/interface/wifi/datapath":      {"wifi:dp:"},
		"/interface/wifi/configuration": {"wifi:cfg:", "wifi:idle:"},
		"/interface/wifi":               {"wifi:radio:", "wifi:if:"},
	}
	namespaces := []string{"wifi:ch:", "wifi:sec:", "wifi:dp:", "wifi:cfg:", "wifi:idle:", "wifi:radio:", "wifi:if:"}
	cases := 0
	for script, mine := range own {
		menu, ok := render.MenuFor(script)
		if !ok {
			t.Fatalf("%s is not a managed menu", script)
		}
		for _, ns := range namespaces {
			f := routeros.NewFake()
			f.Tables[menu.Path] = []routeros.Object{{".id": "*1", "name": "x", "comment": "aw:" + ns + "k"}}
			live, err := ReadLive(context.Background(), f, []render.Menu{menu})
			if err != nil {
				t.Fatal(err)
			}
			st := mustMenu(t, &live, script)
			if len(st.Rows) != 1 {
				t.Fatalf("%s: rows = %+v, want one", script, st.Rows)
			}
			want := Ref{Kind: RefName, Value: "x"}
			if slices.Contains(mine, ns) {
				want = Ref{Kind: RefAW, Value: ns + "k"}
			}
			if got := st.Rows[0].Ref; got != want {
				t.Errorf("%s, comment aw:%sk: Ref = %+v, want %+v", script, ns, got, want)
			}
			cases++
		}
	}
	if cases != 35 {
		t.Fatalf("checked %d cases, want 35: five menus, seven namespaces", cases)
	}
	// A menu that declares no namespaces keeps every aw: key as its own.
	filter, _ := render.MenuFor("/ip/firewall/filter")
	if got := refOfLive(filter, routeros.Object{".id": "*2", "comment": "aw:wifi:ch:2g"}); got != (Ref{Kind: RefAW, Value: "wifi:ch:2g"}) {
		t.Errorf("a filter rule tagged aw:wifi:ch:2g reads %+v, want it read as Amberwall's", got)
	}
}

// TestReadLiveNeverTakesAVirtualAPForAPhysicalRadio is finding 31's last
// path. Only a physical radio carries a wifi:radio: key (render's wifi.go
// sets it on the radio by name), and a physical radio has no
// master-interface. A row that has one is not Amberwall's radio, whatever its
// comment says, and is read by its name. Read through ReadLive, so the
// master-interface the check needs must be in the menu's proplist.
func TestReadLiveNeverTakesAVirtualAPForAPhysicalRadio(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/wifi"] = []routeros.Object{
		// A virtual AP carrying a radio's key.
		{".id": "*D", "name": "bench-probe-v", "master-interface": "wifi2", "comment": "aw:wifi:radio:2g"},
		// The physical radio itself.
		{".id": "*3", "name": "wifi2", "comment": "aw:wifi:radio:2g"},
		// Amberwall's own virtual AP.
		{".id": "*B", "name": "wifi2-guest", "master-interface": "wifi2", "comment": "aw:wifi:if:guest:2g"},
		// A physical radio last applied before M5b, which keyed it wifi:if:.
		{".id": "*2", "name": "wifi1", "comment": "aw:wifi:if:home:5g"},
	}
	menu, _ := render.MenuFor("/interface/wifi")
	live, err := ReadLive(context.Background(), f, []render.Menu{menu})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Ref{
		"*D": {Kind: RefName, Value: "bench-probe-v"},
		"*3": {Kind: RefAW, Value: "wifi:radio:2g"},
		"*B": {Kind: RefAW, Value: "wifi:if:guest:2g"},
		"*2": {Kind: RefAW, Value: "wifi:if:home:5g"},
	}
	st := mustMenu(t, &live, "/interface/wifi")
	if len(st.Rows) != len(want) {
		t.Fatalf("rows = %+v, want %d", st.Rows, len(want))
	}
	for _, r := range st.Rows {
		if r.Ref != want[r.ID] {
			t.Errorf("%s (%s): Ref = %+v, want %+v", r.ID, r.Props["name"], r.Ref, want[r.ID])
		}
	}
}

// TestDiffLeavesAHouseholdNetworkOnAmberwallProfiles is finding 31 end to
// end, with the bench's own rows (2026-09-27, A4.3b, trimmed to the product's
// proplist). The household's network bench-probe-radio uses Amberwall's
// channel, security and datapath profiles, and the virtual AP bench-probe-v
// uses that network on wifi2, a radio Amberwall sets up. RouterOS reports
// both with the channel profile's comment. Both are the household's
// additions, so both are drift, and each stays unless the household asks:
// "Also remove anything that was added" removes the virtual AP, then the
// configuration. Launch-safety spec O4's Wi-Fi rule: while the virtual AP
// stays, ignored, the configuration it uses stays too, and once the virtual
// AP is gone, it goes.
func TestDiffLeavesAHouseholdNetworkOnAmberwallProfiles(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	f.Tables["interface/wifi/configuration"] = append(f.Tables["interface/wifi/configuration"], routeros.Object{
		".id": "*7", "channel": "aw-ch-2g", "comment": "aw:wifi:ch:2g", "country": "United Kingdom",
		"datapath": "aw-dp-home", "hide-ssid": "true", "mode": "ap", "name": "bench-probe-radio",
		"security": "aw-sec-home", "ssid": "aw-lab-probe"})
	f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"], routeros.Object{
		".id": "*D", "comment": "aw:wifi:ch:2g", "configuration": "bench-probe-radio", "disabled": "true",
		"master-interface": "wifi2", "name": "bench-probe-v"})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}

	p := Diff(live, set, Options{Previous: set})
	if rems := opsOf(p, OpRemove); len(rems) != 0 {
		t.Errorf("the household's own rows must stay unless they ask: removes = %+v", rems)
	}
	for _, o := range p.Ops {
		if o.ID == "*7" || o.ID == "*D" {
			t.Errorf("an operation touches the household's row: %+v", o)
		}
	}
	var added []DriftItem
	for _, d := range p.Drift {
		if d.Kind == DriftUntagged {
			added = append(added, d)
		}
	}
	if len(added) != 2 || added[0].Menu != "/interface/wifi/configuration" || added[0].Name != "bench-probe-radio" ||
		added[1].Menu != "/interface/wifi" || added[1].Name != "bench-probe-v" {
		t.Fatalf("want two additions, the configuration bench-probe-radio and the virtual AP bench-probe-v: %+v", added)
	}

	// "Also remove anything that was added" removes the virtual AP, then the
	// configuration it used.
	p = Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	var removed []string
	for _, o := range opsOf(p, OpRemove) {
		removed = append(removed, o.ID)
	}
	if want := []string{"*D", "*7"}; !slices.Equal(removed, want) {
		t.Errorf("removes = %q, want the virtual AP, then the configuration: %q", removed, want)
	}

	// While the virtual AP stays, ignored, the configuration it uses stays too.
	ignoreAP := []Ignore{{ID: 1, Menu: "/interface/wifi", Fingerprint: added[1].Fingerprint}}
	p = Diff(live, set, Options{Previous: set, Ignores: ignoreAP, RemoveUntagged: true})
	if rems := opsOf(p, OpRemove); len(rems) != 0 {
		t.Errorf("removes = %+v, want none while the ignored bench-probe-v uses bench-probe-radio", rems)
	}

	// Once the virtual AP is gone, the configuration goes, and the review
	// names it by its own properties.
	f.Tables["interface/wifi"] = slices.DeleteFunc(f.Tables["interface/wifi"],
		func(o routeros.Object) bool { return o[".id"] == "*D" })
	live, err = ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	p = Diff(live, set, Options{Previous: set, RemoveUntagged: true})
	rems := opsOf(p, OpRemove)
	if len(rems) != 1 || rems[0].ID != "*7" || rems[0].Ref != "name:bench-probe-radio" {
		t.Fatalf("removes = %+v, want the configuration bench-probe-radio alone", rems)
	}
	want := "Remove the Wi-Fi network someone added outside Amberwall: 'bench-probe-radio' called 'aw-lab-probe'"
	if got := Describe(p, loadDoc(t, "hap-ax3-home.yaml"))[0].Text; got != want {
		t.Errorf("review line = %q, want %q", got, want)
	}
}
