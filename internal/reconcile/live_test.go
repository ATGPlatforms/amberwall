package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// seedFake loads the sanitised REST captures in testdata/live into a Fake.
// A menu with no fixture stays unseeded and therefore 404s, exactly like a
// menu that does not exist on the device — which is what /interface/wifi/* is
// on an RB5009 and what /ip/kid-control is on a CHR.
func seedFake(t *testing.T, files map[string]string) *routeros.Fake {
	t.Helper()
	f := routeros.NewFake()
	for path, file := range files {
		data, err := os.ReadFile(filepath.Join("testdata", "live", file))
		if err != nil {
			t.Fatal(err)
		}
		var rows []routeros.Object
		if err := json.Unmarshal(data, &rows); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		f.Tables[path] = rows
	}
	return f
}

func liveFixture(t *testing.T) (Live, *routeros.Fake) {
	t.Helper()
	f := seedFake(t, map[string]string{
		"ip/firewall/filter": "ip-firewall-filter.json",
		"ip/dhcp-server":     "ip-dhcp-server.json",
		"interface/list":     "interface-list.json",
		"ip/kid-control":     "ip-kid-control.json",
		"ip/dns":             "ip-dns.json",
	})
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	return live, f
}

func TestReadLiveDecodesRealCaptures(t *testing.T) {
	live, f := liveFixture(t)
	st, ok := live.Menu("/ip/firewall/filter")
	if !ok {
		t.Fatal("filter menu missing")
	}
	// *5 is dynamic → dropped; the other four survive, indexed in wire order.
	if len(st.Rows) != 4 {
		t.Fatalf("rows = %d, want 4 (the dynamic row must be dropped)", len(st.Rows))
	}
	want := []struct {
		ref   string
		id    string
		index int
	}{
		{"aw:fw:in:mgmt", "*1", 0},
		{"aw:fw:in:established", "*2", 1},
		{"aw:fw:in:drop", "*3", 2},
	}
	for i, w := range want {
		if st.Rows[i].Ref.String() != w.ref || st.Rows[i].ID != w.id || st.Rows[i].Index != w.index {
			t.Errorf("row %d = %+v, want %s/%s/%d", i, st.Rows[i], w.ref, w.id, w.index)
		}
	}
	// RouterOS reports a boolean as "false" and the renderer's desired value
	// for an enabled rule is "no". Normalizing between the two is the whole
	// reason an enabled rule is not permanently dirty on every apply, and
	// only this path can show it: LiveFromRendered (diff_test.go's liveOf)
	// copies rendered props verbatim, so both of its sides are built from the
	// same strings and it can never exercise proplist → normalizeRow at all.
	// The "true" → "yes" direction is
	// TestReadLiveNormalizesRESTBooleansToYesNo's, below; every row in this
	// capture happens to be an enabled one, and a recorded router response is
	// never edited to say otherwise.
	if got := st.Rows[0].Props["disabled"]; got != "no" {
		t.Errorf("disabled = %q, want %q — the capture's raw REST value is \"false\"",
			got, "no")
	}
	// The hand-added rule carries a non-aw comment and no name → anonymous,
	// identified by its fingerprint so drift can name it stably across reboots.
	anon := st.Rows[3]
	if anon.Ref.Kind != RefAnon || anon.Ref.Value == "" {
		t.Fatalf("untagged row ref = %+v", anon.Ref)
	}
	if anon.Ref.Value != Fingerprint(st.Menu, anon.Props) {
		t.Error("anonymous ref must be the row's fingerprint")
	}
	if _, ok := anon.Props[".id"]; ok {
		t.Error(".id must never survive into Props — it changes across restarts")
	}
	if anon.Props["dynamic"] != "" {
		t.Error("skip flags must not survive into Props")
	}
	// Built-in interface lists are not Amberwall's business.
	lists, _ := live.Menu("/interface/list")
	for _, r := range lists.Rows {
		if r.Props["name"] == "all" || r.Props["name"] == "none" {
			t.Errorf("built-in list %q must be skipped", r.Props["name"])
		}
	}
	// Kid-Control cannot carry a comment: identity is the name.
	kc, _ := live.Menu("/ip/kid-control")
	if len(kc.Rows) != 1 || kc.Rows[0].Ref.Kind != RefName || kc.Rows[0].Ref.Value != "aw-kc-kids-ipad" {
		t.Errorf("kid-control rows = %+v", kc.Rows)
	}
	// Singletons collapse to one row with a singleton ref.
	dns, _ := live.Menu("/ip/dns")
	if len(dns.Rows) != 1 || dns.Rows[0].Ref.Kind != RefSingleton {
		t.Errorf("dns rows = %+v", dns.Rows)
	}
	// Menus with no fixture 404 and are skipped, not fatal.
	if _, ok := live.Menu("/interface/wifi/security"); ok {
		t.Error("an absent menu must not appear in Live")
	}
	// Exactly one print per managed menu, and always with a proplist.
	prints := 0
	for _, c := range f.Calls {
		if strings.HasPrefix(c, "print ") {
			prints++
		}
	}
	if prints != len(render.Managed()) {
		t.Errorf("prints = %d, want one per managed menu (%d)", prints, len(render.Managed()))
	}
}

func TestReadLiveProplistCoversMenuProps(t *testing.T) {
	f := seedFake(t, map[string]string{"ip/firewall/filter": "ip-firewall-filter.json"})
	menu, _ := render.MenuFor("/ip/firewall/filter")
	var got []string
	if _, err := ReadLive(context.Background(), &proplistSpy{Client: f, capture: &got}, []render.Menu{menu}); err != nil {
		t.Fatal(err)
	}
	for _, want := range append(append([]string{".id", "comment"}, menu.Props...), menu.SkipFlags...) {
		if !contains(got, want) {
			t.Errorf("proplist is missing %q", want)
		}
	}
}

// TestReadLiveAsksForAnInterfacesOwnProfiles pins the read: the three
// properties an interface can name a profile by are asked for, by their
// console names (their REST names are unmeasured — RC-29 on the bench).
func TestReadLiveAsksForAnInterfacesOwnProfiles(t *testing.T) {
	f := fakeFromSet(t, renderFixture(t, "hap-ax3-home.yaml"))
	menu, ok := render.MenuFor("/interface/wifi")
	if !ok {
		t.Fatal("no /interface/wifi menu")
	}
	var got []string
	if _, err := ReadLive(context.Background(), &proplistSpy{Client: f, capture: &got}, []render.Menu{menu}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"security", "channel", "datapath"} {
		if !contains(got, want) {
			t.Errorf("the /interface/wifi proplist is missing %q", want)
		}
	}
}

// TestAnInterfacesOwnProfilesNeverEnterDigests is the review-focus pin that
// the three values are read aside: a wifi row carrying them digests exactly
// as one without them, row by row and for the whole live set, and they land
// in Row.Profiles, never in Row.Props.
func TestAnInterfacesOwnProfilesNeverEnterDigests(t *testing.T) {
	mk := func(withProfiles bool) Live {
		set := renderFixture(t, "hap-ax3-home.yaml")
		f := fakeFromSet(t, set)
		row := routeros.Object{".id": "*w9", "name": "lab-direct", "master-interface": "wifi1",
			"security": "lab-sec", "channel": "lab-ch", "datapath": "lab-dp"}
		if !withProfiles {
			delete(row, "security")
			delete(row, "channel")
			delete(row, "datapath")
		}
		f.Tables["interface/wifi"] = append(f.Tables["interface/wifi"], row)
		live, err := ReadLive(context.Background(), f, render.Managed())
		if err != nil {
			t.Fatal(err)
		}
		return live
	}
	with, without := mk(true), mk(false)
	if with.Hash() != without.Hash() {
		t.Error("an /interface/wifi row's own profile names moved the live hash")
	}
	st, _ := with.Menu("/interface/wifi")
	var seen bool
	for _, r := range st.Rows {
		if r.Props["name"] != "lab-direct" {
			continue
		}
		seen = true
		for _, p := range []string{"security", "channel", "datapath"} {
			if _, ok := r.Props[p]; ok {
				t.Errorf("%s entered Row.Props", p)
			}
			if r.Profiles[p] == "" {
				t.Errorf("%s did not reach Row.Profiles", p)
			}
		}
		menu, _ := render.MenuFor("/interface/wifi")
		other, _ := without.Menu("/interface/wifi")
		for _, o := range other.Rows {
			if o.Props["name"] == "lab-direct" && Fingerprint(menu, r.Props) != Fingerprint(menu, o.Props) {
				t.Error("the row's fingerprint moved")
			}
		}
	}
	if !seen {
		t.Fatal("the lab-direct row was not read")
	}
	// LiveFromRendered builds rows with no Profiles at all; a Diff over one
	// must behave as it always did.
	set := renderFixture(t, "hap-ax3-home.yaml")
	projected := LiveFromRendered(set, "pin")
	if st, ok := projected.Menu("/interface/wifi"); ok {
		for _, r := range st.Rows {
			if r.Profiles != nil {
				t.Error("LiveFromRendered invented Profiles")
			}
		}
	}
	p := Diff(projected, set, Options{Previous: set, RemoveUntagged: true})
	if n := len(opsOf(p, OpRemove)); n != 0 {
		t.Errorf("a projected set diffed against itself removes %d rows", n)
	}
}

// TestReadLiveAsksForARadiosChannelValues pins the read: the three channel
// values a radio prints are asked for so the differ can tell a radio's own
// setting from its profile's.
func TestReadLiveAsksForARadiosChannelValues(t *testing.T) {
	f := fakeFromSet(t, renderFixture(t, "hap-ax3-home.yaml"))
	menu, ok := render.MenuFor("/interface/wifi")
	if !ok {
		t.Fatal("no /interface/wifi menu")
	}
	var got []string
	if _, err := ReadLive(context.Background(), &proplistSpy{Client: f, capture: &got}, []render.Menu{menu}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"channel.band", "channel.frequency", "channel.width"} {
		if !contains(got, want) {
			t.Errorf("the /interface/wifi proplist is missing %q", want)
		}
	}
}

// TestARadiosChannelValuesAreReadAside pins the live reader's split: the
// channel values a radio prints go to Row.Inherited, never Row.Props, so
// they never move a fingerprint or row digest. An empty printed value does
// not enter Inherited.
func TestARadiosChannelValuesAreReadAside(t *testing.T) {
	menu, ok := render.MenuFor("/interface/wifi")
	if !ok {
		t.Fatal("no /interface/wifi menu")
	}
	mk := func(withValues bool) Live {
		f := routeros.NewFake()
		radio := routeros.Object{".id": "*w1", "name": "wifi1", "configuration": "aw-cfg-home-5g",
			"disabled": "no", "comment": "aw:wifi:radio:5g"}
		other := routeros.Object{".id": "*w2", "name": "wifi1-guest", "master-interface": "wifi1",
			"configuration": "aw-cfg-guest-5g", "disabled": "no", "comment": "aw:wifi:if:guest:5g"}
		if withValues {
			radio["channel.band"] = bench5GHzBand
			radio["channel.frequency"] = bench5GHzFrequency
			radio["channel.width"] = bench5GHzWidth
			other["channel.frequency"] = ""
		}
		f.Tables["interface/wifi"] = []routeros.Object{radio, other}
		live, err := ReadLive(context.Background(), f, []render.Menu{menu})
		if err != nil {
			t.Fatal(err)
		}
		return live
	}
	withValues, withoutValues := mk(true), mk(false)
	withSt, _ := withValues.Menu("/interface/wifi")
	withoutSt, _ := withoutValues.Menu("/interface/wifi")
	values := []string{"channel.band", "channel.frequency", "channel.width"}
	refs := []Ref{
		{Kind: RefAW, Value: "wifi:radio:5g"},
		{Kind: RefAW, Value: "wifi:if:guest:5g"},
	}
	for _, ref := range refs {
		i := indexOfRow(withSt.Rows, ref)
		j := indexOfRow(withoutSt.Rows, ref)
		if i < 0 || j < 0 {
			t.Fatalf("row %s missing: with = %v, without = %v", ref, withSt.Rows, withoutSt.Rows)
		}
		r, o := withSt.Rows[i], withoutSt.Rows[j]
		if ref.Value == "wifi:radio:5g" {
			for _, k := range values {
				if _, ok := r.Props[k]; ok {
					t.Errorf("%s entered Row.Props", k)
				}
				if r.Inherited[k] == "" {
					t.Errorf("%s did not reach Row.Inherited", k)
				}
			}
		} else {
			if _, ok := r.Props["channel.frequency"]; ok {
				t.Error("an empty channel.frequency entered Row.Props")
			}
			if _, ok := r.Inherited["channel.frequency"]; ok {
				t.Error("an empty channel.frequency entered Row.Inherited")
			}
		}
		if got, want := Fingerprint(menu, r.Props), Fingerprint(menu, o.Props); got != want {
			t.Errorf("%s: Fingerprint moved: %s != %s", ref, got, want)
		}
		if got, want := rowDigest(menu, r.Props), rowDigest(menu, o.Props); got != want {
			t.Errorf("%s: rowDigest moved: %s != %s", ref, got, want)
		}
	}
}

type proplistSpy struct {
	routeros.Client
	capture *[]string
}

func (s *proplistSpy) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	*s.capture = opts.PropList
	return s.Client.Print(ctx, path, opts)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestLiveHashChangesOnlyForRealChanges(t *testing.T) {
	live, _ := liveFixture(t)
	base := live.Hash()
	if base == "" || len(base) != 64 {
		t.Fatalf("hash = %q", base)
	}
	if again, _ := liveFixture(t); again.Hash() != base {
		t.Error("hash must be stable across identical reads")
	}
	// An untagged addition changes the hash — this is what makes the stale
	// preview check (spec §4.3) catch a WinBox edit made during a preview.
	added := seedFake(t, map[string]string{
		"ip/firewall/filter": "ip-firewall-filter.json",
		"ip/dhcp-server":     "ip-dhcp-server.json",
		"interface/list":     "interface-list.json",
		"ip/kid-control":     "ip-kid-control.json",
		"ip/dns":             "ip-dns.json",
	})
	added.Tables["ip/firewall/filter"] = append(added.Tables["ip/firewall/filter"],
		routeros.Object{".id": "*9", "chain": "forward", "action": "drop", "dst-address": "198.51.100.5", "comment": "typed in winbox"})
	l2, err := ReadLive(context.Background(), added, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	if l2.Hash() == base {
		t.Error("adding an untagged rule must change the live hash")
	}
	// Reordering an *unordered* menu is not a change …
	shuffled := seedFake(t, map[string]string{
		"ip/firewall/filter": "ip-firewall-filter.json",
		"ip/dhcp-server":     "ip-dhcp-server.json",
		"interface/list":     "interface-list.json",
		"ip/kid-control":     "ip-kid-control.json",
		"ip/dns":             "ip-dns.json",
	})
	ls := shuffled.Tables["interface/list"]
	shuffled.Tables["interface/list"] = []routeros.Object{ls[3], ls[2], ls[1], ls[0]}
	l3, err := ReadLive(context.Background(), shuffled, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	if l3.Hash() != base {
		t.Error("reordering an unordered menu must not change the hash")
	}
	// … but reordering an ordered one is.
	reordered := seedFake(t, map[string]string{
		"ip/firewall/filter": "ip-firewall-filter.json",
		"ip/dhcp-server":     "ip-dhcp-server.json",
		"interface/list":     "interface-list.json",
		"ip/kid-control":     "ip-kid-control.json",
		"ip/dns":             "ip-dns.json",
	})
	rs := reordered.Tables["ip/firewall/filter"]
	reordered.Tables["ip/firewall/filter"] = []routeros.Object{rs[2], rs[1], rs[0], rs[3], rs[4]}
	l4, err := ReadLive(context.Background(), reordered, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	if l4.Hash() == base {
		t.Error("reordering a firewall chain must change the hash")
	}
}

func TestRefOfDesiredObjects(t *testing.T) {
	filter, _ := render.MenuFor("/ip/firewall/filter")
	user, _ := render.MenuFor("/user")
	dns, _ := render.MenuFor("/ip/dns")
	kc, _ := render.MenuFor("/ip/kid-control")
	cases := []struct {
		name string
		menu render.Menu
		obj  render.Object
		want string
	}{
		{"keyed add", filter, render.Object{Menu: "/ip/firewall/filter", Op: "add", Key: "fw:in:drop"}, "aw:fw:in:drop"},
		{"keyed user add", user, render.Object{Menu: "/user", Op: "add", Key: "user:amberwall", Props: map[string]string{"name": "amberwall"}}, "aw:user:amberwall"},
		{"targeted set", user, render.Object{Menu: "/user", Op: "set", Target: "admin"}, "name:admin"},
		{"singleton set", dns, render.Object{Menu: "/ip/dns", Op: "set"}, "singleton"},
		{"kid-control by name", kc, render.Object{Menu: "/ip/kid-control", Op: "add", Key: "kc:kids", Props: map[string]string{"name": "aw-kc-kids"}}, "name:aw-kc-kids"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := RefOf(c.menu, c.obj)
			if !ok || got.String() != c.want {
				t.Errorf("RefOf = %v/%v, want %s", got, ok, c.want)
			}
		})
	}
	if _, ok := RefOf(filter, render.Object{Op: "raw", Raw: "/certificate sign aw-rest"}); ok {
		t.Error("raw objects are take-over-only and have no ref")
	}
}

// TestReadLiveIdentifiesIPServiceByNameNotComment pins the fallback that Task
// 1's review flagged: /ip/service is declared ByComment (every RouterOS menu
// generically supports comment=), but the renderer only ever `set`s these
// fixed, RouterOS-shipped rows by name and never comment-tags them. If
// refOfLive's ByComment check were ever made terminal — returning anonymous
// the instant a row carries no aw: comment, without falling through to
// NameProp — every real /ip/service row would misclassify as a foreign
// addition on every apply. Tasks 3/6/9/12/13/20 build on this identity
// resolution holding.
func TestReadLiveIdentifiesIPServiceByNameNotComment(t *testing.T) {
	f := seedFake(t, map[string]string{"ip/service": "ip-service.json"})
	menu, _ := render.MenuFor("/ip/service")
	live, err := ReadLive(context.Background(), f, []render.Menu{menu})
	if err != nil {
		t.Fatal(err)
	}
	st, ok := live.Menu("/ip/service")
	if !ok {
		t.Fatal("service menu missing")
	}
	want := map[string]bool{"www-ssl": true, "ssh": true, "winbox": true, "api": true}
	if len(st.Rows) != len(want) {
		t.Fatalf("rows = %d, want %d", len(st.Rows), len(want))
	}
	for _, r := range st.Rows {
		name := r.Props["name"]
		if !want[name] {
			t.Errorf("unexpected service row name %q", name)
		}
		if r.Ref.Kind != RefName || r.Ref.Value != name {
			t.Errorf("service row %q: Ref = %+v, want {RefName %q} (never anonymous)", name, r.Ref, name)
		}
	}

	// The same shape of row, but comment-tagged, resolves by comment instead:
	// comment takes precedence over name whenever a ByComment menu's row
	// actually carries one.
	for name := range want {
		tagged := routeros.Object{".id": "*9", "name": name, "comment": "aw:svc:" + name}
		if got := refOfLive(menu, tagged); got.Kind != RefAW || got.Value != "svc:"+name {
			t.Errorf("comment-tagged %q row = %+v, want {aw svc:%s}", name, got, name)
		}
	}
}

// TestLiveHashChangesWhenAPropertyMutates complements
// TestLiveHashChangesOnlyForRealChanges: that test covers additions and
// reordering, this one covers the more basic case of a value edited in place
// on a row whose identity (Ref) does not change.
func TestLiveHashChangesWhenAPropertyMutates(t *testing.T) {
	live, _ := liveFixture(t)
	base := live.Hash()

	// A second, identical read hashes the same.
	if again, _ := liveFixture(t); again.Hash() != base {
		t.Fatal("identical live state must hash the same")
	}

	// Mutating one property on an otherwise stably-identified row (the
	// aw:net:main:dhcp lease) must change the hash even though the row's
	// ref — its identity — does not change.
	mutated := seedFake(t, map[string]string{
		"ip/firewall/filter": "ip-firewall-filter.json",
		"ip/dhcp-server":     "ip-dhcp-server.json",
		"interface/list":     "interface-list.json",
		"ip/kid-control":     "ip-kid-control.json",
		"ip/dns":             "ip-dns.json",
	})
	mutated.Tables["ip/dhcp-server"][0]["lease-time"] = "2d"
	lm, err := ReadLive(context.Background(), mutated, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	dhcp, _ := lm.Menu("/ip/dhcp-server")
	if len(dhcp.Rows) != 1 || dhcp.Rows[0].Ref.String() != "aw:net:main:dhcp" {
		t.Fatalf("mutation must not change the row's identity, rows = %+v", dhcp.Rows)
	}
	if lm.Hash() == base {
		t.Error("mutating a managed property must change the live hash even when the row's ref is unchanged")
	}
}

// errorInjectingClient wraps a Client and fails one path with a non-404
// error, so tests can prove ReadLive propagates a real failure instead of
// swallowing it the way it deliberately swallows routeros.IsNotFound.
type errorInjectingClient struct {
	routeros.Client
	failPath string
}

func (e *errorInjectingClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == e.failPath {
		return nil, &routeros.Error{Status: 500, Message: "Internal Server Error", Detail: "simulated failure"}
	}
	return e.Client.Print(ctx, path, opts)
}

func TestReadLivePropagatesNonNotFoundErrors(t *testing.T) {
	f := seedFake(t, map[string]string{"ip/dhcp-server": "ip-dhcp-server.json"})
	menu, _ := render.MenuFor("/ip/dhcp-server")
	ec := &errorInjectingClient{Client: f, failPath: "ip/dhcp-server"}
	_, err := ReadLive(context.Background(), ec, []render.Menu{menu})
	if err == nil {
		t.Fatal("a 500 from Print must not be swallowed like a 404")
	}
	var routerErr *routeros.Error
	if !errors.As(err, &routerErr) || routerErr.Status != 500 {
		t.Errorf("expected the underlying 500 to propagate, got %v", err)
	}
	if !strings.Contains(err.Error(), "ip/dhcp-server") {
		t.Errorf("error should name the failing menu, got %v", err)
	}
}

// TestReadLiveNeverReturnsAWriteOnlyProperty pins Row's contract that its
// Props never carries a WriteOnly property. This was previously true only by
// convention/luck: /interface/wifi/security's passphrase is documented
// "RouterOS never returns" it, but that only holds for an account without the
// "sensitive" policy — the amberwall service account is in the built-in
// "full" group, which has it, so a real read CAN return the actual
// passphrase. Fake simulates that: unlike RouterOS's real masking, it has no
// sensitive-policy concept and returns exactly the row it was seeded with, so
// this proves ReadLive itself — not RouterOS's behaviour — is what keeps a
// write-only value out of Row.Props.
func TestReadLiveNeverReturnsAWriteOnlyProperty(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/wifi/security"] = []routeros.Object{{
		".id": "*1", "comment": "aw:wifi:sec:home", "name": "aw-sec-home",
		"authentication-types": "wpa2-psk,wpa3-psk", "passphrase": "the-real-live-passphrase",
	}}
	menu, ok := render.MenuFor("/interface/wifi/security")
	if !ok {
		t.Fatal("menu not found")
	}
	live, err := ReadLive(context.Background(), f, []render.Menu{menu})
	if err != nil {
		t.Fatal(err)
	}
	st, ok := live.Menu("/interface/wifi/security")
	if !ok || len(st.Rows) != 1 {
		t.Fatalf("expected exactly one security row, got %+v", st)
	}
	if v, present := st.Rows[0].Props["passphrase"]; present {
		t.Errorf("Row.Props must never carry a write-only property, got passphrase=%q", v)
	}
	if st.Rows[0].Props["authentication-types"] != "wpa2-psk,wpa3-psk" {
		t.Errorf("stripping the write-only property must not drop the rest: %+v", st.Rows[0].Props)
	}
}

// TestReadLiveNormalizesRESTBooleansToYesNo covers a real router finding from
// Task 22's CHR rig: RouterOS's REST API returns some boolean-typed
// properties as "true"/"false" (Go/JSON style) rather than the "yes"/"no"
// console syntax the renderer always uses as its desired value — confirmed
// against a real CHR 7.24.1 for /interface/bridge's vlan-filtering,
// /ipv6/settings' disable-ipv6 and /ip/dhcp-client's
// use-peer-dns/use-peer-ntp. Without this normalization, ReadLive's raw
// "true"/"false" never equals the renderer's "yes"/"no", so changedProps
// sees permanent, phantom drift on every apply, for every profile — a class
// of bug no LiveFromRendered-backed test (diff_test.go's liveOf) can ever
// catch, since both its sides are built from the very same rendered strings.
func TestReadLiveNormalizesRESTBooleansToYesNo(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/bridge"] = []routeros.Object{
		{".id": "*1", "name": "bridge", "comment": "aw:net:bridge", "vlan-filtering": "true"},
	}
	f.Tables["ipv6/settings"] = []routeros.Object{{".id": "*2", "disable-ipv6": "false"}}
	f.Tables["ip/dhcp-client"] = []routeros.Object{
		{".id": "*3", "interface": "ether1", "comment": "aw:wan:dhcp-client", "use-peer-dns": "false", "use-peer-ntp": "false"},
	}
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	bridge, ok := live.Menu("/interface/bridge")
	if !ok || len(bridge.Rows) != 1 {
		t.Fatalf("bridge row = %+v %v", bridge, ok)
	}
	if got := bridge.Rows[0].Props["vlan-filtering"]; got != "yes" {
		t.Errorf("vlan-filtering = %q, want %q (raw REST was \"true\")", got, "yes")
	}
	settings, ok := live.Menu("/ipv6/settings")
	if !ok || len(settings.Rows) != 1 {
		t.Fatalf("ipv6/settings row = %+v %v", settings, ok)
	}
	if got := settings.Rows[0].Props["disable-ipv6"]; got != "no" {
		t.Errorf("disable-ipv6 = %q, want %q (raw REST was \"false\")", got, "no")
	}
	dhcpClient, ok := live.Menu("/ip/dhcp-client")
	if !ok || len(dhcpClient.Rows) != 1 {
		t.Fatalf("dhcp-client row = %+v %v", dhcpClient, ok)
	}
	if got := dhcpClient.Rows[0].Props["use-peer-dns"]; got != "no" {
		t.Errorf("use-peer-dns = %q, want %q (raw REST was \"false\")", got, "no")
	}
	if got := dhcpClient.Rows[0].Props["use-peer-ntp"]; got != "no" {
		t.Errorf("use-peer-ntp = %q, want %q (raw REST was \"false\")", got, "no")
	}
}

// TestReadLiveTranslatesRESTPropertyAliases covers a real router finding
// from Task 22's CHR rig: /ip/service's "address" property (the name the
// renderer stores) is reported by RouterOS's REST API under the different
// name "available-from" — and a .proplist that asks for "address" gets
// nothing back at all, the same projection rule that applies to a property
// a menu genuinely lacks. Without translating both directions, ReadLive can
// never see the value at all, so changedProps compares the renderer's
// "address" against an always-empty live[k] and reports permanent, phantom
// drift.
func TestReadLiveTranslatesRESTPropertyAliases(t *testing.T) {
	menu, ok := render.MenuFor("/ip/service")
	if !ok {
		t.Fatal("menu not found")
	}
	if got := proplist(menu); !contains(got, "available-from") || contains(got, "address") {
		t.Fatalf("proplist = %v, want the REST name %q requested instead of the console name %q", got, "available-from", "address")
	}
	f := routeros.NewFake()
	f.Tables["ip/service"] = []routeros.Object{
		{".id": "*6", "name": "www-ssl", "available-from": "192.168.88.0/24", "certificate": "aw-rest", "disabled": "false"},
	}
	live, err := ReadLive(context.Background(), f, []render.Menu{menu})
	if err != nil {
		t.Fatal(err)
	}
	st, ok := live.Menu("/ip/service")
	if !ok || len(st.Rows) != 1 {
		t.Fatalf("service rows = %+v %v", st, ok)
	}
	if got := st.Rows[0].Props["address"]; got != "192.168.88.0/24" {
		t.Errorf("address = %q, want the value read back from REST's \"available-from\"", got)
	}
	if _, present := st.Rows[0].Props["available-from"]; present {
		t.Error("the REST-only name must not also survive into Props under its own name")
	}
}

// TestLiveFromRenderedNeverMergesTwoDifferentAWKeysByName is fix round 1, item
// 3: LiveFromRendered's byName fallback exists to reunite one physical
// object's separate add+set commands (e.g. /interface/bridge: add name=bridge,
// then a later unkeyed `set bridge vlan-filtering=yes`) into the single row a
// real router would report. It must never go further than that: two objects
// that each carry their own, different aw: key are never the same row just
// because they happen to share a Target/name property — merging them would
// silently drop one identity and mix its properties into the other's.
func TestLiveFromRenderedNeverMergesTwoDifferentAWKeysByName(t *testing.T) {
	set := &render.ResourceSet{}
	set.Add("/interface/bridge", "net:bridge", map[string]string{"name": "bridge"})
	set.Add("/interface/bridge", "net:other-bridge", map[string]string{"name": "bridge"})
	live := LiveFromRendered(set, "x")
	st, ok := live.Menu("/interface/bridge")
	if !ok {
		t.Fatal("menu missing from the projection")
	}
	if len(st.Rows) != 2 {
		t.Fatalf("two differently-keyed objects that share a name must stay two rows, got %+v", st.Rows)
	}
}

// TestNormalizeRESTBoolIsScopedToDeclaredBooleanProperties covers the
// reviewer's concern (Task 22 fix round 1, review item 4a): normalizeRESTBool
// was applied to every property's value regardless of whether that property
// is actually boolean-shaped, so a name (an SSID, a device, a router
// identity) a household happens to spell "true" or "false" would be
// silently rewritten to "yes"/"no" on every read. Scoping it to
// Menu.BoolProps means only a property the menu actually declares as
// boolean-shaped is ever touched; "name" is never one of them anywhere in
// the catalogue.
func TestNormalizeRESTBoolIsScopedToDeclaredBooleanProperties(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["system/identity"] = []routeros.Object{{"name": "true"}}
	menu, ok := render.MenuFor("/system/identity")
	if !ok {
		t.Fatal("menu not found")
	}
	live, err := ReadLive(context.Background(), f, []render.Menu{menu})
	if err != nil {
		t.Fatal(err)
	}
	st, ok := live.Menu("/system/identity")
	if !ok || len(st.Rows) != 1 {
		t.Fatalf("identity row = %+v %v", st, ok)
	}
	if got := st.Rows[0].Props["name"]; got != "true" {
		t.Errorf("name = %q, want the literal value %q unchanged — only a declared boolean property may be normalized", got, "true")
	}
}

// TestReadLiveSkipsRouterOSOwnedRows: the bench ax3 (RouterOS 7.24.1) carries
// RouterOS's own "jump to kid-control rules" forward rule — not dynamic, no
// aw: tag — which the exclusive filter menu would otherwise report as
// untagged drift forever (and remove under RemoveUntagged). The reader drops
// it the same way it drops dynamic rows, so neither Diff nor the live hash
// ever sees it.
func TestReadLiveSkipsRouterOSOwnedRows(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["ip/firewall/filter"] = []routeros.Object{
		{".id": "*1", "comment": "special dummy rule to show fasttrack counters", "chain": "forward", "action": "passthrough", "dynamic": "true"},
		{".id": "*2", "comment": "jump to kid-control rules", "chain": "forward", "action": "jump", "dynamic": "false"},
		{".id": "*3", "comment": "aw:fw:in:mgmt", "chain": "input", "action": "accept", "dynamic": "false"},
		{".id": "*4", "chain": "input", "action": "accept", "src-address": "10.73.31.204", "dynamic": "false"},
	}
	menu, ok := render.MenuFor("/ip/firewall/filter")
	if !ok {
		t.Fatal("menu not found")
	}
	live, err := ReadLive(context.Background(), f, []render.Menu{menu})
	if err != nil {
		t.Fatal(err)
	}
	st, ok := live.Menu("/ip/firewall/filter")
	if !ok {
		t.Fatal("menu missing from live")
	}
	var ids []string
	for _, r := range st.Rows {
		ids = append(ids, r.ID)
	}
	if len(ids) != 2 || ids[0] != "*3" || ids[1] != "*4" {
		t.Fatalf("expected only the Amberwall row and the household's untagged row, got ids %v", ids)
	}
}

func TestReadLiveDropsTheRowsTheListSyncOwns(t *testing.T) {
	ctx := context.Background()
	c := routeros.NewFake()
	c.Tables["ip/firewall/address-list"] = []routeros.Object{
		{".id": "*1", "list": "aw-mgmt", "address": "192.168.88.10", "comment": "aw:fw:mgmt:host"},
		// M3a left these permanent; the sync owns them now, and neither the
		// differ nor the drift check may see one.
		{".id": "*2", "list": "aw-doh-resolvers", "address": "1.1.1.1"},
		{".id": "*3", "list": "aw-threat-feodo", "address": "203.0.113.9/32", "dynamic": "true"},
		{".id": "*4", "list": "aw-threat-firehol-level1", "address": "45.0.0.0/8", "dynamic": "false"},
		// A household's own list is still drift.
		{".id": "*5", "list": "my-own", "address": "198.51.100.1"},
	}
	c.Tables["ipv6/firewall/address-list"] = []routeros.Object{
		{".id": "*6", "list": "aw-doh-resolvers", "address": "2606:4700:4700::1111/128"},
	}
	live, err := ReadLive(ctx, c, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range live.Menus {
		if st.Menu.Script != "/ip/firewall/address-list" && st.Menu.Script != "/ipv6/firewall/address-list" {
			continue
		}
		for _, row := range st.Rows {
			if l := row.Props["list"]; l == "aw-doh-resolvers" || strings.HasPrefix(l, "aw-threat-") {
				t.Errorf("%s: the live reader showed a row the sync owns: %+v", st.Menu.Script, row)
			}
		}
		if st.Menu.Script == "/ip/firewall/address-list" && len(st.Rows) != 2 {
			t.Errorf("%s kept %d rows, want the management row and the household's own", st.Menu.Script, len(st.Rows))
		}
		if st.Menu.Script == "/ipv6/firewall/address-list" && len(st.Rows) != 0 {
			t.Errorf("%s kept %d rows, want none", st.Menu.Script, len(st.Rows))
		}
	}
}

// printSpy records the options of every print, keyed by menu path, so a test
// can assert what the reader asked the router for and not only what came back.
type printSpy struct {
	routeros.Client
	opts map[string]*routeros.PrintOptions
}

func (s *printSpy) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	s.opts[path] = opts
	return s.Client.Print(ctx, path, opts)
}

// TestReadLiveAsksTheAddressListMenusForStaticRowsOnly pins decision D4. The
// two address-list menus are narrowed to static rows with a .query because
// their list-sync rows are dynamic and number in the tens of thousands, and
// the reader drops every dynamic row whatsoever — but two other things have to
// hold at the same time, and each has its own way to go wrong:
//
//   - the query reaches the router on exactly those two menus. On a menu
//     without a dynamic property it would match no row at all, and the differ
//     would read every row as missing and add it all back (the trap
//     ReadQuery's own doc comment names). ip/firewall/filter is the witness:
//     one seeded row, no query, still read back.
//   - a static row the household added by hand is still read back, and still
//     reported as untagged drift by Diff. The query narrows dynamic rows and
//     nothing else about a row.
//
// The table is seeded without a "dynamic" property, which is the only way a
// test can write a static address-list row and is also how a real router
// reports one: "false" (bench ax3, 2026-09-19, the D4 probe row).
func TestReadLiveAsksTheAddressListMenusForStaticRowsOnly(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	f.Tables["ip/firewall/address-list"] = []routeros.Object{
		{".id": "*1", "list": "aw-mgmt", "address": "192.168.88.10", "comment": "aw:fw:mgmt:host"},
		{".id": "*2", "list": "my-own", "address": "198.51.100.1"},
		{".id": "*3", "list": "aw-threat-feodo", "address": "203.0.113.9/32", "dynamic": "true"},
	}
	f.Tables["ipv6/firewall/address-list"] = []routeros.Object{}
	f.Tables["ip/firewall/filter"] = []routeros.Object{
		{".id": "*4", "chain": "input", "action": "accept", "comment": "aw:fw:in:mgmt"},
	}
	spy := &printSpy{Client: f, opts: map[string]*routeros.PrintOptions{}}
	live, err := ReadLive(ctx, spy, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"ip/firewall/address-list", "ipv6/firewall/address-list"} {
		got := spy.opts[path]
		if got == nil {
			t.Fatalf("%s was never printed", path)
		}
		if !slices.Equal(got.Query, []string{"dynamic=false"}) {
			t.Errorf("%s: query = %v, want [dynamic=false]", path, got.Query)
		}
	}
	for path, got := range spy.opts {
		if path == "ip/firewall/address-list" || path == "ipv6/firewall/address-list" {
			continue
		}
		if len(got.Query) != 0 {
			t.Errorf("%s: query = %v, want none — a query on a property a menu lacks matches no row", path, got.Query)
		}
	}
	// Both static rows come back; the dynamic one does not, and never did.
	st := mustMenu(t, &live, "/ip/firewall/address-list")
	if len(st.Rows) != 2 {
		t.Fatalf("rows = %+v, want the management row and the household's own", st.Rows)
	}
	// The household's own row carries no aw: comment, so it is drift — the
	// query must not have narrowed it away, which is what an over-eager
	// filter (or a differ that treated the absent property as no match)
	// would do.
	plan := Diff(live, &render.ResourceSet{}, Options{})
	var untagged []DriftItem
	for _, d := range plan.Drift {
		if d.Kind == DriftUntagged {
			untagged = append(untagged, d)
		}
	}
	if len(untagged) != 1 || untagged[0].Menu != "/ip/firewall/address-list" ||
		untagged[0].Live["address"] != "198.51.100.1" {
		t.Fatalf("untagged drift = %+v, want the household's own address-list row", untagged)
	}
	// ip/firewall/filter asked for nothing, so it must still see its row.
	if got := mustMenu(t, &live, "/ip/firewall/filter"); len(got.Rows) != 1 {
		t.Errorf("filter rows = %+v, want the one seeded row", got.Rows)
	}
}

// TestFilterFixtureInRouterOS7241ShapeStaysDiffClean pins decision D15: the
// shape RouterOS 7.24.1 actually reports for an /ip/firewall/filter row it
// applied hap-ax3-home to, measured on the bench ax3 on 2026-09-18 and written
// up under "Does a real ax3 report disabled=no back?".
//
// 7.24.1 reports `disabled` on such a row only when the property was written
// explicitly as the row was made. Every take-over row and the pause row were
// not, so they report nothing at all — absent even when the proplist asks for
// it — and neither does RouterOS's own "jump to kid-control rules" row, which
// the fixture carries at the top of forward because the document has a
// bedtime. A rule row is the other way round: rule() writes `disabled=no` on
// every one, so 7.24.1 reports "false" there (the REST spelling the reader
// normalises back to "no").
//
// TestReadLiveDecodesRealCaptures' ip-firewall-filter.json is not that capture
// — it carries "disabled": "false" on every row, the shape 2026-09-03 assumed
// — so the two are kept side by side (D15) rather than one rewritten into the
// other, and the difference is the whole point: a fixture that reported a
// `disabled` the router never sends would let a renderer that one day wrote
// `disabled=no` on a take-over row diff clean here and re-issue that set on
// the real device on every apply, for ever, until the plan passed
// MaxSafeModeOps (the permanently dirty row the evening feared).
//
// fakeFromSet seeds every other menu with the rendered set's own rows, so the
// only shape under test is the filter menu's, and the read has to do the work:
// the fixture is JSON sentences on the wire, not reconciled Rows.
func TestFilterFixtureInRouterOS7241ShapeStaysDiffClean(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	data, err := os.ReadFile(filepath.Join("testdata", "live", "ip-firewall-filter-7.24.1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []routeros.Object
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatalf("ip-firewall-filter-7.24.1.json: %v", err)
	}
	f.Tables["ip/firewall/filter"] = rows

	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	// The rows must have survived the read — a menu that came back empty
	// would make the diff below clean for the wrong reason. Every fixture row
	// but RouterOS's jump row (SystemComments) is one the renderer emitted.
	want := 0
	for _, o := range set.Objects {
		if o.Menu == "/ip/firewall/filter" {
			want++
		}
	}
	if got := mustMenu(t, &live, "/ip/firewall/filter"); len(got.Rows) != want {
		t.Fatalf("filter rows = %d, want %d: the fixture's rows, less RouterOS's own jump row", len(got.Rows), want)
	}

	plan := Diff(live, set, Options{Previous: set})
	for _, op := range plan.Ops {
		if op.Menu == "/ip/firewall/filter" {
			t.Errorf("op against a router already in the rendered state: %s", op.Line())
		}
	}
	for _, d := range plan.Drift {
		if d.Menu == "/ip/firewall/filter" {
			t.Errorf("drift against a router already in the rendered state: %+v", d)
		}
	}
}

// TestPooledAddressKeepsTheInterfaceIDAndLength: pooledAddress clears the
// prefix and keeps the interface ID and the length RouterOS reports, a /56
// as well as a /64. Anything but an IPv6 prefix comes back as it is.
func TestPooledAddressKeepsTheInterfaceIDAndLength(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"fd00:7700::1/64", "::1/64"},
		{"2001:db8:200::1/64", "::1/64"},
		{"fd00:7700::2/64", "::2/64"},
		{"::1/64", "::1/64"},
		{"fd00:7700::1/56", "::1/56"},
		{"fd00:7700:0:1::1/56", "::1:0:0:0:1/56"},
		{"192.168.88.1/24", "192.168.88.1/24"},
		{"", ""},
		{"garbage", "garbage"},
	} {
		if got := pooledAddress(c.in); got != c.want {
			t.Errorf("pooledAddress(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
