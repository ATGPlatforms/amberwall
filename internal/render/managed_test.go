package render

import (
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// TestManagedCoversEveryRenderedMenu is the contract that keeps the catalogue
// and the renderer from drifting apart: every menu the renderer emits for a
// committed intent fixture is either managed or explicitly take-over-only, and
// every property it emits there is declared in that menu's Props (which becomes
// the live reader's .proplist — an undeclared property is invisible to the
// differ, so a change to it would silently never apply).
func TestManagedCoversEveryRenderedMenu(t *testing.T) {
	for _, fixture := range []string{"hap-ax3-home.yaml", "rb5009-home.yaml", "chr-ci.yaml"} {
		set, err := Render(loadDoc(t, fixture), testParams)
		if err != nil {
			t.Fatalf("%s: %v", fixture, err)
		}
		for _, o := range set.Objects {
			if o.Op == "raw" {
				continue
			}
			if TakeoverOnly(o.Menu) {
				continue
			}
			m, ok := MenuFor(o.Menu)
			if !ok {
				t.Errorf("%s: menu %q is rendered but neither managed nor take-over-only", fixture, o.Menu)
				continue
			}
			for prop := range o.Props {
				if !contains(m.Props, prop) {
					t.Errorf("%s: %s emits %q, which is not in Managed()'s Props", fixture, o.Menu, prop)
				}
			}
			if o.Key != "" && m.Identity == ByComment && !contains(m.Props, "comment") {
				t.Errorf("%s: %s is keyed but does not declare the comment property", fixture, o.Menu)
			}
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestManagedTableIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for i, m := range Managed() {
		if seen[m.Script] {
			t.Errorf("duplicate menu %q", m.Script)
		}
		seen[m.Script] = true
		if m.Path != strings.TrimPrefix(m.Script, "/") {
			t.Errorf("%s: Path = %q", m.Script, m.Path)
		}
		if Order(m.Script) != i {
			t.Errorf("%s: Order = %d, want %d", m.Script, Order(m.Script), i)
		}
		if m.Identity == Singleton && m.NameProp != "" {
			t.Errorf("%s: singleton menus have no name property", m.Script)
		}
		if m.Identity == ByName && m.NameProp == "" {
			t.Errorf("%s: ByName needs a NameProp", m.Script)
		}
		if !sort.StringsAreSorted(m.Props) {
			t.Errorf("%s: Props must be sorted for reviewability: %v", m.Script, m.Props)
		}
		for _, w := range m.WriteOnly {
			if !contains(m.Props, w) {
				t.Errorf("%s: WriteOnly %q is not in Props", m.Script, w)
			}
		}
		for _, n := range m.NeverSet {
			if !contains(m.Props, n) {
				t.Errorf("%s: NeverSet %q is not in Props", m.Script, n)
			}
		}
		for _, b := range m.BoolProps {
			if !contains(m.Props, b) {
				t.Errorf("%s: BoolProps %q is not in Props", m.Script, b)
			}
		}
		for canonical := range m.RESTAlias {
			if !contains(m.Props, canonical) {
				t.Errorf("%s: RESTAlias %q is not in Props", m.Script, canonical)
			}
		}
		if m.ExclusiveUnder != "" && !contains(m.Props, m.ExclusiveUnder) {
			t.Errorf("%s: ExclusiveUnder %q is not in Props", m.Script, m.ExclusiveUnder)
		}
	}
	if Order("/no/such/menu") != -1 {
		t.Error("Order of an unmanaged menu must be -1")
	}
}

// TestInheritedPropertiesAreNeverRendered pins properties the live reader
// keeps out of Props: they cannot be both rendered and inherited. The radio's
// channel values are the ones RouterOS prints from its channel profile when
// the radio sets none.
func TestInheritedPropertiesAreNeverRendered(t *testing.T) {
	for _, m := range Managed() {
		for _, p := range m.Inherited {
			if contains(m.Props, p) {
				t.Errorf("%s: Inherited %q is also in Props", m.Script, p)
			}
			if contains(m.ProfileRefs, p) {
				t.Errorf("%s: Inherited %q is also in ProfileRefs", m.Script, p)
			}
		}
	}
	wifi, ok := MenuFor("/interface/wifi")
	if !ok {
		t.Fatal("no /interface/wifi menu")
	}
	want := []string{"channel.band", "channel.frequency", "channel.width"}
	if !slices.Equal(wifi.Inherited, want) {
		t.Errorf("/interface/wifi Inherited = %v, want %v", wifi.Inherited, want)
	}
}

// TestManagedOrderIsApplyOrder pins spec §4.2's menu order: structural objects
// first, services and users last, so nothing is configured before the thing it
// references exists and management access is the last thing touched.
func TestManagedOrderIsApplyOrder(t *testing.T) {
	before := func(a, b string) {
		t.Helper()
		if Order(a) < 0 || Order(b) < 0 {
			t.Fatalf("unmanaged menu in order assertion: %s / %s", a, b)
		}
		if Order(a) >= Order(b) {
			t.Errorf("%s must be applied before %s", a, b)
		}
	}
	before("/interface/list", "/interface/bridge")
	before("/interface/bridge", "/interface/vlan")
	before("/interface/vlan", "/ip/address")
	before("/ip/address", "/ip/dhcp-server")
	before("/ip/dhcp-server", "/ip/dns")
	before("/ip/dns", "/ip/firewall/address-list")
	before("/ip/firewall/address-list", "/ip/firewall/raw")
	before("/ip/firewall/raw", "/ip/firewall/filter")
	before("/ip/firewall/filter", "/ip/firewall/nat")
	before("/ip/firewall/nat", "/interface/wifi/channel")
	before("/interface/wifi/channel", "/interface/wifi")
	before("/interface/wifi", "/ip/service")
	before("/ip/service", "/user")
}

// TestManagedMutationIsIsolated: Managed() hands out a deep copy, so a caller
// that trims a proplist cannot corrupt every later reader in the process.
func TestManagedMutationIsIsolated(t *testing.T) {
	first := Managed()[0]
	first.Props[0] = "mutated"
	first.Script = "mutated"
	if Managed()[0].Props[0] == "mutated" || Managed()[0].Script == "mutated" {
		t.Error("Managed() leaked its backing table")
	}
	// SkipLists is a slice like the others, and only the two address-list
	// menus carry one — so it is MenuFor that has to hand out the copy.
	// Written straight into index 0: appending first would reallocate this
	// two-element slice (cloneStrings hands out cap == len) and the write
	// would land in the copy instead of the catalogue's own array, so the
	// assertion below would hold even with no clone at all.
	m, _ := MenuFor("/ip/firewall/address-list")
	m.SkipLists[0] = "aw-tampered"
	if again, _ := MenuFor("/ip/firewall/address-list"); again.SkipsList("aw-tampered") {
		t.Error("MenuFor() leaked its backing table")
	}
	// ReadQuery is the same shape again, on the same two menus: a clone that
	// shared the slice would let one caller rewrite the query every later
	// reader sends.
	m, _ = MenuFor("/ip/firewall/address-list")
	if len(m.ReadQuery) != 1 {
		t.Fatalf("the address-list menu carries ReadQuery %v, want the one query word", m.ReadQuery)
	}
	m.ReadQuery[0] = "dynamic=true"
	if again, _ := MenuFor("/ip/firewall/address-list"); again.ReadQuery[0] != "dynamic=false" {
		t.Error("MenuFor() leaked its ReadQuery backing array")
	}
}

// TestKidControlMenusOwnTheirOwnRows pins the ByName ownership marker: since
// /ip/kid-control and /ip/kid-control/device can carry no aw: comment at all
// (Task 19 spike S3), Amberwall's own rows are recognised by a name-shaped
// prefix instead — /ip/kid-control name=aw-kc-<key>, /ip/kid-control/device
// user=aw-kc-<key> (rendered as such in firewall.go's Kid-Control loop). A
// family member's own schedule, entered by hand, never carries that prefix.
func TestKidControlMenusOwnTheirOwnRows(t *testing.T) {
	kc, _ := MenuFor("/ip/kid-control")
	if !kc.Owns(map[string]string{"name": "aw-kc-kids-ipad"}) {
		t.Error("/ip/kid-control must own a row it rendered")
	}
	if kc.Owns(map[string]string{"name": "bedtime"}) {
		t.Error("/ip/kid-control must not own a family member's own schedule")
	}
	dev, _ := MenuFor("/ip/kid-control/device")
	if !dev.Owns(map[string]string{"name": "kids-ipad", "user": "aw-kc-kids-ipad"}) {
		t.Error("/ip/kid-control/device must own a row it rendered")
	}
	if dev.Owns(map[string]string{"name": "kids-ipad", "user": "kid1"}) {
		t.Error("/ip/kid-control/device must not own a foreign device binding")
	}
	// A ByComment menu has no ownership marker at all — even one with a
	// "name" property of its own (/user) must never report ownership by name.
	user, _ := MenuFor("/user")
	if user.Owns(map[string]string{"name": "aw-kc-kids-ipad"}) {
		t.Error("a ByComment menu must never report ownership by name")
	}
}

// TestOnlyAVirtualAPOnARadioAmberwallSetsUpHangsUnderIt pins
// /interface/wifi's ExclusiveUnder. A virtual AP names its radio in
// master-interface, and hangs under it only when Amberwall sets that radio
// up. A physical radio names none, so it hangs under nothing, even beside a
// row with no name, and a menu without the rule hangs nothing under anything.
func TestOnlyAVirtualAPOnARadioAmberwallSetsUpHangsUnderIt(t *testing.T) {
	wifi, _ := MenuFor("/interface/wifi")
	if wifi.ExclusiveUnder != "master-interface" {
		t.Fatalf("/interface/wifi ExclusiveUnder = %q, want master-interface", wifi.ExclusiveUnder)
	}
	setUp := map[string]bool{"wifi1": true, "wifi2": true}
	if !wifi.HangsUnder(map[string]string{"name": "aw-lab-h1", "master-interface": "wifi2"}, setUp) {
		t.Error("a virtual AP on a radio Amberwall sets up must hang under it")
	}
	if wifi.HangsUnder(map[string]string{"name": "lab-6g-guest", "master-interface": "wifi3"}, setUp) {
		t.Error("a virtual AP on a radio Amberwall leaves as it is must hang under nothing")
	}
	if wifi.HangsUnder(map[string]string{"name": "wifi3"}, map[string]bool{"": true, "wifi1": true}) {
		t.Error("a physical radio must hang under nothing")
	}
	user, _ := MenuFor("/user")
	if user.HangsUnder(map[string]string{"name": "guest-admin"}, map[string]bool{"": true, "guest-admin": true}) {
		t.Error("a menu without ExclusiveUnder must hang nothing under anything")
	}
}

// TestOrderedMenusAreExactlyTheRuleChains: only menus where RouterOS evaluates
// rows top-down carry Ordered, because ordering costs a move op and an order
// drift kind (spec §6).
func TestOrderedMenusAreExactlyTheRuleChains(t *testing.T) {
	var got []string
	for _, m := range Managed() {
		if m.Ordered {
			got = append(got, m.Script)
		}
	}
	want := []string{"/ip/firewall/raw", "/ip/firewall/filter", "/ip/firewall/nat", "/ipv6/firewall/filter", "/ip/kid-control"}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ordered menus = %v, want %v", got, want)
	}
}

// TestSkippedRouterOSOwnedRows covers a real bench finding (M2a acceptance,
// spare hAP ax3, RouterOS 7.24.1): the moment Kid-Control has a rule,
// RouterOS itself inserts a non-dynamic forward-chain rule commented "jump to
// kid-control rules" (action=jump jump-target=kid-control). It carries no aw:
// tag and is not dynamic, so without an explicit rule the exclusive
// /ip/firewall/filter menu reported it as untagged drift on every check, and
// a re-assert with "Also remove anything that was added" would have deleted
// the rule Kid-Control depends on.
func TestSkippedRouterOSOwnedRows(t *testing.T) {
	m, ok := MenuFor("/ip/firewall/filter")
	if !ok {
		t.Fatal("menu not found")
	}
	if !m.Skipped(map[string]string{"comment": "jump to kid-control rules", "chain": "forward", "action": "jump"}) {
		t.Error("RouterOS's own Kid-Control jump rule must be skipped")
	}
	if m.Skipped(map[string]string{"comment": "aw:fw:in:mgmt", "chain": "input"}) {
		t.Error("an Amberwall row must not be skipped")
	}
	if m.Skipped(map[string]string{"comment": "", "chain": "input", "action": "accept"}) {
		t.Error("an untagged household rule is drift, not a RouterOS-owned row")
	}
	for _, other := range Managed() {
		if other.Script != "/ip/firewall/filter" && len(other.SystemComments) != 0 {
			t.Errorf("%s: SystemComments is pinned to the menus RouterOS is known to write into; add a bench note before widening it", other.Script)
		}
	}
}

func TestTheAddressListMenusSkipTheListsTheSyncOwns(t *testing.T) {
	// The list sync owns every row in aw-doh-resolvers and in any aw-threat-*
	// list, on both families (spec §5). The live reader must drop them before
	// the differ or the drift check ever sees one — dynamic or not, because
	// an M3a install's rows are permanent and a half-migrated router would
	// otherwise report sixty thousand untagged rows as drift.
	//
	// The names are written out here rather than imported: render may not
	// import internal/feeds (the graph runs the other way), so this test is
	// what keeps feeds.ThreatListPrefix and feeds.ResolverListName in step
	// with the menus that skip them.
	for _, script := range []string{"/ip/firewall/address-list", "/ipv6/firewall/address-list"} {
		m, ok := MenuFor(script)
		if !ok {
			t.Fatalf("%s is not a managed menu", script)
		}
		for _, c := range []struct {
			list string
			want bool
		}{
			{"aw-doh-resolvers", true},
			{"aw-threat-feodo", true},
			{"aw-threat-firehol-level1", true},
			{"aw-threat-", true},
			// Amberwall's own rendered lists are NOT skipped: the renderer
			// owns every row in them and drift on one is real.
			{"aw-mgmt", false},
			{"aw-bad-ipv6", false},
			{"aw-portscan", false},
			{"aw-dev-phone", false},
			{"", false},
			// A household's own list is not skipped either; an untagged row
			// in it is drift, exactly as it was.
			{"my-list", false},
			{"aw-threatening", false},
		} {
			if got := m.SkipsList(c.list); got != c.want {
				t.Errorf("%s: SkipsList(%q) = %v, want %v", script, c.list, got, c.want)
			}
		}
	}
	// No other managed menu skips anything: SkipLists is meaningless on a
	// menu with no list property, and a stray entry would silently hide rows.
	for _, m := range Managed() {
		if len(m.SkipLists) > 0 && !strings.HasSuffix(m.Script, "/address-list") {
			t.Errorf("%s carries SkipLists %v", m.Script, m.SkipLists)
		}
	}
}

// TestReadQueryIsExactlyTheTwoAddressListMenus pins decision D4's scope, and
// with it the hazard ReadQuery's own doc comment names: RouterOS treats a
// .query word on a property a menu does not have as matching nothing, so a
// query set here on the wrong menu would make the differ read every row of
// that menu as missing and add them all back. The two address-list menus are
// the only ones whose dynamic rows number in the tens of thousands (their
// list-sync rows, spec §5), which is the whole reason D4 narrows these two and
// nothing else.
func TestReadQueryIsExactlyTheTwoAddressListMenus(t *testing.T) {
	for _, m := range Managed() {
		var want []string
		switch m.Script {
		case "/ip/firewall/address-list", "/ipv6/firewall/address-list":
			want = []string{"dynamic=false"}
		}
		if !slices.Equal(m.ReadQuery, want) {
			t.Errorf("%s: ReadQuery = %v, want %v", m.Script, m.ReadQuery, want)
		}
		// The property a query names must be one the menu actually has — a
		// SkipFlag like "dynamic" or a declared property. Anything else is a
		// query that matches no row at all.
		for _, word := range m.ReadQuery {
			key, _, _ := strings.Cut(word, "=")
			if !contains(m.Props, key) && !contains(m.SkipFlags, key) {
				t.Errorf("%s: ReadQuery %q names no property the menu has", m.Script, word)
			}
		}
	}
}

// managedMenus is how many menus Managed() lists. A walk over the catalogue
// that visits fewer checks less than it says it does.
const managedMenus = 48

// TestClearingFieldsAreWellFormed holds the three clearing fields (M5b spec
// §3.3) to the rules that keep a clear from misfiring.
func TestClearingFieldsAreWellFormed(t *testing.T) {
	visited := 0
	for _, m := range Managed() {
		visited++
		if !sort.StringsAreSorted(m.Unsettable) {
			t.Errorf("%s: Unsettable must be sorted: %v", m.Script, m.Unsettable)
		}
		if !sort.StringsAreSorted(m.NotFingerprinted) {
			t.Errorf("%s: NotFingerprinted must be sorted: %v", m.Script, m.NotFingerprinted)
		}
		if m.Identity == Singleton && len(m.Unsettable) > 0 {
			t.Errorf("%s: a singleton has no row to unset on, but Unsettable is %v", m.Script, m.Unsettable)
		}
		for _, p := range m.Unsettable {
			if !contains(m.Props, p) {
				t.Errorf("%s: Unsettable %q is not in Props", m.Script, p)
			}
			if _, ok := m.AbsentMeans[p]; ok {
				t.Errorf("%s: %q is both Unsettable and in AbsentMeans: once cleared it would read as a value", m.Script, p)
			}
			if _, ok := m.RESTAlias[p]; ok {
				t.Errorf("%s: Unsettable %q has a REST alias", m.Script, p)
			}
			if m.IsWriteOnly(p) || m.IsNeverSet(p) {
				t.Errorf("%s: Unsettable %q is WriteOnly or NeverSet", m.Script, p)
			}
		}
		for _, p := range m.NotFingerprinted {
			if !contains(m.Props, p) {
				t.Errorf("%s: NotFingerprinted %q is not in Props", m.Script, p)
			}
		}
		absent := make([]string, 0, len(m.AbsentMeans))
		for p := range m.AbsentMeans {
			absent = append(absent, p)
		}
		sort.Strings(absent)
		for _, p := range absent {
			if !contains(m.Props, p) {
				t.Errorf("%s: AbsentMeans %q is not in Props", m.Script, p)
			}
			if _, ok := m.RESTAlias[p]; ok {
				t.Errorf("%s: AbsentMeans %q has a REST alias", m.Script, p)
			}
			if m.IsNeverSet(p) {
				t.Errorf("%s: AbsentMeans %q is NeverSet", m.Script, p)
			}
			if m.AbsentMeans[p] == "" {
				t.Errorf("%s: AbsentMeans %q is \"\": an absent key already compares as \"\"", m.Script, p)
			}
			if m.AbsentMeans[p] == NotSet {
				t.Errorf("%s: AbsentMeans %q is the NotSet marker, which no read returns", m.Script, p)
			}
		}
	}
	if visited < managedMenus {
		t.Fatalf("visited %d menus, want at least %d", visited, managedMenus)
	}
}

// TestUnsettableIsExactlyWhatTheCHRProved: each entry is a property whose
// clearing form, "!prop" inside a set, a CHR has shown RouterOS honours. A
// clear RouterOS cannot do, it ignores without an error.
func TestUnsettableIsExactlyWhatTheCHRProved(t *testing.T) {
	want := map[string][]string{
		"/ip/firewall/filter": {"dst-address", "dst-address-list", "dst-port", "in-interface-list", "protocol",
			"src-address-list", "time"},
		"/ip/dns/static":                {"forward-to"},
		"/interface/wifi/channel":       {"frequency"},
		"/interface/wifi/datapath":      {"vlan-id"},
		"/interface/wifi/configuration": {"tx-power"},
	}
	visited := 0
	for _, m := range Managed() {
		visited++
		if !slices.Equal(m.Unsettable, want[m.Script]) {
			t.Errorf("%s: Unsettable = %v, want %v. A new entry needs its clear proven on a CHR first, in "+
				"internal/reconcile/clearing_integration_test.go", m.Script, m.Unsettable, want[m.Script])
		}
	}
	if visited < managedMenus {
		t.Fatalf("visited %d menus, want at least %d", visited, managedMenus)
	}
}

func TestCloneCopiesTheClearingFields(t *testing.T) {
	m := Menu{Unsettable: []string{"a"}, AbsentMeans: map[string]string{"b": "no"}, NotFingerprinted: []string{"c"},
		KeyPrefixes: []string{"d:"}, KeyNeverWith: map[string]string{"e:": "f"}}
	c := m.clone()
	c.Unsettable[0] = "x"
	c.AbsentMeans["b"] = "x"
	c.NotFingerprinted[0] = "x"
	c.KeyPrefixes[0] = "x"
	c.KeyNeverWith["e:"] = "x"
	if m.Unsettable[0] != "a" {
		t.Error("writing the clone's Unsettable wrote the original's")
	}
	if m.AbsentMeans["b"] != "no" {
		t.Error("writing the clone's AbsentMeans wrote the original's")
	}
	if m.NotFingerprinted[0] != "c" {
		t.Error("writing the clone's NotFingerprinted wrote the original's")
	}
	if m.KeyPrefixes[0] != "d:" {
		t.Error("writing the clone's KeyPrefixes wrote the original's")
	}
	if m.KeyNeverWith["e:"] != "f" {
		t.Error("writing the clone's KeyNeverWith wrote the original's")
	}
}

// TestWifiKeysStayInsideTheirMenusNamespaces pins the declarations refOfLive
// trusts (bench finding 31). Every key rendered into a menu that declares
// KeyPrefixes starts with one of them, every declared prefix is rendered
// somewhere, and no row rendered under a KeyNeverWith prefix has that
// property. A key outside its menu's list would read back as somebody else's
// row: drift on every router, and the next apply would add the row again.
func TestWifiKeysStayInsideTheirMenusNamespaces(t *testing.T) {
	var sets []*ResourceSet
	for _, fixture := range []string{"hap-ax3-home.yaml", "rb5009-home.yaml", "chr-ci.yaml"} {
		set, err := Render(loadDoc(t, fixture), testParams)
		if err != nil {
			t.Fatalf("%s: %v", fixture, err)
		}
		sets = append(sets, set)
	}
	// No Wi-Fi networks at all: each radio is stated off, on its idle
	// configuration, the one place a wifi:idle: key is rendered.
	bare := loadDoc(t, "hap-ax3-home.yaml")
	bare.Wifi.SSIDs = nil
	set, err := Render(bare, testParams)
	if err != nil {
		t.Fatalf("no networks: %v", err)
	}
	sets = append(sets, set)

	seen := map[string]int{}
	for _, set := range sets {
		for _, o := range set.Objects {
			m, ok := MenuFor(o.Menu)
			if !ok || len(m.KeyPrefixes) == 0 {
				continue
			}
			if !m.OwnsKey(o.Key) {
				t.Errorf("%s renders the key %q, outside its KeyPrefixes %v", o.Menu, o.Key, m.KeyPrefixes)
			}
			for _, p := range m.KeyPrefixes {
				if strings.HasPrefix(o.Key, p) {
					seen[o.Menu+" "+p]++
				}
			}
			for prefix, prop := range m.KeyNeverWith {
				if strings.HasPrefix(o.Key, prefix) && o.Props[prop] != "" {
					t.Errorf("%s renders %q with %s=%q, which KeyNeverWith says no such row has", o.Menu, o.Key, prop, o.Props[prop])
				}
			}
		}
	}
	declared := 0
	for _, m := range Managed() {
		for _, p := range m.KeyPrefixes {
			declared++
			if seen[m.Script+" "+p] == 0 {
				t.Errorf("%s declares %q, but no fixture renders a key with it", m.Script, p)
			}
		}
	}
	if declared != 7 {
		t.Errorf("declared prefixes = %d, want 7 across the five Wi-Fi menus", declared)
	}
	// The KeyNeverWith check walked real radios, not an empty list.
	if seen["/interface/wifi wifi:radio:"] < 2 {
		t.Errorf("rendered wifi:radio: rows = %d, want at least 2", seen["/interface/wifi wifi:radio:"])
	}
}

func TestAbsentMeansIsExactlyTheStartingList(t *testing.T) {
	off := map[string]string{"disabled": "no"}
	offOrLogged := map[string]string{"disabled": "no", "log": "no"}
	want := map[string]map[string]string{
		"/interface/bridge":             off,
		"/interface/bridge/port":        off,
		"/interface/bridge/vlan":        off,
		"/interface/list/member":        off,
		"/interface/pppoe-client":       off,
		"/interface/vlan":               off,
		"/interface/wifi":               off,
		"/interface/wifi/channel":       off,
		"/interface/wifi/configuration": {"disabled": "no", "hide-ssid": "no"},
		"/interface/wifi/datapath":      off,
		"/interface/wifi/security":      off,
		"/interface/wireguard":          off,
		"/interface/wireguard/peers":    off,
		"/ip/address":                   off,
		"/ip/dhcp-client":               off,
		"/ip/dhcp-server":               off,
		"/ip/dhcp-server/lease":         off,
		"/ip/dns":                       {"verify-doh-cert": "no"},
		"/ip/dns/adlist":                off,
		"/ip/dns/forwarders":            {"disabled": "no", "verify-doh-cert": "no"},
		"/ip/dns/static":                {"disabled": "no", "match-subdomain": "no"},
		"/ip/firewall/address-list":     off,
		"/ip/firewall/filter":           offOrLogged,
		"/ip/firewall/nat":              off,
		"/ip/firewall/raw":              offOrLogged,
		"/ip/kid-control":               off,
		"/ip/kid-control/device":        off,
		"/ip/route":                     off,
		"/ip/service":                   off,
		"/ipv6/address":                 off,
		"/ipv6/dhcp-client":             off,
		"/ipv6/firewall/address-list":   off,
		"/ipv6/firewall/filter":         offOrLogged,
		"/user":                         off,
	}
	visited := 0
	for _, m := range Managed() {
		visited++
		if !maps.Equal(m.AbsentMeans, want[m.Script]) {
			t.Errorf("%s: AbsentMeans = %v, want %v. A new entry names a property the variants guard found left "+
				"out (M5b spec §3.3), and needs its read-back proven on a CHR, in "+
				"TestManagedIntegrationEveryOffValueReadsBack", m.Script, m.AbsentMeans, want[m.Script])
		}
	}
	if visited < managedMenus {
		t.Fatalf("visited %d menus, want at least %d", visited, managedMenus)
	}
}

// noDisabled lists the managed menus RouterOS gives no disabled property at
// all (probe 9, CHR 7.24.1): their rows cannot be switched off.
var noDisabled = map[string]bool{
	"/interface/list":         true,
	"/ip/pool":                true,
	"/ip/dhcp-server/network": true,
}

// TestEveryMenuWhoseRowsCanBeSwitchedOffListsDisabled pins Q1's scope (M5b
// spec §10): every managed menu whose rows RouterOS can switch off lists
// disabled, reads it as a boolean, and reads a row that leaves it out as on.
// A singleton is one row that cannot be switched off.
func TestEveryMenuWhoseRowsCanBeSwitchedOffListsDisabled(t *testing.T) {
	visited := 0
	for _, m := range Managed() {
		visited++
		has := containsString(m.Props, "disabled")
		switch {
		case m.Identity == Singleton || noDisabled[m.Script]:
			if has {
				t.Errorf("%s lists disabled, but RouterOS gives it none (probe 9)", m.Script)
			}
		case !has:
			t.Errorf("%s: RouterOS can switch its rows off, so Props must list disabled (M5b spec §10, Q1)", m.Script)
		case !containsString(m.BoolProps, "disabled") || m.AbsentMeans["disabled"] != "no":
			t.Errorf("%s: disabled must be in BoolProps (the REST API reports true/false) and AbsentMeans must read a row that leaves it out as \"no\"", m.Script)
		}
	}
	if visited < managedMenus {
		t.Fatalf("visited %d menus, want at least %d", visited, managedMenus)
	}
}

// TestNotFingerprintedIsExactlyWhatKeepsOldIgnoresMatching pins every
// NotFingerprinted entry. Each is a property that joined Props in M5b on a
// menu whose hand-made rows RouterOS already reported it on, so leaving it out
// of the fingerprint keeps an ignore made before the upgrade matching (spec
// §3.4). TestPreM5bFingerprintsHold is each entry's proof. NAT's to-addresses
// joined Props in launch-safety O4, and TestAPortForwardKeepsItsFingerprint is
// its proof.
func TestNotFingerprintedIsExactlyWhatKeepsOldIgnoresMatching(t *testing.T) {
	want := map[string][]string{"/ipv6/firewall/filter": {"time"}, "/ip/firewall/nat": {"to-addresses"}}
	for _, menu := range []string{
		"/interface/bridge", "/interface/bridge/port", "/interface/vlan", "/interface/bridge/vlan",
		"/interface/list/member", "/ip/dns/forwarders", "/ip/firewall/address-list", "/ipv6/firewall/address-list",
		"/ip/kid-control", "/ip/kid-control/device", "/interface/wifi/channel", "/interface/wifi/security",
		"/interface/wifi/datapath", "/interface/wifi/configuration",
	} {
		want[menu] = []string{"disabled"}
	}
	got := map[string][]string{}
	for _, m := range Managed() {
		if len(m.NotFingerprinted) > 0 {
			got[m.Script] = m.NotFingerprinted
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("NotFingerprinted = %v\nwant %v\nA new entry needs TestPreM5bFingerprintsHold to prove an older ignore still matches", got, want)
	}
}

// TestAddStatesDisabledWhereTheMenuHasIt pins builder.add (M5b spec §10, Q1):
// a row in a menu that lists disabled says it is on unless its section said
// otherwise, and a row anywhere else is left as the section wrote it.
func TestAddStatesDisabledWhereTheMenuHasIt(t *testing.T) {
	for _, tc := range []struct {
		name, menu string
		props      map[string]string
		want       string // "" when the row must not state disabled
	}{
		{"a rule that says nothing", "/ip/firewall/filter", map[string]string{"chain": "forward"}, "no"},
		{"a rule that is off", "/ip/firewall/filter", map[string]string{"chain": "forward", "disabled": "yes"}, "yes"},
		{"a menu that gained it with Q1", "/interface/bridge/port", map[string]string{"interface": "ether2"}, "no"},
		{"a Kid-Control menu", "/ip/kid-control", map[string]string{"name": "aw-kc-x"}, "no"},
		{"a menu with no disabled", "/ip/pool", map[string]string{"name": "p", "ranges": "10.0.0.2-10.0.0.9"}, ""},
		{"a menu Amberwall does not manage", "/system/logging", map[string]string{"topics": "firewall"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBuilder(nil, Params{})
			written := map[string]string{}
			for k, v := range tc.props {
				written[k] = v
			}
			b.add(tc.menu, "", written)
			got, stated := b.set.Objects[0].Props["disabled"]
			if tc.want == "" && stated {
				t.Errorf("%s states disabled=%s; RouterOS gives the menu none, or Amberwall does not manage it", tc.menu, got)
			}
			if tc.want != "" && got != tc.want {
				t.Errorf("%s: disabled = %q (stated %v), want %q", tc.menu, got, stated, tc.want)
			}
			if !reflect.DeepEqual(written, tc.props) {
				t.Errorf("add changed the section's own map: %v, want %v", written, tc.props)
			}
		})
	}
}
