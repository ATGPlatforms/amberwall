package feeds

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// files builds the load callback Assemble takes: a map from a feed key to
// what its file on disk holds, one canonical prefix a line.
func files(m map[string][]string) func(string) ([]string, error) {
	return func(key string) ([]string, error) { return m[key], nil }
}

// doc is a minimal applied document: which feeds are on, and an upstream.
func testDoc(t *testing.T, on []string, servers ...string) *intent.Document {
	t.Helper()
	d := &intent.Document{}
	for _, e := range ThreatFeeds() {
		enabled := false
		for _, k := range on {
			if k == e.Key {
				enabled = true
			}
		}
		d.Protect.ThreatFeeds = append(d.Protect.ThreatFeeds,
			intent.ThreatFeed{Key: e.Key, Enabled: enabled})
	}
	d.DNS.Upstream = intent.Upstream{Mode: "plain", Servers: servers}
	d.DNS.BlockDNSBypass = true
	return d
}

// listNamed finds one assembled list by name.
func listNamed(t *testing.T, a Assembly, name string) RouterList {
	t.Helper()
	for _, l := range a.Lists {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("no list %q in %+v", name, a.Lists)
	return RouterList{}
}

func stateOf(t *testing.T, a Assembly, key string) FeedState {
	t.Helper()
	for _, f := range a.Feeds {
		if f.Key == key {
			return f
		}
	}
	t.Fatalf("no feed state for %q in %+v", key, a.Feeds)
	return FeedState{}
}

func TestAssembleAggregatesEachFeed(t *testing.T) {
	a := Assemble(testDoc(t, []string{"feodo"}),
		files(map[string][]string{"feodo": {"1.2.3.0/25", "1.2.3.128/25", "1.2.4.0/24", "1.2.4.7/32"}}), "")
	got := listNamed(t, a, "aw-threat-feodo").Rows
	// The two /25s merge; the /32 is inside the /24 and is absorbed.
	if strings.Join(got, ",") != "1.2.3.0/24,1.2.4.0/24" {
		t.Fatalf("rows = %v, want the aggregated pair", got)
	}
	st := stateOf(t, a, "feodo")
	if st.Entries != 4 || st.Rows != 2 {
		t.Fatalf("state = %+v, want 4 on disk and 2 sent", st)
	}
}

func TestAssembleDropsWhatAnEarlierFeedCovers(t *testing.T) {
	a := Assemble(testDoc(t, []string{"feodo", "spamhaus-drop", "firehol-level1"}),
		files(map[string][]string{
			"feodo":          {"203.0.113.9/32"},
			"spamhaus-drop":  {"198.51.100.0/24", "203.0.113.9/32"}, // the /32 is Feodo's
			"firehol-level1": {"198.51.100.0/24", "45.0.0.0/8"},     // the /24 is Spamhaus's
		}), "")
	if got := listNamed(t, a, "aw-threat-feodo").Rows; strings.Join(got, ",") != "203.0.113.9/32" {
		t.Fatalf("feodo = %v", got)
	}
	if got := listNamed(t, a, "aw-threat-spamhaus-drop").Rows; strings.Join(got, ",") != "198.51.100.0/24" {
		t.Fatalf("spamhaus = %v, want its own /24 and not Feodo's address", got)
	}
	if got := listNamed(t, a, "aw-threat-firehol-level1").Rows; strings.Join(got, ",") != "45.0.0.0/8" {
		t.Fatalf("firehol = %v, want only what nobody earlier covered", got)
	}
}

func TestALaterFeedsContainingPrefixIsKeptWhole(t *testing.T) {
	// Decision P24. Carving 45.0.0.0/8 around 45.33.41.0/24 would be eight
	// rows for no protective gain, and the earlier feed's rule matches first
	// anyway, so the address is still attributed to DShield.
	a := Assemble(testDoc(t, []string{"dshield", "firehol-level1"}),
		files(map[string][]string{
			"dshield":        {"45.33.41.0/24"},
			"firehol-level1": {"45.0.0.0/8"},
		}), "")
	if got := listNamed(t, a, "aw-threat-firehol-level1").Rows; strings.Join(got, ",") != "45.0.0.0/8" {
		t.Fatalf("firehol = %v, want the containing prefix kept whole", got)
	}
}

func TestAssembleStripsAgainAndCutsTheHouseholdOut(t *testing.T) {
	// The strip list runs here too (P34), so a file written by an older build
	// is still safe; the household's own exclusions are cut out the same way
	// the strip list cuts ranges, as /32s (spec §4).
	a := Assemble(testDoc(t, []string{"feodo"}, "9.9.9.9", "149.112.112.112"),
		files(map[string][]string{"feodo": {
			"10.0.0.0/8",         // stripped
			"9.9.9.0/24",         // contains the upstream: cut down around it
			"149.112.112.112/32", // the other upstream, exactly: dropped
			"203.0.113.0/24",     // untouched
		}}), "192.168.88.10")
	got := listNamed(t, a, "aw-threat-feodo").Rows
	joined := strings.Join(got, ",")
	if strings.Contains(joined, "10.0.0.0/8") || strings.Contains(joined, "149.112.112.112/32") {
		t.Fatalf("rows = %v, want the private space and the upstream gone", got)
	}
	for _, p := range got {
		if p == "9.9.9.9/32" {
			t.Fatalf("rows = %v, want 9.9.9.9 cut out of the /24 around it", got)
		}
	}
	if !strings.Contains(joined, "9.9.9.8/32") || !strings.Contains(joined, "203.0.113.0/24") {
		t.Fatalf("rows = %v, want the rest of the /24 and the untouched /24", got)
	}
	// The Amberwall host is excluded too: without it, a feed that listed the
	// host's own address would drop every packet the household sends to
	// Amberwall's own web interface.
	b := Assemble(testDoc(t, []string{"feodo"}),
		files(map[string][]string{"feodo": {"192.168.88.10/32"}}), "192.168.88.10")
	// 192.168.0.0/16 is stripped anyway, so use a routable host address to
	// prove the exclusion rather than the strip list.
	c := Assemble(testDoc(t, []string{"feodo"}),
		files(map[string][]string{"feodo": {"203.0.113.10/32"}}), "203.0.113.10")
	if len(listNamed(t, b, "aw-threat-feodo").Rows) != 0 || len(listNamed(t, c, "aw-threat-feodo").Rows) != 0 {
		t.Fatal("the Amberwall host address must never reach a threat list")
	}
}

// TestANamedDoHProvidersBootstrapAddressesAreExcludedFromTheThreatRows is
// launch-safety spec S3. A named DoH provider leaves Upstream.Servers empty,
// but the router still sends lookups to the provider's bootstrap addresses,
// so a threat feed that listed one made the raw WAN rule drop the router's
// own DNS replies. They are cut out of the threat rows, as a plain
// upstream's servers and a custom provider's bootstrap servers always were.
func TestANamedDoHProvidersBootstrapAddressesAreExcludedFromTheThreatRows(t *testing.T) {
	cases := []struct {
		upstream intent.Upstream
		cut      []string // the addresses the router sends its lookups to
	}{
		{intent.Upstream{Mode: "doh", Provider: "quad9"}, []string{"9.9.9.9", "149.112.112.112"}},
		{intent.Upstream{Mode: "doh", Provider: "cloudflare"}, []string{"1.1.1.1", "1.0.0.1"}},
		{intent.Upstream{Mode: "doh", Provider: "mullvad"}, []string{"194.242.2.2"}},
		{intent.Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example/dns-query",
			Servers: []string{"203.0.113.53"}}, []string{"203.0.113.53"}},
	}
	checked := 0
	for _, c := range cases {
		doc := testDoc(t, []string{"feodo"})
		doc.DNS.Upstream = c.upstream
		feed := []string{"198.51.100.0/24"} // nobody's resolver: always kept
		for _, s := range c.cut {
			feed = append(feed, s+"/32")
		}
		a := Assemble(doc, files(map[string][]string{"feodo": feed}), "")
		if got := listNamed(t, a, "aw-threat-feodo").Rows; strings.Join(got, ",") != "198.51.100.0/24" {
			t.Errorf("%s: the threat rows = %v, want %v cut out of them", c.upstream.Provider, got, c.cut)
		}
		checked += len(c.cut)
	}
	if checked < 6 {
		t.Fatalf("%d addresses checked, want all 6", checked)
	}
}

func TestTheBudgetCutsAFeedShortAndMarksTheRestOverBudget(t *testing.T) {
	// A synthetic feed of n distinct /32s, so the arithmetic is exact.
	rows := func(base, n int) []string {
		out := make([]string, 0, n)
		for i := range n {
			out = append(out, fmt.Sprintf("%d.%d.%d.1/32", base, i/256, i%256))
		}
		return out
	}
	a := Assemble(testDoc(t, []string{"feodo", "spamhaus-drop", "dshield"}),
		files(map[string][]string{
			"feodo":         rows(45, MaxThreatEntries-10),
			"spamhaus-drop": rows(46, 100),
			"dshield":       rows(47, 100),
		}), "")
	if a.Budget.Max != MaxThreatEntries || a.Budget.Used != MaxThreatEntries {
		t.Fatalf("budget = %+v, want %d used of %d", a.Budget, MaxThreatEntries, MaxThreatEntries)
	}
	if st := stateOf(t, a, "feodo"); st.CutShort || st.Rows != MaxThreatEntries-10 {
		t.Fatalf("feodo = %+v, want all its rows and not cut short", st)
	}
	if st := stateOf(t, a, "spamhaus-drop"); !st.CutShort || st.Rows != 10 {
		t.Fatalf("spamhaus = %+v, want cut short at 10", st)
	}
	if st := stateOf(t, a, "dshield"); !st.Over || st.Rows != 0 {
		t.Fatalf("dshield = %+v, want over budget with nothing sent", st)
	}
	if n := len(listNamed(t, a, "aw-threat-spamhaus-drop").Rows); n != 10 {
		t.Fatalf("the cut-short list holds %d rows, want 10", n)
	}
	if n := len(listNamed(t, a, "aw-threat-dshield").Rows); n != 0 {
		t.Fatalf("the over-budget list holds %d rows, want none", n)
	}
}

func TestAssembleEmitsEveryListEvenWhenAFeedIsOff(t *testing.T) {
	// A feed switched off must have its list EMPTIED, not left alone: its
	// rows would otherwise sit on the router until their week expired (P32).
	a := Assemble(testDoc(t, []string{"feodo"}),
		files(map[string][]string{"feodo": {"203.0.113.9/32"}, "dshield": {"198.51.100.0/24"}}), "")
	if n := len(a.Lists); n != len(ThreatFeeds())+2 {
		t.Fatalf("%d lists, want one per catalogue feed plus the two resolver lists", n)
	}
	if got := listNamed(t, a, "aw-threat-dshield").Rows; len(got) != 0 {
		t.Fatalf("a switched-off feed's list = %v, want empty", got)
	}
	if st := stateOf(t, a, "dshield"); st.Entries != 0 || st.Rows != 0 {
		t.Fatalf("a switched-off feed's state = %+v, want zeroes", st)
	}
}

func TestAssembleAFeedThatCannotBeReadIsAnEmptyList(t *testing.T) {
	// A file that cannot be read is a feed with no rows, not a failed
	// assembly (P32): the feeds either side of it assemble as usual, and the
	// unreadable one still emits its list — empty — so the sync clears
	// whatever it left on the router. The error carries a stale line with it
	// on purpose: a reader that hands back half a file and an error must
	// contribute nothing, not the half.
	load := func(key string) ([]string, error) {
		if key == "spamhaus-drop" {
			return []string{"198.51.100.0/24"}, fmt.Errorf("read %s: i/o error", key)
		}
		return map[string][]string{
			"feodo":   {"1.2.3.0/24", "203.0.113.9/32"},
			"dshield": {"198.51.100.0/24"},
		}[key], nil
	}
	a := Assemble(testDoc(t, []string{"feodo", "spamhaus-drop", "dshield"}), load, "")
	if got := listNamed(t, a, "aw-threat-spamhaus-drop").Rows; len(got) != 0 {
		t.Fatalf("the unreadable feed's list = %v, want it emitted empty", got)
	}
	if st := stateOf(t, a, "spamhaus-drop"); st.Entries != 0 || st.Rows != 0 || st.CutShort || st.Over {
		t.Fatalf("the unreadable feed's state = %+v, want zeroes and no flag", st)
	}
	// The feeds on either side of it are untouched: the earlier one keeps its
	// rows, and the later one's /24 is still its own rather than the stale
	// line the unreadable file would have claimed.
	if got := listNamed(t, a, "aw-threat-feodo").Rows; strings.Join(got, ",") != "1.2.3.0/24,203.0.113.9/32" {
		t.Fatalf("feodo = %v, want the earlier feed unaffected", got)
	}
	if got := listNamed(t, a, "aw-threat-dshield").Rows; strings.Join(got, ",") != "198.51.100.0/24" {
		t.Fatalf("dshield = %v, want the later feed unaffected", got)
	}
	if st := stateOf(t, a, "feodo"); st.Entries != 2 || st.Rows != 2 {
		t.Fatalf("feodo state = %+v, want 2 on disk and 2 sent", st)
	}
	if a.Budget.Used != 3 {
		t.Fatalf("budget used = %d, want only the readable feeds' rows", a.Budget.Used)
	}
}

func TestAssembleTheResolverLists(t *testing.T) {
	v4, v6 := Resolvers()
	load := files(map[string][]string{
		// Well-known first, exactly as the file on disk is ordered (P37): the
		// order is kept, nothing is aggregated, and the count the card shows
		// is the count the router holds.
		v4.Key: {"1.1.1.1", "9.9.9.9", "9.9.9.8", "1.1.1.1"},
		v6.Key: {"2606:4700:4700::1111", "2001:db8::1"},
	})
	a := Assemble(testDoc(t, nil, "9.9.9.9"), load, "203.0.113.10")
	got := listNamed(t, a, ResolverListName)
	if got.Menu != ListMenuV4 || got.Feed != "" {
		t.Fatalf("the v4 resolver list = %+v", got)
	}
	// Canonical prefixes (P22); the exact duplicate is dropped; 9.9.9.8 and
	// 9.9.9.9 are NOT merged into a /31 (P37); and the household's own
	// upstream is NOT excluded (P38) — this list is read only by a forward
	// drop the router's own lookups never traverse.
	if strings.Join(got.Rows, ",") != "1.1.1.1/32,9.9.9.9/32,9.9.9.8/32" {
		t.Fatalf("the v4 resolver rows = %v", got.Rows)
	}
	var v6list RouterList
	for _, l := range a.Lists {
		if l.Name == ResolverListName && l.Menu == ListMenuV6 {
			v6list = l
		}
	}
	if strings.Join(v6list.Rows, ",") != "2606:4700:4700::1111/128,2001:db8::1/128" {
		t.Fatalf("the v6 resolver rows = %v", v6list.Rows)
	}
	// The budget is the threat lists' alone (spec §4).
	if a.Budget.Used != 0 {
		t.Fatalf("budget used = %d, want the resolver lists outside it", a.Budget.Used)
	}
	// P39: with bypass blocking off the lists are emitted empty, so the sync
	// clears 3 379 rows off a router that has no rule referencing them.
	off := testDoc(t, nil, "9.9.9.9")
	off.DNS.BlockDNSBypass = false
	b := Assemble(off, load, "")
	for _, l := range b.Lists {
		if l.Name == ResolverListName && len(l.Rows) != 0 {
			t.Fatalf("%s on %s = %v, want empty with bypass blocking off", l.Name, l.Menu, l.Rows)
		}
	}
}

func TestAssembleAResolverLineOfTheWrongFamilyIsDropped(t *testing.T) {
	// Nothing enforces one family per file, and the router refuses an add of
	// the wrong family — one refused row used to take a whole guarded apply
	// with it (ruling R25). Each list carries its own family and nothing
	// else, so the count the card shows is a count the router can hold.
	v4, v6 := Resolvers()
	load := files(map[string][]string{
		v4.Key: {"1.1.1.1", "2606:4700:4700::1111", "9.9.9.9", "2001:db8::1"},
		v6.Key: {"2606:4700:4700::1111", "1.1.1.1", "1.1.1.2", "2001:db8::1"},
	})
	a := Assemble(testDoc(t, nil, "9.9.9.9"), load, "")
	got := listNamed(t, a, ResolverListName) // the v4 list is the one emitted first
	if got.Menu != ListMenuV4 {
		t.Fatalf("the first resolver list = %+v, want the v4 menu", got)
	}
	if len(got.Rows) != 2 || strings.Join(got.Rows, ",") != "1.1.1.1/32,9.9.9.9/32" {
		t.Fatalf("the v4 resolver list = %v, want its own two addresses and only those", got.Rows)
	}
	var v6list RouterList
	for _, l := range a.Lists {
		if l.Name == ResolverListName && l.Menu == ListMenuV6 {
			v6list = l
		}
	}
	if len(v6list.Rows) != 2 || strings.Join(v6list.Rows, ",") != "2606:4700:4700::1111/128,2001:db8::1/128" {
		t.Fatalf("the v6 resolver list = %v, want its own two addresses and only those", v6list.Rows)
	}
}

// resolverListRows is one resolver list's rows, joined. ResolverListName
// names both lists, so the menu tells them apart.
func resolverListRows(t *testing.T, a Assembly, menu string) string {
	t.Helper()
	for _, l := range a.Lists {
		if l.Name == ResolverListName && l.Menu == menu {
			return strings.Join(l.Rows, ",")
		}
	}
	t.Fatalf("no resolver list on %s in %+v", menu, a.Lists)
	return ""
}

// Launch-safety spec S3: assemble filters the resolver rows again, so a file
// an older build wrote, before the fetch kept only single public addresses,
// is filtered too. What is kept is written as today, as a canonical prefix.
func TestAssembleFiltersAResolverFileAnOlderBuildWrote(t *testing.T) {
	v4, v6 := Resolvers()
	load := files(map[string][]string{
		v4.Key: {"0.0.0.0/0", "1.1.1.1", "192.168.0.0/16", "10.1.2.3", "9.9.9.0/24", "9.9.9.9/32"},
		v6.Key: {"::/0", "2606:4700:4700::1111", "fd00::53", "2606:4700::/32", "ff02::fb"},
	})
	a := Assemble(testDoc(t, nil, "9.9.9.9"), load, "")
	if got := resolverListRows(t, a, ListMenuV4); got != "1.1.1.1/32,9.9.9.9/32" {
		t.Errorf("the v4 resolver rows = %s, want the two single public addresses alone", got)
	}
	if got := resolverListRows(t, a, ListMenuV6); got != "2606:4700:4700::1111/128" {
		t.Errorf("the v6 resolver rows = %s, want the one single public address alone", got)
	}
}

// Launch-safety spec S3: the Amberwall host's own address never reaches a
// resolver list, whichever family it is. It matters for a host with a public
// IPv6 address, which the list's rule would cut off from the guest network
// and the VPN.
func TestAssembleLeavesTheAmberwallHostOffTheResolverLists(t *testing.T) {
	v4, v6 := Resolvers()
	load := files(map[string][]string{
		v4.Key: {"1.1.1.1", "203.0.113.10", "9.9.9.9"},
		v6.Key: {"2606:4700:4700::1111", "2001:db8:1::10"},
	})
	cases := []struct{ host, v4, v6 string }{
		{"203.0.113.10", "1.1.1.1/32,9.9.9.9/32", "2606:4700:4700::1111/128,2001:db8:1::10/128"},
		{"2001:db8:1::10", "1.1.1.1/32,203.0.113.10/32,9.9.9.9/32", "2606:4700:4700::1111/128"},
	}
	for _, c := range cases {
		a := Assemble(testDoc(t, nil), load, c.host)
		if got := resolverListRows(t, a, ListMenuV4); got != c.v4 {
			t.Errorf("host %s: the v4 resolver rows = %s, want %s", c.host, got, c.v4)
		}
		if got := resolverListRows(t, a, ListMenuV6); got != c.v6 {
			t.Errorf("host %s: the v6 resolver rows = %s, want %s", c.host, got, c.v6)
		}
	}
}

func TestAssembleWithNothingApplied(t *testing.T) {
	// The take-over path: the rules are rendered with empty lists, the first
	// cycle fills them, and until then every list is emitted empty rather
	// than missing — so the sync has something to converge towards.
	a := Assemble(nil, files(nil), "")
	if len(a.Lists) != len(ThreatFeeds())+2 {
		t.Fatalf("%d lists with no document, want them all, empty", len(a.Lists))
	}
	for _, l := range a.Lists {
		if len(l.Rows) != 0 {
			t.Fatalf("%s = %v, want empty", l.Name, l.Rows)
		}
	}
	if a.Budget.Max != MaxThreatEntries {
		t.Fatalf("budget = %+v, want the maximum reported even with nothing applied", a.Budget)
	}
}
