package feeds

import (
	"net/netip"
	"sort"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// The two managed address-list menus and the two list names the sync owns
// (spec §5). Rows in these lists carry NO comment: the whole list is the
// unit and it is identified by list=, the second confirmed exception to the
// comment=aw:<section>:<key> convention after Kid-Control.
const (
	ListMenuV4 = "/ip/firewall/address-list"
	ListMenuV6 = "/ipv6/firewall/address-list"

	// ThreatListPrefix is what render.Menu.SkipLists matches on, so the live
	// reader never shows the differ a row the sync owns.
	ThreatListPrefix = "aw-threat-"
	ResolverListName = "aw-doh-resolvers"
)

// ThreatListName is the address list one feed fills. The renderer's raw drop
// rules reference exactly this name (internal/render/firewall.go).
func ThreatListName(key string) string { return ThreatListPrefix + key }

// RouterList is one address list as the sync should find it.
type RouterList struct {
	Menu string   // ListMenuV4 | ListMenuV6
	Name string   // "aw-threat-feodo", "aw-doh-resolvers"
	Feed string   // catalogue key; "" for the resolver lists
	Rows []string // canonical prefixes (decision P22), in list order
}

// FeedState is one feed's share of an assembly, for the Threats card.
type FeedState struct {
	Key      string `json:"key"`
	Entries  int    `json:"entries"`  // rows on disk after parsing
	Rows     int    `json:"rows"`     // rows sent to the router after assembly
	CutShort bool   `json:"cutShort"` // the feed that crossed the budget
	Over     bool   `json:"over"`     // past the budget: nothing sent
}

// Assembly is what the router's lists should hold, and why.
type Assembly struct {
	Lists  []RouterList
	Feeds  []FeedState
	Budget struct{ Used, Max int }
}

// parseAnyPrefix reads a stored line as a canonical prefix of either family.
// Its IPv4-only sibling parsePrefix (prefixes.go) is the fetcher's; this one
// also reads the resolver files, which are half IPv6.
func parseAnyPrefix(tok string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(tok); err == nil && p.Addr().Zone() == "" {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(tok)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// coveredBy reports whether any prefix in the sorted, non-overlapping set
// covers p. Aggregate's output is sorted by address and non-overlapping, so
// the only possible container is the last prefix whose address is at or
// before p's — one binary search rather than a scan of sixty thousand rows
// per candidate.
func coveredBy(sorted []netip.Prefix, p netip.Prefix) bool {
	i := sort.Search(len(sorted), func(i int) bool {
		return sorted[i].Addr().Compare(p.Addr()) > 0
	})
	return i > 0 && covers(sorted[i-1], p)
}

// exclusions is the household's own addresses, as /32s and /128s: the
// upstream DNS servers from the applied document and the Amberwall host
// (spec §4, D5). "The upstream DNS addresses and the bootstrap addresses"
// are EffectiveServers: a plain upstream's servers, a custom DoH provider's
// bootstrap servers, and a named DoH provider's own bootstrap addresses,
// which Servers does not hold (launch-safety spec S3).
func exclusions(doc *intent.Document, hostIP string) []netip.Prefix {
	var out []netip.Prefix
	add := func(s string) {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if doc != nil {
		for _, s := range doc.DNS.Upstream.EffectiveServers() {
			add(s)
		}
	}
	add(hostIP)
	return out
}

// Assemble turns the files on disk and the applied document into the exact
// rows every owned list should hold (spec §4).
//
// It is pure: every file read goes through load, so the whole of D6's
// arithmetic is table-testable with no disk in the room. A key whose file is
// missing, empty or unreadable is a feed with no rows — not a failure of the
// assembly (decision P32): the take-over path renders the rules with empty
// lists and the first cycle fills them, and a feed switched off must have its
// list emptied rather than left to expire a week later.
func Assemble(doc *intent.Document, load func(key string) ([]string, error), hostIP string) Assembly {
	a := Assembly{}
	a.Budget.Max = MaxThreatEntries

	enabled := map[string]bool{}
	if doc != nil {
		for _, f := range doc.Protect.ThreatFeeds {
			enabled[f.Key] = f.Enabled
		}
	}
	cut := exclusions(doc, hostIP)

	// seen is every prefix an earlier feed already claimed, aggregated and
	// sorted, so coveredBy can binary-search it.
	var seen []netip.Prefix
	used := 0
	for _, e := range ThreatFeeds() {
		state := FeedState{Key: e.Key}
		list := RouterList{Menu: ListMenuV4, Name: ThreatListName(e.Key), Feed: e.Key, Rows: []string{}}
		if !enabled[e.Key] {
			a.Feeds = append(a.Feeds, state)
			a.Lists = append(a.Lists, list)
			continue
		}
		lines, err := load(e.Key)
		if err != nil {
			// A file that cannot be read is a feed with no rows. The fetch
			// row already carries the reason a household reads; failing the
			// whole assembly here would take four healthy feeds down with it.
			lines = nil
		}
		var parsed []netip.Prefix
		for _, line := range lines {
			if p, ok := parseAnyPrefix(line); ok && p.Addr().Is4() {
				parsed = append(parsed, p)
			}
		}
		state.Entries = len(parsed)

		// 1 — aggregate. The strip list runs again first (decision P34): it
		// is pure and idempotent, so a file written by an older build, or by
		// a build with a shorter strip list, is still safe.
		rows := Aggregate(StripAll(parsed))
		// 2 — drop what an earlier feed's result already covers (D6).
		keep := rows[:0:0]
		for _, p := range rows {
			if !coveredBy(seen, p) {
				keep = append(keep, p)
			}
		}
		// 3 — the household's exclusions, cut out the way the strip list cuts
		// ranges rather than dropping the row that contains one.
		if len(cut) > 0 {
			var kept []netip.Prefix
			for _, p := range keep {
				kept = append(kept, subtract(p, cut)...)
			}
			keep = Aggregate(kept)
		}
		// 4 — the budget, in catalogue order.
		switch {
		case used >= MaxThreatEntries:
			state.Over = true
			keep = nil
		case used+len(keep) > MaxThreatEntries:
			state.CutShort = true
			keep = keep[:MaxThreatEntries-used]
		}
		used += len(keep)
		state.Rows = len(keep)
		for _, p := range keep {
			list.Rows = append(list.Rows, p.String())
		}
		// Only rows that were actually sent claim the space: a feed cut short
		// must not shadow a later feed with prefixes nobody loaded.
		seen = Aggregate(append(seen, keep...))
		a.Feeds = append(a.Feeds, state)
		a.Lists = append(a.Lists, list)
	}
	a.Budget.Used = used

	// The resolver lists, outside the budget (spec §4). Not aggregated
	// (decision P37): the card's "N resolver addresses" and the router's own
	// count have to be the same number. The upstream is not excluded (P38):
	// the household's chosen upstream is usually ON this list, and removing it
	// would let every device bypass the router by pointing at exactly the
	// resolver the household chose. But only single public addresses are
	// sent, so a file an older build wrote cannot put 0.0.0.0/0 under a rule
	// with no port, and never the Amberwall host's own address (launch-safety
	// spec S3). Rows only while bypass blocking is on (P39).
	on := doc != nil && doc.DNS.BlockDNSBypass
	host, _ := netip.ParseAddr(hostIP)
	v4, v6 := Resolvers()
	for _, r := range []struct {
		key  string
		menu string
	}{{v4.Key, ListMenuV4}, {v6.Key, ListMenuV6}} {
		list := RouterList{Menu: r.menu, Name: ResolverListName, Rows: []string{}}
		if on {
			var lines []string
			if got, err := load(r.key); err == nil {
				lines = got
			}
			want := r.menu == ListMenuV6
			seenRow := map[string]bool{}
			for _, line := range lines {
				p, ok := resolverRow(line)
				// A line of the wrong family is dropped rather than sent: the
				// router refuses it, and one refused add used to take a whole
				// guarded apply with it (M3a's resolverAddress, ruling R25).
				if !ok || p.Addr().Is4() == want || p.Addr() == host {
					continue
				}
				s := p.String()
				if seenRow[s] {
					continue
				}
				seenRow[s] = true
				list.Rows = append(list.Rows, s)
			}
		}
		a.Lists = append(a.Lists, list)
	}
	return a
}
