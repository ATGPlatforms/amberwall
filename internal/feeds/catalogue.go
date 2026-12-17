// Package feeds keeps the host's copy of the blocklists and DoH-resolver
// lists the router uses. Amberwall is never in the data path: the router
// fetches the adlists itself and resolves every query itself, and these
// copies exist only to size the router's DNS cache, to fill the
// aw-doh-resolvers address list, and to explain the query log (spec §1).
package feeds

import "github.com/ATGPlatforms/amberwall/internal/intent"

// Kind is what a feed row is for. It matches the CHECK on the feeds table
// (migration 0006, Task 4) exactly.
type Kind string

// The four kinds a catalogue or custom feed row can be. They match the CHECK
// on the feeds table exactly (migration 0006, Task 4).
const (
	KindAdlist      Kind = "adlist"
	KindResolversV4 Kind = "resolvers-v4"
	KindResolversV6 Kind = "resolvers-v6"
	// KindThreat is an IP reputation feed: a list of IPv4 prefixes that fill
	// one aw-threat-<key> address list, which a pair of /ip/firewall/raw
	// drops reference (spec §4). Never user-editable (D2).
	KindThreat Kind = "threat"
)

// Entry is one curated source. The catalogue is not user-editable (spec §4):
// a household turns an entry on or off, and adds its own lists as ordinary
// adlists rows with their own URL.
//
// RoughEntries is what the Protect screen says before the first fetch has
// happened ("about N names"); once a fetch lands, the real count replaces it
// and the word "about" goes away.
type Entry struct {
	Key          string
	Name         string
	Description  string
	URL          string
	Licence      string
	Kind         Kind
	RoughEntries int
}

// catalogue is fixed in code, and every URL in it was fetched and read on
// 2026-09-07 (plan decision P2). Two rules govern what may be added here:
// the file must be a hosts file or one plain domain per line — never an
// adblock-syntax variant, whose "||name^" lines RouterOS imports as inert
// literals that can never match a real query (D9) — and the licence must
// permit redistribution of the address, which is all Amberwall ships.
var catalogue = []Entry{
	{
		Key:         "hagezi-light",
		Name:        "HaGeZi Light",
		Description: "Ads, trackers and telemetry from the busiest sites, with their subdomains listed too.",
		// hosts/ and domains/ moved out of hagezi/dns-blocklists into the
		// -legacy repository, which is released the same day; the main
		// repository's main/hosts/light.txt is a 404 (Task 1).
		URL:          "https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/light.txt",
		Licence:      "GPL-3.0",
		Kind:         KindAdlist,
		RoughEntries: 79491,
	},
	{
		Key:  "oisd-small",
		Name: "OISD Small",
		// Decision P3: OISD means every entry as a wildcard, and the router
		// matches exactly (D9), so what a household really gets is the apex
		// names. Saying so here is cheaper than a household finding out.
		Description: "Blocks the main names ad and tracker networks answer on, without their subdomains.",
		// The plain-domain variant: small.oisd.nl/ is adblock syntax and
		// /domainswild prefixes every line with "*.", both forbidden by D9.
		URL:          "https://small.oisd.nl/domainswild2",
		Licence:      "GPL-3.0",
		Kind:         KindAdlist,
		RoughEntries: 60585,
	},
	{
		Key:          "stevenblack",
		Name:         "StevenBlack Unified",
		Description:  "A merged list of long-known ad, tracker and malware hosts, with their subdomains.",
		URL:          "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Licence:      "MIT",
		Kind:         KindAdlist,
		RoughEntries: 79809,
	},
	{
		Key:         "doh-resolvers-v4",
		Name:        "Known DNS-over-HTTPS resolvers (IPv4)",
		Description: "Addresses that answer encrypted DNS, so a device cannot quietly use its own.",
		URL:         "https://raw.githubusercontent.com/dibdot/DoH-IP-blocklists/master/doh-ipv4.txt",
		Licence:     "GPL-3.0",
		Kind:        KindResolversV4,
		// The whole file, now that the rows are synced rather than rendered
		// (spec §4): 2 014 addresses measured on 2026-09-07, and the budget
		// that used to keep 250 of them is gone with the rendering.
		RoughEntries: 2014,
	},
	{
		Key:          "doh-resolvers-v6",
		Name:         "Known DNS-over-HTTPS resolvers (IPv6)",
		Description:  "The same resolvers, reached over IPv6.",
		URL:          "https://raw.githubusercontent.com/dibdot/DoH-IP-blocklists/master/doh-ipv6.txt",
		Licence:      "GPL-3.0",
		Kind:         KindResolversV6,
		RoughEntries: 1365,
	},
	// ── threat feeds (spec §4, in priority order: specific before aggregate)
	//
	// Every address was fetched and read on 2026-09-08 (decision P2). The
	// order is the priority: Assemble drops from each feed whatever an
	// EARLIER one already covers, so an address on both Feodo and FireHOL is
	// a Feodo row and its alarm names Feodo. Changing this order changes
	// which list a shared address is attributed to and nothing else.
	{
		Key:         "feodo",
		Name:        "Feodo Tracker",
		Description: "Command-and-control servers for banking malware, tracked by abuse.ch.",
		URL:         "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
		Licence:     "CC0 (abuse.ch terms)",
		Kind:        KindThreat,
		// Five, not four (decision P19): the file's own trailer reads
		// "# END 5 entries". It has not changed since 2026-03-04 and it
		// stays in the catalogue because the master spec names it, its
		// address answers, and five rows cost nothing — the card shows the
		// count honestly.
		RoughEntries: 5,
	},
	{
		Key:          "spamhaus-drop",
		Name:         "Spamhaus DROP",
		Description:  "Networks Spamhaus says are wholly controlled by criminals.",
		URL:          "https://www.spamhaus.org/drop/drop.txt",
		Licence:      "Spamhaus DROP terms of use",
		Kind:         KindThreat,
		RoughEntries: 1707,
	},
	{
		Key:          "dshield",
		Name:         "DShield",
		Description:  "The twenty networks scanning the most of the internet in the last three days.",
		URL:          "https://www.dshield.org/block.txt",
		Licence:      "CC BY-NC-SA 2.5",
		Kind:         KindThreat,
		RoughEntries: 20,
	},
	{
		Key:          "cins-army",
		Name:         "CINS Army",
		Description:  "Addresses seen attacking other networks, scored and published by CINS.",
		URL:          "https://cinsscore.com/list/ci-badguys.txt",
		Licence:      "free to use (cinsscore.com)",
		Kind:         KindThreat,
		RoughEntries: 15000,
	},
	{
		Key:  "firehol-level1",
		Name: "FireHOL level 1",
		// Its own header says it includes dshield, feodo, fullbogons and
		// spamhaus_drop, which is exactly why it is last: the specific
		// sources are attributed first and this one keeps whatever they did
		// not cover.
		Description:  "A merged list of the best-known attack sources, with almost no false alarms.",
		URL:          "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
		Licence:      "FireHOL compilation; each source under its own terms",
		Kind:         KindThreat,
		RoughEntries: 4661,
	},
}

// Adlists is the curated blocklists, in the order the Protect screen shows
// them and the order NewMatcher resolves ties in (spec §4).
func Adlists() []Entry {
	out := make([]Entry, 0, len(catalogue))
	for _, e := range catalogue {
		if e.Kind == KindAdlist {
			out = append(out, e)
		}
	}
	return out
}

// ThreatFeeds is the curated IP threat feeds, in catalogue order — which is
// priority order for cross-feed dedupe, for the raw rules the renderer emits,
// and for the order PatchProtect writes the document in (spec §4, D6).
func ThreatFeeds() []Entry {
	out := make([]Entry, 0, len(catalogue))
	for _, e := range catalogue {
		if e.Kind == KindThreat {
			out = append(out, e)
		}
	}
	return out
}

// KnownThreatFeed reports whether key names a threat feed Amberwall ships.
// It is intent.Validate's hook (spec §6, decision P14): the catalogue lives
// here and internal/feeds imports internal/intent, so the edge cannot run the
// other way. This package's own init assigns it, so every binary that links
// the catalogue enforces the rule and one that does not simply knows no keys.
func KnownThreatFeed(key string) bool {
	e, ok := Curated(key)
	return ok && e.Kind == KindThreat
}

// Resolvers is the two DoH-resolver sources, IPv4 first.
func Resolvers() (v4, v6 Entry) {
	for _, e := range catalogue {
		switch e.Kind {
		case KindResolversV4:
			v4 = e
		case KindResolversV6:
			v6 = e
		}
	}
	return v4, v6
}

// Curated returns the catalogue entry with this key.
func Curated(key string) (Entry, bool) {
	for _, e := range catalogue {
		if e.Key == key {
			return e, true
		}
	}
	return Entry{}, false
}

// CuratedURL is intent.Validate's hook (spec §8): a curated key's URL must be
// the catalogue's, because the API never lets a user change it, and intent
// must not import this package. This package's own init below assigns it to
// intent.CuratedURL (Task 8, decision P1) — not cmd/amberwalld, so every
// binary that links this package gets the rule with no wiring of its own.
func CuratedURL(key string) (string, bool) {
	e, ok := Curated(key)
	if !ok {
		return "", false
	}
	return e.URL, true
}

// intent.Validate refuses a document whose curated list points somewhere
// other than the catalogue, and reaches this package through a variable
// rather than an import (decision P1): internal/feeds imports internal/intent,
// so the edge cannot run the other way. Assigning it here rather than in
// cmd/amberwalld means every binary that links the catalogue enforces the
// rule, and one that does not link it simply has no curated keys.
//
// intent.CatalogueKey carries the Task 6 review's follow-on rule: a custom
// adlists row can never legitimately reuse a resolver-source key, because
// Enabled (service.go) always appends both resolver rows after whatever the
// adlists list produced, so a collision would put two rows under one key in
// the feeds table. A curated *adlist* key is not reported here — CuratedURL
// above already governs that collision through the URL, and agreement is
// exactly what enabling the curated entry looks like.
func init() {
	intent.CuratedURL = CuratedURL
	intent.CatalogueKey = func(key string) bool {
		e, ok := Curated(key)
		return ok && e.Kind != KindAdlist
	}
	intent.KnownThreatFeed = KnownThreatFeed
}
