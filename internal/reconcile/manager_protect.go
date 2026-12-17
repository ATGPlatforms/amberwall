package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// ProtectPatch is PATCH /protect. Exactly one section is present per request
// (spec §9) and, within it, only the fields that moved — the same rule
// PATCH /network follows, for the same reason: a patch carrying two sections
// has no honest error message when the second one is the invalid half.
type ProtectPatch struct {
	Upstream      *UpstreamPatch `json:"upstream,omitempty"`
	Adlist        *AdlistPatch   `json:"adlist,omitempty"`
	Switches      *SwitchesPatch `json:"switches,omitempty"`
	BlockedDomain *DomainPatch   `json:"blockedDomain,omitempty"`
	AllowedDomain *DomainPatch   `json:"allowedDomain,omitempty"`
	Threats       *ThreatsPatch  `json:"threats,omitempty"`
}

// UpstreamPatch edits where lookups go. Bootstrap and Servers write the same
// intent field (Upstream.Servers): the screen calls them different things —
// "bootstrap addresses" beside a custom encrypted address, "servers I give"
// for a plain upstream — and a caller sends whichever its card means.
type UpstreamPatch struct {
	Mode      *string   `json:"mode,omitempty"`     // doh | plain
	Provider  *string   `json:"provider,omitempty"` // quad9 | cloudflare | mullvad | custom
	URL       *string   `json:"url,omitempty"`
	Bootstrap *[]string `json:"bootstrap,omitempty"`
	Servers   *[]string `json:"servers,omitempty"`
}

// AdlistPatch switches a list on or off, adds a custom one, or removes it.
// Key names an existing row; an empty Key with a Name and a URL is an
// addition. A curated list is switched off, never removed (decision P26).
type AdlistPatch struct {
	Key     string  `json:"key,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
	Name    *string `json:"name,omitempty"`
	URL     *string `json:"url,omitempty"`
	Remove  bool    `json:"remove,omitempty"`
}

// SwitchesPatch is the three protections.
type SwitchesPatch struct {
	SafeSearch     *bool `json:"safeSearch,omitempty"`
	ForceLocalDNS  *bool `json:"forceLocalDns,omitempty"`
	BlockDNSBypass *bool `json:"blockDnsBypass,omitempty"`
}

// ThreatFeedPatch switches one catalogue feed on or off. There is no way to
// add one: the catalogue is not user-editable (D2), because a
// household-supplied prefix in the raw chain can blackhole real traffic and
// the validation that makes that safe is its own work.
type ThreatFeedPatch struct {
	Key     string `json:"key"`
	Enabled bool   `json:"enabled"`
}

// ThreatsPatch is the Threats card's own section (spec §9).
type ThreatsPatch struct {
	Feeds             []ThreatFeedPatch `json:"feeds,omitempty"`
	LogHits           *bool             `json:"logHits,omitempty"`
	PortScanDetection *bool             `json:"portScanDetection,omitempty"`
}

// DomainPatch adds or removes one name. IncludeSubdomains only means
// anything on the blocked list; the allowed list has no such switch, because
// a name allowed here is allowed exactly as typed.
type DomainPatch struct {
	Domain            string `json:"domain"`
	IncludeSubdomains *bool  `json:"includeSubdomains,omitempty"`
	Remove            bool   `json:"remove,omitempty"`
}

// PatchProtect merges exactly one section into the working document — the
// pending draft if one exists, else the current version — validates it and
// parks it as the draft with source "protect".
func (m *Manager) PatchProtect(ctx context.Context, user string, p ProtectPatch) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	// The draft is frozen while an APPLY runs — this is reachable from a
	// second tab or another household member's phone — but not while the list
	// sync holds the same lock (decision P40): a sync writes no draft and
	// reads no document, and a three-minute first sync that refused every
	// Save would be telling a household something untrue.
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	sections := 0
	for _, present := range []bool{p.Upstream != nil, p.Adlist != nil, p.Switches != nil,
		p.BlockedDomain != nil, p.AllowedDomain != nil, p.Threats != nil} {
		if present {
			sections++
		}
	}
	switch sections {
	case 0:
		return DraftInfo{}, ErrNothingToChange
	case 1:
	default:
		return DraftInfo{}, fmt.Errorf("%w: send one section at a time", ErrInvalidIntent)
	}
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	before, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	switch {
	case p.Upstream != nil:
		err = applyUpstreamPatch(doc, p.Upstream)
	case p.Adlist != nil:
		err = applyAdlistPatch(doc, p.Adlist)
	case p.Switches != nil:
		err = applySwitchesPatch(doc, p.Switches)
	case p.BlockedDomain != nil:
		err = applyDomainPatch(doc, p.BlockedDomain, true)
	case p.AllowedDomain != nil:
		err = applyDomainPatch(doc, p.AllowedDomain, false)
	case p.Threats != nil:
		err = applyThreatsPatch(doc, p.Threats)
	}
	if err != nil {
		return DraftInfo{}, err
	}
	after, err := checkedChange(before, doc)
	if err != nil {
		return DraftInfo{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "protect", BaseVersion: base, Intent: after}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// applyUpstreamPatch normalises by mode after the fields land, so a
// connection that is no longer custom stops carrying a custom address — the
// same rule applyWANPatch follows for a static block.
func applyUpstreamPatch(doc *intent.Document, p *UpstreamPatch) error {
	u := &doc.DNS.Upstream
	if p.Mode != nil {
		u.Mode = *p.Mode
	}
	if p.Provider != nil {
		u.Provider = *p.Provider
	}
	if p.URL != nil {
		u.URL = strings.TrimSpace(*p.URL)
	}
	if p.Bootstrap != nil {
		u.Servers = append([]string{}, *p.Bootstrap...)
	}
	if p.Servers != nil {
		u.Servers = append([]string{}, *p.Servers...)
	}
	switch u.Mode {
	case "doh":
		if u.Provider != "custom" {
			// A named provider's address and bootstrap come from intent's
			// provider table (Upstream.EffectiveURL and EffectiveServers),
			// so anything left here would be an address the household no
			// longer means.
			u.URL, u.Servers = "", nil
		}
	case "plain":
		u.Provider, u.URL = "", ""
	}
	return nil
}

func applySwitchesPatch(doc *intent.Document, p *SwitchesPatch) error {
	if p.SafeSearch != nil {
		doc.DNS.SafeSearch.Enabled = *p.SafeSearch
	}
	if p.ForceLocalDNS != nil {
		doc.DNS.ForceLocalDNS = *p.ForceLocalDNS
	}
	if p.BlockDNSBypass != nil {
		doc.DNS.BlockDNSBypass = *p.BlockDNSBypass
	}
	return nil
}

// applyAdlistPatch has four shapes: remove a custom row, add a custom row,
// edit a row that exists, and switch a curated row on for the first time
// (which is what adds it).
func applyAdlistPatch(doc *intent.Document, p *AdlistPatch) error {
	lists := doc.DNS.Adlists
	idx := slices.IndexFunc(lists, func(a intent.Adlist) bool { return a.Key == p.Key })
	_, curated := feeds.Curated(p.Key)
	switch {
	case p.Remove:
		if p.Key == "" || idx < 0 {
			return fmt.Errorf("%w: there is no list called %q", ErrInvalidIntent, p.Key)
		}
		if curated {
			return fmt.Errorf("%w: a list Amberwall ships is switched off, not removed", ErrInvalidIntent)
		}
		lists = append(lists[:idx:idx], lists[idx+1:]...)
		doc.DNS.Adlists = lists
		return nil

	case p.Key == "":
		name := ""
		if p.Name != nil {
			name = strings.TrimSpace(*p.Name)
		}
		if name == "" {
			return fmt.Errorf("%w: a list you add needs a name", ErrInvalidIntent)
		}
		if p.URL == nil || strings.TrimSpace(*p.URL) == "" {
			return fmt.Errorf("%w: a list you add needs an address", ErrInvalidIntent)
		}
		// Every catalogue key of any kind, not only the adlists': intent
		// validation reserves the two resolver sources as well, so a list a
		// household names "DoH resolvers v4" would otherwise slug onto one of
		// them and come back refused, quoting an internal term, instead of
		// being given the next free key.
		taken := map[string]bool{feedsResolverKeyV4: true, feedsResolverKeyV6: true}
		for _, e := range feeds.Adlists() {
			taken[e.Key] = true
		}
		for _, a := range lists {
			taken[a.Key] = true
		}
		enabled := true
		if p.Enabled != nil {
			enabled = *p.Enabled
		}
		lists = append(lists, intent.Adlist{
			Key: feeds.SlugKey(name, taken), URL: strings.TrimSpace(*p.URL), Enabled: enabled})
		doc.DNS.Adlists = lists
		return nil

	case idx >= 0:
		if p.URL != nil {
			if curated {
				return fmt.Errorf("%w: a list Amberwall ships keeps its own address", ErrInvalidIntent)
			}
			doc.DNS.Adlists[idx].URL = strings.TrimSpace(*p.URL)
		}
		if p.Enabled != nil {
			doc.DNS.Adlists[idx].Enabled = *p.Enabled
		}
		return nil

	default:
		e, ok := feeds.Curated(p.Key)
		if !ok {
			return fmt.Errorf("%w: there is no list called %q", ErrInvalidIntent, p.Key)
		}
		if p.URL != nil {
			return fmt.Errorf("%w: a list Amberwall ships keeps its own address", ErrInvalidIntent)
		}
		enabled := true
		if p.Enabled != nil {
			enabled = *p.Enabled
		}
		lists = append(lists, intent.Adlist{Key: e.Key, URL: e.URL, Enabled: enabled})
		doc.DNS.Adlists = lists
		return nil
	}
}

// applyDomainPatch adds or removes one name on the blocked or the allowed
// list. A name added to one list comes off the other (decision P25): "Allow
// this name" on a row your own blocked list produced has to do what it says,
// and intent.Validate refuses a name that is on both.
func applyDomainPatch(doc *intent.Document, p *DomainPatch, blocked bool) error {
	// Normalised as a rule's website is (spec §2.2): the one function for both.
	name := intent.NormaliseDomain(p.Domain)
	if name == "" {
		return fmt.Errorf("%w: which name?", ErrInvalidIntent)
	}
	list, other := &doc.DNS.AllowedDomains, &doc.DNS.BlockedDomains
	which := "allowed"
	if blocked {
		list, other = &doc.DNS.BlockedDomains, &doc.DNS.AllowedDomains
		which = "blocked"
	}
	idx := slices.IndexFunc(*list, func(d intent.DomainRef) bool { return d.Domain == name })
	if p.Remove {
		if idx < 0 {
			return fmt.Errorf("%w: %s is not on the %s list", ErrInvalidIntent, name, which)
		}
		*list = append((*list)[:idx:idx], (*list)[idx+1:]...)
		return nil
	}
	// Decision P29: a name new to a list starts with the default that keeps
	// the renderer's FWD entry and the classifier's rule 2 agreeing — true
	// for allowed, false for blocked. A name already on the list keeps its
	// own flag instead of resetting to that default (Task 9 review round
	// 1): the field is optional on every save, so a re-send that omits it
	// must mean "leave it", not "put it back the way a brand new entry
	// starts" — otherwise a save that only touched some other row would
	// silently clear a switch nobody asked to change. An explicit value is
	// honoured on either list: deviation 8 says the flag is per entry, and
	// the allowed card having no switch of its own is a fact about the
	// screen, not a reason to drop what a caller sent.
	sub := !blocked
	if idx >= 0 {
		sub = (*list)[idx].IncludeSubdomains
	}
	if p.IncludeSubdomains != nil {
		sub = *p.IncludeSubdomains
	}
	if idx >= 0 {
		(*list)[idx].IncludeSubdomains = sub
		return nil
	}
	if j := slices.IndexFunc(*other, func(d intent.DomainRef) bool { return d.Domain == name }); j >= 0 {
		*other = append((*other)[:j:j], (*other)[j+1:]...)
	}
	*list = append(*list, intent.DomainRef{Domain: name, IncludeSubdomains: sub})
	return nil
}

// applyThreatsPatch merges the Threats card's section. It writes the WHOLE
// catalogue back in catalogue order (decision P42): spec §6 requires that
// order, because rule order, dedupe priority and attribution all read it, and
// writing every key rather than only the touched ones makes a version diff
// read as a row moving from true to false rather than as a row appearing.
func applyThreatsPatch(doc *intent.Document, p *ThreatsPatch) error {
	if p.LogHits != nil {
		doc.Protect.LogHits = *p.LogHits
	}
	if p.PortScanDetection != nil {
		doc.Protect.PortScanDetection = *p.PortScanDetection
	}
	if p.Feeds == nil {
		return nil
	}
	on := map[string]bool{}
	for _, f := range doc.Protect.ThreatFeeds {
		on[f.Key] = f.Enabled
	}
	for _, f := range p.Feeds {
		if !feeds.KnownThreatFeed(f.Key) {
			// The household never typed this: the card offers the catalogue
			// and nothing else. A hand-written request gets a plain sentence
			// rather than the key echoed back at it.
			return fmt.Errorf("%w: that list is not one Amberwall ships", ErrInvalidIntent)
		}
		on[f.Key] = f.Enabled
	}
	out := make([]intent.ThreatFeed, 0, len(feeds.ThreatFeeds()))
	for _, e := range feeds.ThreatFeeds() {
		out = append(out, intent.ThreatFeed{Key: e.Key, Enabled: on[e.Key]})
	}
	doc.Protect.ThreatFeeds = out
	return nil
}

// The two curated resolver keys, resolved once here so neither paramsFor nor
// protectView has to unpack feeds.Resolvers() to name a feeds table row.
var feedsResolverKeyV4, feedsResolverKeyV6 = func() (string, string) {
	v4, v6 := feeds.Resolvers()
	return v4.Key, v6.Key
}()

// FeedsSource is the slice of internal/feeds the manager needs. An interface
// so a manager test never makes a network call; *feeds.Service satisfies it.
//
// RefreshKeys must not block: refreshNewLists calls it from inside the
// apply's own lifetime bracket, where every other write is still answering
// 409. feeds.Service queues the keys for its own Run loop (ruling R10).
type FeedsSource interface {
	Rows(ctx context.Context) ([]store.Feed, error)
	Addresses(key string) ([]string, error)
	RefreshKeys(ctx context.Context, keys []string) error
	SetIntent(doc *intent.Document)
	// Assembled is the latest assembly, or nil before the first cycle. The
	// list sync reads it for the rows and the Protect view for the per-feed
	// states.
	Assembled() *feeds.Assembly
	// Matcher answers "which list already carries this name", with the
	// router's own exact-match rule (internal/feeds/matcher.go). It is nil
	// before the first fetch cycle has landed, and Matcher.Match answers a nil
	// receiver without panicking — so "no cycle yet" means "no warning",
	// never a crash on a Save.
	Matcher() *feeds.Matcher
}

// QueryLogControl is the slice of the engine's DNSLog the Protect screen's
// switch needs. Declared here and satisfied structurally, so reconcile does
// not import engine (decision P27).
type QueryLogControl interface {
	SetEnabled(ctx context.Context, on bool) error
	IsEnabled() bool
}

// UpstreamView is where lookups go. Bootstrap and Servers are the same intent
// field read two ways, exactly as UpstreamPatch writes it: bootstrap
// addresses beside a custom encrypted address, plain servers otherwise.
type UpstreamView struct {
	Mode      string   `json:"mode"`
	Provider  string   `json:"provider"`
	URL       string   `json:"url"`
	Bootstrap []string `json:"bootstrap"`
	Servers   []string `json:"servers"`
	// Failing is whether the router's own log says its encrypted lookups are
	// failing (D28, afternoon finding 11) — the card says so while it is
	// true. LastFailure is the newest failure line inside the hour, null
	// when there is none: null is "nothing in the window", not "not failing
	// yet", which is why it is a pointer. Lookups is what a real lookup
	// through the router said once Failing is true, and "" unless it is.
	Failing     bool         `json:"failing"`
	LastFailure *time.Time   `json:"lastFailure"`
	Lookups     LookupResult `json:"lookups"`
}

// AdlistView is one row of the "Ads and trackers" card. HostEntries is what
// Amberwall's own copy holds; RouterNames and RouterMatches are what the
// router says about its copy, and are null when the router could not be read
// — Amberwall shows, it never guesses (spec §12).
type AdlistView struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	Curated     bool   `json:"curated"`
	Description string `json:"description"`
	HostEntries int    `json:"hostEntries"`
	// RoughEntries is the catalogue's own size, which stands in until a
	// fetch has landed and is what puts the word "about" on the screen. Zero
	// for a custom list: nobody knows how big somebody else's list is until
	// it has been fetched once.
	RoughEntries  int  `json:"roughEntries"`
	RouterNames   *int `json:"routerNames"`
	RouterMatches *int `json:"routerMatches"`
	// LastFetch is when a fetch was last ATTEMPTED and LastOK when one last
	// succeeded. Both are on the wire because spec §12's sentence needs both:
	// "Last fetched <when>. Failing since <when>: <reason>." is the pair, and
	// a zero LastOK is what "Not fetched yet." is built from.
	LastFetch time.Time `json:"lastFetch"`
	LastOK    time.Time `json:"lastOk"`
	Error     string    `json:"error"`
}

// SwitchesView is the three protections.
type SwitchesView struct {
	SafeSearch     bool `json:"safeSearch"`
	ForceLocalDNS  bool `json:"forceLocalDns"`
	BlockDNSBypass bool `json:"blockDnsBypass"`
}

// DomainView is one blocked or allowed name.
type DomainView struct {
	Domain            string `json:"domain"`
	IncludeSubdomains bool   `json:"includeSubdomains"`
}

// ResolversView is what the bypass switch's own sentence is built from.
// LastFetch is the later of the two sources' last SUCCESS, not their last
// attempt: the sentence beside the switch says how current the list a
// household is relying on actually is, and an attempt that failed left that
// list exactly where it was.
type ResolversView struct {
	V4Entries int       `json:"v4Entries"`
	V6Entries int       `json:"v6Entries"`
	LastFetch time.Time `json:"lastFetch"`
	Error     string    `json:"error"`
}

// CacheView is the router's DNS cache. Approximate is true while any enabled
// list has never fetched, and is what puts the word "about" on the screen.
// Pending is true while the size the router is running is not the one the
// next reviewed apply would write — including while nothing has been applied
// at all, or when the applied version cannot be read — and is what puts
// "after the next apply" there (D12). An apply nobody reviews, such as a
// pause's, keeps the size the router has (appliedCacheKiB, bench finding 32).
type CacheView struct {
	KiB         int  `json:"kib"`
	Approximate bool `json:"approximate"`
	Pending     bool `json:"pending"`
}

// LogView is the Lookups card's switch and its retention.
type LogView struct {
	Enabled       bool `json:"enabled"`
	RetentionDays int  `json:"retentionDays"`
	StoredRows    int  `json:"storedRows"`
}

// RuleCount is one rendered rule's counters as the router reports them, and
// the moment Amberwall first saw them after a start or a reset. D9: the
// router owns the number, and its reset on reboot is what "since the rule was
// loaded" means.
type RuleCount struct {
	Packets int64
	Bytes   int64
	Since   time.Time
}

// RouterDropsView is one feed's pair of rules, added up (decision P12).
type RouterDropsView struct {
	Packets int64     `json:"packets"`
	Since   time.Time `json:"since"`
}

// ThreatFeedView is one row of the Threats card (spec §10). OnRouter and
// RouterDrops are null when the router has not been read — Amberwall shows,
// it never guesses.
type ThreatFeedView struct {
	Key          string           `json:"key"`
	Name         string           `json:"name"`
	Description  string           `json:"description"`
	Enabled      bool             `json:"enabled"`
	Entries      int              `json:"entries"`
	Rows         int              `json:"rows"`
	RoughEntries int              `json:"roughEntries"`
	LastFetch    time.Time        `json:"lastFetch"`
	Error        string           `json:"error"`
	CutShort     bool             `json:"cutShort"`
	OverBudget   bool             `json:"overBudget"`
	OnRouter     *int             `json:"onRouter"`
	RouterDrops  *RouterDropsView `json:"routerDrops"`
}

// BudgetView is the capacity budget, in rows.
type BudgetView struct {
	Used int `json:"used"`
	Max  int `json:"max"`
}

// LastDayView is the card's closing sentence and the Dashboard tile's second
// one, from one summary.
type LastDayView struct {
	Outbound int `json:"outbound"`
	Inbound  int `json:"inbound"`
	Bypass   int `json:"bypass"`
	Devices  int `json:"devices"`
}

// ThreatsView is GET /protect's threats object (spec §10).
type ThreatsView struct {
	Feeds             []ThreatFeedView `json:"feeds"`
	Budget            BudgetView       `json:"budget"`
	LogHits           bool             `json:"logHits"`
	PortScanDetection bool             `json:"portScanDetection"`
	Lists             []ListState      `json:"lists"`
	LastDay           LastDayView      `json:"lastDay"`
}

// ProtectView is GET /protect (spec §10).
type ProtectView struct {
	Upstream       UpstreamView  `json:"upstream"`
	Adlists        []AdlistView  `json:"adlists"`
	Switches       SwitchesView  `json:"switches"`
	BlockedDomains []DomainView  `json:"blockedDomains"`
	AllowedDomains []DomainView  `json:"allowedDomains"`
	Resolvers      ResolversView `json:"resolvers"`
	Cache          CacheView     `json:"cache"`
	Log            LogView       `json:"log"`
	Threats        ThreatsView   `json:"threats"`
	Pending        bool          `json:"pending"`
}

// Protect renders the Protect screen's view: the working document, the host's
// own list counts, and — when the router answers — the router's counts beside
// them.
func (m *Manager) Protect(ctx context.Context) (ProtectView, error) {
	doc, _, pending, err := m.workingDoc(ctx)
	if err != nil {
		return ProtectView{}, err
	}
	var rows []store.Feed
	var assembly *feeds.Assembly
	if m.cfg.Feeds != nil {
		if rows, err = m.cfg.Feeds.Rows(ctx); err != nil {
			return ProtectView{}, err
		}
		assembly = m.cfg.Feeds.Assembled()
	}
	v := protectView(doc, rows, pending, assembly)
	// D28: whether the router has fallen back to plain DNS, and what a real
	// lookup through it said. The same rule as the audit's item eighteen,
	// read here so the card never has to count the log ring itself; a read
	// that fails fails the view, exactly as the log card's own reading below
	// does.
	//
	// The mode, and the networks a lookup may be asked from, are the current
	// version's, not the form's: saving "Plain, to Quad9" parks a draft, and
	// the router still can't look anything up until that change is applied.
	// A current version that will not read (nil) leaves the card silent
	// about encrypted lookups, as it does for the cache size, rather than
	// failing the screen; not managed yet is no fault, and logs nothing.
	cur, _, err := m.currentDoc(ctx)
	if err != nil && !errors.Is(err, ErrNotManaged) {
		slog.Warn("the applied version could not be read; the lookups card says nothing about encrypted lookups", "err", err)
	}
	doh, err := m.dohStatus(ctx, cur)
	if err != nil {
		return ProtectView{}, err
	}
	v.Upstream.Failing, v.Upstream.Lookups = doh.Failing, doh.Lookups
	if !doh.LastFailure.IsZero() {
		v.Upstream.LastFailure = &doh.LastFailure
	}
	// D12: the card's "after the next apply" sentence is true only while the
	// router's own cache-size is not what the next reviewed apply would write.
	// It can never fail this view: see cacheSizePending.
	v.Cache.Pending = m.cacheSizePending(ctx, v.Cache.KiB)
	// The router's own adlist state is a bonus, never a precondition: a
	// router that will not answer leaves both counts null and the rest of the
	// view intact (spec §10). Bounded here rather than inside routerAdlists,
	// so the promise holds in wall-clock time as well as in shape — and
	// skipped entirely while an apply is running, which is the one span the
	// pollers are paused for precisely so that nothing reads a router
	// mid-transaction (see CheckDrift's own refusal).
	if !m.ApplyState().Running {
		rctx, cancel := context.WithTimeout(ctx, routerReadBound)
		for key, counts := range m.routerAdlists(rctx) {
			for i := range v.Adlists {
				if v.Adlists[i].Key == key {
					names, matches := counts[0], counts[1]
					v.Adlists[i].RouterNames, v.Adlists[i].RouterMatches = &names, &matches
				}
			}
		}
		cancel()
	}
	// The router's own numbers for the threat lists: what the last sync left
	// behind, and what the two rules per feed have counted since they were
	// loaded. Both come from what Amberwall already stores rather than from
	// the router, so neither can make this view slow or make it fail.
	if states, err := m.ListStates(ctx); err == nil {
		v.Threats.Lists = states
		present := map[string]int{}
		for _, s := range states {
			present[s.List] = s.Present
		}
		for i := range v.Threats.Feeds {
			if n, ok := present[feeds.ThreatListName(v.Threats.Feeds[i].Key)]; ok {
				count := n
				v.Threats.Feeds[i].OnRouter = &count
			}
		}
	}
	if m.cfg.RuleCounters != nil {
		counters := m.cfg.RuleCounters()
		for i := range v.Threats.Feeds {
			key := v.Threats.Feeds[i].Key
			src, hasSrc := counters["fw:raw:threat-src:"+key]
			dst, hasDst := counters["fw:raw:threat-dst:"+key]
			if !hasSrc && !hasDst {
				continue // null, not zero: nobody has seen these rules
			}
			// Decision P12: one number per list, and the EARLIER `since`,
			// because the pair have been counting together since whichever
			// was loaded first.
			drops := RouterDropsView{Packets: src.Packets + dst.Packets, Since: src.Since}
			switch {
			case !hasSrc:
				drops.Since = dst.Since
			case hasDst && dst.Since.Before(src.Since):
				drops.Since = dst.Since
			}
			v.Threats.Feeds[i].RouterDrops = &drops
		}
	}
	since := m.cfg.Now().Add(-24 * time.Hour)
	if sum, err := m.cfg.Store.ThreatHits.Summary(ctx, since, nil); err == nil {
		v.Threats.LastDay = LastDayView{Outbound: sum.Outbound, Inbound: sum.Inbound,
			Bypass: sum.Bypass, Devices: sum.Devices}
	}
	if v.Log, err = m.logView(ctx); err != nil {
		return ProtectView{}, err
	}
	return v, nil
}

// cacheSizePending reports whether the next reviewed apply would move the
// router's DNS cache size (D12): true while nothing has been applied, when the
// current version's rendered set carries no size at all, and when the size it
// does carry is not want. want is what the renderer would write now, so a
// version rendered before the step existed — an unrounded 23 289 — reads as
// pending, which is exactly right: the next reviewed apply moves it.
//
// A version that cannot be read or decoded at all reads as pending too, with
// one warning: "after the next apply" is the safe wording when the applied
// size cannot be known, and one sentence's hedge is not worth failing the
// whole screen for — CurrentIntent below takes the same posture for the
// applied document (review round 1).
func (m *Manager) cacheSizePending(ctx context.Context, want int) bool {
	_, v, err := m.currentDoc(ctx)
	var set *render.ResourceSet
	if err == nil {
		set, err = renderedOf(v)
	}
	if err != nil {
		if !errors.Is(err, ErrNotManaged) {
			slog.Warn("the applied cache size could not be read; the card will say it lands at the next apply", "err", err)
		}
		return true
	}
	for _, o := range set.Objects {
		if o.Menu != "/ip/dns" || o.Op != "set" {
			continue
		}
		if n, err := strconv.Atoi(o.Props["cache-size"]); err == nil {
			return n != want
		}
	}
	return true
}

// appliedCacheKiB is the DNS cache size an apply nobody reviews renders
// (bench finding 32): the size the current version was applied with, so a
// list refresh since then waits for the next reviewed apply rather than
// riding on a pause. In order: the version's recorded inputs; else the
// cache-size its rendered /ip/dns holds, since a version saved before M5b
// recorded no inputs; else fresh, the size today's lists give.
func appliedCacheKiB(in *render.Inputs, prev *render.ResourceSet, fresh int) int {
	if in != nil {
		return in.DNSCacheKiB
	}
	if prev == nil {
		return fresh
	}
	for _, o := range prev.Objects {
		if o.Menu != "/ip/dns" {
			continue
		}
		if n, err := strconv.Atoi(o.Props["cache-size"]); err == nil {
			return n
		}
	}
	return fresh
}

// protectView is the pure half, so the shape five cards depend on can be
// tested against any document.
func protectView(doc *intent.Document, rows []store.Feed, pending bool, a *feeds.Assembly) ProtectView {
	feed := map[string]store.Feed{}
	for _, r := range rows {
		feed[r.Key] = r
	}
	v := ProtectView{Pending: pending, Adlists: []AdlistView{},
		BlockedDomains: []DomainView{}, AllowedDomains: []DomainView{}}
	u := doc.DNS.Upstream
	v.Upstream = UpstreamView{Mode: u.Mode, Provider: u.Provider, URL: u.URL,
		Bootstrap: append([]string{}, u.Servers...), Servers: append([]string{}, u.Servers...)}
	v.Switches = SwitchesView{SafeSearch: doc.DNS.SafeSearch.Enabled,
		ForceLocalDNS: doc.DNS.ForceLocalDNS, BlockDNSBypass: doc.DNS.BlockDNSBypass}

	inDoc := map[string]intent.Adlist{}
	for _, a := range doc.DNS.Adlists {
		inDoc[a.Key] = a
	}
	row := func(key, name, description, url string, rough int, curated, enabled bool) AdlistView {
		f := feed[key]
		return AdlistView{Key: key, Name: name, Description: description, URL: url,
			Curated: curated, Enabled: enabled, HostEntries: f.Entries, RoughEntries: rough,
			LastFetch: f.LastFetch, LastOK: f.LastOK, Error: f.Error}
	}
	// Every curated list is a row whether the document mentions it or not:
	// that is what makes it a choice rather than a thing that appeared.
	for _, e := range feeds.Adlists() {
		enabled := false
		if a, ok := inDoc[e.Key]; ok {
			enabled = a.Enabled
		}
		v.Adlists = append(v.Adlists, row(e.Key, e.Name, e.Description, e.URL, e.RoughEntries, true, enabled))
	}
	for _, a := range doc.DNS.Adlists {
		if _, curated := feeds.Curated(a.Key); curated {
			continue
		}
		// Decision P24: the intent has no name field for a custom list, and
		// the key was slugged from the name the household typed, so the key
		// is the name.
		v.Adlists = append(v.Adlists, row(a.Key, a.Key, "A list you added.", a.URL, 0, false, a.Enabled))
	}
	for _, d := range doc.DNS.BlockedDomains {
		v.BlockedDomains = append(v.BlockedDomains, DomainView{Domain: d.Domain, IncludeSubdomains: d.IncludeSubdomains})
	}
	for _, d := range doc.DNS.AllowedDomains {
		v.AllowedDomains = append(v.AllowedDomains, DomainView{Domain: d.Domain})
	}

	v4, v6 := feed[feedsResolverKeyV4], feed[feedsResolverKeyV6]
	v.Resolvers = ResolversView{V4Entries: v4.Entries, V6Entries: v6.Entries,
		LastFetch: v4.LastOK, Error: firstNonEmpty(v4.Error, v6.Error)}
	if v6.LastOK.After(v4.LastOK) {
		v.Resolvers.LastFetch = v6.LastOK
	}

	total, approximate := 0, false
	for _, a := range v.Adlists {
		if !a.Enabled {
			continue
		}
		if a.HostEntries > 0 {
			total += a.HostEntries
			continue
		}
		// Nothing fetched yet: the catalogue's rough size stands in and the
		// copy says "about" (spec §4). A custom list's rough size is zero,
		// because nobody knows how big somebody else's list is.
		approximate = true
		total += a.RoughEntries
	}
	v.Cache = CacheView{KiB: render.DNSCacheSize(feeds.CacheKiB(total)), Approximate: approximate}

	v.Threats = ThreatsView{Feeds: []ThreatFeedView{}, Lists: []ListState{},
		LogHits: doc.Protect.LogHits, PortScanDetection: doc.Protect.PortScanDetection}
	v.Threats.Budget.Max = feeds.MaxThreatEntries
	state := map[string]feeds.FeedState{}
	if a != nil {
		for _, s := range a.Feeds {
			state[s.Key] = s
		}
		v.Threats.Budget = BudgetView{Used: a.Budget.Used, Max: a.Budget.Max}
	}
	on := map[string]bool{}
	for _, f := range doc.Protect.ThreatFeeds {
		on[f.Key] = f.Enabled
	}
	for _, e := range feeds.ThreatFeeds() {
		f := feed[e.Key]
		s := state[e.Key]
		v.Threats.Feeds = append(v.Threats.Feeds, ThreatFeedView{
			Key: e.Key, Name: e.Name, Description: e.Description, Enabled: on[e.Key],
			Entries: f.Entries, Rows: s.Rows, RoughEntries: e.RoughEntries,
			LastFetch: f.LastOK, Error: f.Error, CutShort: s.CutShort, OverBudget: s.Over})
	}
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// routerReadBound is how long the Protect view will wait for the router's own
// adlist counts. They are a bonus, so the screen must not sit behind the REST
// client's own 55-second timeout for them: a router that is powered off,
// rebooting after an apply, or off the network would otherwise hold every
// GET /protect — and the screen re-reads on every protect event (R16), so a
// fetch cycle while the router is down stacks them up. A var so the test can
// shrink it, the same way ProbeTimeout is.
var routerReadBound = 3 * time.Second

// routerAdlists reads the router's own /ip/dns/adlist rows and returns, per
// Amberwall key, its name-count and match-count. Any failure — no client, no
// menu, an unparseable number — simply contributes nothing, because these two
// numbers are a cross-check and never the answer.
func (m *Manager) routerAdlists(ctx context.Context) map[string][2]int {
	out := map[string][2]int{}
	if m.cfg.Client == nil {
		return out
	}
	c, err := m.cfg.Client()
	if err != nil {
		return out
	}
	rows, err := c.Print(ctx, "ip/dns/adlist", &routeros.PrintOptions{
		PropList: []string{"comment", "name-count", "match-count"}})
	if err != nil {
		return out
	}
	for _, r := range rows {
		key, ok := strings.CutPrefix(r["comment"], "aw:dns:adlist:")
		if !ok || key == "" {
			continue
		}
		names, nerr := strconv.Atoi(r["name-count"])
		matches, merr := strconv.Atoi(r["match-count"])
		if nerr != nil || merr != nil {
			continue
		}
		out[key] = [2]int{names, matches}
	}
	return out
}

// logView reads the query log's switch and its raw-row retention, plus how
// many rows are stored. The third setting, store.SettingDNSRollupRetentionDays,
// is the rollup's and belongs to the pruner, not to this card.
func (m *Manager) logView(ctx context.Context) (LogView, error) {
	s := m.cfg.Store.Settings
	mode, ok, err := s.Get(ctx, store.SettingDNSQueryLog)
	if err != nil {
		return LogView{}, err
	}
	v := LogView{Enabled: !ok || mode != "off", RetentionDays: store.DefaultQueryLogRetentionDays}
	if raw, ok, err := s.Get(ctx, store.SettingDNSQueryLogRetentionDays); err != nil {
		return LogView{}, err
	} else if ok {
		if n, cerr := strconv.Atoi(raw); cerr == nil && n > 0 {
			v.RetentionDays = n
		}
	}
	if v.StoredRows, err = m.cfg.Store.DNS.Count(ctx); err != nil {
		return LogView{}, err
	}
	return v, nil
}

// maxRetentionDays is a year: past it the raw table is unbounded in practice,
// and a household that wants a year of detail wants the rollup, not the rows.
const maxRetentionDays = 365

// SetQueryLog is PATCH /protect/log. Switching the log off stops the buffer
// and deletes what is stored, in that order and before it answers (D3), so a
// household that turns it off never sees the old rows come back.
func (m *Manager) SetQueryLog(ctx context.Context, enabled *bool, retentionDays *int) (LogView, error) {
	if enabled == nil && retentionDays == nil {
		return LogView{}, ErrNothingToChange
	}
	if retentionDays != nil {
		if *retentionDays < 1 || *retentionDays > maxRetentionDays {
			return LogView{}, fmt.Errorf("%w: keep the log for between 1 and %d days", ErrInvalidIntent, maxRetentionDays)
		}
		if err := m.cfg.Store.Settings.Set(ctx, store.SettingDNSQueryLogRetentionDays,
			strconv.Itoa(*retentionDays)); err != nil {
			return LogView{}, err
		}
	}
	if enabled != nil {
		mode := "off"
		if *enabled {
			mode = "on"
		}
		if m.cfg.QueryLog != nil {
			if err := m.cfg.QueryLog.SetEnabled(ctx, *enabled); err != nil {
				return LogView{}, err
			}
		}
		if err := m.cfg.Store.Settings.Set(ctx, store.SettingDNSQueryLog, mode); err != nil {
			return LogView{}, err
		}
		if !*enabled {
			// The belt to the log's own braces: engine.DNSLog.SetEnabled has
			// already emptied the buffer and deleted both tables under its
			// writeMu, which is the ordering that actually makes D3 true. This
			// one is the fallback for a manager wired with no QueryLog at all,
			// and it is idempotent — on the ordinary path it deletes nothing,
			// because the switch already did. Neither is redundant: remove the
			// engine's and a row written between the two calls survives the
			// switch; remove this one and a nil QueryLog keeps every row.
			if err := m.cfg.Store.DNS.DeleteAll(ctx); err != nil {
				return LogView{}, err
			}
			// The destination labels came from those lookups (M3c spec §6,
			// D7): blanked in chunks before the switch answers, the bytes
			// kept.
			if err := m.cfg.Store.Usage.BlankNames(ctx); err != nil {
				return LogView{}, err
			}
		}
	}
	return m.logView(ctx)
}

// cacheSizeNote is the review's cache line and, at or above feeds.WarnKiB
// (64 MiB), its warning (spec §9, decision P17). It reads the plan rather
// than the document, because the review is about what is going to change: a
// plan that leaves cache-size alone says nothing about it. The line is a
// note with no command: the /ip/dns line already carries the cache-size, and
// a second copy read as a second change (bench finding 41).
func cacheSizeNote(plan Plan) (Line, *Finding, bool) {
	for _, op := range plan.Ops {
		if op.Menu != "/ip/dns" {
			continue
		}
		raw, ok := op.Props["cache-size"]
		if !ok {
			continue
		}
		kib, err := strconv.Atoi(raw)
		if err != nil {
			continue
		}
		line := Line{Kind: "note",
			Text: fmt.Sprintf("Your router will set aside about %d MB of memory for these lists.", (kib+512)/1024)}
		if kib >= feeds.WarnKiB {
			return line, &Finding{Level: "risky", Rule: "dns-cache-size",
				Message: "That is a lot for a small router."}, true
		}
		return line, nil, true
	}
	return Line{}, nil, false
}

// CurrentIntent is the applied version's document, or nil when nothing has
// been applied yet. cmd/amberwalld hands it to the feeds service at start-up;
// after that the service is kept current by refreshNewLists.
func (m *Manager) CurrentIntent(ctx context.Context) *intent.Document {
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		// ErrNotManaged is the intended nil: nothing has been applied. A store
		// failure is not, and it is not harmless either — the feeds service
		// then starts with no document, fetches no adlist, and every blocked
		// lookup is logged as allowed. Silence there would be the only trace.
		if !errors.Is(err, ErrNotManaged) {
			slog.Warn("the applied document could not be read; the lists and the lookup log start empty", "err", err)
		}
		return nil
	}
	return doc
}

// ListEvent is the payload of the "protect" SSE kind when the list sync has
// changed something (decision P13). The web merges by menu and list.
type ListEvent struct {
	Lists []ListState `json:"lists"`
}

// Poke queues a list sync. It never blocks and never fails: two pokes while a
// sync is running collapse into one further run, because the channel holds
// one slot and the run they are asking for is the same run.
func (m *Manager) Poke() {
	select {
	case m.listPoke <- struct{}{}:
	default:
	}
}

// PokeIfDeferred re-queues a poke that could not take the apply hold. The
// daemon composes it with ManagerConfig.ApplyFinished, so an apply's finish
// re-queues the sync it displaced (spec §5) — and the SYNC's own finish, which
// fires the same hook, re-queues nothing, because a sync never defers itself.
func (m *Manager) PokeIfDeferred() {
	m.mu.Lock()
	deferred := m.listDeferred
	m.listDeferred = false
	m.mu.Unlock()
	if deferred {
		m.Poke()
	}
}

// ListStates is every owned list's stored row, for the Protect view.
func (m *Manager) ListStates(ctx context.Context) ([]ListState, error) {
	return m.listSync.States(ctx)
}

// SyncLists converges every owned address list on the router (spec §5). It
// takes the apply hold with the phase "lists", so a guarded apply and a sync
// can never overlap and an apply pressed during one is refused with its own
// sentence.
//
// It is not a guarded apply and deliberately has no guard at all (spec §5,
// "No guard, on purpose"): master §7.2 exempts feed-only applies, the rows
// are referenced only by the raw drops and the bypass-blocking drop, D5
// strips everything that could match management traffic and excludes the
// upstream and the host, and the sync never touches a rule. The worst a wrong
// feed can do is block a legitimate internet address, which the next cycle or
// a feed toggle undoes. The lockout predictor is unchanged and never sees a
// row.
func (m *Manager) SyncLists(ctx context.Context) error {
	if m.cfg.Feeds == nil {
		return nil
	}
	a := m.cfg.Feeds.Assembled()
	if a == nil {
		// The first cycle has not landed. There is nothing to converge
		// towards, and emptying every list on the strength of that would be
		// the worst possible reading of "no data" (the Threats card says
		// "loading" until this is non-nil).
		return nil
	}
	// O1: only the router Amberwall manages is written to. This one check
	// covers the poke and the feeds' timer.
	if err := m.ownsRouter(ctx); err != nil {
		return err
	}
	release, err := m.holdApply("updating the router's lists", "lists")
	if err != nil {
		if errors.Is(err, ErrApplyInProgress) {
			// Wait for the apply and run afterwards, through ApplyFinished.
			m.mu.Lock()
			m.listDeferred = true
			m.mu.Unlock()
		}
		return err
	}
	m.listSync.SetAssembly(a)
	if m.listSyncBlock != nil {
		m.listSyncBlock()
	}
	syncErr := m.listSync.Sync(ctx, func(p Progress) { m.setProgress(p) })
	// The Result is what the hold's contract takes; for the "lists" phase it
	// is deliberately DISCARDED (fix round 1, F5): a sync has no plan, no
	// guard, no ops and no version, and recording it in ApplyState would
	// overwrite the last real apply's outcome four times a day. Its own
	// outcome is on router_lists, on the "protect" event below and on the
	// Threats card.
	res := Result{OK: syncErr == nil, Guard: GuardNone}
	if syncErr != nil {
		res.Error = syncErr.Error()
	}
	release(res)

	// The card updates live whether the sync worked or not: a failure is a
	// sentence on the row, and a row nobody publishes is a card that goes on
	// saying "Updating the router's lists…" for ever.
	if states, serr := m.listSync.States(ctx); serr == nil {
		m.emit(Event{Name: "protect", Data: ListEvent{Lists: states}})
	}
	return syncErr
}

// refreshNewLists is spec §9's post-apply hook: the applied document becomes
// the feeds service's, and any enabled list that has never fetched
// successfully is fetched now rather than up to six hours from now. Failures
// are logged, never returned: the apply has already succeeded.
//
// SetIntent alone covers a list switched OFF — it rebuilds the matcher from
// disk itself (feeds ruling R6) — so nothing more is needed for that half.
//
// Order matters and its reversal is silent: SetIntent first, because the
// feeds service fetches only the keys the document it holds says are
// enabled, so keys asked for before the applied document landed would be
// skipped and the list would wait six hours.
//
// Neither call touches the network. RefreshKeys queues the keys for the feeds
// service's own Run loop and returns (feeds ruling R10), which is what keeps
// this out of the apply's critical path: it runs while ApplyState().Running
// is still true, so a download here would answer every other write 409 for a
// minute per list.
func (m *Manager) refreshNewLists(ctx context.Context, doc *intent.Document) {
	if m.cfg.Feeds == nil || doc == nil {
		return
	}
	m.cfg.Feeds.SetIntent(doc)
	rows, err := m.cfg.Feeds.Rows(ctx)
	if err != nil {
		slog.Warn("the lists could not be read after this change", "err", err)
		return
	}
	fetched := map[string]bool{}
	for _, r := range rows {
		if !r.LastOK.IsZero() {
			fetched[r.Key] = true
		}
	}
	var need []string
	for _, a := range doc.DNS.Adlists {
		if a.Enabled && !fetched[a.Key] {
			need = append(need, a.Key)
		}
	}
	// And the threat feeds, for the same reason: an apply that switches one
	// on must not leave its list empty for up to six hours (spec §9). A feed
	// that has fetched successfully before is left alone; the cycle the fetch
	// ends in is what syncs it.
	for _, f := range doc.Protect.ThreatFeeds {
		if f.Enabled && !fetched[f.Key] {
			need = append(need, f.Key)
		}
	}
	if err := m.cfg.Feeds.RefreshKeys(ctx, need); err != nil {
		slog.Warn("a newly switched-on list could not be fetched", "err", err)
	}
}
