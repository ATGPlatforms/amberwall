package reconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// strptr and boolptr are manager_network_test.go:16-17 and are reused, not
// redeclared. mustLoad is new: helpers_test.go:149 has loadYAML, which
// returns an error every assertion here would have to handle.
func mustLoad(t *testing.T, yaml string) *intent.Document {
	t.Helper()
	doc, err := intent.Load([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestPatchProtectCarriesExactlyOneSection(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("an empty patch = %v, want a refusal", err)
	}
	two := ProtectPatch{
		Switches: &SwitchesPatch{SafeSearch: boolptr(false)},
		Adlist:   &AdlistPatch{Key: "hagezi-light", Enabled: boolptr(true)},
	}
	if _, err := m.PatchProtect(ctx, "ajay", two); err == nil {
		t.Fatal("two sections in one request must be refused: one section per patch (spec §9)")
	}
	// The fixture already has safe search on, so this changes nothing.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Switches: &SwitchesPatch{SafeSearch: boolptr(true)}}); err == nil {
		t.Fatal("a patch that changes nothing must be refused, not parked as an empty draft")
	}
}

func TestPatchProtectSwitchesAndSource(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Switches: &SwitchesPatch{SafeSearch: boolptr(false), BlockDNSBypass: boolptr(false)}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "protect" || info.User != "ajay" {
		t.Fatalf("draft = %+v", info)
	}
	doc := mustLoad(t, info.Intent)
	if doc.DNS.SafeSearch.Enabled || doc.DNS.BlockDNSBypass || !doc.DNS.ForceLocalDNS {
		t.Fatalf("switches = %+v", doc.DNS)
	}
	// Saves accumulate into the one pending draft.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		Switches: &SwitchesPatch{ForceLocalDNS: boolptr(false)}})
	if err != nil {
		t.Fatal(err)
	}
	if doc := mustLoad(t, info.Intent); doc.DNS.SafeSearch.Enabled || doc.DNS.ForceLocalDNS {
		t.Fatalf("the second save lost the first: %+v", doc.DNS)
	}
}

func TestPatchProtectAdlists(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)

	// Switching a curated list on for the first time adds the row, with the
	// catalogue's own address — the only address it is ever allowed to have.
	info, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", Enabled: boolptr(true)}})
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.DNS.Adlists, func(a intent.Adlist) bool { return a.Key == "hagezi-light" })
	if idx < 0 || !doc.DNS.Adlists[idx].Enabled {
		t.Fatalf("adlists = %+v", doc.DNS.Adlists)
	}
	if url, _ := feedsCuratedURL("hagezi-light"); doc.DNS.Adlists[idx].URL != url {
		t.Fatalf("url = %q, want the catalogue's %q", doc.DNS.Adlists[idx].URL, url)
	}
	// Switching it off again keeps the row and clears the flag, so the
	// screen still shows it as a choice.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", Enabled: boolptr(false)}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.DNS.Adlists, func(a intent.Adlist) bool { return a.Key == "hagezi-light" })
	if idx < 0 || doc.DNS.Adlists[idx].Enabled {
		t.Fatalf("switching off = %+v", doc.DNS.Adlists)
	}
	// Decision P26: it is never removed.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", Remove: true}}); err == nil {
		t.Error("a list Amberwall ships must not be removable")
	}
	// Nor pointed somewhere else.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", URL: strptr("https://elsewhere.example/l.txt")}}); err == nil {
		t.Error("a list Amberwall ships must keep its own address")
	}

	// A custom list: the key is slugged from the typed name (decision P24).
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Name: strptr("Ajay's own list"), URL: strptr("https://mine.example/list.txt")}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.DNS.Adlists, func(a intent.Adlist) bool { return a.Key == "ajay-s-own-list" })
	if idx < 0 || !doc.DNS.Adlists[idx].Enabled || doc.DNS.Adlists[idx].URL != "https://mine.example/list.txt" {
		t.Fatalf("custom list = %+v", doc.DNS.Adlists)
	}
	// And it is removable, which is the whole difference.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "ajay-s-own-list", Remove: true}})
	if err != nil {
		t.Fatal(err)
	}
	if doc := mustLoad(t, info.Intent); slices.ContainsFunc(doc.DNS.Adlists,
		func(a intent.Adlist) bool { return a.Key == "ajay-s-own-list" }) {
		t.Fatal("the custom list survived its removal")
	}

	for _, bad := range []ProtectPatch{
		{Adlist: &AdlistPatch{Key: "no-such-list", Enabled: boolptr(true)}},
		{Adlist: &AdlistPatch{Key: "no-such-list", Remove: true}},
		{Adlist: &AdlistPatch{Name: strptr("No address")}},
		{Adlist: &AdlistPatch{URL: strptr("https://mine.example/nameless.txt")}},
		{Adlist: &AdlistPatch{Name: strptr("Not https"), URL: strptr("http://mine.example/l.txt")}},
	} {
		if _, err := m.PatchProtect(ctx, "ajay", bad); err == nil {
			t.Errorf("%+v was accepted", bad.Adlist)
		}
	}
}

func TestPatchProtectUpstream(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Upstream: &UpstreamPatch{Mode: strptr("doh"), Provider: strptr("cloudflare")}})
	if err != nil {
		t.Fatal(err)
	}
	u := mustLoad(t, info.Intent).DNS.Upstream
	if u.Mode != "doh" || u.Provider != "cloudflare" || u.URL != "" || len(u.Servers) != 0 {
		t.Fatalf("upstream = %+v", u)
	}
	// A custom encrypted upstream needs both halves, and keeps them.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{Upstream: &UpstreamPatch{
		Mode: strptr("doh"), Provider: strptr("custom"), URL: strptr("https://doh.example/dns-query"),
		Bootstrap: &[]string{"198.51.100.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	u = mustLoad(t, info.Intent).DNS.Upstream
	if u.URL != "https://doh.example/dns-query" || len(u.Servers) != 1 || u.Servers[0] != "198.51.100.1" {
		t.Fatalf("custom upstream = %+v", u)
	}
	// Switching back to a named provider must not leave the custom address
	// behind, the way applyWANPatch clears a stale static block.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		Upstream: &UpstreamPatch{Provider: strptr("quad9")}})
	if err != nil {
		t.Fatal(err)
	}
	if u := mustLoad(t, info.Intent).DNS.Upstream; u.URL != "" || len(u.Servers) != 0 {
		t.Fatalf("the custom address survived: %+v", u)
	}
	// Plain servers clear the provider and the URL.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{Upstream: &UpstreamPatch{
		Mode: strptr("plain"), Servers: &[]string{"192.0.2.53"}}})
	if err != nil {
		t.Fatal(err)
	}
	u = mustLoad(t, info.Intent).DNS.Upstream
	if u.Mode != "plain" || u.Provider != "" || u.URL != "" || u.Servers[0] != "192.0.2.53" {
		t.Fatalf("plain upstream = %+v", u)
	}
	// intent.Validate's own rules still apply, and their message comes back.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Upstream: &UpstreamPatch{
		Servers: &[]string{"not-an-address"}}}); err == nil {
		t.Error("an address that is not one must be refused")
	}
}

func TestPatchProtectDomains(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		BlockedDomain: &DomainPatch{Domain: "  Ads.Example.COM. ", IncludeSubdomains: boolptr(true)}})
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, info.Intent)
	// Trimmed, lower-cased and the trailing dot removed, so what is stored is
	// what a logged name will be compared against.
	last := doc.DNS.BlockedDomains[len(doc.DNS.BlockedDomains)-1]
	if last.Domain != "ads.example.com" || !last.IncludeSubdomains {
		t.Fatalf("blocked = %+v", doc.DNS.BlockedDomains)
	}
	// Decision P25: allowing a name takes it off the blocked list, which is
	// what "Allow this name" on a blocked row has to do.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{AllowedDomain: &DomainPatch{Domain: "ads.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	if slices.ContainsFunc(doc.DNS.BlockedDomains, func(d intent.DomainRef) bool { return d.Domain == "ads.example.com" }) {
		t.Fatal("allowing a name must take it off the blocked list")
	}
	allowed := slices.IndexFunc(doc.DNS.AllowedDomains, func(d intent.DomainRef) bool { return d.Domain == "ads.example.com" })
	if allowed < 0 {
		t.Fatal("allowing a name must put it on the allowed list")
	}
	// Decision P29: and it covers the name's subdomains, so the renderer's
	// FWD entry and the classifier's rule 2 agree.
	if !doc.DNS.AllowedDomains[allowed].IncludeSubdomains {
		t.Error("an allowed name must cover its subdomains")
	}
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		AllowedDomain: &DomainPatch{Domain: "ads.example.com", Remove: true}})
	if err != nil {
		t.Fatal(err)
	}
	if doc := mustLoad(t, info.Intent); slices.ContainsFunc(doc.DNS.AllowedDomains,
		func(d intent.DomainRef) bool { return d.Domain == "ads.example.com" }) {
		t.Fatal("the name survived its removal")
	}
	for _, bad := range []ProtectPatch{
		{BlockedDomain: &DomainPatch{Domain: ""}},
		{BlockedDomain: &DomainPatch{Domain: "not a name"}},
		{AllowedDomain: &DomainPatch{Domain: "never.added.example", Remove: true}},
	} {
		if _, err := m.PatchProtect(ctx, "ajay", bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

// TestPatchProtectDomainsResendKeepsAnUnmentionedSubdomainsFlag is Task 9
// review round 1's Important finding: a save that re-sends a name already on
// a list, with includeSubdomains omitted, must leave that name's own flag
// alone rather than resetting it to whichever default a brand new entry
// would get. The blocked list's own switch must still flip on an explicit
// value, and an allowed name's flag (which this screen never offers a
// control for, but a hand-edited or older document can still carry as
// false) must survive an unrelated re-send exactly the same way.
func TestPatchProtectDomainsResendKeepsAnUnmentionedSubdomainsFlag(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		BlockedDomain: &DomainPatch{Domain: "ads.example.org", IncludeSubdomains: boolptr(true)}}); err != nil {
		t.Fatal(err)
	}
	// Re-sending the same name with the field omitted is what a save that
	// only touched some other row on the same screen looks like: it must
	// not silently reset the switch, so this must be refused as a no-op
	// rather than parked as a change that quietly cleared it.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		BlockedDomain: &DomainPatch{Domain: "ads.example.org"}}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("re-sending an unchanged entry = %v, want a nothing-to-change refusal", err)
	}
	info, _, err := m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.DNS.BlockedDomains, func(d intent.DomainRef) bool { return d.Domain == "ads.example.org" })
	if idx < 0 || !doc.DNS.BlockedDomains[idx].IncludeSubdomains {
		t.Fatalf("an omitted field reset the flag: %+v", doc.DNS.BlockedDomains)
	}
	// An explicit value still flips it.
	info, err = m.PatchProtect(ctx, "ajay", ProtectPatch{
		BlockedDomain: &DomainPatch{Domain: "ads.example.org", IncludeSubdomains: boolptr(false)}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.DNS.BlockedDomains, func(d intent.DomainRef) bool { return d.Domain == "ads.example.org" })
	if idx < 0 || doc.DNS.BlockedDomains[idx].IncludeSubdomains {
		t.Fatalf("an explicit false did not flip the flag: %+v", doc.DNS.BlockedDomains)
	}
	// The allowed side of the same fix: needed.example.net is the fixture's
	// own allowed entry and already carries includeSubdomains: false — the
	// one shape this screen itself never produces (P29 always writes true),
	// but a document from anywhere else can. Re-sending it with no field to
	// set at all (the allowed list offers no such control) must not force
	// it to true, so this is a no-op too.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		AllowedDomain: &DomainPatch{Domain: "needed.example.net"}}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("re-sending an unchanged allowed entry = %v, want a nothing-to-change refusal", err)
	}
	info, _, err = m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.DNS.AllowedDomains, func(d intent.DomainRef) bool { return d.Domain == "needed.example.net" })
	if idx < 0 || doc.DNS.AllowedDomains[idx].IncludeSubdomains {
		t.Fatalf("an unrelated re-send forced the allowed flag to true: %+v", doc.DNS.AllowedDomains)
	}
}

func TestPatchProtectIsBlockedWhileAnApplyRuns(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.mu.Lock()
	m.state.Running = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.state.Running = false
		m.mu.Unlock()
	}()
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Switches: &SwitchesPatch{SafeSearch: boolptr(false)}}); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("err = %v, want ErrApplyInProgress", err)
	}
}

// feedsCuratedURL keeps the test honest about where a curated address comes
// from without importing the catalogue into every assertion.
func feedsCuratedURL(key string) (string, bool) { return feeds.CuratedURL(key) }

// mustFeedURL is feedsCuratedURL for the assertions that cannot carry on
// without one.
func mustFeedURL(t *testing.T, key string) string {
	t.Helper()
	url, ok := feedsCuratedURL(key)
	if !ok {
		t.Fatalf("%s is not curated", key)
	}
	return url
}

// The real service is what cmd/amberwalld wires in (Task 17), and this is the
// only place the two halves of that seam meet before it does: a signature
// drift on either side fails the build here rather than in the daemon.
var _ FeedsSource = (*feeds.Service)(nil)

// fakeFeeds stands in for *feeds.Service: the manager only ever asks it four
// things, and a real fetcher in a manager test would be a network call.
type fakeFeeds struct {
	rows      []store.Feed
	addresses map[string][]string
	refreshed []string
	intentSet bool
	// intentSetFirst is what intentSet was when RefreshKeys was first called.
	// The order matters and its reversal is silent: feeds.Service.refresh
	// fetches only the keys that are in the document it currently holds, so a
	// RefreshKeys that ran before SetIntent would quietly fetch nothing at all.
	intentSetFirst bool
	refreshCalls   int
	// onSetIntent lets a test look at the world at the moment the applied
	// document reaches the service — which is how the order against the
	// post-apply audit is pinned.
	onSetIntent func()
}

func (f *fakeFeeds) Rows(context.Context) ([]store.Feed, error) { return f.rows, nil }
func (f *fakeFeeds) Addresses(key string) ([]string, error)     { return f.addresses[key], nil }
func (f *fakeFeeds) RefreshKeys(_ context.Context, keys []string) error {
	if f.refreshCalls == 0 {
		f.intentSetFirst = f.intentSet
	}
	f.refreshCalls++
	f.refreshed = append(f.refreshed, keys...)
	return nil
}
func (f *fakeFeeds) SetIntent(*intent.Document) {
	f.intentSet = true
	if f.onSetIntent != nil {
		f.onSetIntent()
	}
}

// Assembled is nil: nothing on the Protect view reads an assembly here, and a
// test that syncs the lists uses stubFeeds instead.
func (f *fakeFeeds) Assembled() *feeds.Assembly { return nil }

// Matcher is nil: nothing on the Protect view reads one, and a nil matcher is
// exactly what the manager holds before the first fetch cycle — which must
// mean "no warning", never a panic (Task 5).
func (f *fakeFeeds) Matcher() *feeds.Matcher { return nil }

// fakeQueryLog stands in for *engine.DNSLog.
type fakeQueryLog struct{ on bool }

func (q *fakeQueryLog) SetEnabled(_ context.Context, on bool) error { q.on = on; return nil }
func (q *fakeQueryLog) IsEnabled() bool                             { return q.on }

func protectManager(t *testing.T) (*Manager, *store.Store, *routeros.Fake, *fakeFeeds) {
	t.Helper()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(context.Background())
	ff := &fakeFeeds{
		rows: []store.Feed{
			{Key: "hagezi-light", Kind: "adlist", URL: mustFeedURL(t, "hagezi-light"),
				Entries: 79491, LastFetch: time.Unix(1_757_000_000, 0).UTC(), LastOK: time.Unix(1_757_000_000, 0).UTC()},
			{Key: "doh-resolvers-v4", Kind: "resolvers-v4", Entries: 250, LastOK: time.Unix(1_757_000_000, 0).UTC(),
				LastFetch: time.Unix(1_757_000_000, 0).UTC()},
			{Key: "doh-resolvers-v6", Kind: "resolvers-v6", Entries: 200, LastOK: time.Unix(1_757_000_000, 0).UTC(),
				LastFetch: time.Unix(1_757_000_000, 0).UTC()},
		},
		// Deliberately not in sorted order: the fetcher already wrote these
		// well-known-first and the renderer emits them as given, so a sort or
		// a reverse anywhere between here and render.Params would be silent
		// drift on every apply. This order catches either.
		addresses: map[string][]string{
			"doh-resolvers-v4": {"9.9.9.9", "1.1.1.1"},
			"doh-resolvers-v6": {"2606:4700:4700::1111"},
		},
	}
	m.cfg.Feeds = ff
	m.cfg.QueryLog = &fakeQueryLog{on: true}
	// What the router says about its own copies of the lists (spec §10).
	f.Tables["ip/dns/adlist"] = []routeros.Object{
		{".id": "*1", "comment": "aw:dns:adlist:hagezi-pro", "name-count": "79491", "match-count": "412"},
	}
	return m, st, f, ff
}

// applyDraft puts the parked draft through the ordinary pipeline, so the
// version left behind is the one a real apply leaves: the renderer's own
// output for the document the draft carries.
func applyDraft(t *testing.T, m *Manager) {
	t.Helper()
	ctx := context.Background()
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// No SSH in a manager test, so the safe-mode guard is the recording one
	// every other apply test uses.
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
}

func TestProtectView(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Every curated list is a row whether or not the document mentions it —
	// that is what makes it a choice — and the fixture's own custom list
	// comes after them.
	var keys []string
	for _, a := range v.Adlists {
		keys = append(keys, a.Key)
	}
	if strings.Join(keys, ",") != "hagezi-light,oisd-small,stevenblack,hagezi-pro" {
		t.Fatalf("adlists = %v", keys)
	}
	hz := v.Adlists[0]
	if !hz.Curated || hz.Enabled || hz.HostEntries != 79491 || hz.Name != "HaGeZi Light" || hz.Description == "" {
		t.Fatalf("hagezi-light = %+v", hz)
	}
	if hz.RoughEntries == 0 || hz.LastOK.IsZero() {
		t.Fatalf("a fetched curated row carries both the catalogue's size and its last success: %+v", hz)
	}
	custom := v.Adlists[3]
	if custom.Curated || !custom.Enabled || custom.Name != "hagezi-pro" {
		t.Fatalf("the custom row = %+v", custom)
	}
	// Nobody knows how big somebody else's list is until it has been fetched,
	// and this one never has: no rough size, and no last success either.
	if custom.RoughEntries != 0 || !custom.LastOK.IsZero() {
		t.Fatalf("the custom row = %+v", custom)
	}
	// The router's own counts sit beside the host's, matched by the comment
	// tag the renderer wrote.
	if custom.RouterNames == nil || *custom.RouterNames != 79491 || custom.RouterMatches == nil || *custom.RouterMatches != 412 {
		t.Fatalf("router counts = %+v %+v", custom.RouterNames, custom.RouterMatches)
	}
	if hz.RouterNames != nil {
		t.Error("a list the router has never loaded must report no count, not zero")
	}
	if v.Upstream.Mode != "doh" || v.Upstream.Provider != "quad9" {
		t.Fatalf("upstream = %+v", v.Upstream)
	}
	if !v.Switches.SafeSearch || !v.Switches.ForceLocalDNS || !v.Switches.BlockDNSBypass {
		t.Fatalf("switches = %+v", v.Switches)
	}
	if len(v.BlockedDomains) != 1 || v.BlockedDomains[0].Domain != "example.com" || !v.BlockedDomains[0].IncludeSubdomains {
		t.Fatalf("blocked = %+v", v.BlockedDomains)
	}
	if len(v.AllowedDomains) != 1 || v.AllowedDomains[0].Domain != "needed.example.net" {
		t.Fatalf("allowed = %+v", v.AllowedDomains)
	}
	if v.Resolvers.V4Entries != 250 || v.Resolvers.V6Entries != 200 || v.Resolvers.LastFetch.IsZero() {
		t.Fatalf("resolvers = %+v", v.Resolvers)
	}
	// The fixture's one enabled list has never been fetched, so the size is
	// a guess and the copy says "about" (spec §4).
	if !v.Cache.Approximate || v.Cache.KiB != feeds.MinCacheKiB {
		t.Fatalf("cache = %+v", v.Cache)
	}
	if !v.Log.Enabled || v.Log.RetentionDays != store.DefaultQueryLogRetentionDays || v.Log.StoredRows != 0 {
		t.Fatalf("log = %+v", v.Log)
	}
	if v.Pending {
		t.Error("nothing is pending")
	}
}

// TestProtectViewSaysWhenEncryptedDNSFallsBack is D28's card half: the view
// carries the router's own falling-back state so the screen never has to read
// the log ring itself. LastFailure is the newest line inside the hour even
// when the count is short of the threshold — null is "nothing in the hour",
// not "not failing yet" — which is what lets the card name the time without
// ever guessing.
func TestProtectViewSaysWhenEncryptedDNSFallsBack(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	now := m.cfg.Now()
	line := func(off time.Duration) {
		t.Helper()
		if err := st.Syslog.Append(ctx, store.SyslogRow{At: now.Add(off), Facility: 3,
			Severity: 6, Host: "home-router",
			Message: "DoH server connection error: SSL: internal error (6)"}); err != nil {
			t.Fatal(err)
		}
	}
	upstream := func() UpstreamView {
		t.Helper()
		v, err := m.Protect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v.Upstream
	}

	if got := upstream(); got.Failing || got.LastFailure != nil {
		t.Fatalf("upstream = %+v, want nothing said while no DoH line has arrived", got)
	}
	// Two lines in the hour: a stray failure, not a router that has given up
	// on its encrypted server.
	line(-40 * time.Minute)
	line(-10 * time.Minute)
	got := upstream()
	if got.Failing {
		t.Fatalf("upstream = %+v, want a pass on two lines in the hour", got)
	}
	if got.LastFailure == nil || !got.LastFailure.Equal(now.Add(-10*time.Minute)) {
		t.Fatalf("lastFailure = %v, want the newest line inside the hour", got.LastFailure)
	}
	// Three: the router is using the plain servers, and the card has to say so.
	line(-time.Minute)
	if got = upstream(); !got.Failing {
		t.Fatalf("upstream = %+v, want failing on three lines in the hour", got)
	}
	if got.LastFailure == nil || !got.LastFailure.Equal(now.Add(-time.Minute)) {
		t.Fatalf("lastFailure = %v, want the newest line", got.LastFailure)
	}
}

// TestProtectViewSaysWhatARealLookupSaid: the card's verdict is a real
// lookup's, asked only once the log says the router's encrypted lookups are
// failing, so a router that fell back and one that can't look names up are
// told apart.
func TestProtectViewSaysWhatARealLookupSaid(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	now := m.cfg.Now()
	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
	answer, calls := LookupFailed, 0
	m.cfg.CheckLookup = func(context.Context, string) LookupResult { calls++; return answer }
	upstream := func() UpstreamView {
		t.Helper()
		v, err := m.Protect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v.Upstream
	}

	if got := upstream(); got.Failing || got.Lookups != LookupNotRun || calls != 0 {
		t.Fatalf("a clean log: upstream = %+v after %d lookups; want nothing said, and none sent", got, calls)
	}
	for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
		appendDoHFailure(t, st, now.Add(off))
	}
	for _, answer = range []LookupResult{LookupFailed, LookupAnswered} {
		if got := upstream(); !got.Failing || got.Lookups != answer {
			t.Errorf("upstream = %+v, want failing, and lookups %q", got, answer)
		}
	}
}

// TestProtectViewReadsTheAppliedUpstreamNotADraft: saving "Plain, to Quad9"
// parks a draft, and until it is applied the router still can't look
// anything up, so the card keeps saying so. The form itself shows the draft.
func TestProtectViewReadsTheAppliedUpstreamNotADraft(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	now := m.cfg.Now()
	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
	m.cfg.CheckLookup = func(context.Context, string) LookupResult { return LookupFailed }
	for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
		appendDoHFailure(t, st, now.Add(off))
	}
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Upstream: &UpstreamPatch{
		Mode: strptr("plain"), Servers: &[]string{"9.9.9.9", "149.112.112.112"}}}); err != nil {
		t.Fatal(err)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Upstream.Mode != "plain" || !v.Pending {
		t.Fatalf("upstream = %+v, pending = %v: the switch to plain is not parked", v.Upstream, v.Pending)
	}
	if !v.Upstream.Failing || v.Upstream.Lookups != LookupFailed {
		t.Fatalf("upstream = %+v, want failing, and lookups failed, until the switch is applied", v.Upstream)
	}
}

// TestProtectViewWithNoAppliedVersionSaysNothing: a parked change can outlive
// the version it was made from, and the card then has no applied upstream to
// judge: it says nothing, and the view still loads. Nothing is wrong, so
// nothing is logged: the card asks every minute.
func TestProtectViewWithNoAppliedVersionSaysNothing(t *testing.T) {
	m, st := testManager(t, routeros.NewFake())
	buf := captureSlog(t)
	parkStaleDraft(t, st)
	now := m.cfg.Now()
	for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
		appendDoHFailure(t, st, now.Add(off))
	}
	v, err := m.Protect(context.Background())
	if err != nil {
		t.Fatalf("Protect = %v, want the parked change's view", err)
	}
	if v.Upstream.Mode != "doh" || v.Upstream.Failing || v.Upstream.Lookups != LookupNotRun {
		t.Errorf("upstream = %+v, want the parked change's form, and nothing said", v.Upstream)
	}
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want no warning: no applied version is not a fault", buf.String())
	}
}

func TestProtectViewCacheSizeFollowsWhatIsEnabled(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", Enabled: boolptr(true)}}); err != nil {
		t.Fatal(err)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Pending {
		t.Error("a saved change must show as pending")
	}
	// 79 491 fetched names, plus the custom list's rough zero: the real size,
	// no longer a guess for that list — but the custom one has still never
	// fetched, so the whole number is still approximate. The card shows the
	// step the renderer writes, not feeds' raw 23 289 (D12).
	if want := render.DNSCacheSize(feeds.CacheKiB(79491)); v.Cache.KiB != want || !v.Cache.Approximate {
		t.Fatalf("cache = %+v, want %d", v.Cache, want)
	}
}

// D12. The card's "after the next apply" sentence is about a size the router
// is not running yet, and evening finding 25 is why it exists: HaGeZi's
// refetch moved the list from 79 491 names to 83 189, the card hedged, and
// the next unrelated apply carried the new cache-size along with it.
func TestProtectCacheIsNotPendingWhenTheRouterRunsTheSizeTheListsCompute(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	// Switch the fetched list on and apply: the version then holds the size
	// the renderer writes for its 79 491 names — 24 576 KiB, the step above
	// feeds.CacheKiB's 23 289.
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", Enabled: boolptr(true)}}); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Cache.KiB != 24576 {
		t.Fatalf("cache = %+v, want the step's own 24 576 KiB", v.Cache)
	}
	if v.Cache.Pending {
		t.Error("the router is running the size the lists compute to; the card must not say otherwise")
	}
}

func TestProtectCacheIsPendingWhenARefetchMovesTheLists(t *testing.T) {
	ctx := context.Background()
	m, _, _, ff := protectManager(t)
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "hagezi-light", Enabled: boolptr(true)}}); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	// The list refetches and grows: 83 888 names is feeds.CacheKiB's 24 577
	// KiB, one KiB past the 24 576 the router is running, so the next apply
	// would move the size to the step above it.
	ff.rows[0].Entries = 83888
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Cache.KiB != 28672 {
		t.Fatalf("cache = %+v, want the next step up, 28 672 KiB", v.Cache)
	}
	if !v.Cache.Pending {
		t.Error("the next apply would move the size; the card must say so")
	}
}

func TestProtectCacheIsPendingWithNothingApplied(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, routeros.NewFake())
	buf := captureSlog(t)
	// The wizard's own state before the first apply: a draft and no version.
	if _, err := m.PutDraft(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml").Intent); err != nil {
		t.Fatal(err)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Cache.Pending {
		t.Error("nothing has been applied, so the router is running no size Amberwall chose")
	}
	// A fresh install is not a failed read, and every one of them would warn.
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want no warning when nothing has been applied", buf.String())
	}
}

func TestProtectCacheIsPendingWhenTheStoredSetCarriesNoSize(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("the adopted fixture has no current version: %v", err)
	}
	// A version whose rendered set carries no size at all: there is nothing
	// to compare the next apply's size against, so the card must hedge.
	old, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay",
		Source: "protect", State: "applied", Intent: cur.Intent,
		Rendered: withoutProp(t, cur.Rendered, "cache-size")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Cache.Pending {
		t.Error("the stored set carries no size, so nothing says the router is running one")
	}
}

// Review round 1. The card's hedge is one sentence, and reading the applied
// version for it must not be able to take the whole screen down — the posture
// CurrentIntent already takes for the applied document. A household with a
// parked draft never read the current version on this path before D12, so a
// version that will not read is new exposure.
func TestProtectCacheIsPendingWhenTheVersionCannotBeRead(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	buf := captureSlog(t)
	// A parked draft, so Protect's own document read never touches the
	// version this test breaks.
	if _, err := m.PutDraft(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml").Intent); err != nil {
		t.Fatal(err)
	}
	broken, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay",
		Source: "protect", State: "applied", Intent: []byte("key: [unterminated"), Rendered: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, broken.ID); err != nil {
		t.Fatal(err)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatalf("a version that will not read must not fail the whole view: %v", err)
	}
	if !v.Cache.Pending {
		t.Error("the applied size could not be read, so the card must say the next apply sets it")
	}
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want a warning about the failed read", buf.String())
	}
}

func TestProtectCacheIsPendingWhenTheRenderedSetCannotBeDecoded(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	buf := captureSlog(t)
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("the adopted fixture has no current version: %v", err)
	}
	broken, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay",
		Source: "protect", State: "applied", Intent: cur.Intent, Rendered: []byte("{not json")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, broken.ID); err != nil {
		t.Fatal(err)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatalf("a rendered set that will not decode must not fail the whole view: %v", err)
	}
	if !v.Cache.Pending {
		t.Error("the applied size could not be read, so the card must say the next apply sets it")
	}
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want a warning about the failed read", buf.String())
	}
}

// The store itself can fail, which is the same answer as a version that will
// not read. Called directly because Protect's own document read goes to that
// same store first and has always failed there — this check is the one that
// must not add a second way for the screen to go down (review round 1).
func TestCacheSizePendingSurvivesAStoreThatWillNotAnswer(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	buf := captureSlog(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if !m.cacheSizePending(ctx, feeds.MinCacheKiB) {
		t.Error("a store that cannot be read must read as pending, not as the size the router holds")
	}
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want a warning about the failed read", buf.String())
	}
}

func TestProtectViewSurvivesARouterThatWillNotAnswer(t *testing.T) {
	ctx := context.Background()
	m, _, f, _ := protectManager(t)
	delete(f.Tables, "ip/dns/adlist")
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatalf("the view must still answer without the router: %v", err)
	}
	for _, a := range v.Adlists {
		if a.RouterNames != nil || a.RouterMatches != nil {
			t.Fatalf("%s reported a count from a router that did not answer: %+v", a.Key, a)
		}
	}
	if len(v.Adlists) != 4 || v.Upstream.Mode == "" {
		t.Fatal("the rest of the view must still be there")
	}
}

func TestParamsCarryTheCacheSize(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's one list has never fetched, so the size is the floor.
	p, err := m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if p.DNSCacheKiB != feeds.MinCacheKiB {
		t.Fatalf("cache = %d", p.DNSCacheKiB)
	}
	// Switch a fetched list on and the size follows it.
	doc.DNS.Adlists = append(doc.DNS.Adlists, intent.Adlist{
		Key: "hagezi-light", URL: mustFeedURL(t, "hagezi-light"), Enabled: true})
	p, err = m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if p.DNSCacheKiB != feeds.CacheKiB(79491) {
		t.Fatalf("cache = %d, want %d", p.DNSCacheKiB, feeds.CacheKiB(79491))
	}
}

func TestPreviewNamesTheCacheSizeAndWarnsAboveSixtyFourMiB(t *testing.T) {
	ctx := context.Background()
	m, _, _, ff := protectManager(t)
	// A list big enough to cross feeds.WarnKiB on its own.
	ff.rows = append(ff.rows, store.Feed{Key: "huge", Kind: "adlist", Entries: 300000,
		LastOK: time.Unix(1_757_000_000, 0).UTC()})
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Name: strptr("huge"), URL: strptr("https://huge.example/l.txt")}}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var note Line
	commands := 0
	for _, l := range p.Lines {
		if strings.HasPrefix(l.Text, "Your router will set aside") {
			note = l
		}
		if strings.Contains(l.Detail, "cache-size=") {
			commands++
		}
	}
	// feeds.CacheKiB(300000) is 87891 KiB, which the renderer rounds up to
	// 90112 — 88 MB, and well above feeds.WarnKiB.
	if note.Text != "Your router will set aside about 88 MB of memory for these lists." {
		t.Fatalf("cache line = %q", note.Text)
	}
	// The note is not a change of its own (bench finding 41): it carries no
	// command, so "What Amberwall will send to your router" lists the
	// cache-size once, on the /ip/dns line.
	if note.Kind != "note" || note.Detail != "" {
		t.Errorf("the memory note is kind %q with detail %q, want kind \"note\" and no detail", note.Kind, note.Detail)
	}
	if commands != 1 {
		t.Errorf("%d lines carry a cache-size command, want 1: the /ip/dns line", commands)
	}
	var warned bool
	for _, f := range p.Findings {
		if f.Rule == "dns-cache-size" && f.Message == "That is a lot for a small router." && f.Level == "risky" {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("findings = %+v", p.Findings)
	}
}

func TestSetQueryLog(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	base := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: base, ClientIP: "192.168.88.20", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "hagezi-light"},
	}); err != nil {
		t.Fatal(err)
	}
	if v, err := m.SetQueryLog(ctx, nil, intPtr(14)); err != nil || v.RetentionDays != 14 || !v.Enabled {
		t.Fatalf("retention = %+v %v", v, err)
	}
	// A destination the lookups named, to prove the switch-off unnames it.
	if err := st.Usage.AddBatch(ctx, nil, []store.UsageDest{{DeviceID: 1, TS: base, IP: "203.0.113.10", Port: 443,
		Proto: "tcp", Name: "video.example", Up: 1, Down: 1, Conns: 1}}, nil); err != nil {
		t.Fatal(err)
	}
	// Switching it off deletes what is stored, before it answers (D3).
	v, err := m.SetQueryLog(ctx, boolptr(false), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Enabled || v.StoredRows != 0 {
		t.Fatalf("after switching off = %+v", v)
	}
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("%d rows survived the switch-off", n)
	}
	// The names on the destinations came from the lookups the household
	// asked to delete (M3c spec §6): blanked, the bytes kept.
	dests, err := st.Usage.Destinations(ctx, 1, base.Add(-time.Hour), base.Add(time.Hour), 10)
	if err != nil || len(dests) != 1 || dests[0].Name != "" || dests[0].Address != "203.0.113.10" {
		t.Fatalf("destinations after the switch-off = %+v %v, want the row unnamed", dests, err)
	}
	if m.cfg.QueryLog.IsEnabled() {
		t.Error("the buffer must be stopped too, not just the setting")
	}
	if _, err := m.SetQueryLog(ctx, nil, intPtr(0)); err == nil {
		t.Error("a retention of zero days would delete everything on the next tick; it must be refused")
	}
	if _, err := m.SetQueryLog(ctx, nil, intPtr(400)); err == nil {
		t.Error("a retention longer than a year must be refused")
	}
}

func intPtr(n int) *int { return &n }

func TestAppliedProtectChangeAsksFeedsForTheNewList(t *testing.T) {
	ctx := context.Background()
	m, _, _, ff := protectManager(t)
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "oisd-small", Enabled: boolptr(true)}}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// No SSH in a manager test, so the safe-mode guard is the recording one
	// every other apply test uses.
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if !ff.intentSet {
		t.Error("the applied document must reach the feeds service, or the next cycle fetches the old set")
	}
	// And it must arrive FIRST: feeds.Service.refresh fetches only the keys
	// its own document says are enabled, so keys asked for before the applied
	// document landed would be quietly skipped and the list would wait six
	// hours.
	if !ff.intentSetFirst {
		t.Error("RefreshKeys ran before SetIntent, so the new list would have been skipped")
	}
	// Exactly the enabled lists with no successful fetch behind them, in the
	// document's order: the fixture's own hagezi-pro, which has never been
	// fetched either, and the one just switched on. hagezi-light has fetched
	// and is not asked for again (spec §9). The threat feeds are asked for by
	// that same rule since M3b (spec §9) — the four the fixture has enabled
	// have never fetched either, and the one that is off is not among them —
	// so switching a feed on never leaves its list empty until the next
	// cycle. The adlists come first, then the feeds, each in document order.
	if strings.Join(ff.refreshed, ",") != "hagezi-pro,oisd-small,feodo,spamhaus-drop,dshield,firehol-level1" {
		t.Fatalf("refreshed = %v", ff.refreshed)
	}
}

// The router's own counts are a bonus and are coded as one — but the read had
// no bound of its own, so a router that never answers held GET /protect for
// the REST client's whole timeout. And it must not run at all during an apply:
// that is the one span the pollers are paused for, precisely so nothing reads
// a router mid-transaction.
func TestProtectViewDoesNotWaitOnASilentRouter(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	prev := routerReadBound
	routerReadBound = 50 * time.Millisecond
	t.Cleanup(func() { routerReadBound = prev })
	// probe_test.go's blockingClient: Print waits on the context it is given,
	// the way a hung REST call does.
	m.cfg.Client = func() (routeros.Client, error) { return blockingClient{routeros.NewFake()}, nil }

	start := time.Now()
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatalf("the view must still answer without the router: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the view waited %s on a router that never answered", d)
	}
	for _, a := range v.Adlists {
		if a.RouterNames != nil || a.RouterMatches != nil {
			t.Fatalf("%s reported a count from a router that did not answer: %+v", a.Key, a)
		}
	}
	if len(v.Adlists) != 4 || v.Upstream.Mode == "" {
		t.Fatal("the rest of the view must still be there")
	}

	// While an apply is running the router is not read at all. A client that
	// would panic proves it is never called.
	called := false
	m.cfg.Client = func() (routeros.Client, error) {
		called = true
		return blockingClient{routeros.NewFake()}, nil
	}
	m.mu.Lock()
	m.state.Running = true
	m.mu.Unlock()
	t.Cleanup(func() {
		m.mu.Lock()
		m.state.Running = false
		m.mu.Unlock()
	})
	if _, err := m.Protect(ctx); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("the Protect view read the router while an apply was running")
	}
}

// Ruling R30: the apply that installs a list has to size the cache for the
// list it is installing. Nothing fetches a list before it is applied — the
// feeds service only ever holds the APPLIED document — so sizing from fetched
// counts alone renders the 2 MiB floor on exactly the apply that adds 79 491
// names, and drops every already-adopted router from 64 MiB to 2 MiB on its
// next apply of anything at all. protectView already has this fallback; the
// render path is the half that reaches the router.
func TestParamsSizeAnUnfetchedCuratedListFromTheCatalogue(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := feeds.Curated("oisd-small")
	if !ok {
		t.Fatal("oisd-small is not curated")
	}
	// Enabled, curated, never fetched: no feeds row carries a count for it.
	doc.DNS.Adlists = append(doc.DNS.Adlists, intent.Adlist{Key: e.Key, URL: e.URL, Enabled: true})
	p, err := m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if p.DNSCacheKiB != feeds.CacheKiB(e.RoughEntries) {
		t.Fatalf("cache = %d, want the catalogue's rough size %d", p.DNSCacheKiB, feeds.CacheKiB(e.RoughEntries))
	}
	// And the same number the Protect card promises, one click earlier: the
	// card is what the renderer writes for these params, step and all.
	rows, err := m.cfg.Feeds.Rows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v := protectView(doc, rows, false, nil)
	if want := render.DNSCacheSize(p.DNSCacheKiB); v.Cache.KiB != want {
		t.Fatalf("the card says %d KiB and the apply renders %d", v.Cache.KiB, want)
	}
}

// A generated key must not collide with a key intent.Validate reserves: the
// household typed a name and would otherwise be answered with an internal
// term rather than being given the next free key.
func TestAGeneratedKeyStepsAroundTheResolverSources(t *testing.T) {
	ctx := context.Background()
	m, _, _, _ := protectManager(t)
	name := "DoH resolvers v4"
	info, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Name: &name, URL: strptr("https://mine.example/l.txt")}})
	if err != nil {
		t.Fatalf("adding a list named %q: %v", name, err)
	}
	doc := mustLoad(t, info.Intent)
	var got string
	for _, a := range doc.DNS.Adlists {
		if a.URL == "https://mine.example/l.txt" {
			got = a.Key
		}
	}
	if got == feedsResolverKeyV4 || got == "" {
		t.Fatalf("the generated key is %q, which is the resolver source's own", got)
	}
	// The next free key, which is what SlugKey does for every other collision.
	if got != feedsResolverKeyV4+"-2" {
		t.Fatalf("the generated key is %q, want %q", got, feedsResolverKeyV4+"-2")
	}
	// And the parked draft really is a document the manager accepted: a key
	// intent.Validate reserves would have been refused above.
	if len(doc.DNS.Adlists) == 0 {
		t.Fatal("the list was not parked at all")
	}
}

// Deviation 8 says includeSubdomains is per entry. The allowed list has no
// switch on the screen, but a caller that sends one must not have it silently
// dropped — and a re-send that omits it still leaves the entry's own flag
// alone, on both lists.
func TestAnExplicitSubdomainsFlagIsHonouredOnBothLists(t *testing.T) {
	for _, tc := range []struct{ name, section string }{
		{"blocked", "blocked"}, {"allowed", "allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := &intent.Document{}
			blocked := tc.section == "blocked"
			no := false
			yes := true
			// A new entry with the flag explicitly off.
			if err := applyDomainPatch(doc, &DomainPatch{Domain: "x.example", IncludeSubdomains: &no}, blocked); err != nil {
				t.Fatal(err)
			}
			list := &doc.DNS.AllowedDomains
			if blocked {
				list = &doc.DNS.BlockedDomains
			}
			if len(*list) != 1 || (*list)[0].IncludeSubdomains {
				t.Fatalf("%s = %+v, want the flag the caller sent", tc.section, *list)
			}
			// Re-sent with the flag on: it moves.
			if err := applyDomainPatch(doc, &DomainPatch{Domain: "x.example", IncludeSubdomains: &yes}, blocked); err != nil {
				t.Fatal(err)
			}
			if !(*list)[0].IncludeSubdomains {
				t.Fatalf("%s = %+v, want the explicit flag applied", tc.section, *list)
			}
			// Re-sent without it: the entry keeps its own (decision P29).
			if err := applyDomainPatch(doc, &DomainPatch{Domain: "x.example"}, blocked); err != nil {
				t.Fatal(err)
			}
			if !(*list)[0].IncludeSubdomains {
				t.Fatalf("%s = %+v, want the entry's own flag left alone", tc.section, *list)
			}
		})
	}
}

// The classifier must hold the applied document before the audit's full
// router re-read, not after it: every lookup logged in that window would
// otherwise be classified against the enabled set the apply just replaced.
func TestTheFeedsServiceIsToldBeforeTheAuditRuns(t *testing.T) {
	ctx := context.Background()
	m, st, _, ff := protectManager(t)
	auditRowsWhenTold := -1
	ff.onSetIntent = func() {
		rows, _, err := st.Hardening.List(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		auditRowsWhenTold = len(rows)
	}
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
		Adlist: &AdlistPatch{Key: "oisd-small", Enabled: boolptr(true)}}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if auditRowsWhenTold != 0 {
		t.Fatalf("the audit had already written %d rows when the feeds service was told", auditRowsWhenTold)
	}
	// And the audit did run afterwards, so the assertion above is about order
	// rather than about an audit that never happened.
	rows, _, err := st.Hardening.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("the audit did not run after the apply")
	}
}

// int64ptr is for the nullable columns threat_hits takes (DeviceID).
func int64ptr(n int64) *int64 { return &n }

func TestPatchProtectThreats(t *testing.T) {
	cases := []struct {
		name    string
		patch   ThreatsPatch
		wantErr string // a substring of the refusal; "" means it is accepted
		check   func(t *testing.T, d *intent.Document)
	}{
		{name: "switching a feed on writes the whole catalogue in catalogue order",
			patch: ThreatsPatch{Feeds: []ThreatFeedPatch{{Key: "cins-army", Enabled: true}}},
			check: func(t *testing.T, d *intent.Document) {
				var keys []string
				on := map[string]bool{}
				for _, f := range d.Protect.ThreatFeeds {
					keys = append(keys, f.Key)
					on[f.Key] = f.Enabled
				}
				want := []string{"feodo", "spamhaus-drop", "dshield", "cins-army", "firehol-level1"}
				if strings.Join(keys, ",") != strings.Join(want, ",") {
					t.Fatalf("keys = %v, want catalogue order %v", keys, want)
				}
				if !on["cins-army"] || !on["feodo"] {
					t.Fatalf("enabled = %v, want the patch applied and the rest kept", on)
				}
			}},
		{name: "switching one off leaves the others alone",
			patch: ThreatsPatch{Feeds: []ThreatFeedPatch{{Key: "feodo", Enabled: false}}},
			check: func(t *testing.T, d *intent.Document) {
				for _, f := range d.Protect.ThreatFeeds {
					if f.Key == "feodo" && f.Enabled {
						t.Fatal("feodo is still on")
					}
					if f.Key == "spamhaus-drop" && !f.Enabled {
						t.Fatal("spamhaus-drop was switched off too")
					}
				}
			}},
		{name: "a key outside the catalogue",
			patch:   ThreatsPatch{Feeds: []ThreatFeedPatch{{Key: "my-own-feed", Enabled: true}}},
			wantErr: "that list is not one Amberwall ships"},
		{name: "the log switch", patch: ThreatsPatch{LogHits: boolptr(false)},
			check: func(t *testing.T, d *intent.Document) {
				if d.Protect.LogHits {
					t.Fatal("logHits is still on")
				}
			}},
		{name: "the port-scan switch", patch: ThreatsPatch{PortScanDetection: boolptr(false)},
			check: func(t *testing.T, d *intent.Document) {
				if d.Protect.PortScanDetection {
					t.Fatal("portScanDetection is still on")
				}
			}},
		{name: "nothing at all", patch: ThreatsPatch{}, wantErr: "nothing to change"},
		{name: "a value that is already set",
			patch: ThreatsPatch{LogHits: boolptr(true)}, wantErr: "nothing to change"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, _, _ := managedManager(t)
			putWorkingDoc(t, m, func(*intent.Document) {}) // hap-ax3-home.yaml: logHits true
			_, err := m.PatchProtect(context.Background(), "ajay", ProtectPatch{Threats: &c.patch})
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("PatchProtect = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			doc, _, _, derr := m.workingDoc(context.Background())
			if derr != nil {
				t.Fatal(derr)
			}
			c.check(t, doc)
		})
	}
}

func TestPatchProtectStillTakesOneSectionAtATime(t *testing.T) {
	m, _, _ := managedManager(t)
	putWorkingDoc(t, m, func(*intent.Document) {})
	_, err := m.PatchProtect(context.Background(), "ajay", ProtectPatch{
		Threats:  &ThreatsPatch{LogHits: boolptr(false)},
		Switches: &SwitchesPatch{SafeSearch: boolptr(true)}})
	if err == nil || !strings.Contains(err.Error(), "one section at a time") {
		t.Fatalf("PatchProtect = %v", err)
	}
}

func TestProtectViewThreats(t *testing.T) {
	m, st, _ := managedManager(t)
	putWorkingDoc(t, m, func(*intent.Document) {})
	a := &feeds.Assembly{
		Feeds: []feeds.FeedState{
			{Key: "feodo", Entries: 5, Rows: 5},
			{Key: "spamhaus-drop", Entries: 1707, Rows: 1605},
			{Key: "dshield", Entries: 20, Rows: 18, CutShort: true},
			{Key: "cins-army"},
			{Key: "firehol-level1", Over: true},
		},
	}
	a.Budget.Used, a.Budget.Max = feeds.MaxThreatEntries, feeds.MaxThreatEntries
	m.cfg.Feeds = &stubFeeds{assembly: a, rows: []store.Feed{
		{Key: "feodo", Kind: "threat", Entries: 5, LastFetch: time.Unix(1_757_000_000, 0), LastOK: time.Unix(1_757_000_000, 0)},
		{Key: "spamhaus-drop", Kind: "threat", Entries: 1707, LastFetch: time.Unix(1_757_000_000, 0),
			Error: "the address did not answer in time"},
	}}
	// The router's own numbers: what the last sync left, and what the rules
	// have counted since they were loaded.
	if err := st.RouterLists.Upsert(context.Background(), store.RouterListRow{
		Menu: feeds.ListMenuV4, List: "aw-threat-feodo", Wanted: 5, Present: 5,
		LastSync: time.Unix(1_757_000_100, 0), LastOK: time.Unix(1_757_000_100, 0), Method: "rest"}); err != nil {
		t.Fatal(err)
	}
	early, late := time.Unix(1_756_000_000, 0), time.Unix(1_756_100_000, 0)
	m.cfg.RuleCounters = func() map[string]RuleCount {
		return map[string]RuleCount{
			"fw:raw:threat-src:feodo": {Packets: 7, Bytes: 700, Since: late},
			"fw:raw:threat-dst:feodo": {Packets: 5, Bytes: 500, Since: early},
		}
	}
	if err := st.ThreatHits.InsertBatch(context.Background(), []store.ThreatHit{
		{At: time.Now(), DeviceID: int64ptr(1), Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", Feed: "feodo"},
		{At: time.Now(), Kind: "threat", Direction: "in", Src: "203.0.113.9", Dst: "192.0.2.1", Feed: "feodo"},
		{At: time.Now(), DeviceID: int64ptr(2), Kind: "bypass", Direction: "out",
			Src: "192.168.88.21", Dst: "1.1.1.1", Feed: "dot"},
	}); err != nil {
		t.Fatal(err)
	}

	v, err := m.Protect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	th := v.Threats
	// Every catalogue feed is a row whether the document mentions it or not:
	// that is what makes it a choice rather than a thing that appeared.
	if len(th.Feeds) != 5 {
		t.Fatalf("%d feed rows, want one per catalogue entry", len(th.Feeds))
	}
	byKey := map[string]ThreatFeedView{}
	for _, f := range th.Feeds {
		byKey[f.Key] = f
	}
	feodo := byKey["feodo"]
	if feodo.Name != "Feodo Tracker" || feodo.Description == "" || !feodo.Enabled {
		t.Fatalf("feodo = %+v", feodo)
	}
	if feodo.Entries != 5 || feodo.Rows != 5 || feodo.RoughEntries != 5 {
		t.Fatalf("feodo counts = %+v", feodo)
	}
	if feodo.OnRouter == nil || *feodo.OnRouter != 5 {
		t.Fatalf("feodo onRouter = %v, want the last sync's own count", feodo.OnRouter)
	}
	// P12: the two rules' counters are one number, and `since` is the earlier
	// of the two, because the pair have been counting together since whichever
	// was loaded first.
	if feodo.RouterDrops == nil || feodo.RouterDrops.Packets != 12 || !feodo.RouterDrops.Since.Equal(early) {
		t.Fatalf("feodo routerDrops = %+v", feodo.RouterDrops)
	}
	if byKey["spamhaus-drop"].Error != "the address did not answer in time" {
		t.Fatalf("spamhaus = %+v", byKey["spamhaus-drop"])
	}
	if !byKey["dshield"].CutShort || !byKey["firehol-level1"].OverBudget {
		t.Fatalf("the budget states did not reach the view: %+v", th.Feeds)
	}
	// A feed nobody has ever synced has no router numbers at all — null, not
	// zero: Amberwall shows, it never guesses (spec §10).
	if byKey["cins-army"].OnRouter != nil || byKey["cins-army"].RouterDrops != nil {
		t.Fatalf("cins-army = %+v, want nulls", byKey["cins-army"])
	}
	if th.Budget.Used != feeds.MaxThreatEntries || th.Budget.Max != feeds.MaxThreatEntries {
		t.Fatalf("budget = %+v", th.Budget)
	}
	if !th.LogHits || !th.PortScanDetection {
		t.Fatalf("switches = %+v", th)
	}
	if len(th.Lists) != 1 || th.Lists[0].List != "aw-threat-feodo" {
		t.Fatalf("lists = %+v", th.Lists)
	}
	if th.LastDay.Outbound != 1 || th.LastDay.Inbound != 1 || th.LastDay.Bypass != 1 || th.LastDay.Devices != 2 {
		t.Fatalf("lastDay = %+v", th.LastDay)
	}
}

func TestProtectViewThreatsBeforeTheFirstCycle(t *testing.T) {
	// Nothing assembled, nothing synced, no counters: every row is a choice
	// with a rough size, and the budget still reports its maximum. This is
	// what the card reads as "loading" (spec §5's take-over path).
	m, _, _ := managedManager(t)
	putWorkingDoc(t, m, func(*intent.Document) {})
	m.cfg.Feeds = &stubFeeds{}
	v, err := m.Protect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Threats.Feeds) != 5 || v.Threats.Budget.Max != feeds.MaxThreatEntries {
		t.Fatalf("threats = %+v", v.Threats)
	}
	for _, f := range v.Threats.Feeds {
		if f.RoughEntries == 0 || f.OnRouter != nil || f.RouterDrops != nil {
			t.Fatalf("%s = %+v", f.Key, f)
		}
	}
	if len(v.Threats.Lists) != 0 {
		t.Fatalf("lists = %+v, want none before the first sync", v.Threats.Lists)
	}
}
