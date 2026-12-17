package reconcile

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// cacheSizeOf is the cache-size v's rendered /ip/dns holds.
func cacheSizeOf(t *testing.T, v store.Version) string {
	t.Helper()
	set, err := renderedOf(v)
	if err != nil {
		t.Fatal(err)
	}
	return objectIn(t, set, "/ip/dns", "").Props["cache-size"]
}

// appliedThenRefreshed applies the fixture with its block list fetched at
// 150 000 names, then refreshes the list to 400 000, so the size today's
// lists give is no longer the one the router was given.
func appliedThenRefreshed(t *testing.T) (*Manager, *store.Store, *routeros.Fake, store.Version) {
	t.Helper()
	ctx := context.Background()
	m, st, f, ff := protectManager(t)
	ff.rows = append(ff.rows, store.Feed{Key: "hagezi-pro", Kind: "adlist", Entries: 150000})
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Networks[0].DHCP.LeaseTime = "12h"
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	v := currentVersion(t, st, "import")
	ff.rows[len(ff.rows)-1].Entries = 400000 // refreshed: the list grew
	p, err := m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if today := strconv.Itoa(render.DNSCacheSize(p.DNSCacheKiB)); today == cacheSizeOf(t, v) {
		t.Fatalf("today's lists render the applied cache-size=%s: the refresh changed nothing", today)
	}
	return m, st, f, v
}

// pauseUnreviewed pauses the fixture's kids-ipad, an apply nobody reviews, and
// reports whether it wrote the router's DNS settings. The fake records a
// write to a singleton menu such as /ip/dns as "command ip/dns/set".
func pauseUnreviewed(t *testing.T, m *Manager, f *routeros.Fake) bool {
	t.Helper()
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	n := len(f.Calls)
	if err := m.StartInstant(context.Background(), "ajay", pauseDevice("kids-ipad", true),
		"pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("pause = %+v", state.Result)
	}
	calls := f.Calls[n:]
	if !slices.Contains(calls, "add ip/firewall/filter") {
		t.Fatalf("the pause never added its rule: %q", calls)
	}
	return slices.Contains(calls, "command ip/dns/set")
}

// TestAnInstantApplyKeepsTheAppliedCacheSize is bench finding 32: a pause
// carried a DNS cache-size change nobody reviewed, because the size follows
// the lists' entry counts and a refresh changes them between applies. An
// apply nobody reviews (a pause, a resume, the automatic resume, a
// remote-access device change) keeps the size the current version was
// applied with, and the next reviewed apply lands the new one, with its note.
func TestAnInstantApplyKeepsTheAppliedCacheSize(t *testing.T) {
	ctx := context.Background()
	m, st, f, v1 := appliedThenRefreshed(t)
	if pauseUnreviewed(t, m, f) {
		t.Error("the pause wrote the DNS settings")
	}
	v2 := currentVersion(t, st, "pause")
	if got, want := cacheSizeOf(t, v2), cacheSizeOf(t, v1); got != want {
		t.Errorf("the pause's version holds cache-size=%s, want the applied %s", got, want)
	}
	if got, want := recordedInputs(t, v2).DNSCacheKiB, recordedInputs(t, v1).DNSCacheKiB; got != want {
		t.Errorf("the pause's version recorded a %d KiB cache, want the applied %d", got, want)
	}

	// The next reviewed apply lands the new size, and says so.
	next, err := intent.Load(v2.Intent)
	if err != nil {
		t.Fatal(err)
	}
	next.Networks[0].DHCP.LeaseTime = "6h"
	yaml, err := next.YAML()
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
	var op, note bool
	for _, l := range p.Lines {
		op = op || (strings.HasPrefix(l.Detail, "/ip/dns set") && strings.Contains(l.Detail, "cache-size=98304"))
		note = note || l.Text == "Your router will set aside about 96 MB of memory for these lists."
	}
	if !op || !note {
		t.Errorf("the review: cache-size=98304 %v, the memory note %v; want both: %+v", op, note, p.Lines)
	}
}

// TestAnInstantApplyOnAVersionWithoutInputsKeepsItsCacheSize is the second
// source: a version saved before M5b recorded no inputs, and the cache-size
// its rendered /ip/dns holds is the one the router was given.
func TestAnInstantApplyOnAVersionWithoutInputsKeepsItsCacheSize(t *testing.T) {
	m, st, f, v1 := appliedThenRefreshed(t)
	storeVersionLike(t, st, v1, func(nv *store.NewVersion) { nv.Inputs = nil })
	if pauseUnreviewed(t, m, f) {
		t.Error("the pause wrote the DNS settings")
	}
	v2 := currentVersion(t, st, "pause")
	applied := cacheSizeOf(t, v1)
	if got := cacheSizeOf(t, v2); got != applied {
		t.Errorf("the pause's version holds cache-size=%s, want the applied %s", got, applied)
	}
	if got := strconv.Itoa(recordedInputs(t, v2).DNSCacheKiB); got != applied {
		t.Errorf("the pause's version recorded a %s KiB cache, want the applied %s", got, applied)
	}
}

// TestAppliedCacheKiBTakesEachSourceInTurn pins each source of the size an
// apply nobody reviews carries, and their order.
func TestAppliedCacheKiBTakesEachSourceInTurn(t *testing.T) {
	dns := func(size string) *render.ResourceSet {
		return &render.ResourceSet{Objects: []render.Object{
			// Another menu's row, even one with a cache-size, is not the DNS settings.
			{Menu: "/ip/dns/forwarders", Op: "add", Key: "dns:forwarder:upstream", Props: map[string]string{"cache-size": "1"}},
			{Menu: "/ip/dns", Op: "set", Props: map[string]string{"cache-size": size, "servers": "9.9.9.9"}},
		}}
	}
	cases := []struct {
		name string
		in   *render.Inputs
		prev *render.ResourceSet
		want int
	}{
		{"the recorded inputs, before the applied cache-size", &render.Inputs{DNSCacheKiB: 41947}, dns("45056"), 41947},
		{"the applied cache-size, when no inputs were recorded", nil, dns("45056"), 45056},
		{"today's size, when nothing was applied", nil, nil, 98304},
		{"today's size, when the applied set has no DNS settings", nil, &render.ResourceSet{}, 98304},
		{"today's size, when the applied cache-size is not a number", nil, dns(""), 98304},
	}
	for _, c := range cases {
		if got := appliedCacheKiB(c.in, c.prev, 98304); got != c.want {
			t.Errorf("%s: %d KiB, want %d", c.name, got, c.want)
		}
	}
}
