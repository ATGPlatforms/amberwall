package feeds

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// fixtureEntryLines is the fixture's non-comment, non-blank lines. Both
// comment characters count: four of the eight shipped sources comment with
// '#' and Spamhaus DROP comments with ';'. Task 2's parser is the real reader
// of these files, and owns the unexported entryLines that does the same job
// over a []byte; this one only has to know that a catalogue entry ships with
// a fixture that has something in it, so it does not depend on code that does
// not exist yet — and it is named apart from Task 2's, because both live in
// package feeds.
func fixtureEntryLines(t *testing.T, key string) []string {
	t.Helper()
	body, err := os.ReadFile("testdata/" + key + ".txt")
	if err != nil {
		t.Fatalf("%s: no fixture (Task 1 step 1 captures it): %v", key, err)
	}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func TestCatalogueEntriesAreShippable(t *testing.T) {
	v4, v6 := Resolvers()
	all := append(append(append([]Entry{}, Adlists()...), ThreatFeeds()...), v4, v6)
	if len(all) != 10 {
		t.Fatalf("catalogue has %d entries, want 3 adlists, 5 threat feeds and 2 resolver sources", len(all))
	}
	seen := map[string]bool{}
	for _, e := range all {
		t.Run(e.Key, func(t *testing.T) {
			// The key becomes a comment tag on the router (aw:dns:adlist:<key>),
			// so it obeys the same rule every other collection key does.
			if !intent.KeyPattern.MatchString(e.Key) {
				t.Errorf("key %q does not match %s", e.Key, intent.KeyPattern)
			}
			if seen[e.Key] {
				t.Errorf("duplicate key %q", e.Key)
			}
			seen[e.Key] = true
			if !strings.HasPrefix(e.URL, "https://") {
				t.Errorf("url %q is not https", e.URL)
			}
			if e.Name == "" || e.Description == "" || e.Licence == "" {
				t.Errorf("name/description/licence must all be set: %+v", e)
			}
			// The description is shown beside the toggle, so it is copy and
			// obeys the copy rule every other screen obeys.
			if !strings.HasSuffix(e.Description, ".") {
				t.Errorf("description %q must end in a full stop", e.Description)
			}
			if e.RoughEntries <= 0 {
				t.Errorf("roughEntries = %d; it stands in for the real count before the first fetch", e.RoughEntries)
			}
			// Feodo's entire published list is five addresses (P19); every
			// other source's fixture carries the twenty the capture takes.
			want := 10
			if e.Key == "feodo" {
				want = 5
			}
			if lines := fixtureEntryLines(t, e.Key); len(lines) < want {
				t.Errorf("fixture has %d entry lines, want at least %d", len(lines), want)
			}
		})
	}
}

func TestCuratedLookup(t *testing.T) {
	e, ok := Curated("hagezi-light")
	if !ok || e.Kind != KindAdlist {
		t.Fatalf("Curated(hagezi-light) = %+v %v", e, ok)
	}
	url, ok := CuratedURL("hagezi-light")
	if !ok || url != e.URL {
		t.Fatalf("CuratedURL = %q %v, want %q", url, ok, e.URL)
	}
	// A custom list's key is not curated, and that is exactly what
	// intent.Validate asks this about (Task 8): an unknown key must answer
	// false rather than an empty URL that would then have to equal "".
	if _, ok := CuratedURL("my-own-list"); ok {
		t.Error("an unknown key must not be reported as curated")
	}
}

func TestResolverSourcesAreAPairOfFamilies(t *testing.T) {
	v4, v6 := Resolvers()
	if v4.Kind != KindResolversV4 || v6.Kind != KindResolversV6 {
		t.Fatalf("kinds = %q %q", v4.Kind, v6.Kind)
	}
	if v4.URL == v6.URL {
		t.Fatal("the two families must come from two files")
	}
}

func TestTheCatalogueIsWiredIntoIntentValidation(t *testing.T) {
	if intent.CuratedURL == nil {
		t.Fatal("linking internal/feeds must give intent.Validate a catalogue to check against")
	}
	url, ok := intent.CuratedURL("hagezi-light")
	// mustCuratedURL is service_test.go's helper (Task 6), already in this
	// package by the time this test is written.
	if !ok || url != mustCuratedURL(t, "hagezi-light") {
		t.Fatalf("intent.CuratedURL(hagezi-light) = %q %v", url, ok)
	}
}

// TestTheCatalogueKeyHookIsWiredAndScopedToNonAdlistKinds checks the second
// half of Task 8's hook family (the Task 6 review's follow-on rule): only
// the two resolver-source keys are reserved this way. A curated adlist key
// is deliberately not reserved here — intent.CuratedURL already governs
// that collision through the URL, and reserving it again here would refuse
// the one legitimate way to represent "the curated entry is enabled".
func TestTheCatalogueKeyHookIsWiredAndScopedToNonAdlistKinds(t *testing.T) {
	if intent.CatalogueKey == nil {
		t.Fatal("linking internal/feeds must give intent.Validate the any-kind catalogue-key check")
	}
	v4, v6 := Resolvers()
	if !intent.CatalogueKey(v4.Key) || !intent.CatalogueKey(v6.Key) {
		t.Errorf("the two resolver-source keys must be reserved: %q=%v %q=%v",
			v4.Key, intent.CatalogueKey(v4.Key), v6.Key, intent.CatalogueKey(v6.Key))
	}
	if intent.CatalogueKey("hagezi-light") {
		t.Error("a curated adlist key is not reserved this way: CuratedURL already governs it")
	}
	if intent.CatalogueKey("my-own-list") {
		t.Error("an unrelated key must not be reported as reserved")
	}
}

func TestThreatFeedsAreTheFiveInPriorityOrder(t *testing.T) {
	// The order IS the priority (D6): a specific source before the
	// aggregate, so an address in both Feodo and FireHOL is a Feodo row and
	// its alarm names Feodo. Assemble walks this order, the renderer emits
	// the raw rules in it, and PatchProtect writes the document in it — so
	// this list is the one place it is written down.
	want := []string{"feodo", "spamhaus-drop", "dshield", "cins-army", "firehol-level1"}
	got := make([]string, 0, len(want))
	for _, e := range ThreatFeeds() {
		if e.Kind != KindThreat {
			t.Errorf("%s has kind %q, want %q", e.Key, e.Kind, KindThreat)
		}
		got = append(got, e.Key)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ThreatFeeds() = %v, want %v", got, want)
	}
	// The measured sizes, 2026-09-08 (P2, P19). RoughEntries is what the
	// card says before the first fetch, so a wrong one is a wrong sentence
	// on screen for six hours.
	sizes := map[string]int{"feodo": 5, "spamhaus-drop": 1707, "dshield": 20,
		"cins-army": 15000, "firehol-level1": 4661}
	for _, e := range ThreatFeeds() {
		if e.RoughEntries != sizes[e.Key] {
			t.Errorf("%s roughEntries = %d, want the measured %d", e.Key, e.RoughEntries, sizes[e.Key])
		}
	}
}

func TestKnownThreatFeedAnswersForTheCatalogueAndNothingElse(t *testing.T) {
	for _, e := range ThreatFeeds() {
		if !KnownThreatFeed(e.Key) {
			t.Errorf("KnownThreatFeed(%q) = false", e.Key)
		}
	}
	// An adlist key is not a threat feed, and neither is anything invented.
	for _, key := range []string{"hagezi-light", "doh-resolvers-v4", "cins", "", "feodo-2"} {
		if KnownThreatFeed(key) {
			t.Errorf("KnownThreatFeed(%q) = true", key)
		}
	}
	// The seam is wired by this package's own init, so every binary that
	// links the catalogue enforces the rule (P14).
	if intent.KnownThreatFeed == nil {
		t.Fatal("intent.KnownThreatFeed is nil: feeds' init did not assign it")
	}
	if !intent.KnownThreatFeed("feodo") || intent.KnownThreatFeed("cins") {
		t.Fatal("intent.KnownThreatFeed is not this package's own function")
	}
}
