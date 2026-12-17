package feeds

import "testing"

// The CHR spike's finding, as a test: RouterOS 7.24.1 matched the listed name
// and nothing else (spec §4, D9). Every row here is one thing the router was
// observed to do, so a "helpful" subdomain rule added later fails loudly here
// rather than quietly claiming blocks the router never makes.
func TestMatcherIsExactAndCaseSensitive(t *testing.T) {
	m := NewMatcher([]ListFile{
		{Key: "hagezi-light", Names: []string{"ads.example", "blocked.example"}},
		{Key: "my-own-list", Names: []string{"blocked.example", "mine.example"}},
	})
	cases := []struct {
		name    string
		wantKey string
		wantOK  bool
	}{
		{"blocked.example", "hagezi-light", true}, // listed: the first list that has it wins
		{"mine.example", "my-own-list", true},     // only the custom list has this one
		{"www.blocked.example", "", false},        // a subdomain went to upstream on the CHR
		{"deep.www.blocked.example", "", false},   // and so did a deeper one
		// Upper case went to upstream too. Nothing folds case on the way here
		// either (decision P6): Task 11's parser keeps an upper-cased query
		// verbatim and Task 12's table proves rule 4 misses it, so this row
		// is reachable through the real pipeline and not just this unit.
		{"BLOCKED.EXAMPLE", "", false},
		{"blocked.example.", "", false}, // the logged name never carries the dot
		{"notlisted.example", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		key, ok := m.Match(c.name)
		if key != c.wantKey || ok != c.wantOK {
			t.Errorf("Match(%q) = %q %v, want %q %v", c.name, key, ok, c.wantKey, c.wantOK)
		}
	}
	if m.Len() != 3 {
		t.Errorf("Len = %d, want 3 distinct names", m.Len())
	}
}

func TestNilMatcherAnswersNothing(t *testing.T) {
	// The engine holds a matcher that is nil until the first fetch lands, and
	// a query that arrives in that window must be classified as allowed, not
	// panic the syslog goroutine.
	var m *Matcher
	if key, ok := m.Match("anything.example"); ok || key != "" {
		t.Fatalf("nil matcher answered %q %v", key, ok)
	}
	if m.Len() != 0 {
		t.Fatal("a nil matcher has no names")
	}
	if empty := NewMatcher(nil); empty.Len() != 0 {
		t.Fatal("an empty matcher has no names")
	}
}
