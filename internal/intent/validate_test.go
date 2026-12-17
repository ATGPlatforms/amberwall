package intent

import (
	"slices"
	"testing"
)

func mustValid(t *testing.T, d *Document) {
	t.Helper()
	if p := Validate(d); len(p) != 0 {
		t.Fatalf("unexpected problems: %v", p)
	}
}

// expectProblem fails unless Validate raises rule at exactly path.
func expectProblem(t *testing.T, d *Document, path, rule string) {
	t.Helper()
	problems := Validate(d)
	for _, p := range problems {
		if p.Path == path && p.Rule == rule {
			return
		}
	}
	t.Fatalf("expected a %s problem at %s; Validate raised:%s", rule, path, describe(problems))
}

func TestFixtureIsValid(t *testing.T) { mustValid(t, loadFixture(t)) }

// TestValidateAcceptsAReservationInsideTheDHCPRange is D2's own shape
// (2026-09-19 bench round). The address a device already holds is usually one
// the pool handed it, and reconcile.reserveFor now reserves exactly that
// address rather than a fresh band address, so a document carrying it has to
// validate. RouterOS stops handing an address out the moment a static lease
// holds it, so an address inside the range is not a conflict — it is the case
// the household is already in.
func TestValidateAcceptsAReservationInsideTheDHCPRange(t *testing.T) {
	d := loadFixture(t)
	d.Devices[0].ReservedIP = "192.168.88.120"
	mustValid(t, d)
}

func TestLookups(t *testing.T) {
	d := loadFixture(t)
	if d.Network("guest") == nil || d.Network("nope") != nil || d.Device("kids-ipad") == nil || d.Group("kids") == nil {
		t.Error("lookup helpers wrong")
	}
}

func TestValidateDNSAcceptsWhatTheProtectScreenProduces(t *testing.T) {
	prev := CuratedURL
	CuratedURL = func(key string) (string, bool) {
		if key == "hagezi-light" {
			return "https://lists.example/hagezi/light.txt", true
		}
		return "", false
	}
	t.Cleanup(func() { CuratedURL = prev })
	d := loadFixture(t)
	d.DNS.Adlists = []Adlist{
		{Key: "hagezi-light", URL: "https://lists.example/hagezi/light.txt", Enabled: true},
		{Key: "ajay-s-own-list", URL: "https://mine.example/list.txt", Enabled: false},
	}
	d.DNS.BlockedDomains = []DomainRef{{Domain: "ads.example.com", IncludeSubdomains: true}, {Domain: "xn--bcher-kva.example"}}
	d.DNS.AllowedDomains = []DomainRef{{Domain: "needed.example.net"}, {Domain: "a.b.c.d.e.f.example"}}
	mustValid(t, d)
}

func TestValidateWithNoCatalogueLinkedIn(t *testing.T) {
	// A nil hook means nothing is curated: a document read by a tool that
	// does not link internal/feeds still validates, it simply cannot check
	// that one rule.
	prev := CuratedURL
	CuratedURL = nil
	t.Cleanup(func() { CuratedURL = prev })
	d := loadFixture(t)
	d.DNS.Adlists = []Adlist{{Key: "hagezi-light", URL: "https://anywhere.example/l.txt", Enabled: true}}
	mustValid(t, d)
}

// TestValidateRefusesACustomKeyThatCollidesWithAResolverSource covers the
// rule the Task 6 review carried to this task: a custom adlists[] row cannot
// reuse a resolver-source key ("doh-resolvers-v4"/"doh-resolvers-v6"), even
// if its URL happens to equal the catalogue's, because feeds.Enabled always
// appends both resolver rows on top of whatever the adlists list produced
// (internal/feeds/service.go's Enabled), so a collision always yields two
// rows sharing one key in the feeds table. A collision with a curated
// *adlist* key is not the same danger — that row is either the curated
// entry (URL matches, allowed) or refused already because its URL disagrees
// (CuratedURL, above) — so CatalogueKey only needs to flag a kind an
// adlists row can never legitimately represent.
func TestValidateRefusesACustomKeyThatCollidesWithAResolverSource(t *testing.T) {
	prevURL, prevKey := CuratedURL, CatalogueKey
	CuratedURL = func(key string) (string, bool) {
		if key == "doh-resolvers-v4" {
			return "https://lists.example/resolvers/v4.txt", true
		}
		return "", false
	}
	CatalogueKey = func(key string) bool { return key == "doh-resolvers-v4" }
	t.Cleanup(func() { CuratedURL, CatalogueKey = prevURL, prevKey })

	cases := []struct {
		name string
		url  string
	}{
		{"a mismatched URL", "https://elsewhere.example/x.txt"},
		{"the resolver source's own URL", "https://lists.example/resolvers/v4.txt"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			d.DNS.Adlists = []Adlist{{Key: "doh-resolvers-v4", URL: c.url, Enabled: true}}
			expectProblem(t, d, "dns.adlists[doh-resolvers-v4].key", "blocklist-key-reserved")
		})
	}
}

func TestValidateCatalogueKeyNilIsSafe(t *testing.T) {
	// Same shape as TestValidateWithNoCatalogueLinkedIn, for the second hook:
	// a binary that never linked internal/feeds has neither hook set, and a
	// document that happens to use "doh-resolvers-v4" as a plain custom key
	// still validates — there is no catalogue loaded to collide with.
	prevURL, prevKey := CuratedURL, CatalogueKey
	CuratedURL, CatalogueKey = nil, nil
	t.Cleanup(func() { CuratedURL, CatalogueKey = prevURL, prevKey })
	d := loadFixture(t)
	d.DNS.Adlists = []Adlist{{Key: "doh-resolvers-v4", URL: "https://anywhere.example/l.txt", Enabled: true}}
	mustValid(t, d)
}

func TestProtectThreatFeedsAreValidated(t *testing.T) {
	// The seam is a package variable that internal/feeds' init assigns
	// (decision P14). This test owns it for its own duration rather than
	// depending on whether feeds happens to be linked into the test binary,
	// which it is not: intent imports nothing of ours.
	prev := KnownThreatFeed
	KnownThreatFeed = func(key string) bool { return key == "feodo" || key == "spamhaus-drop" }
	t.Cleanup(func() { KnownThreatFeed = prev })

	cases := []struct {
		name  string
		feeds []ThreatFeed
		want  string // "" means the document is accepted
	}{
		{"the shipped trio's shape", []ThreatFeed{{Key: "feodo", Enabled: true},
			{Key: "spamhaus-drop", Enabled: false}}, ""},
		{"an empty list is fine", nil, ""},
		{"a key nobody ships", []ThreatFeed{{Key: "not-a-feed", Enabled: true}},
			"protect.threatFeeds[not-a-feed].key"},
		{"a duplicate key", []ThreatFeed{{Key: "feodo", Enabled: true}, {Key: "feodo", Enabled: false}},
			"protect.threatFeeds[feodo].key"},
		// Order is deliberately not enforced (P14): a hand-edited document in
		// another order only changes which list a shared address is
		// attributed to, and refusing it would refuse the two fixtures this
		// repository ships.
		{"out of catalogue order", []ThreatFeed{{Key: "spamhaus-drop", Enabled: true},
			{Key: "feodo", Enabled: true}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := loadFixture(t)
			doc.Protect.ThreatFeeds = c.feeds
			problems := Validate(doc)
			if c.want == "" {
				if len(problems) != 0 {
					t.Fatalf("Validate = %v, want no problems", problems)
				}
				return
			}
			for _, p := range problems {
				if p.Path == c.want {
					return
				}
			}
			t.Fatalf("Validate = %v, want a problem at %s", problems, c.want)
		})
	}
}

func TestAnUnknownThreatFeedIsAcceptedWithNoCatalogueLinkedIn(t *testing.T) {
	// A tool that reads a document without internal/feeds present knows no
	// keys, so it must refuse none of them (P14) — but a duplicate is a
	// document-shape problem and is refused either way.
	prev := KnownThreatFeed
	KnownThreatFeed = nil
	t.Cleanup(func() { KnownThreatFeed = prev })
	doc := loadFixture(t)
	doc.Protect.ThreatFeeds = []ThreatFeed{{Key: "whatever", Enabled: true}}
	if problems := Validate(doc); len(problems) != 0 {
		t.Fatalf("Validate = %v, want no problems with no catalogue linked in", problems)
	}
	doc.Protect.ThreatFeeds = []ThreatFeed{{Key: "whatever"}, {Key: "whatever"}}
	if problems := Validate(doc); len(problems) == 0 {
		t.Fatal("a duplicate key must be refused whether or not a catalogue is linked in")
	}
}

// websiteAllow is a rule the fixture does not have: an allow on a website
// name, for every device, at all times, which is what the renderer makes of
// any website allow (render/firewall.go's rule). edit changes what a test
// needs changed.
func websiteAllow(edit func(r *Rule)) Rule {
	r := Rule{Key: "homework", Name: "Homework site", Enabled: true, Action: "allow",
		Target: Target{Type: "domain", Value: "homework.example", IncludeSubdomains: true},
		Scope:  Scope{Type: "all"}, Direction: "outbound"}
	edit(&r)
	return r
}

// weekdayAfternoons is times a rule can be given.
func weekdayAfternoons() *RuleSchedule {
	return &RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "16:00", To: "18:00"}
}

// allowTikTok turns the fixture's "No TikTok for kids", a block on a website
// name for the Kids group at all times, into an allow, and then makes edit's
// changes to it.
func allowTikTok(edit func(r *Rule)) func(d *Document) {
	return func(d *Document) {
		d.Rules[0].Action = "allow"
		edit(&d.Rules[0])
	}
}

// TestANewWebsiteAllowWithTimesIsRefused is O5 of the launch-safety spec. A
// website allow renders a lookup row alone, and a lookup row has no time
// (render/firewall.go's rule), so the times a household gave one were never
// used: the name went through at every hour. A write that adds a website
// allow with times is refused, in the spec's words.
func TestANewWebsiteAllowWithTimesIsRefused(t *testing.T) {
	before, after := loadFixture(t), loadFixture(t)
	after.Rules = append(after.Rules, websiteAllow(func(r *Rule) { r.Schedule = weekdayAfternoons() }))
	got := CheckChange(before, after)
	if len(got) != 1 || got[0].Path != "rules[homework].schedule" || got[0].Rule != "rule-website-allow-times" ||
		got[0].Message != "A website allow applies at all times, so it can't have times." {
		t.Fatalf("CheckChange =%s\nwant the times refused, and nothing else", describeQuoted(got))
	}
}

// TestWebsiteAllowsHaveNoTimesAndNoScope is O5's table: what a write that
// adds one rule is refused for. A website allow is refused times, and a
// scope other than every device, each in its own sentence, and both when it
// has both. A block, and an allow on an address, have a filter row that
// carries the times and the scope (render/firewall.go's rule), so each is
// saved with either.
func TestWebsiteAllowsHaveNoTimesAndNoScope(t *testing.T) {
	times := "rules[homework].schedule [rule-website-allow-times] A website allow applies at all times, so it can't have times."
	some := "rules[homework].scope [rule-website-allow-scope] A website allow applies to every device, so it can't be limited to some."
	kids, ipad := Scope{Type: "group", Ref: "kids"}, Scope{Type: "device", Ref: "kids-ipad"}
	address := Target{Type: "ip", Value: "203.0.113.7"}
	for _, c := range []struct {
		name string
		edit func(r *Rule)
		want []string
	}{
		{"a website allow for every device at all times", func(*Rule) {}, nil},
		{"a schedule", func(r *Rule) { r.Schedule = weekdayAfternoons() }, []string{times}},
		{"a scope: a group", func(r *Rule) { r.Scope = kids }, []string{some}},
		{"a scope: a device", func(r *Rule) { r.Scope = ipad }, []string{some}},
		{"both", func(r *Rule) { r.Schedule, r.Scope = weekdayAfternoons(), kids }, []string{times, some}},
		{"a block with times", func(r *Rule) { r.Action, r.Schedule = "block", weekdayAfternoons() }, nil},
		{"a block for some devices", func(r *Rule) { r.Action, r.Scope = "block", kids }, nil},
		{"an address allow with times", func(r *Rule) { r.Target, r.Schedule = address, weekdayAfternoons() }, nil},
		{"an address allow for some devices", func(r *Rule) { r.Target, r.Scope = address, kids }, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, after := loadFixture(t), loadFixture(t)
			after.Rules = append(after.Rules, websiteAllow(c.edit))
			var got []string
			for _, p := range CheckChange(before, after) {
				got = append(got, p.Path+" ["+p.Rule+"] "+p.Message)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("CheckChange = %q, want %q", got, c.want)
			}
		})
	}
}
