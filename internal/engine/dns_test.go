package engine

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// logBuffer is a log sink the flush goroutine and the assertion may both
// touch.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLogs points the default logger at a buffer for one test.
func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	var logs logBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logs
}

// classifierDoc is one document with something for every rule to find.
func classifierDoc() *intent.Document {
	weekdays := &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}
	return &intent.Document{DNS: intent.DNS{
		SafeSearch:    intent.SafeSearch{Enabled: true},
		ForceLocalDNS: true,
		LocalRecords:  []intent.LocalRecord{{Name: "nas.home", Address: "192.168.88.10"}},
		AllowedDomains: []intent.DomainRef{
			{Domain: "needed.example.net", IncludeSubdomains: true},
			// An entry the Protect screen did not write — an imported
			// document, or the shipped fixture — which the renderer forwards
			// exactly and no further.
			{Domain: "exact-allow.example", IncludeSubdomains: false},
			// Overlaps the blocked entry below by subdomain: rule 2 must win
			// because it is checked before rule 3, not because the two lists
			// happen never to collide.
			{Domain: "necessary.ads.example.com"},
		},
		BlockedDomains: []intent.DomainRef{
			{Domain: "ads.example.com", IncludeSubdomains: true},
			{Domain: "exact.example.org"},
			// Also under no-example's subdomains: rule 3 must win.
			{Domain: "listed.example.net"},
		},
		Adlists: []intent.Adlist{{Key: "hagezi-light", Enabled: true}},
	}, Rules: []intent.Rule{
		// The renderer's refusal: a block for everyone, all day (NXDOMAIN).
		{Key: "no-example", Name: "No example.net", Enabled: true, Action: "block",
			Target: intent.Target{Type: "domain", Value: "example.net", IncludeSubdomains: true},
			Scope:  intent.Scope{Type: "all"}},
		// The renderer's forwards (FWD): a scheduled block, a group's block
		// and an allow. Each name is on the adlist too, which the forward
		// row resolves past.
		{Key: "weekday-sched", Name: "Weekdays only", Enabled: true, Action: "block",
			Target: intent.Target{Type: "domain", Value: "sched.example"},
			Scope:  intent.Scope{Type: "all"}, Schedule: weekdays},
		{Key: "kids-only", Name: "Not for the kids", Enabled: true, Action: "block",
			Target: intent.Target{Type: "domain", Value: "kids.example"},
			Scope:  intent.Scope{Type: "group", Ref: "kids"}},
		{Key: "let-lab", Name: "Let Tim reach the lab", Enabled: true, Action: "allow",
			Target: intent.Target{Type: "domain", Value: "lab.example"},
			Scope:  intent.Scope{Type: "device", Ref: "tims-laptop"}},
		// Switched off (a pause does this too): the renderer writes no row.
		{Key: "paused", Name: "Paused", Enabled: false, Action: "block",
			Target: intent.Target{Type: "domain", Value: "paused.example"},
			Scope:  intent.Scope{Type: "all"}},
	}}
}

func classifierMatcher() *feeds.Matcher {
	return feeds.NewMatcher([]feeds.ListFile{
		{Key: "hagezi-light", Names: []string{"tracker.example", "needed.example.net",
			"www.exact-allow.example", "www.google.com", "www.example.net",
			"sched.example", "kids.example", "lab.example", "paused.example", "mask.icloud.com"}},
	})
}

// One table, every rule, in precedence order (spec §6).
func TestVerdictPrecedence(t *testing.T) {
	doc, m := classifierDoc(), classifierMatcher()
	cases := []struct {
		name, verdict, listKey, why string
	}{
		{"nas.home", "local", "", "rule 1: a local record beats everything"},
		{"NAS.HOME", "local", "", "rule 1 reads the intent, which is compared without regard to case"},
		{"needed.example.net", "allowed", "allowed-domain", "rule 2 beats rule 4: the adlist has it too"},
		{"deep.needed.example.net", "allowed", "allowed-domain", "rule 2 covers subdomains when the entry says so"},
		{"exact-allow.example", "allowed", "allowed-domain", "rule 2 without the flag still covers the name itself"},
		{"www.exact-allow.example", "blocked", "hagezi-light", "and no further: the renderer forwards only the name, so rule 4 has this one"},
		{"ads.example.com", "blocked", "blocked-domain", "rule 3, exactly"},
		{"ADS.EXAMPLE.COM", "blocked", "blocked-domain", "rule 3 likewise reads the intent"},
		{"tracking.ads.example.com", "blocked", "blocked-domain", "rule 3 with includeSubdomains"},
		{"necessary.ads.example.com", "allowed", "allowed-domain", "rule 2 precedes rule 3: an allowed entry wins even where a blocked entry's own subdomain clause also covers it"},
		{"exact.example.org", "blocked", "blocked-domain", "rule 3 without it"},
		{"sub.exact.example.org", "allowed", "", "rule 3 stops at the name when the switch is off"},
		{"notads.example.com", "allowed", "", "a suffix that is not a subdomain is not a match"},
		{"listed.example.net", "blocked", "blocked-domain", "rule 3 precedes rule 3a: the household's own list names it first"},
		{"example.net", "blocked", "rule:no-example", "rule 3a: a block for everyone, all day, is the router's NXDOMAIN"},
		{"www.example.net", "blocked", "rule:no-example", "rule 3a covers subdomains when the rule says so"},
		{"notexample.net", "allowed", "", "rule 3a: a suffix that is not a subdomain is not a match"},
		{"sched.example", "allowed", "", "rule 3a: a scheduled block forwards, and the forward beats rule 4's list"},
		{"kids.example", "allowed", "", "rule 3a: a block for a group forwards too"},
		{"lab.example", "allowed", "rule:let-lab", "rule 3a: an allow rule forwards past rule 4's list, and says so"},
		{"paused.example", "blocked", "hagezi-light", "rule 3a: a switched-off rule renders no row, so rule 4 still has it"},
		{"mask.icloud.com", "blocked", "private-relay", "rule 3b beats rule 4: the router refuses Private Relay's name"},
		{"x.mask-h2.icloud.com", "blocked", "private-relay", "rule 3b covers subdomains, as the row's match-subdomain does"},
		{"icloud.com", "allowed", "", "rule 3b: a parent of a relay name is not covered"},
		{"tracker.example", "blocked", "hagezi-light", "rule 4 names the list that has it"},
		{"www.tracker.example", "allowed", "", "rule 4 is exact: the router sends this upstream"},
		{"TRACKER.EXAMPLE", "allowed", "", "and case-sensitive, as the CHR showed — the one rule that is"},
		{"www.google.com", "blocked", "hagezi-light", "rule 4 beats rule 5: the list has it"},
		{"www.bing.com", "rewritten", "safe-search", "rule 5"},
		{"WWW.BING.COM", "rewritten", "safe-search", "rule 5 reads the renderer's table, also without regard to case"},
		{"duckduckgo.com", "rewritten", "safe-search", "rule 5, the whole table"},
		{"news.example", "allowed", "", "rule 6"},
		{"", "allowed", "", "an empty name is nobody's business"},
	}
	for _, c := range cases {
		verdict, listKey := Verdict(doc, m, c.name)
		if verdict != c.verdict || listKey != c.listKey {
			t.Errorf("Verdict(%q) = %q/%q, want %q/%q (%s)", c.name, verdict, listKey, c.verdict, c.listKey, c.why)
		}
	}
}

// TestVerdictFollowsTheRelayRowsTheRendererWrites: render/dns.go writes the
// two Private Relay rows only with ForceLocalDNS on, and not for a relay name
// the household already lists exactly (intent.DNS's PrivateRelayRows), whose
// own row is the one on the router. One row per term of that condition.
func TestVerdictFollowsTheRelayRowsTheRendererWrites(t *testing.T) {
	for _, c := range []struct {
		why                    string
		force                  bool
		allowed, blocked       []intent.DomainRef
		name, verdict, listKey string
	}{
		{"the switch is off: no relay row", false, nil, nil, "mask.icloud.com", "allowed", ""},
		{"the switch is on", true, nil, nil, "mask.icloud.com", "blocked", "private-relay"},
		{"allowed exactly by hand: that name has no relay row, so its subdomain is forwarded",
			true, []intent.DomainRef{{Domain: "mask.icloud.com"}}, nil, "a.mask.icloud.com", "allowed", ""},
		{"blocked exactly by hand: that name has no relay row, so its subdomain is forwarded",
			true, nil, []intent.DomainRef{{Domain: "mask-h2.icloud.com"}}, "a.mask-h2.icloud.com", "allowed", ""},
		{"the other relay name keeps its row",
			true, []intent.DomainRef{{Domain: "mask.icloud.com"}}, nil, "a.mask-h2.icloud.com", "blocked", "private-relay"},
	} {
		doc := &intent.Document{DNS: intent.DNS{ForceLocalDNS: c.force, AllowedDomains: c.allowed, BlockedDomains: c.blocked}}
		if v, k := Verdict(doc, nil, c.name); v != c.verdict || k != c.listKey {
			t.Errorf("%s: Verdict(%q) = %q/%q, want %q/%q", c.why, c.name, v, k, c.verdict, c.listKey)
		}
	}
}

func TestVerdictWithSafeSearchOffAndNoMatcher(t *testing.T) {
	doc := classifierDoc()
	doc.DNS.SafeSearch.Enabled = false
	if v, k := Verdict(doc, nil, "www.bing.com"); v != "allowed" || k != "" {
		t.Errorf("safe search off = %q/%q", v, k)
	}
	// Before the first fetch the engine holds no matcher at all; every name
	// is then allowed rather than a panic on the syslog goroutine.
	if v, k := Verdict(doc, nil, "tracker.example"); v != "allowed" || k != "" {
		t.Errorf("no matcher = %q/%q", v, k)
	}
	// A list that is in the document but switched off is not consulted, even
	// if the matcher still holds its names from before the last apply.
	doc.DNS.Adlists[0].Enabled = false
	if v, k := Verdict(doc, classifierMatcher(), "tracker.example"); v != "allowed" || k != "" {
		t.Errorf("a switched-off list = %q/%q", v, k)
	}
	// And a document with nothing in it classifies everything as allowed.
	if v, k := Verdict(&intent.Document{}, nil, "anything.example"); v != "allowed" || k != "" {
		t.Errorf("an empty document = %q/%q", v, k)
	}
	if v, _ := Verdict(nil, nil, "anything.example"); v != "allowed" {
		t.Errorf("no document at all = %q", v)
	}
}

func TestDeviceForAddressUsesTheValidityWindow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	t0 := time.Date(2026, 9, 7, 9, 0, 0, 0, time.UTC)
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: t0}); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, 1, "192.168.88.20", t0); err != nil {
		t.Fatal(err)
	}
	newLog := func() *DNSLog {
		return NewDNSLog(DNSLogConfig{Store: st, Now: func() time.Time { return t0 }})
	}
	l := newLog()
	if id := l.deviceFor(ctx, "192.168.88.20", t0.Add(time.Minute)); id == nil || *id != 1 {
		t.Fatalf("owner = %v", id)
	}
	// An address nobody owns is kept bare, not dropped (spec §6).
	if id := l.deviceFor(ctx, "192.168.88.99", t0.Add(time.Minute)); id != nil {
		t.Fatalf("an unowned address = %v", id)
	}
	// Before the claim opened, it was nobody's. A fresh log, because the
	// cache is keyed by address alone — correct in production, where a line
	// is seconds old, and wrong for a question about an hour ago.
	if id := newLog().deviceFor(ctx, "192.168.88.20", t0.Add(-time.Hour)); id != nil {
		t.Fatalf("before the lease = %v", id)
	}
	// The answer is cached, so a busy network does not issue a lookup per
	// line (decision P13).
	before := l.attrLookups()
	_ = l.deviceFor(ctx, "192.168.88.20", t0.Add(2*time.Minute))
	if l.attrLookups() != before {
		t.Error("a repeat within the cache window must not hit the database again")
	}
}

// TestDeviceForDoesNotCacheATransientLookupError guards against a database
// hiccup being mistaken for "nobody owns this address" for the next attrTTL:
// an error must cost this one query, not the cache slot.
func TestDeviceForDoesNotCacheATransientLookupError(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	t0 := time.Date(2026, 9, 7, 9, 0, 0, 0, time.UTC)
	l := NewDNSLog(DNSLogConfig{Store: st, Now: func() time.Time { return t0 }})
	// Close the store out from under the log: every OwnerOfIPAt call from
	// here on fails, standing in for a transient database error.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if id := l.deviceFor(ctx, "192.168.88.21", t0); id != nil {
		t.Fatalf("a failed lookup = %v, want nil", id)
	}
	if n := l.attrLookups(); n != 1 {
		t.Fatalf("attrLookups after one failed lookup = %d, want 1", n)
	}
	// Still inside what would be the cache window: if the error had been
	// cached, this would return the stale nil without asking again.
	if id := l.deviceFor(ctx, "192.168.88.21", t0); id != nil {
		t.Fatalf("a second failed lookup = %v, want nil", id)
	}
	if n := l.attrLookups(); n != 2 {
		t.Fatalf("attrLookups after a repeat = %d, want 2: the failure must not be cached", n)
	}
}

// queryLine and doneLine build the two syslog lines the router really sends,
// through the real parser, so this test can never drift from Task 11's.
func queryLine(t *testing.T, at time.Time, ip string, id int, name string) collect.SyslogLine {
	t.Helper()
	line, ok := collect.ParseSyslog(fmt.Sprintf("query from %s: #%d %s. A", ip, id, name), at)
	if !ok || line.DNS == nil {
		t.Fatalf("the query line did not parse: %+v", line)
	}
	line.At = at
	return line
}

func doneLine(t *testing.T, at time.Time, id int, name, address string) collect.SyslogLine {
	t.Helper()
	line, ok := collect.ParseSyslog(fmt.Sprintf("done query: #%d %s. %s", id, name, address), at)
	if !ok || line.DNS == nil {
		t.Fatalf("the done line did not parse: %+v", line)
	}
	line.At = at
	return line
}

func dnsLog(t *testing.T, st *store.Store, now *time.Time) *DNSLog {
	t.Helper()
	doc := classifierDoc()
	m := classifierMatcher()
	return NewDNSLog(DNSLogConfig{
		Store:   st,
		Doc:     func() *intent.Document { return doc },
		Matcher: func() *feeds.Matcher { return m },
		Now:     func() time.Time { return *now },
		Enabled: true,
	})
}

func TestObserveWritesAClassifiedAttributedRow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, 1, "192.168.88.20", now); err != nil {
		t.Fatal(err)
	}
	l := dnsLog(t, st, &now)

	if !l.Observe(ctx, queryLine(t, now, "192.168.88.20", 7, "tracker.example")) {
		t.Fatal("a dns line must be handled here, not stored raw")
	}
	// Nothing is written until the flush.
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("%d rows were written before the flush", n)
	}
	l.Observe(ctx, doneLine(t, now, 7, "tracker.example", "0.0.0.0"))
	l.Flush(ctx)

	rows, _, err := st.DNS.List(ctx, store.DNSFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d %v", len(rows), err)
	}
	r := rows[0]
	if r.Name != "tracker.example" || r.QType != "A" || r.Verdict != "blocked" || r.ListKey != "hagezi-light" {
		t.Fatalf("row = %+v", r)
	}
	if r.ClientIP != "192.168.88.20" || r.DeviceID == nil || *r.DeviceID != 1 {
		t.Fatalf("attribution = %+v", r)
	}
	if r.Outcome != "resolved" {
		t.Fatalf("outcome = %q", r.Outcome)
	}
}

func TestObserveUnansweredQueriesAndIdWrap(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)

	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 42, "news.example"))
	// Within PairWindow and unanswered, it is held back rather than written
	// with a null outcome it might still get.
	now = now.Add(2 * time.Second)
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("an unanswered query was written after %s", 2*time.Second)
	}
	// Past the window, it lands with no outcome — the lookup happened, and
	// that is what the log is for.
	now = now.Add(PairWindow)
	l.Flush(ctx)
	rows, _, _ := st.DNS.List(ctx, store.DNSFilter{})
	if len(rows) != 1 || rows[0].Outcome != "" {
		t.Fatalf("rows = %+v", rows)
	}
	// A done line for an id nobody is waiting on is dropped, not guessed at.
	l.Observe(ctx, doneLine(t, now, 999, "somebody.example", "203.0.113.9"))
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 1 {
		t.Fatalf("an orphan done line wrote a row: %d rows", n)
	}
	// Ids wrap: the same id, reused for a different name, belongs to the
	// newest query and the older one keeps its null outcome.
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 7, "first.example"))
	now = now.Add(time.Second)
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 7, "second.example"))
	l.Observe(ctx, doneLine(t, now, 7, "second.example", "203.0.113.10"))
	now = now.Add(PairWindow)
	l.Flush(ctx)
	rows, _, _ = st.DNS.List(ctx, store.DNSFilter{Limit: 10})
	byName := map[string]string{}
	for _, r := range rows {
		byName[r.Name] = r.Outcome
	}
	if byName["second.example"] != "resolved" || byName["first.example"] != "" {
		t.Fatalf("after an id wrap: %v", byName)
	}
}

func TestObserveIgnoresTheRoutersOwnLookups(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	line, ok := collect.ParseSyslog("local query: #1676 dns.quad9.net. A", now)
	if !ok || line.DNS == nil {
		t.Fatal("the local query did not parse")
	}
	if !l.Observe(ctx, line) {
		t.Fatal("a local query is still a dns line and must not go to the raw ring")
	}
	// Its answer is consumed rather than mispaired onto somebody's query.
	l.Observe(ctx, doneLine(t, now, 1676, "dns.quad9.net", "149.112.112.112"))
	now = now.Add(2 * PairWindow)
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("the router's own lookup was attributed to somebody: %d rows", n)
	}
	if s := l.Stats(); s.Local != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestFlushRetriesAndEventuallyDrops(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "news.example"))
	l.Observe(ctx, doneLine(t, now, 1, "news.example", "203.0.113.1"))

	// A closed store is the bluntest possible write failure, and the one a
	// shutdown really produces.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 59; i++ {
		l.Flush(ctx)
		if s := l.Stats(); s.Buffered != 1 || s.Dropped != 0 {
			t.Fatalf("after %d failed ticks: %+v", i+1, s)
		}
	}
	l.Flush(ctx)
	if s := l.Stats(); s.Buffered != 0 || s.Dropped != 1 {
		t.Fatalf("after 60 failed ticks: %+v", s)
	}
}

func TestSwitchingTheLogOffStopsTheBuffer(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "news.example"))
	if err := l.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	if l.IsEnabled() {
		t.Fatal("the switch did not move")
	}
	if s := l.Stats(); s.Buffered != 0 {
		t.Fatalf("switching off must empty the buffer: %+v", s)
	}
	// The topic keeps arriving and is discarded before the parser: still
	// handled here, so it does not fall through to the raw ring either.
	if !l.Observe(ctx, queryLine(t, now, "192.168.88.20", 2, "ads.example.com")) {
		t.Fatal("a dns line with the log off must still be swallowed, not stored raw")
	}
	now = now.Add(2 * PairWindow)
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("%d rows were written with the log switched off", n)
	}
	if err := l.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 3, "news.example"))
	now = now.Add(2 * PairWindow)
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 1 {
		t.Fatalf("switching it back on must resume: %d rows", n)
	}
}

// TestSwitchingTheLogOffDeletesWhatWasStored is the other half of spec §6's
// same call: off stops the buffer AND deletes what is stored, so a household
// that switches the log off does not find the old rows still on the screen.
// The manager's PATCH /protect/log deletes as well (reconcile.SetQueryLog,
// D3); this pins that the switch itself does it, whoever presses it.
func TestSwitchingTheLogOffDeletesWhatWasStored(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "news.example"))
	l.Observe(ctx, doneLine(t, now, 1, "news.example", "203.0.113.1"))
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 1 {
		t.Fatalf("nothing was stored for the switch to delete: %d rows", n)
	}
	if err := l.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	if n, err := st.DNS.Count(ctx); err != nil || n != 0 {
		t.Fatalf("rows after the switch went off = %d %v", n, err)
	}
}

// TestSwitchingTheLogOffRunsOnDisabled pins the seam D7 needs: the switch
// itself tells whoever learned from the log — the answer cache and the usage
// unit's labels — to forget, before the stored rows go. Switching on runs
// nothing.
func TestSwitchingTheLogOffRunsOnDisabled(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	forgets := 0
	l := NewDNSLog(DNSLogConfig{Store: st, Now: func() time.Time { return now },
		OnDisabled: func() { forgets++ }})
	if err := l.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if forgets != 0 {
		t.Fatalf("switching the log on ran OnDisabled %d times", forgets)
	}
	if err := l.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	if forgets != 1 {
		t.Fatalf("switching the log off ran OnDisabled %d times, want 1", forgets)
	}
}

// TestALookupInFlightCannotOutliveTheSwitch closes the window between
// Observe's reading of the switch and its appending of the row: in production
// that window is a Verdict and an owner lookup wide — a database read that
// queues behind the switch's own delete on the single connection. The Doc seam
// is the lever, because it is called inside exactly that window and on
// Observe's own goroutine, so the sequence is exact rather than hoped for.
func TestALookupInFlightCannotOutliveTheSwitch(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	doc, m := classifierDoc(), classifierMatcher()
	var l *DNSLog
	switched := false
	l = NewDNSLog(DNSLogConfig{
		Store: st,
		Doc: func() *intent.Document {
			// The household presses the switch while this lookup is being
			// classified — once, so the second half of the test is ordinary.
			if !switched {
				switched = true
				if err := l.SetEnabled(ctx, false); err != nil {
					t.Error(err)
				}
			}
			return doc
		},
		Matcher: func() *feeds.Matcher { return m },
		Now:     func() time.Time { return now },
		Enabled: true,
	})
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "tracker.example"))
	if !switched {
		t.Fatal("the switch was never reached: this test proves nothing")
	}
	l.Observe(ctx, doneLine(t, now, 1, "tracker.example", "203.0.113.1"))
	now = now.Add(2 * PairWindow)
	l.Flush(ctx)
	if n, err := st.DNS.Count(ctx); err != nil || n != 0 {
		t.Fatalf("a lookup in flight when the switch went off wrote %d rows %v", n, err)
	}
	if s := l.Stats(); s.Buffered != 0 {
		t.Fatalf("after the switch: %+v", s)
	}
}

// TestSwitchingOffStartsTheFailedTickCountFresh: the minute of failed writes
// belongs to a run of the log, not to the process. A log switched off after
// forty failed ticks and back on must have its whole minute again, or it
// drops its next buffer after twenty.
func TestSwitchingOffStartsTheFailedTickCountFresh(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "news.example"))
	l.Observe(ctx, doneLine(t, now, 1, "news.example", "203.0.113.1"))
	// A closed store refuses every write, as above.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		l.Flush(ctx)
	}
	if s := l.Stats(); s.Buffered != 1 || s.Dropped != 0 {
		t.Fatalf("after 40 failed ticks: %+v", s)
	}
	// Off and on again. The delete cannot succeed on a closed store and
	// SetEnabled says so; what it clears is in memory and is cleared anyway.
	if err := l.SetEnabled(ctx, false); err == nil {
		t.Fatal("deleting the stored rows on a closed store must be reported")
	}
	if err := l.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 2, "news.example"))
	l.Observe(ctx, doneLine(t, now, 2, "news.example", "203.0.113.2"))
	for i := 0; i < 59; i++ {
		l.Flush(ctx)
		if s := l.Stats(); s.Buffered != 1 || s.Dropped != 0 {
			t.Fatalf("after %d failed ticks since the switch: %+v", i+1, s)
		}
	}
	l.Flush(ctx)
	if s := l.Stats(); s.Buffered != 0 || s.Dropped != 1 {
		t.Fatalf("after a full minute since the switch: %+v", s)
	}
}

func TestSwitchingOffDuringAFlushDoesNotPanic(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	for i := 1; i <= 3; i++ {
		l.Observe(ctx, queryLine(t, now, "192.168.88.20", i, "news.example"))
		l.Observe(ctx, doneLine(t, now, i, "news.example", "203.0.113.1"))
	}
	// The switch goes off while a flush is running, which is what a household
	// pressing it during a busy second really does. What this pins is that the
	// two SERIALISE: writeMu keeps SetEnabled's delete out of the middle of a
	// flush, so the flush either finishes first or waits, and either way the
	// buffer ends up empty and nothing panics. (Flush's own "the buffer may
	// have shrunk" check is a belt kept deliberately, not the thing under test
	// — with writeMu held it cannot fire.)
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Flush(ctx)
	}()
	if err := l.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	<-done
	if s := l.Stats(); s.Buffered != 0 {
		t.Fatalf("after switching off mid-flush: %+v", s)
	}
	// Whether the rows landed is genuinely a race and not something to assert;
	// what must hold is that nothing panicked and the buffer is empty.
	if _, err := st.DNS.Count(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPendingIsBounded(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	// A router that logs queries and never their answers must not grow the
	// pairing map without bound (decision P11).
	for i := 0; i < maxPending+100; i++ {
		l.Observe(ctx, queryLine(t, now, "192.168.88.20", i, "news.example"))
	}
	if s := l.Stats(); s.Dropped < 100 {
		t.Fatalf("nothing was dropped: %+v", s)
	}
	now = now.Add(2 * PairWindow)
	l.Flush(ctx)
	n, _ := st.DNS.Count(ctx)
	if n > maxPending {
		t.Fatalf("%d rows were kept; the cap is %d", n, maxPending)
	}
}

// TestFlushWritesInBoundedBatches pins the batch bound. store.Open keeps a
// single SQLite connection (SetMaxOpenConns(1)) and InsertBatch holds it for
// the whole transaction, so a backlog — the minute of failed ticks above, or
// a burst — is written in chunks rather than as one statement that stalls
// every other reader of the database for as long as it takes.
func TestFlushWritesInBoundedBatches(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	const rows = maxBatch + 50
	for i := 0; i < rows; i++ {
		l.Observe(ctx, queryLine(t, now, "192.168.88.20", i, "news.example"))
		l.Observe(ctx, doneLine(t, now, i, "news.example", "203.0.113.1"))
	}
	l.Flush(ctx)
	if n, err := st.DNS.Count(ctx); err != nil || n != rows {
		t.Fatalf("rows = %d %v, want %d", n, err, rows)
	}
	if b := l.flushBatches(); b != 2 {
		t.Fatalf("the flush ran %d transactions; %d rows at %d a batch is 2", b, rows, maxBatch)
	}
	if s := l.Stats(); s.Buffered != 0 || s.Dropped != 0 {
		t.Fatalf("after a chunked flush: %+v", s)
	}
}

// TestRunFlushesOnTheWayOut: one ticker owns the flush (decision P14), and a
// clean shutdown must not lose the last second of the log.
func TestRunFlushesOnTheWayOut(t *testing.T) {
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	ctx, cancel := context.WithCancel(context.Background())
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "news.example"))
	l.Observe(ctx, doneLine(t, now, 1, "news.example", "203.0.113.1"))
	cancel()
	// Run returns on the cancelled context, and its last act writes what was
	// buffered — on a context that is not the cancelled one.
	l.Run(ctx)
	if n, err := st.DNS.Count(context.Background()); err != nil || n != 1 {
		t.Fatalf("rows after the shutdown flush = %d %v", n, err)
	}
}

// dnsRollups is a scheduler over l alone: the lookup job, its prunes and
// the attribution sweep, on the same clock the log reads.
func dnsRollups(t *testing.T, st *store.Store, l *DNSLog) *Rollups {
	t.Helper()
	return NewRollups(RollupsConfig{Store: st, QueryLog: l,
		Local: time.UTC, Sweeps: []func(time.Time){l.cfg.Attr.Sweep}})
}

func TestSchedulerFoldsTheFinishedHourOnce(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 30, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.cfg.RawRetention = 48 * time.Hour
	l.cfg.RollupRetention = 72 * time.Hour
	r := dnsRollups(t, st, l)

	// Two lookups in the 09:00 hour, which has finished, and one in the
	// 10:00 hour, which has not.
	nine := time.Date(2026, 9, 7, 9, 15, 0, 0, time.UTC)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: nine, ClientIP: "192.168.88.20", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "hagezi-light"},
		{At: nine.Add(time.Minute), ClientIP: "192.168.88.20", Name: "news.example", QType: "A", Verdict: "allowed"},
		{At: now, ClientIP: "192.168.88.20", Name: "later.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	// The first tick has no mark to read, so it starts one behind the
	// earliest row and folds the hour that has finished.
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	rollups := rollupRows(t, st)
	if len(rollups) != 2 || rollups["ads.example"] != 1 || rollups["news.example"] != 1 {
		t.Fatalf("the 09:00 hour did not roll up: %v", rollups)
	}
	if _, tooSoon := rollups["later.example"]; tooSoon {
		t.Fatal("the hour still running must not be rolled up: it is not finished")
	}

	// A second tick inside the same hour folds nothing new: the mark is
	// already at 09:00.
	if err := r.Tick(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := rollupRows(t, st); len(got) != 2 {
		t.Fatalf("a second tick in the same hour redid the work: %v", got)
	}

	// The next hour folds the one that has just finished: 10:00, which
	// holds the lookup made while it was still running. The clock must clear
	// the scheduler's two-minute lag (P4) for the fold to happen on this
	// tick rather than on the next.
	now = time.Date(2026, 9, 7, 11, 2, 10, 0, time.UTC)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	got := rollupRows(t, st)
	if got["later.example"] != 1 {
		t.Fatalf("the finished hour did not roll up: %v", got)
	}
	// An hour is rolled up once and not revisited. Nothing is lost by that
	// in production — the buffer flushes every second, so a row can never
	// arrive an hour late — and this pins that the work is not repeated.
	if got["ads.example"] != 1 {
		t.Fatalf("a finished hour was rolled up a second time: %v", got)
	}
}

func TestSchedulerPrunesBothTables(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 20, 10, 30, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.cfg.RawRetention = 7 * 24 * time.Hour
	l.cfg.RollupRetention = 14 * 24 * time.Hour
	r := dnsRollups(t, st, l)

	old := now.Add(-30 * 24 * time.Hour)
	recent := now.Add(-time.Hour) // 09:30 — inside the hour that just finished
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: old, ClientIP: "192.168.88.20", Name: "old.example", QType: "A", Verdict: "allowed"},
		{At: recent, ClientIP: "192.168.88.20", Name: "recent.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	// A rollup row from a month ago, older than its own retention.
	monthAgo := old.Truncate(time.Hour)
	if err := st.DNS.Rollup(ctx, monthAgo, monthAgo.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Thirty days of unfolded hours is 720 periods and the cap is
	// RollupMaxFoldsPerTick per tick (P5), so the catch-up takes two. The
	// prune runs on the first of them and not again inside the same hour,
	// which is what the assertions below are about.
	for range 2 {
		if err := r.Tick(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	rows, _, _ := st.DNS.List(ctx, store.DNSFilter{Limit: 50})
	if len(rows) != 1 || rows[0].Name != "recent.example" {
		t.Fatalf("after pruning, rows = %+v", rows)
	}
	// The rollup of the hour that just finished survives; the month-old one
	// does not.
	got := rollupRows(t, st)
	if len(got) != 1 || got["recent.example"] != 1 {
		t.Fatalf("after pruning, rollups = %v", got)
	}
}

// rollupRows reads dns_1h as name → total count.
func rollupRows(t *testing.T, st *store.Store) map[string]int {
	t.Helper()
	out := map[string]int{}
	rows, err := st.DNSRollupsForTest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for name, n := range rows {
		out[name] = n
	}
	return out
}

// TestSchedulerRetriesAFailedFold pins ruling R11 and P6: a failed fold must
// not advance the mark, or the hour it failed on is skipped forever — the
// hour's tick folds its own predecessor, never the one that failed, and the
// raw rows age out under PruneRaw days later without ever landing in
// dns_1h. An already-cancelled context fails Rollup deterministically: no
// mock, no sleep, just database/sql refusing a query on a context that is
// already done.
func TestSchedulerRetriesAFailedFold(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 11, 2, 10, 0, time.UTC)
	l := dnsLog(t, st, &now)
	r := dnsRollups(t, st, l)
	at := time.Date(2026, 9, 7, 10, 15, 0, 0, time.UTC)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: at, ClientIP: "192.168.88.20", Name: "retry.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Tick(cancelled, now); err == nil {
		t.Fatal("a cancelled context must fail the rollup")
	}
	if got := rollupRows(t, st); len(got) != 0 {
		t.Fatalf("a failed rollup must not write anything: %v", got)
	}

	// A live context, the SAME hour: a fold that gave up on a cancelled
	// context is retried on the next tick rather than skipped for the rest
	// of the hour (P6).
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	got := rollupRows(t, st)
	if got["retry.example"] != 1 {
		t.Fatalf("a failed rollup was never retried: %v", got)
	}
}

// TestSchedulerReadsTheRawRetentionSettingLive pins ruling R12: the raw-row
// retention comes from store.SettingDNSQueryLogRetentionDays when it is set
// and a positive number, read live at every hour boundary — not only from
// the config value NewDNSLog defaulted once at start-up. An unparsable or
// zero setting is not "prune everything": the config value governs instead.
func TestSchedulerReadsTheRawRetentionSettingLive(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 11, 2, 10, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.cfg.RawRetention = 7 * 24 * time.Hour
	r := dnsRollups(t, st, l)

	// "1" overrides the 7-day config down to one day: a row two days old is
	// now older than retention and is pruned.
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: now.Add(-2 * 24 * time.Hour), ClientIP: "192.168.88.20", Name: "pruned-by-setting", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.Set(ctx, store.SettingDNSQueryLogRetentionDays, "1"); err != nil {
		t.Fatal(err)
	}
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("a live setting of 1 day did not prune a 2-day-old row: %d rows", n)
	}

	// Each bad value ticks a fresh hour, so the prune's hour gate cannot
	// mask the second and third checks.
	for _, bad := range []string{"abc", "0"} {
		now = now.Add(time.Hour)
		name := "survives-" + bad
		if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
			{At: now.Add(-2 * 24 * time.Hour), ClientIP: "192.168.88.20", Name: name, QType: "A", Verdict: "allowed"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.Settings.Set(ctx, store.SettingDNSQueryLogRetentionDays, bad); err != nil {
			t.Fatal(err)
		}
		if err := r.Tick(ctx, now); err != nil {
			t.Fatal(err)
		}
		rows, _, err := st.DNS.List(ctx, store.DNSFilter{Q: name})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("setting %q must fall back to the config value: rows = %+v", bad, rows)
		}
	}
}

// TestSchedulerReadsTheRollupRetentionSettingLive mirrors the above for
// store.SettingDNSRollupRetentionDays against dns_1h.
func TestSchedulerReadsTheRollupRetentionSettingLive(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 11, 2, 10, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.cfg.RollupRetention = 14 * 24 * time.Hour
	r := dnsRollups(t, st, l)

	insertOldRollup := func(at time.Time, name string) {
		t.Helper()
		hourStart := at.Truncate(time.Hour)
		if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
			{At: at, ClientIP: "192.168.88.20", Name: name, QType: "A", Verdict: "allowed"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.DNS.Rollup(ctx, hourStart, hourStart.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}

	// "1" overrides the 14-day config down to one day: a rollup two days old
	// is now older than retention and is pruned.
	insertOldRollup(now.Add(-2*24*time.Hour).Add(time.Minute), "pruned-rollup")
	if err := st.Settings.Set(ctx, store.SettingDNSRollupRetentionDays, "1"); err != nil {
		t.Fatal(err)
	}
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got := rollupRows(t, st); got["pruned-rollup"] != 0 {
		t.Fatalf("a live setting of 1 day did not prune a 2-day-old rollup: %v", got)
	}

	for _, bad := range []string{"abc", "0"} {
		now = now.Add(time.Hour)
		name := "survives-rollup-" + bad
		insertOldRollup(now.Add(-2*24*time.Hour).Add(time.Minute), name)
		if err := st.Settings.Set(ctx, store.SettingDNSRollupRetentionDays, bad); err != nil {
			t.Fatal(err)
		}
		if err := r.Tick(ctx, now); err != nil {
			t.Fatal(err)
		}
		got := rollupRows(t, st)
		if got[name] != 1 {
			t.Fatalf("setting %q must fall back to the config value: %v", bad, got)
		}
	}
}

// TestSchedulerFoldsBeforePruningRawRows kills the prune-before-fold
// mutant: with a short raw retention, a row can be both "in the hour that
// just finished" and "older than retention" at once, so the order in which
// the scheduler folds and prunes is observable. The two tests this task
// started with (48h/72h and 7d/14d retentions) never reach this: nothing in
// them is old enough to prune AND inside the folded hour at the same time,
// so swapping the order changes neither of their assertions (reviewer,
// traced by hand).
func TestSchedulerFoldsBeforePruningRawRows(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 11, 2, 10, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.cfg.RawRetention = 30 * time.Minute
	r := dnsRollups(t, st, l)

	// 10:15, inside the hour that has just finished ([10:00,11:00)) and, at
	// 45 minutes old by the time this tick runs, past the 30-minute raw
	// retention too.
	at := time.Date(2026, 9, 7, 10, 15, 0, 0, time.UTC)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: at, ClientIP: "192.168.88.20", Name: "finishing.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got := rollupRows(t, st); got["finishing.example"] != 1 {
		t.Fatalf("the row was pruned before it could be rolled up: %v", got)
	}
	rows, _, err := st.DNS.List(ctx, store.DNSFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("the raw row was not pruned once it was rolled up: %+v", rows)
	}
}

// TestSchedulerDoesNotReFoldAnAlreadyFoldedHour kills the missing-mark
// mutant: the two tests this task started with never insert new data
// between two ticks in the same hour, so a mutant without a mark that
// re-runs Rollup produces the SAME counts and neither assertion notices
// (reviewer, traced by hand). Here a second row lands in the already-folded
// hour before the second tick, so a re-fold is visible: Rollup's upsert
// would replace the count of 1 with 2.
func TestSchedulerDoesNotReFoldAnAlreadyFoldedHour(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 11, 2, 10, 0, time.UTC)
	l := dnsLog(t, st, &now)
	r := dnsRollups(t, st, l)
	at := time.Date(2026, 9, 7, 10, 15, 0, 0, time.UTC)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: at, ClientIP: "192.168.88.20", Name: "first.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got := rollupRows(t, st); got["first.example"] != 1 {
		t.Fatalf("the hour did not roll up: %v", got)
	}

	// A second row lands in the same, already-folded hour, standing in for
	// whatever might slip in after the fold. Ticking again inside the same
	// hour must not re-fold it: the mark, not the data, is what this pins.
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: at.Add(time.Minute), ClientIP: "192.168.88.20", Name: "first.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.Tick(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := rollupRows(t, st); got["first.example"] != 1 {
		t.Fatalf("a second tick re-folded the same hour: %v", got)
	}
}

// A store that will not answer is one problem, not one per line: the receiver
// admits 50 lines a second, and a warning each would drown the very lines
// that say the log is in trouble — including the "dropped" error beside them.
func TestAFailedAttributionIsLoggedOncePerAddress(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	logs := captureLogs(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	if err := st.Close(); err != nil { // every lookup from here on fails
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		l.deviceFor(ctx, "192.168.88.20", now)
		l.deviceFor(ctx, "192.168.88.21", now)
	}
	if n := strings.Count(logs.String(), "a lookup could not be attributed to a device"); n != 2 {
		t.Fatalf("%d attribution warnings for two addresses, want one each:\n%s", n, logs.String())
	}
}

// The cache is the one structure in the log with no bound of its own: on IPv6
// a privacy-extension address rotates daily, so without a sweep it grows for
// the life of the install. The scheduler's hourly step holds the right locks.
func TestSchedulerSweepsTheAttributionCache(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	r := dnsRollups(t, st, l)
	l.deviceFor(ctx, "192.168.88.20", now)
	if n := l.attrEntries(); n != 1 {
		t.Fatalf("cached entries = %d, want 1", n)
	}
	// An hour later — well past attrTTL — the tick sweeps it.
	now = now.Add(time.Hour)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n := l.attrEntries(); n != 0 {
		t.Fatalf("cached entries after the hourly sweep = %d, want none", n)
	}
	// A fresh entry is not swept out from under the next line: the sweep runs
	// on the next hour's tick, with the entry cached moments before it.
	now = now.Add(time.Hour)
	l.deviceFor(ctx, "192.168.88.21", now)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if n := l.attrEntries(); n != 1 {
		t.Fatalf("a fresh entry was swept: %d", n)
	}
}

// Both caps drop lookups silently today; the third loss path (a minute of
// failed writes) says so. A burst that overruns a cap does it thousands of
// times, so the line is rate-limited rather than per drop.
func TestDroppedLookupsAreLoggedAtMostOncePerMinute(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	logs := captureLogs(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	for i := 0; i < maxPending+100; i++ {
		l.Observe(ctx, queryLine(t, now, "192.168.88.20", i, "news.example"))
	}
	if s := l.Stats(); s.Dropped < 100 {
		t.Fatalf("nothing was dropped: %+v", s)
	}
	n := strings.Count(logs.String(), "lookups were dropped")
	if n != 1 {
		t.Fatalf("%d drop warnings for one burst, want exactly one a minute:\n%s", n, logs.String())
	}
	// A minute later the next drop is worth saying again.
	now = now.Add(time.Minute + time.Second)
	for i := 0; i < 100; i++ {
		l.Observe(ctx, queryLine(t, now, "192.168.88.20", maxPending+1000+i, "news.example"))
	}
	if n := strings.Count(logs.String(), "lookups were dropped"); n != 2 {
		t.Fatalf("%d drop warnings after a minute, want 2:\n%s", n, logs.String())
	}
}

// The document and the matcher go into the feeds service together, under one
// lock, so that a reader never sees one without the other. Reading them
// through two separate seams gives that back up.
func TestVerdictReadsOneSnapshot(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	doc, m := classifierDoc(), classifierMatcher()
	calls := 0
	l := NewDNSLog(DNSLogConfig{
		Store: st,
		// The old pair is left pointing at nothing on purpose: if Verdict
		// still read them, the name below would come back "allowed".
		Doc:     func() *intent.Document { return nil },
		Matcher: func() *feeds.Matcher { return nil },
		Snapshot: func() (*intent.Document, *feeds.Matcher) {
			calls++
			return doc, m
		},
		Now:     func() time.Time { return now },
		Enabled: true,
	})
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 1, "tracker.example"))
	l.Observe(ctx, doneLine(t, now, 1, "tracker.example", "0.0.0.0"))
	l.Flush(ctx)
	rows, _, err := st.DNS.List(ctx, store.DNSFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d %v", len(rows), err)
	}
	if rows[0].Verdict != "blocked" || rows[0].ListKey != "hagezi-light" {
		t.Fatalf("row = %+v, want the snapshot's own document and matcher", rows[0])
	}
	if calls != 1 {
		t.Fatalf("the snapshot was read %d times for one query, want once", calls)
	}
}

// Settling is the host's own business: a row's time is its line's, and a
// line dated ahead of the host would otherwise keep every query in the
// pending list until the cap dropped it. The receiver dates every line by its
// arrival (launch-safety spec S2), but this log does not rely on that.
// Pairing still uses the line's time, because both sides of a pair carry it.
func TestSettlingUsesTheHostsClockNotTheRouters(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	// A line dated an hour ahead of this host's clock.
	future := now.Add(time.Hour)
	l.Observe(ctx, queryLine(t, future, "192.168.88.20", 1, "news.example"))

	// Inside the window: nothing settles yet.
	now = now.Add(PairWindow / 2)
	l.Flush(ctx)
	if n, _ := st.DNS.Count(ctx); n != 0 {
		t.Fatalf("%d rows were written inside the pairing window", n)
	}
	// Past it, measured from when the line arrived here.
	now = now.Add(PairWindow)
	l.Flush(ctx)
	rows, _, err := st.DNS.List(ctx, store.DNSFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %d %v: a future-dated row never settled", len(rows), err)
	}
	// The row keeps the line's own time, which is what the screen shows.
	if !rows[0].At.Equal(future) {
		t.Fatalf("row.At = %v, want the line's own time %v", rows[0].At, future)
	}
	if rows[0].Outcome != "" {
		t.Fatalf("outcome = %q, want none: no answer ever arrived", rows[0].Outcome)
	}
}

// A fold that cannot be written must not stop retention: dns_queries is the
// largest thing Amberwall stores, and R11 already says a failed prune does
// not un-advance the mark.
func TestSchedulerPrunesEvenWhenTheFoldFails(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 7, 10, 30, 0, 0, time.UTC)
	l := dnsLog(t, st, &now)
	l.cfg.RawRetention = 48 * time.Hour
	r := dnsRollups(t, st, l)
	old := now.Add(-72 * time.Hour)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: old, ClientIP: "192.168.88.20", Name: "ancient.example", QType: "A", Verdict: "allowed"},
		{At: now.Add(-time.Hour), ClientIP: "192.168.88.20", Name: "recent.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	// The fold has nowhere to write, and neither has the rollup prune.
	if err := st.DropDNSRollupForTest(ctx); err != nil {
		t.Fatal(err)
	}
	err := r.Tick(ctx, now)
	if err == nil {
		t.Fatal("a fold with no rollup table reported success")
	}
	n, cerr := st.DNS.Count(ctx)
	if cerr != nil {
		t.Fatal(cerr)
	}
	if n != 1 {
		t.Fatalf("%d raw rows survived, want the recent one only: the prune did not run", n)
	}
}

// TestAPairedAnswerFeedsTheAnswerCache pins spec §6's feeding rule and P11:
// one address per query, at the moment the done line pairs; a query nobody
// owned, a stray done line and a log that is off feed nothing.
func TestAPairedAnswerFeedsTheAnswerCache(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", now); err != nil {
		t.Fatal(err)
	}
	answers := NewAnswers()
	l := dnsLog(t, st, &now)
	l.cfg.Answers = answers
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 7, "video.example"))
	l.Observe(ctx, doneLine(t, now.Add(time.Second), 7, "video.example", "203.0.113.10"))
	if got := answers.Name(dev.ID, netip.MustParseAddr("203.0.113.10"), now.Add(5*time.Second)); got != "video.example" {
		t.Fatalf("name after the pairing = %q, want video.example", got)
	}
	// An address nobody owns feeds nothing; neither does a done line for an
	// id the log is not waiting on.
	l.Observe(ctx, queryLine(t, now, "192.168.88.99", 8, "nobody.example"))
	l.Observe(ctx, doneLine(t, now.Add(time.Second), 8, "nobody.example", "203.0.113.11"))
	l.Observe(ctx, doneLine(t, now.Add(time.Second), 9, "stray.example", "203.0.113.12"))
	if n := answers.entryCount(); n != 1 {
		t.Fatalf("entries = %d, want the one paired, attributed answer", n)
	}
	// With the log off nothing is fed (D7): Observe discards the line before
	// the parser's work is used.
	if err := l.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	l.Observe(ctx, queryLine(t, now, "192.168.88.20", 10, "off.example"))
	l.Observe(ctx, doneLine(t, now.Add(time.Second), 10, "off.example", "203.0.113.13"))
	if n := answers.entryCount(); n != 1 {
		t.Fatalf("entries with the log off = %d, want 1", n)
	}
}
