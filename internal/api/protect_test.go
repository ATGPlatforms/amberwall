package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestProtectGet(t *testing.T) {
	rec := &fakeReconciler{protect: reconcile.ProtectView{
		Upstream: reconcile.UpstreamView{Mode: "doh", Provider: "quad9"},
		Adlists: []reconcile.AdlistView{
			{Key: "hagezi-light", Name: "HaGeZi Light", Enabled: true, Curated: true,
				HostEntries: 79491, RoughEntries: 79491},
		},
		Switches: reconcile.SwitchesView{SafeSearch: true},
		Cache:    reconcile.CacheView{KiB: 23289},
		Log:      reconcile.LogView{Enabled: true, RetentionDays: 7},
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/protect", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// camelCase, and the shape the screen reads (spec §10).
	adlists, _ := body["adlists"].([]any)
	if len(adlists) != 1 {
		t.Fatalf("adlists = %v", body["adlists"])
	}
	first, _ := adlists[0].(map[string]any)
	if first["hostEntries"].(float64) != 79491 || first["curated"] != true ||
		first["roughEntries"].(float64) != 79491 {
		t.Fatalf("first adlist = %v", first)
	}
	// Both timestamps are on the wire: spec §12's sentence needs the pair.
	if _, ok := first["lastOk"]; !ok {
		t.Fatalf("lastOk is missing from the row: %v", first)
	}
	if first["routerNames"] != nil {
		t.Fatalf("routerNames must be null when the router said nothing: %v", first["routerNames"])
	}
	cache, _ := body["cache"].(map[string]any)
	if cache["kib"].(float64) != 23289 {
		t.Fatalf("cache = %v", body["cache"])
	}
	if _, ok := body["log"]; !ok {
		t.Fatalf("the log block is missing: %v", body)
	}
}

func TestProtectPatchSendsOneSectionAndAuditsIt(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect",
		`{"adlist":{"key":"hagezi-light","enabled":true}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.protectPatch.Adlist == nil || rec.protectPatch.Adlist.Key != "hagezi-light" ||
		rec.protectPatch.Adlist.Enabled == nil || !*rec.protectPatch.Adlist.Enabled {
		t.Fatalf("patch = %+v", rec.protectPatch.Adlist)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Action != "protect.patch" ||
		rows[0].Detail != "section=adlist key=hagezi-light fields=[enabled]" {
		t.Fatalf("audit = %+v", rows)
	}

	// A domain section names the domain, never what it is for.
	if _, _ = doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect",
		`{"blockedDomain":{"domain":"example.com","includeSubdomains":true}}`); true {
		rows, _ = st.Audit.List(context.Background(), 10)
		if rows[0].Detail != "section=blockedDomain domain=example.com fields=[includeSubdomains]" {
			t.Fatalf("audit = %q", rows[0].Detail)
		}
	}

	// A section sent as null is not a section, so the one beside it is the
	// one that gets audited (ruling R51's rule, applied here).
	if _, _ = doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect",
		`{"adlist":null,"switches":{"safeSearch":false}}`); true {
		rows, _ = st.Audit.List(context.Background(), 10)
		if rows[0].Detail != "section=switches fields=[safeSearch]" {
			t.Fatalf("audit = %q", rows[0].Detail)
		}
	}
}

func TestProtectPatchErrors(t *testing.T) {
	cases := []struct {
		name, body string
		err        error
		status     int
		contains   string
	}{
		{"a section nobody has heard of", `{"adlists":{"key":"x"}}`, nil, http.StatusBadRequest, `there is no section called "adlists"`},
		{"body that is not JSON", `{`, nil, http.StatusBadRequest, "invalid JSON"},
		{"nothing to change", `{}`, reconcile.ErrNothingToChange, http.StatusBadRequest, "There's nothing new to save."},
		{"two sections", `{"switches":{"safeSearch":true},"adlist":{"key":"x"}}`,
			fmt.Errorf("%w: send one section at a time", reconcile.ErrInvalidIntent), http.StatusBadRequest, "one section at a time"},
		{"an apply is running", `{"switches":{"safeSearch":true}}`, reconcile.ErrApplyInProgress, http.StatusConflict, "already being applied"},
		{"a restore is pending", `{"switches":{"safeSearch":true}}`, reconcile.ErrRestorePending, http.StatusConflict, ""},
		{"the router is not managed", `{"switches":{"safeSearch":true}}`, reconcile.ErrNotManaged, http.StatusConflict, "not managed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &fakeReconciler{protectErr: c.err}
			ts, cl, _ := testServerWithReconciler(t, rec)
			setupAndLogin(t, cl, ts.URL)
			resp, body := doJSON(t, cl, "PATCH", ts.URL+"/api/v1/protect", c.body)
			if resp.StatusCode != c.status {
				t.Fatalf("status = %d, want %d (%v)", resp.StatusCode, c.status, body)
			}
			msg, _ := body["error"].(string)
			if c.contains != "" && !strings.Contains(msg, c.contains) {
				t.Fatalf("error = %q, want it to mention %q", msg, c.contains)
			}
			// No sentence a household reads ever carries a Go package prefix.
			if strings.Contains(msg, "reconcile:") {
				t.Fatalf("error leaked an implementation detail: %q", msg)
			}
		})
	}
}

// The threats section is the sixth name PATCH /protect takes, and the one
// whose identity lives inside an array rather than at the top level of the
// section body — so its audit line is spec §10's own example rather than
// protectDetail's key/domain shape. What reaches the row is the section and
// the feed's key; never a list's contents, never an address (there is nothing
// in this section that could carry one, and there never will be).
func TestPatchProtectThreatsOverHTTP(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantAudit  string
		wantErr    string
	}{
		{name: "a feed toggle", body: `{"threats":{"feeds":[{"key":"feodo","enabled":true}]}}`,
			wantStatus: 200, wantAudit: "section=threats key=feodo fields=[enabled]"},
		{name: "the log switch", body: `{"threats":{"logHits":false}}`,
			wantStatus: 200, wantAudit: "section=threats fields=[logHits]"},
		{name: "the port-scan switch", body: `{"threats":{"portScanDetection":true}}`,
			wantStatus: 200, wantAudit: "section=threats fields=[portScanDetection]"},
		{name: "a section nobody ships", body: `{"lists":{"feeds":[]}}`,
			wantStatus: 400, wantErr: `there is no section called "lists"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &fakeReconciler{}
			ts, cl, st := testServerWithReconciler(t, rec)
			setupAndLogin(t, cl, ts.URL)
			resp, body := doJSON(t, cl, "PATCH", ts.URL+"/api/v1/protect", c.body)
			if resp.StatusCode != c.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", resp.StatusCode, c.wantStatus, body)
			}
			if c.wantErr != "" {
				if got, _ := body["error"].(string); got != c.wantErr {
					t.Fatalf("error = %q, want %q", got, c.wantErr)
				}
				return
			}
			// The audit row names the section and the key and NOTHING else:
			// never a list's contents, never an address (spec §10).
			rows, err := st.Audit.List(context.Background(), 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) == 0 || rows[0].Action != "protect.patch" || rows[0].Detail != c.wantAudit {
				t.Fatalf("audit = %+v, want %q", rows, c.wantAudit)
			}
		})
	}
	// And the section really reaches the manager, not just the audit line.
	rec := &fakeReconciler{}
	ts, cl, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, cl, ts.URL)
	doJSON(t, cl, "PATCH", ts.URL+"/api/v1/protect", `{"threats":{"feeds":[{"key":"feodo","enabled":true}]}}`)
	if rec.protectPatch.Threats == nil || len(rec.protectPatch.Threats.Feeds) != 1 ||
		rec.protectPatch.Threats.Feeds[0].Key != "feodo" || !rec.protectPatch.Threats.Feeds[0].Enabled {
		t.Fatalf("patch = %+v", rec.protectPatch.Threats)
	}
}

// A change pressed during a list sync is told what is really happening. The
// sync holds the manager's apply hold (P6), so an apply pressed then comes
// back as ErrListsSyncing rather than ErrApplyInProgress — and both arrive at
// this one handler, so it is reconcileError's case order that keeps the
// specific sentence winning. Spec §5's words, for the household reading it.
func TestAnApplyDuringASyncAnswers409WithItsOwnSentence(t *testing.T) {
	rec := &fakeReconciler{applyErr: reconcile.ErrListsSyncing}
	ts, cl, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, cl, ts.URL)
	resp, body := doJSON(t, cl, "POST", ts.URL+"/api/v1/draft/apply", `{"liveHash":""}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (%v)", resp.StatusCode, body)
	}
	// Spec §5's own words, so a household reading the Maintain screen is told
	// what is actually happening rather than "a change is already being
	// applied", which would offer a retry that fails the same way.
	if got, _ := body["error"].(string); got != "Amberwall is updating the router's lists, try again in a minute" {
		t.Fatalf("error = %q", got)
	}
}

func TestProtectLog(t *testing.T) {
	rec := &fakeReconciler{logView: reconcile.LogView{Enabled: false, RetentionDays: 14}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	// Three stored lookups, so the row that records the switch going off can
	// say how many it took with it (D3: off deletes what is stored).
	seedLog(t, st)
	resp, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect/log", `{"enabled":false,"retentionDays":14}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["enabled"] != false || body["retentionDays"].(float64) != 14 {
		t.Fatalf("body = %v", body)
	}
	if rec.logEnabled == nil || *rec.logEnabled || rec.logRetention == nil || *rec.logRetention != 14 {
		t.Fatalf("the handler passed %v/%v", rec.logEnabled, rec.logRetention)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	// An operator reading the log should not have to already know that off
	// means delete.
	if len(rows) == 0 || rows[0].Action != "protect.log" || rows[0].Detail != "enabled=false retentionDays=14 deleted=3" {
		t.Fatalf("audit = %+v", rows)
	}
	// An omitted field is not a change: the handler must pass nil, not zero.
	rec.logEnabled, rec.logRetention = nil, nil
	if _, _ = doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect/log", `{"retentionDays":30}`); true {
		if rec.logEnabled != nil {
			t.Fatalf("an omitted switch reached the manager as %v", *rec.logEnabled)
		}
	}
	// And the manager's refusal comes back as a 400 with its own sentence.
	rec.logErr = fmt.Errorf("%w: keep the log for between 1 and 365 days", reconcile.ErrInvalidIntent)
	resp, body = doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect/log", `{"retentionDays":0}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body["error"].(string), "between 1 and 365 days") {
		t.Fatalf("status = %d body = %v", resp.StatusCode, body)
	}
}

// seedLog writes a small log straight into the store the test server owns.
func seedLog(t *testing.T, st *store.Store) time.Time {
	t.Helper()
	ctx := context.Background()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: base}); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Rename(ctx, 1, "Ajay's phone"); err != nil {
		t.Fatal(err)
	}
	one := int64(1)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: base, DeviceID: &one, ClientIP: "192.168.88.20", Name: "ads.example", QType: "A",
			Verdict: "blocked", ListKey: "hagezi-light", Outcome: "resolved"},
		{At: base.Add(time.Minute), DeviceID: &one, ClientIP: "192.168.88.20", Name: "news.example",
			QType: "A", Verdict: "allowed", Outcome: "resolved"},
		{At: base.Add(2 * time.Minute), ClientIP: "192.168.88.99", Name: "tracker.example",
			QType: "AAAA", Verdict: "blocked", ListKey: "oisd-small"},
	}); err != nil {
		t.Fatal(err)
	}
	return base
}

func TestDNSQueriesPagesAndFilters(t *testing.T) {
	ts, c, st := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	seedLog(t, st)

	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/dns/queries?limit=2", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	items, _ := body["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items = %v", body["items"])
	}
	first, _ := items[0].(map[string]any)
	// Newest first, and the device's name travels with the row so the screen
	// does not have to look it up.
	if first["name"] != "tracker.example" || first["deviceName"] != "" || first["clientIp"] != "192.168.88.99" {
		t.Fatalf("first item = %v", first)
	}
	if first["listName"] != "OISD Small" {
		t.Fatalf("a curated list's name must travel with the row: %v", first)
	}
	second, _ := items[1].(map[string]any)
	if second["deviceName"] != "Ajay's phone" || second["listKey"] != "" || second["listName"] != "" {
		t.Fatalf("second item = %v", second)
	}
	next, _ := body["next"].(float64)
	if next == 0 {
		t.Fatalf("a page that filled up must offer a cursor: %v", body)
	}
	_, body = doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/dns/queries?before=%d", ts.URL, int64(next)), "")
	if items, _ = body["items"].([]any); len(items) != 1 {
		t.Fatalf("the last page = %v", body["items"])
	}
	if body["next"].(float64) != 0 {
		t.Fatalf("the last page must offer no cursor: %v", body["next"])
	}

	for _, c2 := range []struct {
		query string
		want  int
	}{
		{"?verdict=blocked", 2},
		{"?verdict=allowed", 1},
		{"?device=1", 2},
		{"?device=0", 1},
		{"?q=example", 3},
		{"?q=ads", 1},
		{"?device=1&verdict=blocked", 1},
		// Only three rows are seeded, so this proves an over-large limit is
		// answered rather than refused — not that it was clamped, which no
		// assertion here could tell apart.
		{"?limit=9999", 3},
		{"?device=nonsense", 3}, // an unreadable filter is no filter, not a 500
	} {
		_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/dns/queries"+c2.query, "")
		if items, _ := body["items"].([]any); len(items) != c2.want {
			t.Errorf("%s gave %d items, want %d", c2.query, len(items), c2.want)
		}
	}
}

// TestDNSQueriesNameTheRuleThatAnsweredThem: a lookup a rule answered carries
// "rule:" and the rule's key (finding 33), and its row carries the rule's own
// name, read from the rules the Rules screen shows, so the screen can say
// which rule. A rule that has since gone, or a rules read that fails, leaves
// the name empty and the page whole: the screen then says "one of your
// rules". The Private Relay key is not a list and has no name. A page with no
// rule's row never reads the rules, and a page with several reads them once,
// whether the read works or fails.
func TestDNSQueriesNameTheRuleThatAnsweredThem(t *testing.T) {
	seed := func(t *testing.T, st *store.Store) {
		t.Helper()
		base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
		if err := st.DNS.InsertBatch(context.Background(), []store.DNSQuery{
			{At: base, ClientIP: "192.168.88.20", Name: "www.example.net", QType: "A",
				Verdict: "blocked", ListKey: "rule:no-example"},
			{At: base.Add(time.Minute), ClientIP: "192.168.88.20", Name: "old.example", QType: "A",
				Verdict: "blocked", ListKey: "rule:gone"},
			{At: base.Add(2 * time.Minute), ClientIP: "192.168.88.20", Name: "mask.icloud.com", QType: "A",
				Verdict: "blocked", ListKey: "private-relay"},
			{At: base.Add(3 * time.Minute), ClientIP: "192.168.88.20", Name: "news.example", QType: "A",
				Verdict: "allowed"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	listNames := func(t *testing.T, body map[string]any) map[string]any {
		t.Helper()
		items, _ := body["items"].([]any)
		out := map[string]any{}
		for _, it := range items {
			row, _ := it.(map[string]any)
			out[row["name"].(string)] = row["listName"]
		}
		return out
	}

	rec := &fakeReconciler{rules: reconcile.RulesView{Rules: []reconcile.RuleView{
		{Key: "no-example", Name: "No example.net"},
	}}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	seed(t, st)

	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/dns/queries?q=news", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.rulesCalls != 0 {
		t.Fatalf("a page with no rule's row read the rules %d times, want none", rec.rulesCalls)
	}
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/dns/queries", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	got := listNames(t, body)
	for name, want := range map[string]string{
		"www.example.net": "No example.net",
		"old.example":     "",
		"mask.icloud.com": "",
		"news.example":    "",
	} {
		if got[name] != want {
			t.Errorf("%s: listName = %v, want %q", name, got[name], want)
		}
	}
	if rec.rulesCalls != 1 {
		t.Errorf("a page with two rules' rows read the rules %d times, want once", rec.rulesCalls)
	}

	failing := &fakeReconciler{rulesErr: errors.New("the rules could not be read")}
	ts2, c2, st2 := testServerWithReconciler(t, failing)
	setupAndLogin(t, c2, ts2.URL)
	seed(t, st2)
	resp, body = doJSON(t, c2, "GET", ts2.URL+"/api/v1/dns/queries", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a failed rules read must not fail the page: status = %d", resp.StatusCode)
	}
	if got := listNames(t, body); got["www.example.net"] != "" {
		t.Errorf("a failed rules read gave listName %v, want empty", got["www.example.net"])
	}
	if failing.rulesCalls != 1 {
		t.Errorf("a failed rules read was tried %d times for two rules' rows, want once", failing.rulesCalls)
	}
}

func TestDNSSummary(t *testing.T) {
	ts, c, st := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	seedLog(t, st)

	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/dns/summary", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["window"] != "24h" || body["total"].(float64) != 3 || body["blocked"].(float64) != 2 {
		t.Fatalf("summary = %v", body)
	}
	devices, _ := body["devices"].([]any)
	if len(devices) != 2 {
		t.Fatalf("devices = %v", body["devices"])
	}
	d0, _ := devices[0].(map[string]any)
	if d0["deviceId"].(float64) != 1 || d0["name"] != "Ajay's phone" || d0["total"].(float64) != 2 {
		t.Fatalf("busiest device = %v", d0)
	}
	top, _ := body["topBlocked"].([]any)
	t0, _ := top[0].(map[string]any)
	if len(top) != 2 || t0["listKey"] == "" || t0["count"].(float64) != 1 {
		t.Fatalf("topBlocked = %v", body["topBlocked"])
	}
	// Scoped to one device, which is what the device page's section reads.
	_, body = doJSON(t, c, "GET", ts.URL+"/api/v1/dns/summary?device=1", "")
	if body["total"].(float64) != 2 || body["blocked"].(float64) != 1 {
		t.Fatalf("device summary = %v", body)
	}
	if devices, _ := body["devices"].([]any); len(devices) != 0 {
		t.Fatalf("a device's own summary has no device table: %v", devices)
	}
}

// TestDNSSummaryNamesADeviceWithoutACustomName is ruling R24: a device row
// in the summary must read the same way the log rows beside it already do
// (custom name → hostname → MAC), never a blank — a device that was seen but
// never given a custom name would otherwise be an unusable blank option in
// the Protect screen's Device select. DeviceID 0, the aggregate of addresses
// nobody owns (decision P15), is the one row that must stay nameless.
func TestDNSSummaryNamesADeviceWithoutACustomName(t *testing.T) {
	ts, c, st := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	// Seeded the way seedLog seeds a device, but with no Rename call: this
	// one only ever gets a hostname from the observation itself.
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01",
		Hostname: "kitchen-tablet", At: base}); err != nil {
		t.Fatal(err)
	}
	// And one with neither a custom name nor a hostname: the summary must
	// fall all the way back to the MAC, the way deviceNames already does.
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:02", At: base}); err != nil {
		t.Fatal(err)
	}
	one, two := int64(1), int64(2)
	if err := st.DNS.InsertBatch(ctx, []store.DNSQuery{
		{At: base, DeviceID: &one, ClientIP: "192.168.88.21", Name: "one.example", QType: "A",
			Verdict: "allowed", Outcome: "resolved"},
		{At: base, DeviceID: &two, ClientIP: "192.168.88.22", Name: "two.example", QType: "A",
			Verdict: "allowed", Outcome: "resolved"},
	}); err != nil {
		t.Fatal(err)
	}

	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/dns/summary", "")
	devices, _ := body["devices"].([]any)
	byID := map[int64]map[string]any{}
	for _, raw := range devices {
		row, _ := raw.(map[string]any)
		byID[int64(row["deviceId"].(float64))] = row
	}
	if byID[1]["name"] != "kitchen-tablet" {
		t.Fatalf("a hostname-only device's row = %v", byID[1])
	}
	if byID[2]["name"] != "AA:BB:CC:00:00:02" {
		t.Fatalf("a nameless device's row = %v", byID[2])
	}
}

func TestDNSAllowAndBlockAreSugarForTheDomainSections(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/dns/queries/allow", `{"domain":"ads.example.com"}`)
	if resp.StatusCode != http.StatusOK || body["source"] != "protect" {
		t.Fatalf("status = %d body = %v", resp.StatusCode, body)
	}
	if rec.protectPatch.AllowedDomain == nil || rec.protectPatch.AllowedDomain.Domain != "ads.example.com" {
		t.Fatalf("patch = %+v", rec.protectPatch)
	}
	if rec.protectPatch.BlockedDomain != nil {
		t.Fatal("the sugar must send exactly one section")
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Action != "protect.patch" || rows[0].Detail != "section=allowedDomain domain=ads.example.com fields=[]" {
		t.Fatalf("audit = %+v", rows[0])
	}

	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/dns/queries/block", `{"domain":"tracker.example"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.protectPatch.BlockedDomain == nil || rec.protectPatch.BlockedDomain.Domain != "tracker.example" {
		t.Fatalf("patch = %+v", rec.protectPatch)
	}

	// An empty domain is refused before it reaches the manager.
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/dns/queries/block", `{"domain":"  "}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// And the manager's own refusal is passed through unchanged.
	rec.protectErr = reconcile.ErrApplyInProgress
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/dns/queries/allow", `{"domain":"x.example"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

// fakeFeeder stands in for *feeds.Service.
type fakeFeeder struct {
	started int
	err     error
	events  chan feeds.Event
}

func (f *fakeFeeder) Start(context.Context) error {
	f.started++
	return f.err
}
func (f *fakeFeeder) Events() <-chan feeds.Event { return f.events }

func TestFeedsRefresh(t *testing.T) {
	f := &fakeFeeder{}
	ts, c, st := testServerWithConfig(t, func(cfg *Config) { cfg.Feeds = f })
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/feeds/refresh", "")
	if resp.StatusCode != http.StatusAccepted || body["started"] != true {
		t.Fatalf("status = %d body = %v", resp.StatusCode, body)
	}
	if f.started != 1 {
		t.Fatalf("started = %d", f.started)
	}
	// Every other audited action in this package checks its own row; this one
	// is the button a household presses, and a row nothing asserts rots.
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "feeds.refresh" || rows[0].Detail != "started" {
		t.Fatalf("audit = %+v", rows)
	}
	// A second while one runs is a 409, with a sentence rather than a code.
	f.err = feeds.ErrRefreshRunning
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/feeds/refresh", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "already") || strings.Contains(msg, "feeds:") {
		t.Fatalf("error = %q", msg)
	}
	// A refresh pressed while the daemon is going down is a 503, not a 502:
	// the list's host is fine, this server is the one that cannot do it, and
	// that is the difference a monitor or a reverse proxy in front reads.
	f.err = feeds.ErrStopping
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/feeds/refresh", "")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if msg, _ := body["error"].(string); msg != "the server is shutting down" {
		t.Fatalf("error = %q", msg)
	}

	// Any other failure is a 502, and it answers a sentence of ours: the two
	// errors that can really arrive are handled above, so anything here is
	// unexpected and must not put its own words in front of a household.
	f.err = errors.New("dial tcp 192.0.2.1:443: i/o timeout")
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/feeds/refresh", "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if msg, _ := body["error"].(string); msg != "the lists could not be fetched just now" {
		t.Fatalf("error = %q, want a sentence of ours", msg)
	}
}

func TestFeedsRefreshWithNoServiceWired(t *testing.T) {
	// Every existing api test builds a Config with no Feeds, and the route
	// must answer rather than panic.
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/feeds/refresh", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

// readStreamEvent subscribes to the daemon's SSE stream, runs emit once the
// subscription is really live, and returns the first "<kind>" event as the
// two lines it went out as ("event: ..." and "data: ...") — both of them,
// because stopping at the kind would never see the payload it carried.
//
// emit is a parameter rather than something the caller does itself because
// the hub publishes to whoever is subscribed at that instant: an event
// emitted before the stream is open is dropped on the floor, and the test
// would then sit waiting for something that has already happened. The
// greeting status event is what says "subscribed" — handleStream registers
// with the hub before it writes it — so emit runs after that.
//
// The reading is done off the test goroutine so a stream that goes quiet
// fails the test rather than hanging it: a bare ReadString on a stalled
// connection blocks forever and has no deadline of its own.
func readStreamEvent(t *testing.T, c *http.Client, base, kind string, timeout time.Duration, emit func()) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/api/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		br := bufio.NewReader(resp.Body)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			lines <- line
		}
	}()
	deadline := time.After(timeout)
	var saw strings.Builder
	next := func() string {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("the stream ended before a %q event arrived:\n%s", kind, saw.String())
			}
			saw.WriteString(line)
			return line
		case <-deadline:
			t.Fatalf("no %q event arrived within %s:\n%s", kind, timeout, saw.String())
		}
		return ""
	}
	// The greeting's blank line ends it; that is the subscription.
	for blank := false; !blank; {
		blank = strings.TrimSpace(next()) == ""
	}
	emit()
	event, data := "", ""
	for {
		line := next()
		switch {
		case strings.HasPrefix(line, "event: "):
			event, data = strings.TrimSpace(line[len("event: "):]), ""
		case strings.HasPrefix(line, "data: "):
			data = strings.TrimSpace(line[len("data: "):])
		case strings.TrimSpace(line) == "":
			// A blank line ends the event. Anything but ours (: ping, or
			// another kind) is read and forgotten.
			if event == kind {
				return "event: " + event + "\ndata: " + data
			}
			event, data = "", ""
		}
	}
}

func TestProtectEventReachesTheStream(t *testing.T) {
	f := &fakeFeeder{events: make(chan feeds.Event, 4)}
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.Feeds = f })
	setupAndLogin(t, c, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serverOf(t, ts).Run(ctx)

	got := readStreamEvent(t, c, ts.URL, "protect", 3*time.Second, func() {
		f.events <- feeds.Event{Name: "protect", Data: feeds.Summary{
			Lists:     []feeds.RowState{{Key: "hagezi-light", Entries: 79491}},
			V4Entries: 250, V6Entries: 250}}
	})
	if !strings.Contains(got, "event: protect") || !strings.Contains(got, `"key":"hagezi-light"`) {
		t.Fatalf("the refreshed counts never reached the stream:\n%s", got)
	}
}

// P13: the sync's changes ride the "protect" kind through the manager's own
// channel — the path the "versions" kind takes — so the Threats card's rows
// update live. Nothing in the API special-cases the sync, and this test is
// what keeps that true: it drives Run's reconcile arm with a ListEvent and
// asserts a household's browser sees it.
func TestTheProtectStreamCarriesListSyncChanges(t *testing.T) {
	rec := &fakeReconciler{events: make(chan reconcile.Event, 1)}
	ts, cl, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, cl, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serverOf(t, ts).Run(ctx)

	got := readStreamEvent(t, cl, ts.URL, "protect", 2*time.Second, func() {
		rec.events <- reconcile.Event{Name: "protect", Data: reconcile.ListEvent{
			Lists: []reconcile.ListState{{Menu: "/ip/firewall/address-list",
				List: "aw-threat-feodo", Wanted: 5, Present: 5, Method: "rest"}}}}
	})
	if !strings.Contains(got, `"aw-threat-feodo"`) || !strings.Contains(got, `"present":5`) {
		t.Fatalf("protect event = %s", got)
	}
}

// The field names in an audit row come off the wire, and nothing rejects an
// unknown one (there is no strict decode anywhere in this repository), so a
// caller can put whatever it likes in the row: a newline that breaks a log
// reader's line, a hundred characters of noise, a field the manager ignored.
// The row keeps only names shaped like the fields this API actually has.
func TestAuditFieldNamesAreClippedAndPlain(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	long := strings.Repeat("x", 200)
	body := `{"adlist":{"key":"hagezi-light","enabled":true,` +
		`"bad name":1,"line\nbreak":1,"drop table":1,"` + long + `":1}}`
	resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/protect", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 {
		t.Fatal("nothing was audited")
	}
	detail := rows[0].Detail
	if !strings.Contains(detail, "enabled") {
		t.Fatalf("detail = %q, want the field that really moved", detail)
	}
	// Nothing that is not a plain field name reaches the row: no space, no
	// line break, nothing a log reader would have to guess at.
	for _, bad := range []string{"bad name", "\n", "drop table", long} {
		if strings.Contains(detail, bad) {
			t.Fatalf("detail = %q, want %q kept out of it", detail, bad)
		}
	}
	// A name that IS a plain field name is still clipped, so one field cannot
	// crowd out the rest of the row.
	if strings.Contains(detail, strings.Repeat("x", auditClipLen+1)) {
		t.Fatalf("detail = %q, want the long name clipped to %d", detail, auditClipLen)
	}
}

// seedHits is the hits table's own seedLog (protect_test.go:185).
func seedHits(t *testing.T, st *store.Store) int64 {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Rename(ctx, dev.ID, "Kids iPad"); err != nil {
		t.Fatal(err)
	}
	if err := st.ThreatHits.InsertBatch(ctx, []store.ThreatHit{
		{At: now.Add(-3 * time.Minute), DeviceID: &dev.ID, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", DstPort: 443, Proto: "TCP", Feed: "feodo"},
		{At: now.Add(-2 * time.Minute), Kind: "threat", Direction: "in",
			Src: "203.0.113.9", Dst: "192.0.2.1", DstPort: 22, Proto: "TCP", Feed: "firehol-level1"},
		{At: now.Add(-time.Minute), DeviceID: &dev.ID, Kind: "bypass", Direction: "out",
			Src: "192.168.88.20", Dst: "1.1.1.1", DstPort: 853, Proto: "TCP", Feed: "dot"},
	}); err != nil {
		t.Fatal(err)
	}
	return dev.ID
}

func TestThreatHitsPagesAndFilters(t *testing.T) {
	ts, c, st := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	id := seedHits(t, st)

	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/threats/hits", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	items, _ := body["items"].([]any)
	if len(items) != 3 || body["next"].(float64) != 0 {
		t.Fatalf("page = %v", body)
	}
	first, _ := items[0].(map[string]any)
	// Newest first, and the device's name travels with the row.
	if first["kind"] != "bypass" || first["deviceName"] != "Kids iPad" {
		t.Fatalf("first item = %v", first)
	}
	// P33: the two bypass keys are not feeds and have no name at all.
	if first["feed"] != "dot" || first["feedName"] != "" {
		t.Fatalf(`a "dot" bypass = %v, want no feed name`, first)
	}
	third, _ := items[2].(map[string]any)
	if third["feedName"] != "Feodo Tracker" || third["dstPort"].(float64) != 443 {
		t.Fatalf("third item = %v", third)
	}
	// An inbound hit belongs to nobody.
	second, _ := items[1].(map[string]any)
	if second["deviceId"] != nil || second["deviceName"] != "" {
		t.Fatalf("the inbound hit has a device: %v", second)
	}

	for _, c2 := range []struct {
		query string
		want  int
	}{
		{"?kind=threat", 2},
		{"?direction=out", 2},
		{"?kind=threat&direction=out", 1},
		{fmt.Sprintf("?device=%d", id), 2},
		{"?device=0", 1},
		{"?limit=1", 1},
		// A filter nobody could have typed narrows nothing rather than
		// answering 500: a stale bookmark must not be an error page.
		{"?kind=nonsense", 3},
		{"?direction=sideways", 3},
		{"?device=nonsense", 3},
		{"?limit=9999", 3},
	} {
		_, got := doJSON(t, c, "GET", ts.URL+"/api/v1/threats/hits"+c2.query, "")
		if rows, _ := got["items"].([]any); len(rows) != c2.want {
			t.Errorf("%s gave %d items, want %d", c2.query, len(rows), c2.want)
		}
	}

	_, page := doJSON(t, c, "GET", ts.URL+"/api/v1/threats/hits?limit=2", "")
	next, _ := page["next"].(float64)
	if next == 0 {
		t.Fatalf("a page that filled up must offer a cursor: %v", page)
	}
	_, last := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/threats/hits?limit=2&before=%d", ts.URL, int64(next)), "")
	if rows, _ := last["items"].([]any); len(rows) != 1 || last["next"].(float64) != 0 {
		t.Fatalf("the last page = %v", last)
	}
}
