package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestRouterInfoCarriesTheDaemonsHealth(t *testing.T) {
	ts, c, st := testServerWithConfig(t, func(cfg *Config) {
		cfg.SyslogStats = func() collect.SyslogStats { return collect.SyslogStats{Accepted: 120, DroppedRate: 3} }
	})
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	// One fresh feed, one failing; one complete list, one with a streak.
	for _, f := range []store.Feed{
		{Key: "hagezi-light", Kind: "adlist", URL: "https://lists.example/h.txt"},
		{Key: "feodo", Kind: "threat", URL: "https://lists.example/f.txt"},
	} {
		if err := st.Feeds.Upsert(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Feeds.SetFetched(ctx, "hagezi-light", now, 79491, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Feeds.SetError(ctx, "feodo", now, "that address could not be reached"); err != nil {
		t.Fatal(err)
	}
	if err := st.RouterLists.Upsert(ctx, store.RouterListRow{Menu: "/ip/firewall/address-list", List: "aw-threat-firehol-level1",
		Wanted: 4661, Present: 4661, LastSync: now, LastOK: now, Method: "import"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RouterLists.Upsert(ctx, store.RouterListRow{Menu: "/ip/firewall/address-list", List: "aw-threat-feodo",
		Wanted: 5, Present: 0, LastSync: now, Method: "none", Error: "the router could not be reached"}); err != nil {
		t.Fatal(err)
	}
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	if body["host"] != "192.0.2.1" {
		t.Fatalf("the router's own fields are gone: %v", body)
	}
	health, _ := body["health"].(map[string]any)
	if health == nil {
		t.Fatalf("no health block: %v", body)
	}
	syslog, _ := health["syslog"].(map[string]any)
	if syslog["accepted"].(float64) != 120 || syslog["droppedRate"].(float64) != 3 {
		t.Fatalf("syslog = %v", syslog)
	}
	feeds, _ := health["feeds"].(map[string]any)
	if feeds["total"].(float64) != 2 || feeds["freshLastDay"].(float64) != 1 {
		t.Fatalf("feeds = %v", feeds)
	}
	if failing, _ := feeds["failing"].([]any); len(failing) != 1 || failing[0] != "feodo" {
		t.Fatalf("failing feeds = %v", feeds["failing"])
	}
	lists, _ := health["lists"].([]any)
	if len(lists) != 2 {
		t.Fatalf("lists = %v", lists)
	}
	var streak map[string]any
	for _, l := range lists {
		m := l.(map[string]any)
		if m["list"] == "aw-threat-feodo" {
			streak = m
		}
	}
	if streak["failures"].(float64) != 1 || streak["error"] != "the router could not be reached" {
		t.Fatalf("the failing list = %v", streak)
	}
	// No gap, no drops, no rollup error: the failing list is the worst
	// problem, ahead of the failing feed (P14).
	if health["problem"] != "The router's list aw-threat-feodo is failing." {
		t.Fatalf("problem = %q", health["problem"])
	}
	// The three logs and the usage unit answer with zeroes rather than
	// nulls when nothing is wired.
	if lookups, _ := health["lookups"].(map[string]any); lookups["dropped"].(float64) != 0 {
		t.Fatalf("lookups = %v", lookups)
	}
	if usage, _ := health["usage"].(map[string]any); usage["connections"].(float64) != 0 || usage["unreadable"].(float64) != 0 {
		t.Fatalf("usage = %v", usage)
	}
}

// TestTheHealthBlockCountsLinesDroppedFromDockersOwnAddress: the router
// page's Health card says when the router's log reaches Amberwall from
// Docker's own address, so the health block carries the receiver's count of
// those drops beside the others.
func TestTheHealthBlockCountsLinesDroppedFromDockersOwnAddress(t *testing.T) {
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
		cfg.SyslogStats = func() collect.SyslogStats { return collect.SyslogStats{DroppedSource: 17, DroppedGateway: 17} }
	})
	setupAndLogin(t, c, ts.URL)
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	health, _ := body["health"].(map[string]any)
	syslog, _ := health["syslog"].(map[string]any)
	if syslog["droppedSource"] != float64(17) || syslog["droppedGateway"] != float64(17) {
		t.Fatalf("syslog = %v, want 17 lines dropped, all of them from Docker's own address", syslog)
	}
}

// TestTheHealthBlockSaysWhenTheLastPollIsStale: once Amberwall has gone the
// engine's GapAfter without a poll, the router page's Health card says since
// when it has not polled the router, instead of the last poll's numbers. This
// computer's clock decides, so a browser whose clock is off can't make a
// fresh poll look stale, or a stale one look fine.
func TestTheHealthBlockSaysWhenTheLastPollIsStale(t *testing.T) {
	for _, tc := range []struct {
		name     string
		gapAfter time.Duration // zero is the engine's own, two minutes
		ago      time.Duration // zero is no poll since Amberwall started
		want     bool
	}{
		{"no poll since Amberwall started", 0, 0, false},
		{"a poll a minute and a half ago", 0, 90 * time.Second, false},
		{"a poll six minutes ago", 0, 6 * time.Minute, true},
		{"a poll three minutes ago, with a five-minute gap", 5 * time.Minute, 3 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
				cfg.Engine = engine.New(cfg.Store, engine.Config{GapAfter: tc.gapAfter})
				u := engine.NewUsage(engine.UsageConfig{Store: cfg.Store, Attr: cfg.Engine.Attribution(), Local: time.UTC})
				if tc.ago > 0 {
					u.Observe(context.Background(), conntrackObs(time.Now().Add(-tc.ago)))
				}
				cfg.Engine.SetUsage(u)
			})
			setupAndLogin(t, c, ts.URL)
			_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
			health, _ := body["health"].(map[string]any)
			usage, _ := health["usage"].(map[string]any)
			if stale, ok := usage["stale"].(bool); !ok || stale != tc.want {
				t.Fatalf("the health block's usage says stale %v, want %v", usage["stale"], tc.want)
			}
		})
	}
}

// TestRouterInfoStillAnswersWhenTheHealthBlockCannotBeRead pins spec §12 for
// the router page: a health block that cannot be assembled is empty rather
// than a 500 that leaves the page that explains trouble loading for ever.
// The API is handed a closed store, so the health block's own two table reads
// fail; the session check keeps the open one, so the request is
// authenticated exactly as any other.
func TestRouterInfoStillAnswersWhenTheHealthBlockCannotBeRead(t *testing.T) {
	unreadable, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := unreadable.Close(); err != nil {
		t.Fatal(err)
	}
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.Store = unreadable })
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /router with an unreadable store = %d, want 200", resp.StatusCode)
	}
	if body["host"] != "192.0.2.1" || body["configured"] != true {
		t.Fatalf("the router's own fields are gone: %v", body)
	}
	health, _ := body["health"].(map[string]any)
	if health == nil {
		t.Fatalf("no health block: %v", body)
	}
	if rollups, ok := health["rollups"].([]any); !ok || len(rollups) != 0 {
		t.Fatalf("rollups = %v, want []", health["rollups"])
	}
	if lists, ok := health["lists"].([]any); !ok || len(lists) != 0 {
		t.Fatalf("lists = %v, want []", health["lists"])
	}
}

// TestHealthBlockIsMemoisedForFiveSeconds pins P6: buildHealth's two table
// reads are shared between a status build and a /router read a moment
// apart. The store is closed right after a first successful build — the
// same seam TestRouterInfoStillAnswersWhenTheHealthBlockCannotBeRead uses
// above — so an unmemoised second build would come back with lists: []
// (buildHealth's error path, caught by handleRouterInfo's emptyHealth()
// fallback); seeing the first build's row instead proves the second read
// answered from the memo, not a fresh (and failing) build.
func TestHealthBlockIsMemoisedForFiveSeconds(t *testing.T) {
	ctx := context.Background()
	dataStore, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := dataStore.RouterLists.Upsert(ctx, store.RouterListRow{Menu: "/ip/firewall/address-list",
		List: "aw-threat-firehol-level1", Wanted: 1, Present: 1, LastSync: time.Now(), LastOK: time.Now(), Method: "import"}); err != nil {
		t.Fatal(err)
	}
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.Store = dataStore })
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first GET /router = %d", resp.StatusCode)
	}
	health, _ := body["health"].(map[string]any)
	lists, _ := health["lists"].([]any)
	if len(lists) != 1 {
		t.Fatalf("first build's lists = %v, want 1 row", lists)
	}

	if err := dataStore.Close(); err != nil {
		t.Fatal(err)
	}
	resp2, body2 := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second GET /router = %d", resp2.StatusCode)
	}
	health2, _ := body2["health"].(map[string]any)
	lists2, _ := health2["lists"].([]any)
	if len(lists2) != 1 {
		t.Fatalf("second read (store closed) lists = %v, want the memoised row, not an empty rebuild", lists2)
	}
}

func TestRouterInfoHealthSyslogIsNullWhenTheReceiverIsOff(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	health, _ := body["health"].(map[string]any)
	if v, ok := health["syslog"]; !ok || v != nil {
		t.Fatalf("syslog with no receiver = %v, want null", v)
	}
	if health["problem"] != "" {
		t.Fatalf("a quiet daemon's problem = %q, want none", health["problem"])
	}
}

func TestStatusCarriesTheWorstProblem(t *testing.T) {
	ts, c, _ := testServerWith(t, &fakeRouterManager{info: RouterInfo{Configured: true, Host: "192.0.2.1",
		Collectors: []collect.PollerStatus{{Name: "interfaces", State: "running"}, {Name: "conntrack", State: "backoff", LastError: "timeout"}}}})
	setupAndLogin(t, c, ts.URL)
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	amberwall, _ := body["amberwall"].(map[string]any)
	if amberwall["problem"] != "The conntrack collector is retrying." {
		t.Fatalf("status amberwall = %v", amberwall)
	}
}

func TestWorstProblemOrder(t *testing.T) {
	full := healthView{
		Rollups: []rollupHealth{{Name: "usage_1h", LastError: "no such table"}},
		Lists:   []listHealth{{List: "aw-threat-feodo", Failures: 3}},
		Feeds:   feedsHealth{Failing: []string{"feodo"}},
	}
	backoff := []collect.PollerStatus{{Name: "wifi", State: "backoff"}}
	if got := worstProblem(full, true, 5, backoff); got != "The router has stopped sending its log." {
		t.Fatalf("with everything wrong = %q", got)
	}
	if got := worstProblem(full, false, 5, backoff); got != "Amberwall has recently dropped some of what the router sent." {
		t.Fatalf("without the gap = %q", got)
	}
	if got := worstProblem(full, false, 0, backoff); got != "Amberwall's hourly bookkeeping is failing." {
		t.Fatalf("without drops = %q", got)
	}
	full.Rollups = nil
	if got := worstProblem(full, false, 0, backoff); got != "The router's list aw-threat-feodo is failing." {
		t.Fatalf("without the rollup error = %q", got)
	}
	full.Lists = nil
	if got := worstProblem(full, false, 0, backoff); got != "Feodo Tracker could not be fetched." {
		t.Fatalf("without the list = %q", got)
	}
	full.Feeds.Failing = nil
	if got := worstProblem(full, false, 0, backoff); got != "The wifi collector is retrying." {
		t.Fatalf("without the feed = %q", got)
	}
	if got := worstProblem(full, false, 0, nil); got != "" {
		t.Fatalf("with nothing wrong = %q", got)
	}
}
