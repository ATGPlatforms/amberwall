package feeds

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// docWith is the smallest document this package reads: the DNS section.
// intent.Validate is not run on it — Enabled only reads adlists and the
// bypass switch, and a full valid document here would be noise.
func docWith(adlists []intent.Adlist) *intent.Document {
	return &intent.Document{DNS: intent.DNS{Adlists: adlists, BlockDNSBypass: true}}
}

func TestEnabledIsCuratedOrderThenIntentOrder(t *testing.T) {
	doc := docWith([]intent.Adlist{
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
		{Key: "stevenblack", URL: "https://sb.example/hosts", Enabled: true},
		{Key: "oisd-small", URL: "https://oisd.example/d", Enabled: false},
		{Key: "hagezi-light", URL: "https://hz.example/l.txt", Enabled: true},
	})
	rows := Enabled(doc)
	var keys []string
	for _, r := range rows {
		keys = append(keys, r.Key)
	}
	// Curated first, in the catalogue's own order, then custom in the order
	// the document lists them; the two resolver sources always come along
	// (decision P22), so a household that switches bypass blocking on has
	// something to render straight away.
	want := []string{"hagezi-light", "stevenblack", "my-own-list", "doh-resolvers-v4", "doh-resolvers-v6"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("Enabled = %v, want %v", keys, want)
	}
	// A curated row takes the catalogue's URL, never the document's, because
	// the catalogue is the only place that URL is allowed to come from.
	if rows[0].URL != mustCuratedURL(t, "hagezi-light") {
		t.Errorf("hagezi-light url = %q", rows[0].URL)
	}
	if rows[2].URL != "https://mine.example/l.txt" || rows[2].Kind != KindAdlist {
		t.Errorf("custom row = %+v", rows[2])
	}
	// Nothing enabled still fetches the resolvers.
	if got := Enabled(&intent.Document{}); len(got) != 2 {
		t.Fatalf("an empty document = %d rows, want the two resolver sources", len(got))
	}
}

func mustCuratedURL(t *testing.T, key string) string {
	t.Helper()
	url, ok := CuratedURL(key)
	if !ok {
		t.Fatalf("%s is not curated", key)
	}
	return url
}

// listServer answers every list with ten names and every resolver source with
// ten addresses — MinResolverEntries, decision 7's floor, so a test about the
// cycle is not also a test about a refused source — and counts what was asked
// for.
func listServer(t *testing.T, hits chan<- string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			select {
			case hits <- r.URL.Path:
			default:
			}
		}
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(10)))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// drain empties the request channel, so an assertion after it is about what
// happened next and not about what an earlier cycle left queued.
func drain(hits chan string) {
	for {
		select {
		case <-hits:
		default:
			return
		}
	}
}

// serviceWith points every catalogue URL at the test server by rewriting the
// rows Enabled produced — the catalogue itself is fixed in code, so the seam
// is the document plus a URL rewrite, not a mutable catalogue.
func serviceWith(t *testing.T, srv *httptest.Server, doc *intent.Document) (*Service, *store.Store) {
	t.Helper()
	st := testStore(t)
	s := New(Config{Store: st, Dir: t.TempDir(), Interval: time.Hour,
		Now: func() time.Time { return time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC) }})
	// The seam is the document plus a URL rewrite — and, because Fetch refuses
	// anything that is not https (ErrInsecureURL), the fetcher's own
	// plain-HTTP seam, which is unexported and never set in production.
	s.fetcher.allowPlainHTTP = true
	s.rewriteURL = func(key, _ string) string { return srv.URL + "/" + key }
	s.SetIntent(doc)
	return s, st
}

func TestRefreshFetchesEveryEnabledListAndRebuildsTheMatcher(t *testing.T) {
	ctx := context.Background()
	srv := listServer(t, nil)
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
	}))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Feeds.List(ctx)
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows = %d %v", len(rows), err)
	}
	for _, r := range rows {
		if r.Error != "" || r.Entries == 0 || r.LastOK.IsZero() {
			t.Errorf("row %s = %+v", r.Key, r)
		}
	}
	// The matcher is rebuilt from what was just written, and the first list
	// in catalogue order owns a name both lists carry.
	key, ok := s.Matcher().Match("a.example")
	if !ok || key != "hagezi-light" {
		t.Fatalf("Match = %q %v", key, ok)
	}
	if got, err := s.Addresses("doh-resolvers-v4"); err != nil || len(got) != 10 {
		t.Fatalf("Addresses = %v %v", got, err)
	}
	// Every cycle publishes what the Protect screen needs (spec §10's SSE
	// kind), and it carries the counts rather than a bare "something changed".
	select {
	case ev := <-s.Events():
		sum, okType := ev.Data.(Summary)
		// Two lists, not four rows: rebuild puts a RowState in Summary.Lists
		// only for a KindAdlist row, because the two resolver sources are not
		// lists a household chose and have their own counts beside them.
		if ev.Name != "protect" || !okType || len(sum.Lists) != 2 || sum.V4Entries != 10 || sum.V6Entries != 10 {
			t.Fatalf("event = %q %+v", ev.Name, ev.Data)
		}
	default:
		t.Fatal("a refresh must publish a protect event")
	}
}

func TestRefreshRecordsAFailureWithoutLosingTheOthers(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "my-own-list") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(10)))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
	}))
	if err := s.Refresh(ctx); err != nil {
		t.Fatalf("one failing list must not fail the cycle: %v", err)
	}
	bad, _, _ := st.Feeds.Get(ctx, "my-own-list")
	if bad.Error == "" || bad.Entries != 0 {
		t.Fatalf("the failing row = %+v", bad)
	}
	good, _, _ := st.Feeds.Get(ctx, "hagezi-light")
	if good.Error != "" || good.Entries != 10 {
		t.Fatalf("the good row = %+v", good)
	}
	// A list that has never fetched contributes nothing to the matcher rather
	// than claiming a block that will not happen.
	if _, ok := s.Matcher().Match("a.example"); !ok {
		t.Error("the list that did fetch must still be matched")
	}
}

func TestRefreshRefusesASecondOneWhileItRuns(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte(tenNames()))
	}))
	// releaseOnce lets the body and the Cleanup both release the handler
	// without a second close: a t.Fatalf before the body's call would
	// otherwise leave the handler blocked and srv.Close hanging (Task 18's
	// twin has the same shape).
	t.Cleanup(func() { releaseOnce(); srv.Close() })
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	done := make(chan error, 1)
	go func() { done <- s.Refresh(ctx) }()
	<-arrived
	if err := s.Refresh(ctx); !errors.Is(err, ErrRefreshRunning) {
		t.Fatalf("a second refresh = %v, want ErrRefreshRunning", err)
	}
	// The post-apply hook must never fail an apply over this: it queues the
	// keys for Run instead (decision P18, ruling R10).
	if err := s.RefreshKeys(ctx, []string{"hagezi-light"}); err != nil {
		t.Fatalf("RefreshKeys during a refresh = %v, want nil", err)
	}
	releaseOnce()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// RefreshKeys is the post-apply hook's path, and reconcile calls it from
// inside the apply's own lifetime bracket — where ApplyState().Running is
// still true, so every other write answers 409 and a reloading client still
// says "Applying…". Waiting a minute on a download there is what ruling R10
// removes: the call queues the keys and returns, and Run does the fetching.
func TestRefreshKeysReturnsBeforeTheFetchHappens(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	arrived := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- r.URL.Path
		<-release
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(func() { releaseOnce(); srv.Close() })
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	done := make(chan error, 1)
	go func() { done <- s.RefreshKeys(ctx, []string{"hagezi-light"}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RefreshKeys = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RefreshKeys waited for the download, and the apply lock would have waited with it")
	}
	// Nothing is running this service, so the keys are simply queued: the
	// fetch itself has not started.
	select {
	case path := <-arrived:
		t.Fatalf("RefreshKeys fetched %s itself; Run is what fetches now", path)
	case <-time.After(100 * time.Millisecond):
	}
	releaseOnce()
}

// A poke that lands while a cycle is already running must not be dropped:
// that cycle started from whatever document it started from, which may
// predate the apply the poke came from, so its enabled set need not include
// the list that was just switched on. Run fetches the queued keys once the
// cycle in flight has finished.
func TestRunRunsAPokeAfterTheCycleItLandedIn(t *testing.T) {
	hits := make(chan string, 32)
	block := make(chan struct{})
	blockOnce := sync.OnceFunc(func() { close(block) })
	var blocked atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- r.URL.Path
		if blocked.CompareAndSwap(false, true) {
			<-block // only the very first request of the start-up cycle waits
		}
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(10)))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(func() { blockOnce(); srv.Close() })
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	s.cfg.Interval = time.Hour // only the start-up cycle and the poke may run
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	if got := nextHit(t, hits); !strings.Contains(got, "hagezi-light") {
		t.Fatalf("the first request was %s", got)
	}
	if err := s.RefreshKeys(ctx, []string{"hagezi-light"}); err != nil {
		t.Fatal(err)
	}
	blockOnce()
	// The rest of the cycle, then the poke's own fetch of just that one list.
	if got := nextHit(t, hits); !strings.Contains(got, "doh-resolvers-v4") {
		t.Fatalf("second request = %s", got)
	}
	if got := nextHit(t, hits); !strings.Contains(got, "doh-resolvers-v6") {
		t.Fatalf("third request = %s", got)
	}
	if got := nextHit(t, hits); !strings.Contains(got, "hagezi-light") {
		t.Fatalf("the poke's own fetch = %s, want the list it named", got)
	}
	waitIdle(t, s)
	cancel()
}

// A poke made before Run started is queued, not lost: the keys wait in the
// service until Run reaches its loop.
func TestRunDrainsAPokePostedBeforeItStarted(t *testing.T) {
	hits := make(chan string, 32)
	srv := listServer(t, hits)
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	s.cfg.Interval = time.Hour
	if err := s.RefreshKeys(context.Background(), []string{"hagezi-light"}); err != nil {
		t.Fatal(err)
	}
	select {
	case path := <-hits:
		t.Fatalf("%s was fetched with nothing running the service", path)
	case <-time.After(100 * time.Millisecond):
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	// The start-up cycle is the list and both resolver sources; the queued
	// poke is the fourth request.
	for i, want := range []string{"hagezi-light", "doh-resolvers-v4", "doh-resolvers-v6", "hagezi-light"} {
		if got := nextHit(t, hits); !strings.Contains(got, want) {
			t.Fatalf("request %d = %s, want %s", i+1, got, want)
		}
	}
	waitIdle(t, s)
	cancel()
}

// waitIdle blocks until no refresh is running. The last request a test reads
// is recorded as the handler starts, so cancelling straight after it would
// abort a fetch that is still reading its own response — harmless, but it
// logs a warning that reads like a real failure.
func waitIdle(t *testing.T, s *Service) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.refreshDone() == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("a refresh never finished")
}

// nextHit is the next request the list server saw, or a failure.
func nextHit(t *testing.T, hits chan string) string {
	t.Helper()
	select {
	case path := <-hits:
		return path
	case <-time.After(5 * time.Second):
		t.Fatal("no request arrived")
		return ""
	}
}

func TestRefreshForgetsAListNobodyWantsAnyMore(t *testing.T) {
	ctx := context.Background()
	srv := listServer(t, nil)
	doc := docWith([]intent.Adlist{{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true}})
	s, st := serviceWith(t, srv, doc)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	path := s.fetcher.Path("my-own-list")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	s.SetIntent(docWith(nil))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Feeds.Get(ctx, "my-own-list"); ok {
		t.Error("a removed list must not keep its row")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a removed list must not keep its file")
	}
	if _, ok := s.Matcher().Match("a.example"); ok {
		t.Error("a removed list must not keep matching")
	}
}

// An apply that switches a list off must stop it being credited straight
// away, not at the next six-hour cycle (spec §4: the matcher is rebuilt
// "after every apply that changes the enabled set", ruling R6). The names are
// already on disk, so that rebuild needs no network.
func TestServiceSetIntentRebuildsTheMatcherFromDisk(t *testing.T) {
	ctx := context.Background()
	hits := make(chan string, 16)
	srv := listServer(t, hits)
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
	}))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if key, ok := s.Matcher().Match("a.example"); !ok || key != "hagezi-light" {
		t.Fatalf("Match = %q %v, want the first list in catalogue order", key, ok)
	}
	// Anything arriving from here on is a request SetIntent made, and it must
	// make none.
	drain(hits)

	// Both lists carry a.example, so the credit moving is proof the matcher
	// was rebuilt in the new enabled order rather than left alone.
	s.SetIntent(docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: false},
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
	}))
	if key, ok := s.Matcher().Match("a.example"); !ok || key != "my-own-list" {
		t.Fatalf("after the apply Match = %q %v, want the list that is still on", key, ok)
	}
	// With every list off, nothing is credited at all.
	s.SetIntent(docWith(nil))
	if key, ok := s.Matcher().Match("a.example"); ok {
		t.Errorf("with no list on, Match = %q", key)
	}
	select {
	case path := <-hits:
		t.Fatalf("SetIntent fetched %s; it must rebuild from the files on disk", path)
	default:
	}
	// Forgetting the row and the file stays with the cycle: a stale file is
	// harmless once the matcher ignores it, and the next apply may want it.
	if _, err := os.Stat(s.fetcher.Path("hagezi-light")); err != nil {
		t.Errorf("SetIntent must not remove a list's file: %v", err)
	}
}

// An apply that lands while a cycle is fetching has already rebuilt the
// matcher for its own enabled set; the cycle must not put its older set back
// when it finishes, or ruling R6 would hold only until the next six-hour
// cycle overlapped an apply.
func TestServiceAFinishedCycleDoesNotUndoAnApply(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-release
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(10)))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(func() { releaseOnce(); srv.Close() })
	url := mustCuratedURL(t, "hagezi-light")
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{{Key: "hagezi-light", URL: url, Enabled: true}}))
	done := make(chan error, 1)
	go func() { done <- s.Refresh(ctx) }()
	<-arrived
	// The household switches the list off while the cycle is still fetching
	// it; the cycle goes on and writes the file it was already asking for.
	s.SetIntent(docWith([]intent.Adlist{{Key: "hagezi-light", URL: url, Enabled: false}}))
	releaseOnce()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if key, ok := s.Matcher().Match("a.example"); ok {
		t.Fatalf("the finished cycle credited %q again after the apply switched it off", key)
	}
}

// A nil document is "nothing has been applied yet", not "this household
// wants no lists": forgetting every row and file on that basis would throw
// away working copies a restart is about to want back.
func TestRefreshWithNoDocumentKeepsWhatIsAlreadyThere(t *testing.T) {
	ctx := context.Background()
	srv := listServer(t, nil)
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
	}))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	path := s.fetcher.Path("my-own-list")
	s.SetIntent(nil)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Feeds.Get(ctx, "my-own-list"); !ok {
		t.Error("a nil document must not forget a list's row")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("a nil document must not remove a list's file: %v", err)
	}
}

func TestRunFetchesAtStartUpAndOnTheInterval(t *testing.T) {
	hits := make(chan string, 16)
	srv := listServer(t, hits)
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	s.cfg.Interval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	// Three cycles' worth of requests: one at start-up and two on the tick.
	// Each cycle asks for the list and both resolver sources.
	for i := 0; i < 9; i++ {
		select {
		case <-hits:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d requests arrived", i)
		}
	}
	cancel()
}

// The scheduled cycle waits for a managed router (decision P30, spec §4's
// "after the router manager is up"); an explicit refresh — the API's button
// and the post-apply hook — never does.
func TestRunWaitsForAManagedRouter(t *testing.T) {
	hits := make(chan string, 8)
	srv := listServer(t, hits)
	s, _ := serviceWith(t, srv, docWith(nil))
	s.cfg.Interval = 10 * time.Millisecond
	s.cfg.ProbeInterval = 5 * time.Millisecond
	// atomic, not a plain bool: Run reads this from its own goroutine while
	// the test writes it, and make test runs with -race.
	var ready atomic.Bool
	s.cfg.Ready = ready.Load
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	select {
	case path := <-hits:
		t.Fatalf("a list was fetched with no router managed: %s", path)
	case <-time.After(200 * time.Millisecond):
	}
	// An explicit refresh is never gated: it is a button somebody pressed.
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hits:
	case <-time.After(5 * time.Second):
		t.Fatal("an explicit refresh must run whatever the gate says")
	}
	// The explicit refresh asked for both resolver sources and Run is still
	// gated, so nothing else can be producing: drain what it queued, or its
	// second request would satisfy the assertion below and the scheduled
	// cycle would go untested.
	drain(hits)
	ready.Store(true)
	select {
	case <-hits:
	case <-time.After(5 * time.Second):
		t.Fatal("the cycle must start once a router is managed")
	}
	cancel()
}

// A router adopted five minutes after the daemon started must not wait six
// hours for its lists — an empty aw-doh-resolvers is exactly what P22 exists
// to prevent — so Run polls the gate on the short probe interval and runs the
// first cycle the moment it opens (ruling R7).
func TestRunProbesUntilARouterIsAdopted(t *testing.T) {
	hits := make(chan string, 16)
	srv := listServer(t, hits)
	s, _ := serviceWith(t, srv, docWith(nil))
	// A long cycle interval and a short probe: if Run waited for the tick,
	// nothing would arrive for two seconds, which is what six hours looks
	// like in a test.
	s.cfg.Interval = 2 * time.Second
	s.cfg.ProbeInterval = 5 * time.Millisecond
	// False for the first two asks, true on the third.
	var probes atomic.Int32
	s.cfg.Ready = func() bool { return probes.Add(1) >= 3 }
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	// An empty document is still the two resolver sources (decision P22).
	for i := 0; i < 2; i++ {
		select {
		case <-hits:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d requests arrived: the probe never ran a cycle", i)
		}
	}
	if elapsed := time.Since(start); elapsed >= s.cfg.Interval {
		t.Fatalf("the first cycle took %v: it waited for the tick, not the probe", elapsed)
	}
	if got := probes.Load(); got < 3 {
		t.Fatalf("Ready was asked %d times, want the probe to have polled it", got)
	}
	// From here the interval governs and the probe is done with: a second
	// cycle must not arrive a few probe intervals later.
	select {
	case path := <-hits:
		t.Fatalf("a second cycle ran on the probe interval: %s", path)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
}

func TestNewCreatesTheFeedsDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "feeds")
	_ = New(Config{Store: testStore(t), Dir: dir})
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("the feeds directory was not created: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v, want 0700", info.Mode().Perm())
	}
}

func TestIntentIsWhatWasLastSet(t *testing.T) {
	s := New(Config{Store: testStore(t), Dir: t.TempDir()})
	if s.Intent() != nil {
		t.Fatal("a service that has been given no document has none")
	}
	doc := docWith(nil)
	s.SetIntent(doc)
	if s.Intent() != doc {
		t.Fatal("Intent must answer with the document SetIntent was given")
	}
}

func TestSlugKey(t *testing.T) {
	taken := map[string]bool{"my-list": true, "my-list-2": true}
	cases := []struct{ name, want string }{
		{"My List", "my-list-3"},
		{"Ajay's own list!", "ajay-s-own-list"},
		{"   ", "list"},
		{"---", "list"},
		{strings.Repeat("x", 60), strings.Repeat("x", 32)},
		{"Ünïcödé", "n-c-d"},
	}
	for _, c := range cases {
		got := SlugKey(c.name, taken)
		if got != c.want {
			t.Errorf("SlugKey(%q) = %q, want %q", c.name, got, c.want)
		}
		if !intent.KeyPattern.MatchString(got) {
			t.Errorf("SlugKey(%q) = %q, which is not a valid key", c.name, got)
		}
	}
}

func TestStartRunsInTheBackgroundAndRefusesASecond(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(func() { releaseOnce(); srv.Close() })
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))

	// Start returns at once, before anything has been fetched.
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	<-arrived
	if err := s.Start(ctx); !errors.Is(err, ErrRefreshRunning) {
		t.Fatalf("a second start = %v, want ErrRefreshRunning", err)
	}
	if err := s.Refresh(ctx); !errors.Is(err, ErrRefreshRunning) {
		t.Fatalf("a synchronous refresh alongside one = %v", err)
	}
	releaseOnce()
	waitFor(t, 5*time.Second, func() bool {
		rows, err := st.Feeds.List(ctx)
		return err == nil && len(rows) == 3
	})
	// And once it has finished, another one may start. The wait is for the
	// flag, not for the rows: the third row is written when its fetch starts,
	// which is a fetch, a matcher rebuild and an event before the cycle lets
	// the flag go.
	waitIdle(t, s)
	if err := s.Start(ctx); err != nil {
		t.Fatalf("after the first finished = %v", err)
	}
	// And that one is joined too, rather than left fetching into the store
	// and the temporary directory this test's cleanup is about to remove.
	waitIdle(t, s)
}

// waitFor polls until cond is true or the deadline passes.
func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the condition never came true")
}

// A cycle Start put in the background belongs to the service's lifetime, not
// to the request that pressed the button (ruling R15). Run is what the daemon
// joins before it closes the store, so Run must not return while such a cycle
// is still fetching and writing — and the cycle must be cancelled when Run's
// own context ends, or shutdown would wait out FetchTimeout per list.
func TestRunWaitsForAStartedCycle(t *testing.T) {
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		// Nothing is ever written: the only way out of this handler is the
		// cycle's own context ending, which is what cancelling Run's context
		// has to do.
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	// The gate stays shut, so Run records its context and waits at it rather
	// than starting a cycle of its own that would take the flag first.
	s.cfg.Ready = func() bool { return false }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan struct{})
	go func() { defer close(runDone); s.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.runCtx != nil
	})

	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	<-arrived
	cancel()
	select {
	case <-runDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Run never returned: the started cycle was still fetching")
	}
	// Run returned only after that goroutine had gone: the flag it holds for
	// its whole life is free again.
	if done := s.refreshDone(); done != nil {
		t.Fatal("Run returned while a started cycle was still running")
	}
	// And the cycle was cancelled rather than left to finish: no list was
	// fetched to completion after Run's context ended.
	rows, err := st.Feeds.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Entries != 0 || !r.LastOK.IsZero() {
			t.Errorf("row %s finished fetching after Run's context ended: %+v", r.Key, r)
		}
	}
}

// The other half of ruling R15: the cycle is detached from the caller's
// context, so a request whose own context ends with its 202 does not take the
// fetching down with it — and a service whose Run has not been spawned at all
// (every unit test here, and the daemon before it reaches that spawn) still
// finishes the cycle it was asked for.
func TestStartBeforeRunStillCompletes(t *testing.T) {
	gate := make(chan struct{})
	gateOnce := sync.OnceFunc(func() { close(gate) })
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-gate
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(10)))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(func() { gateOnce(); srv.Close() })
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	<-arrived
	cancel() // the request's own context ends the moment its answer is written
	gateOnce()
	select {
	case ev := <-s.Events():
		sum, ok := ev.Data.(Summary)
		if ev.Name != "protect" || !ok {
			t.Fatalf("event = %+v", ev)
		}
		if len(sum.Lists) != 1 || sum.Lists[0].Entries != 10 || sum.V4Entries != 10 {
			t.Fatalf("summary = %+v", sum)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the cycle died with the request that started it")
	}
	waitIdle(t, s)
}

// The last corner of ruling R15: once Run has waited for the last background
// cycle and returned, a request still in flight must not be able to start
// another one behind its back — the daemon closes the store the moment Run
// returns, so that cycle would fetch for minutes and write into a closed one.
func TestStartAfterRunHasStoppedIsRefused(t *testing.T) {
	hits := make(chan string, 8)
	srv := listServer(t, hits)
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	s.cfg.Ready = func() bool { return false } // Run starts no cycle of its own
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { defer close(runDone); s.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.runCtx != nil
	})
	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run never returned")
	}

	if err := s.Start(context.Background()); err == nil {
		t.Fatal("a cycle started after Run returned would outlive the store")
	}
	select {
	case path := <-hits:
		t.Fatalf("it fetched %s regardless", path)
	case <-time.After(100 * time.Millisecond):
	}
	// And the flag the refused start took is handed straight back, so a
	// service that is somehow run again is not wedged.
	if done := s.refreshDone(); done != nil {
		t.Fatal("the refused start kept the refresh flag")
	}
}

// safeBuffer is a log sink two goroutines may touch: the cycle writes to it
// and the assertion reads it.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLogs points the default logger at a buffer for one test.
func captureLogs(t *testing.T) *safeBuffer {
	t.Helper()
	var logs safeBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logs
}

// etagServer answers with a validator and honours it, which is what the three
// curated sources really do.
func etagServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, tag := tenNames(), `"list-v1"`
		if strings.Contains(r.URL.Path, "resolvers") {
			body, tag = addressBody(10), `"resolvers-v1"`
		}
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Spec §7: a list file is "recreated from the next fetch if missing". With the
// row's validators still in the database the server answers 304 for ever, so
// the file has to be looked for before they are sent — otherwise a restore
// that brings the database back without <data>/feeds leaves the matcher with
// nothing while the screen reports a healthy list, and the next apply empties
// aw-doh-resolvers.
func TestRefreshRecreatesAListFileThatWentMissing(t *testing.T) {
	ctx := context.Background()
	srv := etagServer(t)
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"hagezi-light", "doh-resolvers-v4"} {
		if err := os.Remove(s.fetcher.Path(key)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"hagezi-light", "doh-resolvers-v4"} {
		if _, err := os.Stat(s.fetcher.Path(key)); err != nil {
			t.Fatalf("%s was not fetched again: %v", key, err)
		}
	}
	// The matcher credits the list again, which is what the query log reads.
	if key, ok := s.Matcher().Match("a.example"); !ok || key != "hagezi-light" {
		t.Fatalf("Match = %q %v, want the list back", key, ok)
	}
	// And the resolver addresses are there for the next apply to render.
	if got, err := s.Addresses("doh-resolvers-v4"); err != nil || len(got) != 10 {
		t.Fatalf("Addresses = %v %v", got, err)
	}
	// The row still reads as healthy, because it always did.
	if row, ok, err := st.Feeds.Get(ctx, "hagezi-light"); err != nil || !ok || row.Error != "" {
		t.Fatalf("row = %+v %v %v", row, ok, err)
	}
}

// closedPort is an address nothing is listening on: a listener is opened for
// its port and closed again, so a connection to it is refused rather than left
// hanging.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// Spec §12's sentence is read by a household, so what the row stores is words
// and not a *url.Error carrying the address — and, on a custom list, whatever
// token its query string holds.
func TestAListThatCannotBeReachedRecordsASentence(t *testing.T) {
	ctx := context.Background()
	srv := listServer(t, nil)
	s, st := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
		{Key: "my-own-list", URL: "https://mine.example/l.txt", Enabled: true},
	}))
	dead := closedPort(t)
	s.rewriteURL = func(key, _ string) string {
		if key == "my-own-list" {
			return "http://" + dead + "/l.txt?token=s3cret"
		}
		return srv.URL + "/" + key
	}
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.Feeds.Get(ctx, "my-own-list")
	if err != nil || !ok {
		t.Fatalf("row = %v %v", ok, err)
	}
	if row.Error != "nothing answered at that address" {
		t.Fatalf("stored reason = %q", row.Error)
	}
	// The other list is untouched by its neighbour's bad day.
	if other, ok, err := st.Feeds.Get(ctx, "hagezi-light"); err != nil || !ok || other.Error != "" {
		t.Fatalf("hagezi-light = %+v %v %v", other, ok, err)
	}
}

// A SIGTERM that lands mid-cycle used to write one "a list could not be
// fetched" WARN per list, which reads in the journal like five lists going
// wrong at once rather than like a shutdown.
func TestACancelledCycleDoesNotWarnAboutEveryList(t *testing.T) {
	logs := captureLogs(t)
	arrived := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(arrived) })
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Refresh(ctx)
	}()
	<-arrived
	cancel()
	<-done
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("a cancelled cycle warned about the list:\n%s", logs.String())
	}
	// The detail is still there for anyone debugging, one level down.
	if !strings.Contains(logs.String(), "the list fetch failed") {
		t.Fatalf("the reason was not logged at all:\n%s", logs.String())
	}
}

// Decision 7 (2026-09-08): the cycle carries the previous count into the
// fetch, so a resolver source that answers with a handful of addresses after
// a full one is refused — and the refusal reads on the Protect screen while
// the addresses the router is already using stay exactly where they are.
func TestAResolverSourceThatShrinksIsRefusedAndTheLastGoodFileStays(t *testing.T) {
	ctx := context.Background()
	var addresses atomic.Int64
	addresses.Store(40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(int(addresses.Load()))))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	s, st := serviceWith(t, srv, docWith(nil))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.Feeds.Get(ctx, "doh-resolvers-v4"); row.Entries != 40 || row.Error != "" {
		t.Fatalf("the first fetch = %+v", row)
	}

	// A truncated answer: three addresses where there were forty.
	addresses.Store(3)
	if err := s.Refresh(ctx); err != nil {
		t.Fatalf("a refused source must not fail the cycle: %v", err)
	}
	row, ok, err := st.Feeds.Get(ctx, "doh-resolvers-v4")
	if err != nil || !ok {
		t.Fatalf("row = %v %v", ok, err)
	}
	if row.Error != ErrResolverListTooSmall.Error() {
		t.Fatalf("stored reason = %q, want %q", row.Error, ErrResolverListTooSmall)
	}
	// The count the screen shows is still the count on disk (spec §12: a
	// failing list keeps its previous count and its last_ok).
	if row.Entries != 40 {
		t.Fatalf("the row's count = %d, want the last good 40", row.Entries)
	}
	if got, err := s.Addresses("doh-resolvers-v4"); err != nil || len(got) != 40 {
		t.Fatalf("Addresses = %d %v, want the last good file of 40", len(got), err)
	}

	// And a refusal is not a latch: the next healthy answer replaces the file
	// and clears the row, because the previous count the rule compares against
	// is the last one that was actually written.
	addresses.Store(45)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.Feeds.Get(ctx, "doh-resolvers-v4"); row.Error != "" || row.Entries != 45 {
		t.Fatalf("the recovered row = %+v", row)
	}
	if got, err := s.Addresses("doh-resolvers-v4"); err != nil || len(got) != 45 {
		t.Fatalf("Addresses = %d %v", len(got), err)
	}
}

// The drop rule protects the file that is already there. When that file has
// gone — a database restored without <data>/feeds, the same case that clears
// the validators — there is nothing left to protect, and refusing for ever
// would leave aw-doh-resolvers empty instead.
func TestAMissingResolverFileMakesTheNextFetchAFirstOne(t *testing.T) {
	ctx := context.Background()
	var addresses atomic.Int64
	addresses.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "resolvers") {
			_, _ = w.Write([]byte(addressBody(int(addresses.Load()))))
			return
		}
		_, _ = w.Write([]byte(tenNames()))
	}))
	t.Cleanup(srv.Close)
	s, st := serviceWith(t, srv, docWith(nil))
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.fetcher.Path("doh-resolvers-v4")); err != nil {
		t.Fatal(err)
	}
	// The source has genuinely shrunk to a twentieth of what the row records.
	addresses.Store(10)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.Feeds.Get(ctx, "doh-resolvers-v4"); row.Error != "" || row.Entries != 10 {
		t.Fatalf("row = %+v, want the ten addresses accepted", row)
	}
	if got, err := s.Addresses("doh-resolvers-v4"); err != nil || len(got) != 10 {
		t.Fatalf("Addresses = %d %v", len(got), err)
	}
}

func TestEnabledIncludesTheEnabledThreatFeedsInCatalogueOrder(t *testing.T) {
	doc := &intent.Document{}
	doc.DNS.Adlists = []intent.Adlist{{Key: "hagezi-light", Enabled: true,
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/light.txt"}}
	// Deliberately out of catalogue order, and with one off: Enabled must
	// answer in catalogue order and skip the switched-off row, because that
	// order is the priority Assemble dedupes in.
	doc.Protect.ThreatFeeds = []intent.ThreatFeed{
		{Key: "firehol-level1", Enabled: true},
		{Key: "cins-army", Enabled: false},
		{Key: "feodo", Enabled: true},
	}
	var keys []string
	for _, r := range Enabled(doc) {
		keys = append(keys, r.Key)
		if r.Kind == KindThreat {
			e, _ := Curated(r.Key)
			if r.URL != e.URL {
				t.Errorf("%s url = %q, want the catalogue's %q", r.Key, r.URL, e.URL)
			}
		}
	}
	want := []string{"hagezi-light", "feodo", "firehol-level1", "doh-resolvers-v4", "doh-resolvers-v6"}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("Enabled = %v, want %v", keys, want)
	}
}

func TestACycleFetchesAThreatFeedAndAssemblesIt(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	dir := t.TempDir()
	body := "# a header\n203.0.113.0/24\n198.51.100.7\n10.0.0.0/8\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	var got *Assembly
	svc := New(Config{Store: st, Dir: dir, Now: func() time.Time { return time.Unix(1_757_000_000, 0) },
		// The host address sits INSIDE the feed's 203.0.113.0/24, so the
		// assembly has to cut it out of that row (D5, spec §4's step 3). A
		// rebuild that did not thread this seam into Assemble would send the
		// whole /24 and the assertions below would see two rows, not nine.
		HostIP:     func() string { return "203.0.113.10" },
		AfterCycle: func(a *Assembly) { got = a }})
	// The catalogue is fixed in code, so the test seam points the shipped
	// keys at the test's own server rather than mutating the catalogue.
	svc.rewriteURL = func(_, _ string) string { return srv.URL }
	// And Fetch refuses an address that is not https, so the fetcher's own
	// unexported plain-HTTP seam is needed alongside it.
	svc.fetcher.allowPlainHTTP = true

	doc := &intent.Document{}
	doc.Protect.ThreatFeeds = []intent.ThreatFeed{{Key: "feodo", Enabled: true}}
	svc.SetIntent(doc)
	if err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}

	// The feeds row records the fetch, with the kind migration 0006 admits.
	row, ok, err := st.Feeds.Get(ctx, "feodo")
	if err != nil || !ok {
		t.Fatalf("feeds row = %+v %v %v", row, ok, err)
	}
	// 10.0.0.0/8 was stripped before the file was written (P34), so the row's
	// count is the two rows that survived the strip.
	if row.Kind != "threat" || row.Entries != 2 || row.Error != "" {
		t.Fatalf("feeds row = %+v", row)
	}

	// AfterCycle fired with the assembly, whether or not a file changed.
	if got == nil {
		t.Fatal("AfterCycle was not called")
	}
	if svc.Assembled() != got {
		t.Fatal("Assembled() is not the assembly the hook was handed")
	}
	var feodo RouterList
	for _, l := range got.Lists {
		if l.Name == "aw-threat-feodo" {
			feodo = l
		}
	}
	// The host address is inside the /24 the feed ships, so D5 cuts it out as
	// a /32 and that row splits around it: the eight prefixes covering the
	// rest of 203.0.113.0/24, and the feed's other row. The store's count
	// stays two — it is the file on disk, before the cut — while the assembly
	// and the budget count the nine rows the router would receive.
	if rows := feodo.Rows; strings.Join(rows, ",") != strings.Join([]string{
		"198.51.100.7/32",
		"203.0.113.0/29", "203.0.113.8/31", "203.0.113.11/32", "203.0.113.12/30",
		"203.0.113.16/28", "203.0.113.32/27", "203.0.113.64/26", "203.0.113.128/25",
	}, ",") {
		t.Fatalf("the assembled list = %v", rows)
	}
	if st := stateOf(t, *got, "feodo"); st.Entries != 2 || st.Rows != 9 {
		t.Fatalf("the feed's state = %+v", st)
	}
	if got.Budget.Max != MaxThreatEntries || got.Budget.Used != 9 {
		t.Fatalf("budget = %+v", got.Budget)
	}

	// And the cycle's event carries the threat feeds' own states, so the
	// Protect screen's "protect" kind is a nudge with something in it.
	select {
	case ev := <-svc.Events():
		sum, isSummary := ev.Data.(Summary)
		if ev.Name != "protect" || !isSummary {
			t.Fatalf("event = %+v", ev)
		}
		if len(sum.Threats) != 1 || sum.Threats[0].Key != "feodo" || sum.Threats[0].Entries != 2 {
			t.Fatalf("summary threats = %+v", sum.Threats)
		}
		if sum.Budget.Used != 9 || sum.Budget.Max != MaxThreatEntries {
			t.Fatalf("summary budget = %+v", sum.Budget)
		}
	default:
		t.Fatal("the cycle published no event")
	}

	// A second cycle with the feed switched off empties its list rather than
	// leaving the router's rows to expire a week later (P32), and forgets the
	// file.
	off := &intent.Document{}
	off.Protect.ThreatFeeds = []intent.ThreatFeed{{Key: "feodo", Enabled: false}}
	svc.SetIntent(off)
	if err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for _, l := range svc.Assembled().Lists {
		if l.Name == "aw-threat-feodo" && len(l.Rows) != 0 {
			t.Fatalf("a switched-off feed's list = %v, want empty", l.Rows)
		}
	}
	if _, ok, _ := st.Feeds.Get(ctx, "feodo"); ok {
		t.Error("a switched-off feed's row was not forgotten")
	}
}

func TestAssembledIsNilBeforeTheFirstCycle(t *testing.T) {
	svc := New(Config{Store: testStore(t), Dir: t.TempDir()})
	if svc.Assembled() != nil {
		t.Fatal("Assembled() must be nil until a cycle has run: the sync has nothing to converge towards yet")
	}
}

// namesLike is ten names in one family, so two lists on the same test server
// can be told apart by what they carry. Ten is ParseList's floor.
func namesLike(prefix string) string {
	var b strings.Builder
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		b.WriteString("0.0.0.0 " + prefix + "-" + n + ".example\n")
	}
	return b.String()
}

// TestACycleOvertakenByAnApplyRebuildsForTheNewDocument pins P23 and closes
// m3a.md:433-439. swapMatcher installed a cycle's matcher only while the
// applied document was still the one the cycle started from; an apply that
// landed mid-cycle therefore threw the cycle away, and the lists it had just
// fetched went uncredited until the next cycle — six hours, or the next poke.
// The cycle's files are the freshest on disk, so the cycle is now rebuilt
// against the document that is applied NOW.
func TestACycleOvertakenByAnApplyRebuildsForTheNewDocument(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		if strings.Contains(key, "resolvers") {
			_, _ = w.Write([]byte(addressBody(10)))
			return
		}
		// The first list is held until the apply has landed, so the matcher
		// the apply builds from disk provably cannot contain it.
		if key == "list-one" {
			select {
			case arrived <- struct{}{}:
			default:
			}
			<-release
		}
		_, _ = w.Write([]byte(namesLike(key)))
	}))
	t.Cleanup(func() { releaseOnce(); srv.Close() })

	one := intent.Adlist{Key: "list-one", URL: "https://one.example/l.txt", Enabled: true}
	two := intent.Adlist{Key: "list-two", URL: "https://two.example/l.txt", Enabled: true}
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{one, two}))
	docA := s.Intent()

	done := make(chan error, 1)
	go func() { done <- s.Refresh(ctx) }()
	<-arrived

	// The household switches the second list off while the first is still
	// being fetched. SetIntent rebuilds from disk, and there is nothing on
	// disk yet.
	two.Enabled = false
	s.SetIntent(docWith([]intent.Adlist{one, two}))
	docB := s.Intent()
	if docA == docB {
		t.Fatal("the two documents must be different values for this test to mean anything")
	}
	if n := s.Matcher().Len(); n != 0 {
		t.Fatalf("the apply's own matcher holds %d names; this test needs it empty", n)
	}

	releaseOnce()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The list the cycle fetched is credited: the cycle was rebuilt, not
	// thrown away.
	if key, ok := s.Matcher().Match("list-one-a.example"); !ok || key != "list-one" {
		t.Fatalf("Match(list-one-a.example) = %q %v, want list-one: the cycle's fetch was discarded", key, ok)
	}
	// And it was rebuilt for the NEW document: the list the apply switched
	// off is not credited, even though this cycle fetched it too.
	if key, ok := s.Matcher().Match("list-two-a.example"); ok {
		t.Fatalf("Match(list-two-a.example) = %q; the cycle's own matcher was installed over the apply", key)
	}
	// The applied document itself is never touched by a matcher swap.
	if s.Intent() != docB {
		t.Fatal("swapMatcher changed the applied document")
	}
}

// TestAStartBeforeRunIsTiedToTheServicesContext pins m3a.md:414-417 and
// P23's third clause. Start records an AfterFunc on Run's context so a
// background cycle dies with the daemon; before Run's first statement there
// is no such context, so a POST /feeds/refresh that landed in that window was
// tied to nothing and could hold shutdown open for up to FetchTimeout per
// list. Run adopts such a cycle's cancel when it records its own context.
func TestAStartBeforeRunIsTiedToTheServicesContext(t *testing.T) {
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case arrived <- struct{}{}:
		default:
		}
		// Nothing is ever written: the only way out of this handler is the
		// cycle's own context ending, which is what cancelling Run's context
		// has to do.
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	s, _ := serviceWith(t, srv, docWith([]intent.Adlist{
		{Key: "hagezi-light", URL: mustCuratedURL(t, "hagezi-light"), Enabled: true},
	}))
	s.cfg.Ready = func() bool { return false } // Run starts no cycle of its own

	// The button is pressed before Run has been spawned at all.
	reqCtx, reqCancel := context.WithCancel(context.Background())
	if err := s.Start(reqCtx); err != nil {
		t.Fatal(err)
	}
	<-arrived
	reqCancel() // the request's own context ends with its 202 (ruling R15)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan struct{})
	go func() { defer close(runDone); s.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.runCtx != nil
	})

	cancel()
	select {
	case <-runDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Run never returned: the cycle that beat it was tied to nothing, so shutdown waited out FetchTimeout")
	}
	// The flag that cycle held is free, so the service is not wedged.
	if done := s.refreshDone(); done != nil {
		t.Fatal("Run returned while the cycle it adopted was still running")
	}
}
