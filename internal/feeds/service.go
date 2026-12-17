package feeds

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// DefaultInterval is spec §4's six hours.
const DefaultInterval = 6 * time.Hour

// DefaultProbeInterval is how often Run asks the Ready seam again while it is
// still shut (ruling R7). It only runs before the first cycle, and it is a
// settings read, so half a minute is cheap and still means a router adopted
// long after start-up has its lists inside a minute.
const DefaultProbeInterval = 30 * time.Second

// ErrRefreshRunning is what a second POST /feeds/refresh gets while one is
// already running; the API answers 409 to it (spec §10).
var ErrRefreshRunning = errors.New("feeds: a refresh is already running")

// ErrStopping is what Start answers once Run has stopped: the daemon closes
// the store the moment Run returns, so a cycle started behind its back would
// be fetching for minutes and writing into a closed store (ruling R15).
// Exported because "the server is shutting down" is a 503 and not the 502 the
// unexpected gets, and without a package prefix because the handler puts the
// sentence itself on the wire.
var ErrStopping = errors.New("the server is shutting down")

// Event is what the service publishes after every cycle; the API fans it into
// SSE as the "protect" kind (decision P9). Same shape as reconcile.Event, so
// the fan-in is the same three lines.
type Event struct {
	Name string
	Data any
}

// RowState is one list's state after a cycle. The JSON tags matter: this
// type is the payload of the "protect" SSE kind, and every field the API
// puts on the wire is camelCase (spec §10).
type RowState struct {
	Key       string    `json:"key"`
	Entries   int       `json:"entries"`
	LastFetch time.Time `json:"lastFetch"`
	Error     string    `json:"error"`
}

// Summary is the Data of a "protect" Event.
type Summary struct {
	At        time.Time  `json:"at"`
	Lists     []RowState `json:"lists"`
	Threats   []RowState `json:"threats"`
	V4Entries int        `json:"v4Entries"`
	V6Entries int        `json:"v6Entries"`
	// Budget is the threat lists' row usage, so the Protect screen can say
	// which feed the budget cut short without a second round trip (D6).
	Budget struct {
		Used int `json:"used"`
		Max  int `json:"max"`
	} `json:"budget"`
}

// Config wires the service.
type Config struct {
	Store    *store.Store
	Dir      string // <data>/feeds
	Now      func() time.Time
	Interval time.Duration
	// Ready gates the *scheduled* cycle only (decision P30): spec §4 runs it
	// "after the router manager is up", and a daemon with no router has
	// nothing to protect. An explicit Refresh or RefreshKeys — the API's own
	// button, and the post-apply hook — is never gated. Nil means always
	// ready.
	Ready func() bool
	// ProbeInterval is how often Run re-asks Ready while it answers false
	// (ruling R7). Zero means DefaultProbeInterval.
	ProbeInterval time.Duration
	// AfterCycle is handed the assembly at the end of every cycle, whether or
	// not a file changed (spec §5's first trigger): a no-op sync is one print
	// per list, and a cycle that fetched nothing is exactly when a router
	// that has rebooted needs its lists back. Nil is fine — a daemon with no
	// router, and every unit test that does not care.
	AfterCycle func(*Assembly)
	// HostIP is the Amberwall host's address, which Assemble cuts out of
	// every threat list (D5). It is a func, and not a plain string, for the
	// reason ManagerConfig.DNSAddr is one: a fresh install's daemon starts
	// before the first Connect, so the address is not known when this Config
	// is built. Nil means "" — no exclusion, which is right before adoption
	// because there is no router either.
	//
	// It is a seam rather than a settings read because internal/feeds may not
	// import internal/reconcile, which owns the key (reconcile.SettingHostIP);
	// cmd/amberwalld wires it, exactly as it wires Ready.
	HostIP func() string
	// RewriteURL rewrites a list's address before it is fetched. It is a test
	// seam and nil in production: the catalogue is fixed in code, so a test
	// that wants the shipped keys pointed at its own server rewrites here
	// rather than mutating the catalogue underneath every other test. The CHR
	// rig's list-sync phase is its one caller outside this package
	// (decision P48).
	RewriteURL func(key, url string) string
	// HTTPClient is the client every fetch goes through, and it is a test
	// seam for the same reason RewriteURL is: nil in production, where
	// NewFetcher's own client (the default transport, FetchTimeout) fetches
	// every list. The CHR rig serves its lists from an httptest TLS server
	// and hands the fetcher that server's client, which is the only way to
	// point a real client at a test server without opening Fetch's https
	// guard: RewriteURL does the pointing, this does the trusting. It is a
	// controller ruling of its own beside P48, which pins the rewrite and no
	// more — taken because P48's seam alone fetched nothing at all, the guard
	// above having refused every plain-HTTP address the rig could serve.
	HTTPClient *http.Client
}

// Service owns the schedule, the one-at-a-time refresh and the matcher.
type Service struct {
	cfg     Config
	fetcher *Fetcher
	events  chan Event

	// rewriteURL is a test seam: the catalogue is fixed in code, so a test
	// that wants the shipped keys pointed at an httptest server rewrites the
	// URL here rather than mutating the catalogue. Nil in production.
	rewriteURL func(key, url string) string

	// poked is the buffered poke channel RefreshKeys signals and Run's own
	// select arm drains (ruling R10). One slot is enough: it is a signal, and
	// the keys themselves live in pending, so two pokes that arrive before
	// Run reaches either coalesce into one refresh rather than two. Keeping
	// the keys in a set beside the channel rather than in it is what makes
	// the queue unloseable — a full channel would otherwise have to drop
	// somebody's newly switched-on list.
	poked chan struct{}

	// bg counts the cycles Start put in the background, and Run waits on it
	// before it returns (ruling R15): the daemon joins Run before it closes
	// the store, so a cycle that outlived Run would be writing feed rows into
	// a closed store.
	bg sync.WaitGroup

	mu      sync.Mutex
	doc     *intent.Document
	matcher *Matcher
	// assembly is the latest Assemble result, swapped in at the end of every
	// cycle. nil until the first one has run, which is what the Threats card
	// reads as "loading" (spec §5's take-over path).
	assembly *Assembly
	running  bool
	// pending is what RefreshKeys has queued and Run has not fetched yet.
	pending map[string]bool
	// idle is closed, and replaced, every time a refresh finishes; it is how
	// Run's poke arm waits for a cycle that beat it to the lock instead of
	// dropping the keys or spinning on them.
	idle chan struct{}
	// runCtx is the context Run was given, recorded at its entry, and stopped
	// is set on its way out. Together they are what ties a background cycle to
	// the service's lifetime rather than to the request that started it: the
	// cycle is cancelled when Run's context ends, and once Run has waited for
	// the last one no further cycle may be started behind its back. Both are
	// nil/false when Run has never been called — a unit test, or a daemon that
	// has not spawned it yet — and a cycle then simply runs to completion.
	runCtx  context.Context
	stopped bool
	// preRun holds the cancels of cycles Start put in the background before
	// Run recorded its context (m3a.md:414-417). There was nothing to hang an
	// AfterFunc on at the time, so Run adopts them at its first statement and
	// clears the list. A cancel whose cycle has already finished is a no-op,
	// so nothing has to prune it; in production the slice holds nothing,
	// because the HTTP listener only starts after Run is spawned.
	preRun []context.CancelFunc
}

// New builds the service. It does not fetch anything; Run and Refresh do.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval == 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.ProbeInterval == 0 {
		cfg.ProbeInterval = DefaultProbeInterval
	}
	// The lists live under <data>/feeds, and nobody else on the host gets to
	// read which lists a household subscribes to (spec §7).
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		slog.Error("the feeds directory could not be created", "dir", cfg.Dir, "err", err)
	}
	s := &Service{cfg: cfg, fetcher: NewFetcher(cfg.Dir), events: make(chan Event, 8),
		poked: make(chan struct{}, 1), idle: make(chan struct{})}
	s.rewriteURL = cfg.RewriteURL
	if cfg.HTTPClient != nil {
		s.fetcher.Client = cfg.HTTPClient
	}
	return s
}

// SetIntent hands the service the applied document. Called at start-up and
// after every apply, because which lists are enabled is an intent question.
//
// It also rebuilds the matcher, from the files already on disk (ruling R6):
// spec §4 rebuilds "after every apply that changes the enabled set", and an
// apply that only switches a list OFF starts no fetch, so waiting for the
// next cycle would leave the query log crediting a list the router has
// stopped loading for up to six hours. Nothing here touches the network. A
// nil document — nothing applied yet — credits nothing, which is the safe
// direction: claiming a block the router will not make is the error that
// misleads a household, while an unread name is merely missing.
func (s *Service) SetIntent(doc *intent.Document) {
	// Reading the files is disk work, so it happens outside the lock; the
	// document and the matcher then go in together, so a reader never sees
	// one without the other.
	m := s.matcherFromDisk(Enabled(doc))
	s.mu.Lock()
	s.doc = doc
	s.matcher = m
	s.mu.Unlock()
}

// Intent is the applied document the service was last given, or nil before
// one exists. The query log classifies against this, so the two can never
// disagree about which lists are on (spec §6: "the applied version's, not a
// pending draft's").
func (s *Service) Intent() *intent.Document {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doc
}

// swapMatcher installs a matcher a cycle built. An apply that lands mid-cycle
// has already rebuilt the matcher for its own enabled set, so the cycle's own
// matcher — built for the older set — must never go in over it: that is what
// ruling R6 is.
//
// But the cycle's files are the freshest on disk, so discarding the cycle
// left a list it had just fetched uncredited until the next cycle, six hours
// away (m3a.md:433-439). It is rebuilt for the document that is applied now
// instead (P23). The rebuild reads files, which is disk work, so it happens
// outside the lock exactly as SetIntent's does; the second pass then checks
// again, because another apply may have landed while the files were read —
// and in that case SetIntent has already built a matcher at least as fresh as
// this one, so leaving it alone is the safe direction and the old behaviour.
func (s *Service) swapMatcher(doc *intent.Document, m *Matcher) {
	s.mu.Lock()
	current := s.doc
	if current == doc {
		s.matcher = m
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	rebuilt := s.matcherFromDisk(Enabled(current))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == current {
		s.matcher = rebuilt
	}
}

// matcherFromDisk builds a matcher from the enabled adlists' files, in the
// order Enabled produced them — the same order NewMatcher breaks ties in and
// the renderer emits the adlist rows in (decision P23). It fetches nothing
// and takes no lock: the caller decides when to swap the result in. A list
// whose file cannot be read contributes nothing rather than failing the
// rebuild, because a matcher missing one list is better than a stale one.
func (s *Service) matcherFromDisk(rows []Row) *Matcher {
	var lists []ListFile
	for _, row := range rows {
		if row.Kind != KindAdlist {
			continue
		}
		names, err := s.fetcher.Load(row.Key)
		if err != nil {
			slog.Warn("a list's own copy could not be read", "list", row.Key, "err", err)
			continue
		}
		lists = append(lists, ListFile{Key: row.Key, Names: names})
	}
	return NewMatcher(lists)
}

// Matcher is the current matcher; nil-safe for a caller that asks before the
// first fetch has landed.
func (s *Service) Matcher() *Matcher {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.matcher
}

// Assembled is the latest assembly, or nil before the first cycle has run.
// The Protect view reads it for the per-feed states and the list sync reads
// it for the rows; both treat nil as "loading", which is what the Threats
// card says until the first cycle lands (spec §5).
func (s *Service) Assembled() *Assembly {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assembly
}

// Snapshot is the applied document and the matcher built for it, read under
// one lock. SetIntent puts the two in together precisely so that a reader
// never sees one without the other (ruling R6), and the query log's classifier
// is that reader: asking for them through Intent and Matcher separately would
// let an apply land between the two calls and classify one lookup against a
// new document with the old list.
func (s *Service) Snapshot() (*intent.Document, *Matcher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doc, s.matcher
}

// Events is the SSE-bound stream (drops when nobody consumes, like the
// engine's).
func (s *Service) Events() <-chan Event { return s.events }

func (s *Service) emit(ev Event) {
	select {
	case s.events <- ev:
	default:
	}
}

// Rows is the feeds table, for the Protect view (reconcile.FeedsSource).
func (s *Service) Rows(ctx context.Context) ([]store.Feed, error) {
	return s.cfg.Store.Feeds.List(ctx)
}

// Addresses is one resolver source's addresses, for paramsFor
// (reconcile.FeedsSource).
func (s *Service) Addresses(key string) ([]string, error) { return s.fetcher.Load(key) }

// Enabled is what a cycle fetches: the enabled adlists — curated first, in
// catalogue order, then custom in the document's own order (decision P23) —
// then the enabled threat feeds in catalogue order (D6), and both resolver
// sources, always (decision P22). A curated row takes the catalogue's URL,
// never the document's: the API never lets a user change it and
// intent.Validate refuses a document where they differ (Task 8).
func Enabled(doc *intent.Document) []Row {
	rows := []Row{}
	if doc != nil {
		enabled := map[string]intent.Adlist{}
		var order []string
		for _, a := range doc.DNS.Adlists {
			if !a.Enabled {
				continue
			}
			enabled[a.Key] = a
			order = append(order, a.Key)
		}
		for _, e := range Adlists() {
			if _, on := enabled[e.Key]; on {
				rows = append(rows, Row{Key: e.Key, Kind: KindAdlist, URL: e.URL})
				delete(enabled, e.Key)
			}
		}
		for _, key := range order {
			if a, still := enabled[key]; still {
				rows = append(rows, Row{Key: a.Key, Kind: KindAdlist, URL: a.URL})
				delete(enabled, key)
			}
		}
		// The enabled threat feeds, in CATALOGUE order rather than the
		// document's: that order is the priority Assemble dedupes in, the
		// order the renderer emits the raw rules in, and the order
		// PatchProtect writes the document in — so reading the document's own
		// order here would let a hand-edited document change which list a
		// shared address is attributed to twice over. A curated row takes the
		// catalogue's URL, never the document's; the document has none.
		on := map[string]bool{}
		for _, f := range doc.Protect.ThreatFeeds {
			on[f.Key] = f.Enabled
		}
		for _, e := range ThreatFeeds() {
			if on[e.Key] {
				rows = append(rows, Row{Key: e.Key, Kind: KindThreat, URL: e.URL})
			}
		}
	}
	v4, v6 := Resolvers()
	return append(rows, Row{Key: v4.Key, Kind: v4.Kind, URL: v4.URL},
		Row{Key: v6.Key, Kind: v6.Kind, URL: v6.URL})
}

// Refresh runs one whole cycle now: every enabled list, one at a time, then
// the matcher rebuild and the event. A second caller while one runs gets
// ErrRefreshRunning (spec §4).
func (s *Service) Refresh(ctx context.Context) error { return s.refresh(ctx, nil) }

// RefreshKeys asks for these lists to be fetched soon — the post-apply hook's
// path, for a list that was just switched on — and returns at once, without
// touching the network (ruling R10).
//
// Returning at once is the whole point. reconcile calls this from inside the
// apply's own lifetime bracket, where ApplyState().Running is still true: a
// download there would hold the apply lock for up to FetchTimeout per list,
// so every other write would answer 409 and a reloading client would still
// say "Applying…" minutes after the router was finished with. The keys are
// queued for Run instead, which fetches them after whatever cycle is already
// in flight — which is also why a key queued mid-cycle is no longer lost to
// the cycle that happened to be running: that cycle may have started from a
// document written before the apply, so its enabled set need not contain the
// list at all.
//
// Nothing at all happens if Run is not running: the keys wait until it is.
func (s *Service) RefreshKeys(_ context.Context, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	s.queue(keys)
	select {
	case s.poked <- struct{}{}:
	default: // already signalled; takePending drains the whole set at once
	}
	return nil
}

// queue adds keys to the pending set.
func (s *Service) queue(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[string]bool{}
	}
	for _, k := range keys {
		s.pending[k] = true
	}
}

// takePending removes and returns the queued keys, in the shape refresh's
// `only` argument takes.
func (s *Service) takePending() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	only := s.pending
	s.pending = nil
	return only
}

// drainPoke fetches whatever RefreshKeys queued. It is called from Run's own
// goroutine, so the only refresh it can collide with is an explicit one
// somebody else started (the API's button); rather than drop the keys — that
// cycle may predate the apply this poke came from — it puts them back and
// waits for that cycle to finish.
func (s *Service) drainPoke(ctx context.Context) {
	for {
		only := s.takePending()
		if len(only) == 0 {
			return
		}
		err := s.refresh(ctx, only)
		if !errors.Is(err, ErrRefreshRunning) {
			if err != nil && ctx.Err() == nil {
				slog.Error("a newly switched-on list could not be fetched", "err", err)
			}
			return
		}
		keys := make([]string, 0, len(only))
		for k := range only {
			keys = append(keys, k)
		}
		s.queue(keys)
		done := s.refreshDone()
		if done == nil {
			continue // it finished while the keys were going back
		}
		select {
		case <-ctx.Done():
			return
		case <-done:
		}
	}
}

// refreshDone is a channel closed when the refresh currently running
// finishes, or nil when none is.
func (s *Service) refreshDone() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return nil
	}
	return s.idle
}

// acquire takes the refresh flag and hands back the document to work from —
// the one the cycle is to be about, read under the same lock, so an apply
// landing mid-cycle cannot swap it underneath and swapMatcher can still tell
// that it did.
func (s *Service) acquire() (*intent.Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil, ErrRefreshRunning
	}
	s.running = true
	return s.doc, nil
}

// release gives the flag back and wakes whoever waited for this cycle.
func (s *Service) release() {
	s.mu.Lock()
	s.running = false
	// Closed and replaced, so anyone waiting on the old one is released
	// and the next waiter gets a channel this cycle cannot close twice.
	close(s.idle)
	s.idle = make(chan struct{})
	s.mu.Unlock()
}

func (s *Service) refresh(ctx context.Context, only map[string]bool) error {
	doc, err := s.acquire()
	if err != nil {
		return err
	}
	defer s.release()
	return s.cycle(ctx, doc, only)
}

// Start takes the flag now and runs one whole cycle in the background, so
// POST /feeds/refresh can answer 202 immediately and answer 409 to a second
// request without a race between the two (spec §10).
//
// The cycle belongs to the service's lifetime, not to the request's (ruling
// R15). ctx is detached here rather than at the call site, so no caller can
// get that wrong; what does end the cycle early is Run's own context, and Run
// waits for the cycle before it returns. Both halves matter at shutdown: a
// refresh pressed a second before SIGTERM would otherwise go on fetching for
// up to FetchTimeout per list and write its rows into a store the daemon had
// already closed. When Run has never been called — a unit test, or a daemon
// that has not spawned it yet — the cycle simply runs to completion.
func (s *Service) Start(ctx context.Context) error {
	doc, err := s.acquire()
	if err != nil {
		return err
	}
	cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	runCtx, stopped := s.runCtx, s.stopped
	if !stopped {
		// Counted under the same lock Run's exit path takes before it waits,
		// so this can never be an Add racing that Wait.
		s.bg.Add(1)
		if runCtx == nil {
			// Run has not recorded a context yet, so there is nothing to hang
			// an AfterFunc on. The cancel is left here and Run adopts it at
			// its first statement (m3a.md:414-417, P23), which is what ties a
			// refresh that beat Run to the daemon's shutdown instead of to
			// nothing at all. Done under the same lock runCtx was read under,
			// so a Run starting in between cannot miss it.
			s.preRun = append(s.preRun, cancel)
		}
	}
	s.mu.Unlock()
	if stopped {
		cancel()
		s.release()
		return ErrStopping
	}
	stop := func() bool { return false }
	if runCtx != nil {
		stop = context.AfterFunc(runCtx, cancel)
	}
	go func() {
		defer s.bg.Done()
		defer s.release()
		defer cancel()
		defer stop() // the registration on runCtx, which cancel does not undo
		if err := s.cycle(cctx, doc, nil); err != nil && cctx.Err() == nil {
			slog.Error("a list refresh failed", "err", err)
		}
	}()
	return nil
}

// cycle is one whole refresh, with the flag already held: forget the lists
// nobody wants, fetch the rest one at a time, then rebuild the matcher and
// publish the counts. doc is the document the cycle started from and only is
// the poke's key set, or nil for all of them.
func (s *Service) cycle(ctx context.Context, doc *intent.Document, only map[string]bool) error {
	wanted := Enabled(doc)
	if err := s.forgetUnwanted(ctx, doc, wanted); err != nil {
		return err
	}
	for _, row := range wanted {
		if only != nil && !only[row.Key] {
			continue
		}
		if err := s.fetchOne(ctx, row); err != nil {
			return err // a store failure, not a list failure: those are recorded
		}
	}
	return s.rebuild(ctx, doc, wanted)
}

// fetchOne records one list's outcome. A list that fails keeps its previous
// file, its previous count and its last_ok, and only records the error
// (spec §12) — so a store error is returned and a list error never is.
func (s *Service) fetchOne(ctx context.Context, row Row) error {
	url := row.URL
	if s.rewriteURL != nil {
		url = s.rewriteURL(row.Key, row.URL)
	}
	if err := s.cfg.Store.Feeds.Upsert(ctx, store.Feed{Key: row.Key, Kind: string(row.Kind), URL: url}); err != nil {
		return err
	}
	prev, _, err := s.cfg.Store.Feeds.Get(ctx, row.Key)
	if err != nil {
		return err
	}
	// A 304 means "you already have it", which is only true while the file is
	// still there. A database restored without <data>/feeds — or a cleaned-up
	// data directory — would otherwise keep the validators, keep being told
	// 304, and never recreate the file (spec §7): the matcher would lose the
	// list silently, and the next apply would empty aw-doh-resolvers while the
	// screen still reported a healthy source.
	//
	// The previous count goes with them, for the same reason: decision 7's
	// drop rule exists to protect the file that is already on disk, and when
	// there is none left to protect a source that has genuinely shrunk would
	// otherwise be refused for ever and leave aw-doh-resolvers empty.
	etag, lastMod, prevEntries := prev.ETag, prev.LastModified, prev.Entries
	if _, serr := os.Stat(s.fetcher.Path(row.Key)); serr != nil {
		etag, lastMod, prevEntries = "", "", 0
	}
	res := s.fetcher.Fetch(ctx, Row{Key: row.Key, Kind: row.Kind, URL: url,
		ETag: etag, LastModified: lastMod, PrevEntries: prevEntries})
	now := s.cfg.Now()
	switch {
	case res.Err != nil:
		// The row gets the sentence a household reads (spec §12); the error
		// itself — which carries the address, and on a custom list whatever
		// its query string holds — stays in the log, at debug. A cancelled
		// context is a shutdown rather than a list having a bad day, so it
		// does not warn once per list on the way out.
		reason := FailureSentence(res.Err)
		if ctx.Err() == nil {
			slog.Warn("a list could not be fetched", "list", row.Key, "reason", reason)
		}
		slog.Debug("the list fetch failed", "list", row.Key, "err", res.Err)
		return s.cfg.Store.Feeds.SetError(ctx, row.Key, now, reason)
	case res.NotModified:
		return s.cfg.Store.Feeds.Touch(ctx, row.Key, now)
	default:
		// The feeds table has no column for the format (spec §7), so this log
		// line is the only place the sniffed format is observable in
		// production — and a list that changed format is worth being able to
		// see.
		slog.Debug("a list was fetched", "list", row.Key, "format", res.Format, "entries", res.Entries)
		return s.cfg.Store.Feeds.SetFetched(ctx, row.Key, now, res.Entries, res.ETag, res.LastModified)
	}
}

// forgetUnwanted drops the row and the file of a list nobody subscribes to
// any more, so a removed custom list stops costing disk and stops matching.
//
// A nil document is "nothing has been applied yet", not "this household
// wants no lists": without the guard, one cycle before the first apply — or
// after a document that could not be read — would delete every list the
// router is currently using, and the next cycle would have to fetch them all
// again.
func (s *Service) forgetUnwanted(ctx context.Context, doc *intent.Document, wanted []Row) error {
	if doc == nil {
		return nil
	}
	keep := map[string]bool{}
	for _, r := range wanted {
		keep[r.Key] = true
	}
	rows, err := s.cfg.Store.Feeds.List(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if keep[r.Key] {
			continue
		}
		if err := s.cfg.Store.Feeds.Delete(ctx, r.Key); err != nil {
			return err
		}
		if err := os.Remove(s.fetcher.Path(r.Key)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// rebuild builds a fresh matcher from what is on disk now, in the same order
// the renderer emits the adlist rows in, and publishes the cycle's counts.
// doc is the document the cycle started from, so swapMatcher can tell whether
// an apply overtook it.
func (s *Service) rebuild(ctx context.Context, doc *intent.Document, wanted []Row) error {
	var lists []ListFile
	sum := Summary{At: s.cfg.Now()}
	for _, row := range wanted {
		names, err := s.fetcher.Load(row.Key)
		if err != nil {
			return err
		}
		state := RowState{Key: row.Key, Entries: len(names)}
		if f, ok, err := s.cfg.Store.Feeds.Get(ctx, row.Key); err != nil {
			return err
		} else if ok {
			state.Entries, state.LastFetch, state.Error = f.Entries, f.LastFetch, f.Error
		}
		switch row.Kind {
		case KindAdlist:
			lists = append(lists, ListFile{Key: row.Key, Names: names})
			sum.Lists = append(sum.Lists, state)
		case KindThreat:
			sum.Threats = append(sum.Threats, state)
		case KindResolversV4:
			sum.V4Entries = len(names)
		case KindResolversV6:
			sum.V6Entries = len(names)
		}
	}
	s.swapMatcher(doc, NewMatcher(lists))

	// The assembly is built from the files that are on disk NOW and from the
	// document this cycle started from, so a cycle that fetched nothing still
	// produces one — which is the whole point of the trigger: a router that
	// rebooted has empty lists and no file changed.
	hostIP := ""
	if s.cfg.HostIP != nil {
		hostIP = s.cfg.HostIP()
	}
	a := Assemble(doc, s.fetcher.Load, hostIP)
	sum.Budget.Used, sum.Budget.Max = a.Budget.Used, a.Budget.Max
	s.mu.Lock()
	s.assembly = &a
	s.mu.Unlock()
	s.emit(Event{Name: "protect", Data: sum})
	// Last, and outside the lock: the hook takes the manager's apply hold and
	// talks to the router, which must not happen with this service's own
	// mutex held. It is called after the event so a screen that re-reads on
	// "protect" sees the fetch results even if the sync then takes minutes.
	if s.cfg.AfterCycle != nil {
		s.cfg.AfterCycle(&a)
	}
	return nil
}

// Run fetches once the gate opens and then every Interval, until ctx is done.
// Both fetch points wait for a managed router (decision P30); the first waits
// on the short probe rather than on the six-hour ticker (ruling R7).
func (s *Service) Run(ctx context.Context) {
	// Recorded first, so a cycle Start puts in the background from here on is
	// cancelled when this context ends; and joined last, so this never returns
	// while one is still writing (ruling R15). The daemon closes the store as
	// soon as Run returns, which is what both halves are for.
	s.mu.Lock()
	s.runCtx, s.stopped = ctx, false
	preRun := s.preRun
	s.preRun = nil
	s.mu.Unlock()
	// A cycle that beat this statement had no context to be cancelled by
	// (m3a.md:414-417); it gets this one now, so shutdown stops it instead of
	// waiting out FetchTimeout for every list it is still fetching. An
	// AfterFunc for a cycle that has already finished calls a cancel that does
	// nothing, which is why the list needs no pruning.
	for _, cancel := range preRun {
		context.AfterFunc(ctx, cancel)
	}
	defer func() {
		s.mu.Lock()
		s.stopped = true // nothing new may be counted past this point
		s.mu.Unlock()
		s.bg.Wait()
	}()
	if !s.waitUntilReady(ctx) {
		return
	}
	if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
		slog.Error("the first list refresh failed", "err", err)
	}
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.poked:
			// Never gated on Ready: a poke only exists because an apply just
			// succeeded, so there is certainly a router (decision P30's
			// "an explicit Refresh or RefreshKeys is never gated").
			s.drainPoke(ctx)
		case <-t.C:
			if !s.ready() {
				continue
			}
			if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
				slog.Error("a list refresh failed", "err", err)
			}
		}
	}
}

func (s *Service) ready() bool { return s.cfg.Ready == nil || s.cfg.Ready() }

// waitUntilReady blocks until the gate opens, asking again every
// ProbeInterval; it reports false only when ctx ended first. The first cycle
// waits on this rather than on the six-hour ticker (ruling R7) because a
// router adopted minutes after the daemon started would otherwise spend up to
// six hours with no lists and an empty aw-doh-resolvers — which is the very
// wait decision P22 exists to remove.
func (s *Service) waitUntilReady(ctx context.Context) bool {
	if s.ready() {
		return true
	}
	t := time.NewTicker(s.cfg.ProbeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			if s.ready() {
				return true
			}
		}
	}
}

// SlugKey turns a typed list name into a key: lower case, anything outside
// [a-z0-9] collapsed to a hyphen, trimmed, clipped to 32 characters, and
// suffixed on a collision (decision P16). The key is what becomes
// comment=aw:dns:adlist:<key> on the router, so it is immutable afterwards.
func SlugKey(name string, taken map[string]bool) string {
	var b strings.Builder
	lastDash := true // leading hyphens are trimmed by construction
	for _, r := range strings.ToLower(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 32 {
		slug = strings.Trim(slug[:32], "-")
	}
	if slug == "" {
		slug = "list"
	}
	if !taken[slug] {
		return slug
	}
	for n := 2; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		base := slug
		if len(base)+len(suffix) > 32 {
			base = strings.Trim(base[:32-len(suffix)], "-")
		}
		if candidate := base + suffix; !taken[candidate] {
			return candidate
		}
	}
}
