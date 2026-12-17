package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// safeSearchNames are the names the renderer rewrites with a CNAME when safe
// search is on (internal/render/dns.go's safeSearchEntries). engine must not
// import render (master §4.3), so the table is written out here and
// dns_safesearch_test.go fails the build if the two ever disagree.
var safeSearchNames = []string{
	"www.google.com",
	"www.youtube.com",
	"m.youtube.com",
	"youtubei.googleapis.com",
	"youtube.googleapis.com",
	"www.youtube-nocookie.com",
	"www.bing.com",
	"duckduckgo.com",
}

// The list keys the classifier invents for the intent-driven verdicts. A
// real adlist's key is its own; these are not lists: the household's own two
// lists of names, safe search, the Private Relay rows, and a rule, whose key
// follows the prefix (the same "rule:<key>" its counter carries).
const (
	listKeyAllowedDomain = "allowed-domain"
	listKeyBlockedDomain = "blocked-domain"
	listKeySafeSearch    = "safe-search"
	listKeyPrivateRelay  = "private-relay"
	listKeyRulePrefix    = "rule:"
)

// Verdict classifies one queried name against the applied intent and the
// host's copies of the enabled lists, by spec §6's precedence: the first rule
// that applies decides, and nothing after it is consulted. Rules 3a and 3b
// (finding 33) are the renderer's other static rows, which answer before any
// adlist does: a rule's own lookup row, and the two Private Relay names.
//
// Case is not uniform across the rules, and deliberately so (decision P6).
// Rule 4 is the ROUTER's rule, which the CHR spike settled as an exact,
// case-sensitive comparison with no subdomain clause (D9), and the queried
// name reaches it exactly as the router logged it. Rules 1, 2, 3, 3a, 3b and
// 5 read the INTENT's own entries, which intent.Validate stores lower-case
// (spec §8) and which DNS static records treat case-insensitively by
// standard, so they compare with EqualFold. RouterOS's own static-record case
// behaviour has not been measured; it is recorded as a bench
// check.
func Verdict(doc *intent.Document, m *feeds.Matcher, name string) (verdict, listKey string) {
	if doc == nil || name == "" {
		return "allowed", ""
	}
	// 1 — a name the router answers from its own table.
	for _, r := range doc.DNS.LocalRecords {
		if strings.EqualFold(r.Name, name) {
			return "local", ""
		}
	}
	// 2 — the household's allowed list, subdomains only when the entry says
	// so, because that is exactly when the renderer writes match-subdomain.
	// The entries PatchProtect creates say so (P29); an imported document's
	// may not, and the log must not claim a forwarding the router never made.
	for _, d := range doc.DNS.AllowedDomains {
		if covers(d.Domain, name, d.IncludeSubdomains) {
			return "allowed", listKeyAllowedDomain
		}
	}
	// 3 — the household's blocked list, by the same rule.
	for _, d := range doc.DNS.BlockedDomains {
		if covers(d.Domain, name, d.IncludeSubdomains) {
			return "blocked", listKeyBlockedDomain
		}
	}
	// 3a — an enabled rule's own lookup row, which is the renderer's choice
	// (intent.Rule.LookupRow). A refusal is the rule's block. A forward
	// resolves the name past any adlist: an allow rule's is the rule's, and a
	// block's is not a refusal, because the firewall's drop is what blocks,
	// and the Rules screen counts that.
	for i := range doc.Rules {
		r := &doc.Rules[i]
		if !r.Enabled || !covers(r.Target.Value, name, r.Target.IncludeSubdomains) {
			continue
		}
		switch r.LookupRow() {
		case intent.LookupRefuse:
			return "blocked", listKeyRulePrefix + r.Key
		case intent.LookupForward:
			if r.Action == "allow" {
				return "allowed", listKeyRulePrefix + r.Key
			}
			return "allowed", ""
		}
	}
	// 3b — the Private Relay rows the renderer writes (intent.DNS's
	// PrivateRelayRows): a relay name, or a subdomain of one, is blocked,
	// and a name the household lists exactly never got such a row.
	for _, relay := range doc.DNS.PrivateRelayRows() {
		if covers(relay, name, true) {
			return "blocked", listKeyPrivateRelay
		}
	}
	// 4 — an enabled adlist, exactly and case-sensitively. The matcher may
	// still hold a list the document has since switched off, so the document
	// is what decides whether a hit counts.
	if key, hit := m.Match(name); hit {
		for _, a := range doc.DNS.Adlists {
			if a.Key == key && a.Enabled {
				return "blocked", key
			}
		}
	}
	// 5 — safe search rewrote it.
	if doc.DNS.SafeSearch.Enabled {
		for _, n := range safeSearchNames {
			if strings.EqualFold(n, name) {
				return "rewritten", listKeySafeSearch
			}
		}
	}
	// 6 — nothing had anything to say about it.
	return "allowed", ""
}

// covers reports whether entry matches name: exactly, or — when subdomains
// count — as a parent of it. "ads.example.com" covers "x.ads.example.com" but
// never "notads.example.com", which is why the dot is part of the suffix.
// Case-insensitive, because every caller is one of the intent's own entries.
func covers(entry, name string, subdomains bool) bool {
	if entry == "" {
		return false
	}
	if strings.EqualFold(entry, name) {
		return true
	}
	if !subdomains || len(name) <= len(entry)+1 {
		return false
	}
	return strings.EqualFold(name[len(name)-len(entry)-1:], "."+entry)
}

// DNSLogConfig wires the query log. Matcher and Doc are functions rather than
// values because both are replaced underneath a running log: the matcher
// after every fetch, the document after every apply.
type DNSLogConfig struct {
	Store *store.Store
	// Snapshot is the applied document and the matcher built for it, read
	// together under the feeds service's own lock. The two go in together
	// (feeds.Service.SetIntent), so reading them through two seams gives that
	// atomicity back up: an apply landing between the two reads classifies one
	// query against a new document and an old matcher. When it is nil, the
	// Matcher/Doc pair below is used instead, which is what a unit test that
	// only has one of them wants.
	Snapshot func() (*intent.Document, *feeds.Matcher)
	Matcher  func() *feeds.Matcher
	Doc      func() *intent.Document
	Now      func() time.Time
	// Attr is the shared device-attribution cache (decision P8). Nil builds
	// one of this log's own, which is what a unit test that only has a store
	// wants; cmd/amberwalld hands the engine's, so the query log and the hits
	// log answer "which device was this?" from one cache.
	Attr *Attribution
	// Answers is the destination-naming cache (M3c spec §6). Nil feeds
	// nothing, which is what every M3a test wants.
	Answers *Answers
	Enabled bool
	// OnDisabled runs when the log is switched off — under writeMu, before
	// the rows are deleted — so whoever learned from the log forgets it: the
	// answer cache and the usage unit's labels (M3c D7). Nil: nothing else
	// learned from it.
	OnDisabled      func()
	RawRetention    time.Duration
	RollupRetention time.Duration
}

// DNSLog turns the dns topic into rows in dns_queries (spec §6). Observe is
// called from the single serve-loop goroutine; everything else may be called
// from any.
type DNSLog struct {
	cfg DNSLogConfig

	// writeMu serialises the log's OWN writes and nothing else: one Flush at a
	// time, one fold at a time, and SetEnabled's delete never lands inside
	// either — without it, a chunk written after the delete, or a fold racing
	// it, could survive the switch going off, which is a row stored with the
	// log off (spec §6). That is the whole of its guarantee. It is not a lock
	// on the database: Observe never takes it, so the shared cache's read can
	// still queue behind whatever the single SQLite connection is busy with,
	// and how long that can be is what maxBatch bounds rather than this. Lock
	// order is always writeMu → mu; nothing holds mu while taking writeMu.
	writeMu sync.Mutex

	mu sync.Mutex
	// lastDropLog is when the caps last said they were dropping lookups. A
	// burst that overruns one does so thousands of times a second.
	lastDropLog time.Time

	enabled bool
	// pending is every query waiting for its answer, oldest first; byID is the
	// same rows indexed by the id a done line pairs on. buffer is what is
	// settled and not yet written.
	pending     []*pendingRow
	byID        map[int]*pendingRow
	buffer      []store.DNSQuery
	failedTicks int
	batches     int // transactions the flush has written (test seam)
	stats       DNSLogStats
}

// NewDNSLog builds the log. It writes nothing until Observe is called.
func NewDNSLog(cfg DNSLogConfig) *DNSLog {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RawRetention == 0 {
		cfg.RawRetention = time.Duration(store.DefaultQueryLogRetentionDays) * 24 * time.Hour
	}
	if cfg.RollupRetention == 0 {
		cfg.RollupRetention = time.Duration(store.DefaultRollupRetentionDays) * 24 * time.Hour
	}
	if cfg.Attr == nil {
		cfg.Attr = NewAttribution(cfg.Store, cfg.Now)
	}
	return &DNSLog{cfg: cfg, enabled: cfg.Enabled, byID: map[int]*pendingRow{}}
}

// doc is the applied document, or nil before one exists.
func (l *DNSLog) doc() *intent.Document {
	if l.cfg.Doc == nil {
		return nil
	}
	return l.cfg.Doc()
}

// matcher is the current matcher, or nil before the first fetch.
func (l *DNSLog) matcher() *feeds.Matcher {
	if l.cfg.Matcher == nil {
		return nil
	}
	return l.cfg.Matcher()
}

// snapshot is what one query is classified against: the document and the
// matcher as one reading, when the wiring offers that, and the two separate
// seams otherwise.
func (l *DNSLog) snapshot() (*intent.Document, *feeds.Matcher) {
	if l.cfg.Snapshot != nil {
		return l.cfg.Snapshot()
	}
	return l.doc(), l.matcher()
}

// deviceFor, attrLookups and attrEntries are this log's own tests' seams. The
// cache itself is the engine's one shared value (decision P8), so each of
// these is one line onto it.
func (l *DNSLog) deviceFor(ctx context.Context, ip string, at time.Time) *int64 {
	return l.cfg.Attr.DeviceFor(ctx, ip, at)
}

// attrLookups is how many times the cache actually asked the database.
func (l *DNSLog) attrLookups() int { return l.cfg.Attr.lookupCount() }

// attrEntries is how many keys the cache holds.
func (l *DNSLog) attrEntries() int { return l.cfg.Attr.entryCount() }

// noteDropLocked counts lookups the caps have dropped and says so at most once
// a minute — the same rate the third loss path (a minute of failed writes)
// speaks at. Called with mu held.
func (l *DNSLog) noteDropLocked(why string, n int) {
	l.stats.Dropped += n
	now := l.cfg.Now()
	if !l.lastDropLog.IsZero() && now.Sub(l.lastDropLog) < time.Minute {
		return
	}
	l.lastDropLog = now
	slog.Warn("lookups were dropped", "why", why, "dropped so far", l.stats.Dropped)
}

// The query log's own constants (spec §6, decisions P11 and P12).
const (
	// FlushInterval is how often the buffer is written, in a transaction (or,
	// for a backlog, in maxBatch-sized transactions).
	FlushInterval = time.Second
	// PairWindow is how long a query waits for its answer. Past it, the row
	// is written with no outcome: the lookup happened, which is what the log
	// is for, and the outcome never changes the verdict.
	PairWindow = 5 * time.Second
	// maxPending bounds the pairing map. A router that logs queries and never
	// their answers must cost memory in proportion to PairWindow, not to
	// uptime.
	maxPending = 4096
	// maxBuffer bounds unwritten rows: the receiver admits 50 lines a second,
	// so this is about 400 seconds of a saturated network.
	maxBuffer = 20000
	// maxFailedTicks is spec §6's sixty: a minute of failed writes, after
	// which the buffer is dropped and counted rather than held forever.
	maxFailedTicks = 60
	// maxBatch bounds ONE transaction. store.Open keeps a single SQLite
	// connection (SetMaxOpenConns(1)) and InsertBatch holds it from BEGIN to
	// COMMIT, so a whole maxBuffer flush in one statement would lock every
	// reader — the dashboard, the log screen, the poller — out of the
	// database for its duration. A normal second is about 50 rows and never
	// reaches this; a backlog (the minute of failed ticks above, or a burst)
	// is written as several transactions on the same tick instead, each of
	// which the rest of the daemon can slip between.
	maxBatch = 2000
)

// pendingRow is one query waiting for its answer.
type pendingRow struct {
	id    int
	local bool // the router's own lookup: paired, counted, never written
	row   store.DNSQuery
	// seen is when this log took the line in, beside row.At, the line's own
	// time. The receiver dates every line by its arrival (launch-safety spec
	// S2), so the two agree; settling is still measured on seen, which no
	// line can move: a line dated ahead would otherwise never age out of the
	// pending list, and it would leave through the cap as a silent drop
	// instead; one dated behind would settle on the first flush. Pairing uses
	// row.At, which both sides of a pair carry.
	seen time.Time
}

// DNSLogStats is what the log has and has lost. Dropped is spec §6's
// DroppedQueries; Local counts the router's own lookups, which are paired so
// their answers cannot be mispaired but are never attributed to anybody.
type DNSLogStats struct {
	Buffered int
	Dropped  int
	Local    int
}

// Observe takes one syslog line. It reports whether the line has an owner
// here: false sends it to the raw ring exactly as before, which is what an
// unparseable dns line and every other topic get.
func (l *DNSLog) Observe(ctx context.Context, line collect.SyslogLine) bool {
	if line.DNS == nil {
		return false
	}
	if !l.IsEnabled() {
		// The router keeps sending the topic (nothing about it is unrendered
		// when the log goes off, spec §6); it is discarded here, before the
		// parser's work is used.
		return true
	}
	obs := line.DNS
	seen := l.cfg.Now()
	switch obs.Kind {
	case collect.DNSKindLocal:
		l.mu.Lock()
		l.stats.Local++
		l.addPendingLocked(&pendingRow{id: obs.ID, local: true, seen: seen, row: store.DNSQuery{At: line.At}})
		l.mu.Unlock()
	case collect.DNSKindQuery:
		doc, m := l.snapshot()
		verdict, listKey := Verdict(doc, m, obs.Name)
		row := store.DNSQuery{At: line.At, ClientIP: obs.ClientIP, Name: obs.Name,
			QType: obs.QType, Verdict: verdict, ListKey: listKey}
		// Attribution reads the database, so it happens here rather than
		// under the lock.
		row.DeviceID = l.cfg.Attr.DeviceFor(ctx, obs.ClientIP, line.At)
		l.mu.Lock()
		l.addPendingLocked(&pendingRow{id: obs.ID, seen: seen, row: row})
		l.mu.Unlock()
	case collect.DNSKindDone:
		l.mu.Lock()
		p, ok := l.byID[obs.ID]
		if ok && line.At.Sub(p.row.At) <= PairWindow {
			p.row.Outcome = obs.Outcome
			delete(l.byID, obs.ID)
		} else {
			ok = false
		}
		// The answer cache is fed here, at the pairing (P11): one address
		// per query, for a query somebody owned. Read under the lock,
		// noted outside it — the cache has a lock of its own.
		var feedDevice int64
		var feedName string
		if ok && !p.local && p.row.DeviceID != nil && obs.Address != "" {
			feedDevice, feedName = *p.row.DeviceID, p.row.Name
		}
		l.mu.Unlock()
		// A done line for an id nobody is waiting on is dropped: the query
		// was never seen, or it is older than the window, or it settled and
		// was written on an earlier tick. Guessing which row it belongs to
		// would put an outcome on somebody else's lookup, and spec §6 allows
		// the outcome to be missing — it never changes the verdict.
		if feedDevice != 0 && l.cfg.Answers != nil {
			if addr, err := netip.ParseAddr(obs.Address); err == nil {
				l.cfg.Answers.Note(feedDevice, addr, feedName, line.At)
			}
		}
	}
	return true
}

// addPendingLocked appends one query and keeps the map bounded. An id that is
// already pending has wrapped: the newest query owns it, and the older row
// keeps whatever outcome it has (spec §6, "ids wrap").
func (l *DNSLog) addPendingLocked(p *pendingRow) {
	if !l.enabled {
		// The switch moved while this line was in flight. Observe reads it
		// once and then spends a Verdict and an owner lookup — a database
		// read that queues behind the switch's own delete on the single
		// connection — before arriving here, and a row admitted now would be
		// appended to the pending list SetEnabled has just emptied and
		// written by the next flush. That is a row stored after the log was
		// switched off, which is exactly what spec §6 says cannot happen.
		// enabled is written under mu, so this one check closes the window
		// for every arm of Observe.
		return
	}
	if len(l.pending) >= maxPending {
		// Oldest first, which is also the one closest to leaving anyway.
		dropped := l.pending[0]
		l.pending = l.pending[1:]
		if cur, ok := l.byID[dropped.id]; ok && cur == dropped {
			delete(l.byID, dropped.id)
		}
		if !dropped.local {
			l.noteDropLocked("the pairing list is full", 1)
		}
	}
	l.pending = append(l.pending, p)
	l.byID[p.id] = p
}

// Flush writes everything that is settled — answered, or older than
// PairWindow — in transactions of at most maxBatch rows. A failure keeps the
// buffer for the next tick and, after maxFailedTicks of them, drops it and
// counts what was lost.
func (l *DNSLog) Flush(ctx context.Context) {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()

	now := l.cfg.Now()
	l.mu.Lock()
	l.buffer = append(l.buffer, l.settledLocked(now)...)
	if over := len(l.buffer) - maxBuffer; over > 0 {
		l.buffer = l.buffer[over:]
		l.noteDropLocked("the unwritten buffer is full", over)
	}
	waiting := len(l.buffer)
	l.mu.Unlock()
	if waiting == 0 {
		// Nothing to write is not a failed tick: the counter is untouched.
		return
	}
	for {
		l.mu.Lock()
		// The length is read afresh on every chunk rather than assumed. With
		// writeMu held, SetEnabled(false) cannot land in the middle of this
		// loop and nothing else appends to the buffer, so it cannot actually
		// shrink here — this is a belt kept deliberately, so that a future
		// writer of the buffer cannot turn a missed assumption into a slice
		// past the end on the serve loop's own goroutine.
		n := min(len(l.buffer), maxBatch)
		var batch []store.DNSQuery
		if n > 0 {
			batch = append(batch, l.buffer[:n]...)
		}
		l.mu.Unlock()
		if n == 0 {
			break
		}
		if err := l.cfg.Store.DNS.InsertBatch(ctx, batch); err != nil {
			l.mu.Lock()
			l.failedTicks++
			if l.failedTicks >= maxFailedTicks {
				l.stats.Dropped += len(l.buffer)
				l.buffer = nil
				l.failedTicks = 0
				slog.Error("the lookup log could not be written for a minute; what was buffered has been dropped", "err", err)
			}
			l.mu.Unlock()
			// The rest of the buffer waits for the next tick: a store that
			// just refused one transaction will refuse the next one too. The
			// counter is per TICK, not per transaction — a chunk that
			// committed before this one failed does not reset it, or a store
			// that can write a little and no more would hold the buffer for
			// ever, which is the one thing maxFailedTicks exists to stop.
			return
		}
		l.mu.Lock()
		l.batches++
		// Only the rows that were written. Slicing past the end would panic
		// on the serve loop's own goroutine, so the length is checked.
		if len(l.buffer) >= n {
			l.buffer = l.buffer[n:]
		} else {
			l.buffer = nil
		}
		l.mu.Unlock()
	}
	l.mu.Lock()
	l.failedTicks = 0
	l.mu.Unlock()
}

// settledLocked moves every finished query out of the pending list.
func (l *DNSLog) settledLocked(now time.Time) []store.DNSQuery {
	var ready []store.DNSQuery
	keep := l.pending[:0:0]
	for _, p := range l.pending {
		// Measured on this log's own receipt time, not on the line's (see
		// pendingRow.seen).
		if p.row.Outcome == "" && now.Sub(p.seen) < PairWindow {
			keep = append(keep, p)
			continue
		}
		if cur, ok := l.byID[p.id]; ok && cur == p {
			delete(l.byID, p.id)
		}
		if !p.local {
			ready = append(ready, p.row)
		}
	}
	l.pending = keep
	return ready
}

// Fold rolls [start, next) into dns_1h under the log's own write lock (P7):
// SetEnabled(false)'s delete cannot land between the fold's read and its
// write, which is the one thing writeMu exists to rule out. The rollup
// scheduler decides WHEN — it keeps the mark and the lag — and this only
// knows how. Running the same hour twice replaces the row (store's own
// upsert), so a fold repeated after a lost mark is harmless.
func (l *DNSLog) Fold(ctx context.Context, start, next time.Time) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.cfg.Store.DNS.Rollup(ctx, start, next)
}

// Prune drops raw rows and rollups past their retention, each read live
// from its setting at every call (ruling R12) with the configured value as
// the fallback. Both prunes run whatever the other did and the errors are
// joined: a rollup prune that fails must not keep dns_queries, the largest
// thing Amberwall stores, from being trimmed. Neither takes writeMu: a prune
// deletes rows the switch would delete anyway, it is idempotent, and it runs
// in chunks precisely so it holds nothing for long.
func (l *DNSLog) Prune(ctx context.Context, now time.Time) error {
	rawRetention := l.retention(ctx, store.SettingDNSQueryLogRetentionDays, l.cfg.RawRetention)
	rollupRetention := l.retention(ctx, store.SettingDNSRollupRetentionDays, l.cfg.RollupRetention)
	return errors.Join(
		l.cfg.Store.DNS.PruneRaw(ctx, now.Add(-rawRetention)),
		l.cfg.Store.DNS.PruneRollups(ctx, now.Add(-rollupRetention)))
}

// retention answers one of the two prune cutoffs (spec §6/§7, ruling R12):
// the household's own setting when it is there and parses as a positive
// number of days — mirroring the Protect screen's own parsing
// (manager_protect.go's logView, "n > 0") — else the config value NewDNSLog
// defaulted from store.Default*Days. Read live at every hour boundary rather
// than only once at construction, so a household that changes the retention
// via PATCH /protect/log sees it take effect on the next hour rather than
// only after a restart. A read error falls back the same way; it is logged
// at debug rather than warn, because the scheduler still has an hour's work
// to do either way and the fallback is a normal, working value, not a
// degraded one.
func (l *DNSLog) retention(ctx context.Context, key string, fallback time.Duration) time.Duration {
	raw, ok, err := l.cfg.Store.Settings.Get(ctx, key)
	if err != nil {
		slog.Debug("a retention setting could not be read; using the configured value", "key", key, "err", err)
		return fallback
	}
	if !ok {
		return fallback
	}
	if n, cerr := strconv.Atoi(raw); cerr == nil && n > 0 {
		return time.Duration(n) * 24 * time.Hour
	}
	return fallback
}

// Run is the log's own ticker: the one-second flush, and nothing else. The
// hourly fold and the two retention prunes moved to the rollup scheduler
// (P7), which is the one place that decides when a period is settled.
func (l *DNSLog) Run(ctx context.Context) {
	t := time.NewTicker(FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// One last flush on the way out, so a clean shutdown does not
			// lose the last second of the log. It writes the SETTLED rows
			// only: a query still inside PairWindow is waiting for an answer
			// that is not coming now, and up to five seconds of lookups go
			// with the process. Writing them with a null outcome instead
			// would be a second, shutdown-only path through settledLocked for
			// five seconds of a household's history — the cost is named here
			// rather than paid there.
			l.Flush(context.WithoutCancel(ctx))
			return
		case <-t.C:
			l.Flush(ctx)
		}
	}
}

// SetEnabled moves the switch. Off stops the buffer, forgets what was in it
// and deletes what is already stored — spec §6's one call, in that order, so
// no row can come back after the switch has answered. The manager's
// PATCH /protect/log deletes as well (reconcile.SetQueryLog, D3) and
// DNSRepo.DeleteAll is idempotent; doing it here too means every caller of
// the switch gets §6's promise, not only that one route.
func (l *DNSLog) SetEnabled(ctx context.Context, on bool) error {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	l.mu.Lock()
	l.enabled = on
	if !on {
		l.pending, l.buffer, l.byID = nil, nil, map[int]*pendingRow{}
		// The minute of failed writes belongs to a run of the log, not to the
		// process: a log switched off after forty failed ticks and back on
		// gets its whole minute again, rather than dropping its first buffer
		// after twenty.
		l.failedTicks = 0
	}
	l.mu.Unlock()
	if on {
		return nil
	}
	if l.cfg.OnDisabled != nil {
		l.cfg.OnDisabled()
	}
	// Under writeMu, so no flush is halfway through writing rows this delete
	// would then miss.
	return l.cfg.Store.DNS.DeleteAll(ctx)
}

// IsEnabled reports the switch.
func (l *DNSLog) IsEnabled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enabled
}

// Stats is what the log holds and what it has lost.
func (l *DNSLog) Stats() DNSLogStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.stats
	s.Buffered = len(l.buffer)
	return s
}

// flushBatches is how many transactions the flush has written; the batch
// bound's own test reads it.
func (l *DNSLog) flushBatches() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.batches
}
