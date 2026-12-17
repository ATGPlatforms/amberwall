// Package engine turns collect Observations into devices, presence, metrics
// and alarms (master §8.3/8.4/8.6; M1 design §5). Process is called from a
// single goroutine (the serve loop); Status and Events are safe from any.
package engine

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Config tunes the engine; zero values take the design defaults.
type Config struct {
	OnlineWindow   time.Duration // presence: seen within → online (default 60 s)
	OfflineAfter   time.Duration // presence: unseen for → offline (default 5 min)
	WANDownAfter   time.Duration // wan bad for → wan_down (default 30 s)
	GapAfter       time.Duration // no successful poll for → telemetry_gap (default 2 min)
	SyslogGapAfter time.Duration // no syslog line for → telemetry_gap, source syslog (default 15 min)
	SyslogKeep     int           // raw syslog ring size for M3's parsers (default 10 000)
	// RadioFailedAfter is how long a radio must stay failed before it
	// raises radio_failed (default 2 min).
	RadioFailedAfter time.Duration

	// OnReboot fires when a resource poll sees the router's uptime fall.
	// cmd/amberwalld wires it to the list sync's Poke, because dynamic
	// address-list rows do not survive a reboot (spec §5). The "system
	// started" syslog line does not fire it: anyone on the LAN can send that
	// line, so it is a timeline event only (launch-safety spec S2).
	//
	// It is always called OUTSIDE the engine's lock: Poke can reach the
	// manager's own lock through ApplyFinished, and a hook called under e.mu
	// would make a lock-order pair out of two packages that otherwise share
	// nothing.
	OnReboot func()

	// ResumeDue fires on every Tick with the tick's own now, and resumes
	// every pause whose deadline has passed (M4a spec §6, D7: the engine's
	// tick owns resume, beside the rollup scheduler). cmd/amberwalld wires
	// it to reconcile.Manager.ResumeDue, which applies the reverse flip
	// through the instant path. A deadline that passed while the daemon was
	// down is resumed on the first tick after start, because the job asks
	// the table what is due rather than what has just changed.
	//
	// Like OnReboot above it is always called OUTSIDE the engine's lock: it
	// reaches the manager's own lock (StartInstant takes it, and calls back
	// through ApplyStarted/ApplyFinished), and a hook called under e.mu
	// would make a lock-order pair out of two packages that otherwise share
	// nothing.
	//
	// Nil means no resume job, which is every test here that does not assert
	// on one.
	ResumeDue func(ctx context.Context, now time.Time) error

	// RouterClient dials the configured router for engine-initiated one-off
	// reads (M4b spec §9: the update check). It dials per call — the same
	// discipline as reconcile.ManagerConfig.Client — so a re-pin or
	// reconnect is picked up automatically. Nil means no client source,
	// which is every test here that does not assert on the update check.
	RouterClient func() (routeros.Client, error)

	// LogHits reports whether the household has "Tell me about hits" on, as
	// the current version says (M5b spec §4.3). alarmForFirewall asks it
	// before raising threat_hit, so a router that still logs — not fixed
	// yet, or edited by hand — cannot notify against the household's
	// choice. The hit is recorded either way. cmd/amberwalld wires it to
	// reconcile.Manager.LogHits, which never reads the router.
	//
	// Like the hooks above it is called OUTSIDE the engine's lock. Nil means
	// on, which is every test here that does not assert on the switch.
	LogHits func(ctx context.Context) (bool, error)
}

func (c *Config) defaults() {
	if c.OnlineWindow == 0 {
		c.OnlineWindow = 60 * time.Second
	}
	if c.OfflineAfter == 0 {
		c.OfflineAfter = 5 * time.Minute
	}
	if c.WANDownAfter == 0 {
		c.WANDownAfter = 30 * time.Second
	}
	if c.GapAfter == 0 {
		c.GapAfter = 2 * time.Minute
	}
	if c.SyslogGapAfter == 0 {
		c.SyslogGapAfter = 15 * time.Minute
	}
	if c.SyslogKeep == 0 {
		c.SyslogKeep = 10000
	}
	if c.RadioFailedAfter == 0 {
		c.RadioFailedAfter = 2 * time.Minute
	}
}

// Event is pushed to the SSE layer; Name is the SSE event name.
type Event struct {
	Name string // "status" | "devices" | "alarms"
	Data any
}

// DeviceEvent is the Data of a "devices" Event.
type DeviceEvent struct {
	ID       int64  `json:"id"`
	MAC      string `json:"mac"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Vendor   string `json:"vendor"`
	Online   bool   `json:"online"`
	Kind     string `json:"kind"` // created | updated | presence
}

// WANStatus is the dashboard's Internet tile.
type WANStatus struct {
	State     string `json:"state"` // up | down | unknown
	Interface string `json:"interface"`
	RxBps     int64  `json:"rxBps"`
	TxBps     int64  `json:"txBps"`
}

// Health is the router health snapshot (filled once the resource poller runs).
type Health struct {
	CPULoad       int   `json:"cpu"`
	MemFree       int64 `json:"memFree"`
	MemTotal      int64 `json:"memTotal"`
	UptimeSeconds int64 `json:"uptimeSeconds"`
	Temperature   *int  `json:"temperature"`
}

// Status is the engine's live snapshot.
type Status struct {
	Reachable  bool      `json:"reachable"`
	LastPollAt time.Time `json:"lastPollAt"`
	WAN        WANStatus `json:"wan"`
	Health     *Health   `json:"health"`
}

type ifaceSample struct {
	at     time.Time
	rx, tx uint64
}

// Engine consumes Observations and maintains derived state.
type Engine struct {
	store  *store.Store
	cfg    Config
	events chan Event

	mu          sync.Mutex
	prevIface   map[string]ifaceSample
	lastPoll    time.Time
	wan         WANStatus
	wanAddress  string // the WAN's address as WANAddress reports it, guarded by mu like wan
	cloudName   string // the /ip/cloud poll's last dns-name, guarded by mu like wan
	wanBadSince time.Time
	wanAddrGone time.Time // when the WAN first reported no address; see noteWANAddress
	health      *Health
	prevUptime  int64
	gapOpen     bool
	// routerVersion is the RouterOS version as RouterVersion reports it,
	// guarded by mu like wan.
	routerVersion string
	// routerBoard is the board name as RouterBoard reports it, guarded by
	// mu like routerVersion.
	routerBoard string
	// lastSyslogAt is the last accepted line's arrival and syslogGapOpen the
	// syslog half of telemetry_gap (M3c spec §11, P15). The REST half above
	// keys on "telemetry"; this one on "telemetry:syslog", so both can be
	// open at once.
	lastSyslogAt  time.Time
	syslogGapOpen bool
	// seeded is whether the first Tick has read the two flags back from the
	// store's open telemetry_gap alarms (P10). They live in memory, so
	// without the seed an alarm the previous run raised is never closed by
	// the poll or the line that follows a restart (m3c.md:352-354).
	seeded bool
	// droppedPrev and droppedCur are the drop counters as of the last two
	// hourly refreshes (P12): DroppedRecently is the difference between now
	// and the older one, so a drop reads as recent for one to two hours.
	droppedPrev, droppedCur int
	droppedAt               time.Time
	// counters is the router's own rule counters, latest value per aw: key
	// (spec §7). Not a table on the host: the router owns these numbers.
	counters map[string]RuleCount

	// syslogSincePrune counts raw rows appended since the ring was last
	// trimmed (syslogPruneEvery); touched only from processSyslog, which
	// Process calls from the single serve-loop goroutine, so it needs no lock.
	syslogSincePrune int

	// dnsLog owns the dns topic (M3a). Nil until cmd/amberwalld wires one, in
	// which case every dns line goes to the raw ring exactly as it did in M2a.
	dnsLog *DNSLog
	// hitsLog owns the firewall topic (M3b). Nil until cmd/amberwalld wires
	// one, in which case those lines go to the raw ring as they always did.
	hits *HitsLog
	// attr is the one attribution cache both logs share (decision P8).
	attr *Attribution

	// usage is the accounting unit (M3c spec §5). Nil until cmd/amberwalld
	// wires one, in which case a conntrack poll is noted for reachability and
	// otherwise ignored.
	usage *Usage

	// rollups owns every fold and every setting-driven prune (spec §9). Nil
	// until cmd/amberwalld wires one, in which case nothing folds.
	rollups *Rollups

	// loginFails is the sliding ten-minute window per source that
	// login_failure_burst is raised from (spec §7). Tick drops the sources
	// whose window has run out, and it holds at most maxLoginFailSources
	// (launch-safety spec S2). loginFailsFullAt is when a Warn last said it
	// was full. Guarded by mu.
	loginFails       map[string][]time.Time
	loginFailsFullAt time.Time

	// budgetHour and budget are the alarm budget (budget.go): the hour being
	// counted, as hourBucket gives it, and each budgeted type's count in it.
	// Guarded by mu.
	budgetHour int64
	budget     map[string]*hourBudget

	// nextUpdateCheck is when the tick next runs the update check, the one
	// gate behind maybeCheckForUpdates (M4b spec §9): a day after a check
	// that got an answer, an hour after one that failed (M5c spec §5.1,
	// A11). It lives in memory like the drift manager's own daily stamp: a
	// restart, and so the zero value, means the first tick is due. Guarded
	// by mu.
	nextUpdateCheck time.Time

	// unconfirmed is each pin's unconfirmed episode, as the router trust
	// watch last reported it (M5c §3.4), keyed by collect.TrustCertificate
	// and collect.TrustHostKey: router_identity_unconfirmed is raised for
	// the certificate's while it has one, else for the host key's. It lives
	// in memory, and after a restart the first check reports again. Guarded
	// by mu.
	unconfirmed map[string]collect.RouterTrust

	// restMismatch is whether the latest failed REST call was a certificate
	// mismatch, as the router manager last reported it (M5c §3.4, ⚑6), and
	// heldAt is the last tick that held back "Lost contact" for it. Guarded
	// by mu.
	restMismatch bool
	heldAt       time.Time
	// restRefused is whether the latest failed REST call was a refused
	// password, as the router manager last reported it. Guarded by mu.
	restRefused bool

	// failedRadios is each radio the last radio read found failed, by name,
	// with when it was first read failed; radioAlarms is each radio whose
	// radio_failed alarm is open; and radiosSeeded is whether the first read
	// has read those alarms back from the store (radios.go). Guarded by mu.
	failedRadios map[string]failedRadio
	radioAlarms  map[string]bool
	radiosSeeded bool
	// radioMu is held by processRadios and ForgetRadios from start to end,
	// store calls included, so a forget never runs between a read's marking
	// an alarm due and its raising it. radiosForgotAt is when ForgetRadios
	// last ran; processRadios drops a read stamped at or before it. Lock
	// order: radioMu, then mu. radiosForgotAt is guarded by radioMu.
	radioMu        sync.Mutex
	radiosForgotAt time.Time
	// beforeRadioRaise and radioMuBusy are test seams, nil in production:
	// the first runs just before a radio's alarm is raised, the second when
	// ForgetRadios finds radioMu held and is about to wait for it.
	beforeRadioRaise func()
	radioMuBusy      func()

	// now is the engine's clock seam: real time.Now in production, an
	// injected fixed function in tests so presence staleness checks (which
	// compare an observation's own timestamp against "now") are deterministic
	// (Task 6 review, fix round 1).
	now func() time.Time
}

// New builds an Engine over st.
func New(st *store.Store, cfg Config) *Engine {
	cfg.defaults()
	return &Engine{
		store:     st,
		cfg:       cfg,
		events:    make(chan Event, 64),
		prevIface: map[string]ifaceSample{},
		wan:       WANStatus{State: "unknown"},
		now:       time.Now,
		attr:      NewAttribution(st, time.Now),

		failedRadios: map[string]failedRadio{},
		radioAlarms:  map[string]bool{},
	}
}

// SetDNSLog gives the engine the query log. Called once, before Process runs.
func (e *Engine) SetDNSLog(l *DNSLog) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dnsLog = l
}

func (e *Engine) queryLog() *DNSLog {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dnsLog
}

// SetHitsLog gives the engine the blocked-connection log. Called once, before
// Process runs.
func (e *Engine) SetHitsLog(l *HitsLog) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hits = l
}

func (e *Engine) hitsLog() *HitsLog {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.hits
}

// Attribution is the shared device-attribution cache, so cmd/amberwalld can
// hand the same one to both logs (decision P8).
func (e *Engine) Attribution() *Attribution {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.attr
}

// SetUsage gives the engine the usage unit. Called once, before Process runs.
func (e *Engine) SetUsage(u *Usage) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.usage = u
}

// Usage is the unit, for the API's status and device reads; nil before
// SetUsage.
func (e *Engine) Usage() *Usage {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.usage
}

// SetRollups gives the engine the rollup scheduler. Called once, before
// Tick runs.
func (e *Engine) SetRollups(r *Rollups) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rollups = r
}

// Rollups is the scheduler, for the health block; nil before SetRollups.
func (e *Engine) Rollups() *Rollups {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rollups
}

// Events returns the SSE-bound event stream (drops when nobody consumes).
func (e *Engine) Events() <-chan Event { return e.events }

func (e *Engine) emit(ev Event) {
	select {
	case e.events <- ev:
	default: // SSE is best-effort; never block the pipeline
	}
}

// Status returns a snapshot for /api/v1/status.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	var h *Health
	if e.health != nil {
		cp := *e.health
		h = &cp
	}
	return Status{
		Reachable:  !e.lastPoll.IsZero() && time.Since(e.lastPoll) < 30*time.Second,
		LastPollAt: e.lastPoll,
		WAN:        e.wan,
		Health:     h,
	}
}

// WANAddress is the address the WAN interface last reported, or "" when the
// router has not reported one, or has reported none for WANDownAfter. It is
// what the DHCP-client poller already fetches; nothing retained it before.
// A lease that lapses for a moment keeps its address, and a new address is
// reported at once (noteWANAddress).
func (e *Engine) WANAddress() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.wanAddress
}

// noteWANAddress keeps the address a WAN observation carries (M5c spec
// §5.2, A5). A new address is news, a lease granted or the WAN renumbered,
// and is kept at once. A disappearance is held for WANDownAfter, the hold
// wan_down already has, so a DHCP renewal that lapses for a moment does not
// flap the carrier-NAT verdict: the address goes only once the WAN has
// reported none for that long. The hold starts at the first report of none
// and ends when an address comes back. Called with e.mu held.
func (e *Engine) noteWANAddress(at time.Time, addr string) {
	if addr != "" {
		e.wanAddress, e.wanAddrGone = addr, time.Time{}
		return
	}
	if e.wanAddrGone.IsZero() {
		e.wanAddrGone = at
	}
	if at.Sub(e.wanAddrGone) >= e.cfg.WANDownAfter {
		e.wanAddress = ""
	}
}

// CloudName is the router's MikroTik DDNS name as last observed from
// /ip/cloud, or "" when none has been seen (M4b spec §7). It is what the
// cloud poller already fetches; the endpoint a cloud-mode VPN is reached at
// is built from it.
func (e *Engine) CloudName() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cloudName
}

// RouterVersion is the RouterOS version the router runs, such as "7.24.1",
// as the resource poll last reported it or Connect last read it
// (SetRouterVersion), and "" before either. The Router screen's version
// warning is made from it (launch-safety spec T11).
func (e *Engine) RouterVersion() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.routerVersion
}

// SetRouterVersion records the version a connect read from the router before
// its pollers start, so the Router screen has it from the first answer on.
// The next resource poll replaces it.
func (e *Engine) SetRouterVersion(v string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.routerVersion = v
}

// RouterBoard is the board name the router last answered — the resource
// poll's, or the one a connect read before its pollers started — and ""
// before either (Any MikroTik spec D3). The Router screen's Experimental
// line is made from it, so it describes the router that is connected.
func (e *Engine) RouterBoard() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.routerBoard
}

// SetRouterBoard records the board a connect read from the router before its
// pollers start. The next resource poll replaces it.
func (e *Engine) SetRouterBoard(b string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.routerBoard = b
}

// LastSyslogAt is when the last accepted syslog line arrived, zero before
// the first (P10: the engine keeps it, the receiver keeps counters).
func (e *Engine) LastSyslogAt() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastSyslogAt
}

// SyslogGapOpen reports whether the syslog half of telemetry_gap is open.
func (e *Engine) SyslogGapOpen() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.syslogGapOpen
}

// GapAfter is how long Amberwall goes without a successful poll before it
// says it lost contact with the router. The config never changes after New.
func (e *Engine) GapAfter() time.Duration {
	return e.cfg.GapAfter
}

// LookupStats is the lookup log's buffer and drop counters, zero without a log.
func (e *Engine) LookupStats() DNSLogStats {
	if l := e.queryLog(); l != nil {
		return l.Stats()
	}
	return DNSLogStats{}
}

// BlockedStats is the blocked-connection log's, zero without a log.
func (e *Engine) BlockedStats() HitsLogStats {
	if l := e.hitsLog(); l != nil {
		return l.Stats()
	}
	return HitsLogStats{}
}

// droppedTotal is every drop counter added up.
func (e *Engine) droppedTotal() int {
	n := e.LookupStats().Dropped + e.BlockedStats().Dropped
	if u := e.Usage(); u != nil {
		n += u.Stats().Dropped
	}
	return n
}

// DroppedRecently is how many rows the three writers have dropped since the
// hourly snapshot before last (P12).
func (e *Engine) DroppedRecently() int {
	total := e.droppedTotal()
	e.mu.Lock()
	defer e.mu.Unlock()
	return total - e.droppedPrev
}

// refreshDropped moves the two snapshots along once an hour. Called from
// Tick, never under the lock it takes.
func (e *Engine) refreshDropped(now time.Time) {
	total := e.droppedTotal()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.droppedAt.IsZero() && now.Sub(e.droppedAt) < time.Hour {
		return
	}
	e.droppedPrev, e.droppedCur, e.droppedAt = e.droppedCur, total, now
}

// Process handles one Observation. Call it from a single goroutine.
func (e *Engine) Process(ctx context.Context, obs collect.Observation) error {
	switch obs.Kind {
	case collect.KindInterfaces:
		return e.processInterfaces(ctx, obs)
	case collect.KindLeases:
		return e.processLeases(ctx, obs)
	case collect.KindResource:
		return e.processResource(ctx, obs)
	case collect.KindARP:
		return e.processARP(ctx, obs)
	case collect.KindWifi:
		return e.processWifi(ctx, obs)
	case collect.KindSyslog:
		return e.processSyslog(ctx, obs)
	case collect.KindCounters:
		return e.processCounters(ctx, obs)
	case collect.KindConntrack:
		return e.processConntrack(ctx, obs)
	case collect.KindWGPeers:
		return e.processWGPeers(ctx, obs)
	case collect.KindCloud:
		return e.processCloud(ctx, obs)
	case collect.KindRouterTrust:
		return e.processRouterTrust(ctx, obs)
	case collect.KindRESTFailure:
		e.noteRESTFailure(obs)
		return nil
	case collect.KindRadios:
		return e.processRadios(ctx, obs)
	case collect.KindPollError:
		return e.store.Events.Append(ctx, "poll_error", obs.PollError)
	default:
		return nil
	}
}

// raise records an alarm with dedupe, mirrors it to the event timeline and SSE.
func (e *Engine) raise(ctx context.Context, a store.NewAlarm) error {
	_, err := e.raiseNew(ctx, a)
	return err
}

// raiseNew is raise, and reports whether the alarm was new: false when the
// store deduped it.
func (e *Engine) raiseNew(ctx context.Context, a store.NewAlarm) (bool, error) {
	al, raised, err := e.store.Alarms.Raise(ctx, a)
	if err != nil || !raised {
		return false, err
	}
	e.emit(Event{Name: "alarms", Data: al})
	return true, e.store.Events.Append(ctx, "alarm", al)
}

// raiseUnlessSeen is raise's twin for the alarms re-evaluated at every check
// (M5c spec §5.1): the store raises nothing while the same alarm is new or
// acknowledged, so an acknowledgement lasts until the cause changes. The
// caller retires the alarms of other causes first, with
// store.AlarmsRepo.RetireExcept. What it does raise reaches SSE, a push and
// the timeline exactly as raise's does.
func (e *Engine) raiseUnlessSeen(ctx context.Context, a store.NewAlarm) error {
	al, raised, err := e.store.Alarms.RaiseUnlessSeen(ctx, a)
	if err != nil {
		return err
	}
	if !raised {
		return nil
	}
	e.emit(Event{Name: "alarms", Data: al})
	return e.store.Events.Append(ctx, "alarm", al)
}

type rateRow struct {
	iface  string
	rx, tx int64
}

func (e *Engine) processInterfaces(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	e.mu.Lock()
	wanIface := obs.WANName
	fromDHCP, hasAddr := false, true
	if obs.WAN != nil {
		wanIface, fromDHCP, hasAddr = obs.WAN.Interface, obs.WAN.FromDHCPClient, obs.WAN.HasAddress
		// An addressless client is real evidence: once it has lasted
		// WANDownAfter, the retained address goes with it (noteWANAddress).
		// But an observation that says nothing about the WAN at all
		// (obs.WAN == nil: a static or PPPoE WAN has no DHCP-client row, and
		// a client on another interface is no evidence either) is not
		// evidence the address is gone, so this call sits inside the if:
		// forgetting on silence would make the carrier-NAT verdict flap (M4b
		// task 8b).
		e.noteWANAddress(obs.At, obs.WAN.Address)
	}
	var rows []rateRow
	var wanRunning bool
	var wanStats collect.InterfaceStats
	haveWAN := false
	for _, st := range obs.Interfaces {
		prev, ok := e.prevIface[st.Name]
		e.prevIface[st.Name] = ifaceSample{at: obs.At, rx: st.RxBytes, tx: st.TxBytes}
		if st.Name == wanIface {
			wanRunning = st.Running
			wanStats, haveWAN = st, true
		}
		if !ok {
			continue // first sighting: no delta yet
		}
		dt := obs.At.Sub(prev.at).Seconds()
		if dt <= 0 || st.RxBytes < prev.rx || st.TxBytes < prev.tx {
			continue // clock skew or counter reset: skip the sample
		}
		rows = append(rows, rateRow{iface: st.Name,
			rx: int64(float64(st.RxBytes-prev.rx) / dt), tx: int64(float64(st.TxBytes-prev.tx) / dt)})
	}
	// WAN state machine: bad = not running, or DHCP client addressless; a bad
	// streak longer than WANDownAfter is a wan_down (master §8.6, M1 design §4).
	// An unnamed WAN (D2: no WANName and no DHCP-client row) is silence, not a
	// down interface — an empty name has no link to run, so no wan_down, no wan_up.
	bad := (wanIface != "" && !wanRunning) || (fromDHCP && !hasAddr)
	var raiseDown, raiseUp bool
	// D2 in both directions: the state machine runs only when the watch has a
	// subject — a name, from the settings or the DHCP arm. A subjectless poll
	// mid-outage (the client row goes and nothing names the WAN) is silence
	// too, not a recovery: no wan_up, no ack of the real wan_down, and
	// Status.WAN keeps its last honest reading instead of turning "up" with
	// no interface.
	if watched := wanIface != "" || fromDHCP; watched {
		if bad {
			if e.wanBadSince.IsZero() {
				e.wanBadSince = obs.At
			}
			if obs.At.Sub(e.wanBadSince) >= e.cfg.WANDownAfter && e.wan.State != "down" {
				e.wan.State = "down"
				raiseDown = true
			}
		} else {
			e.wanBadSince = time.Time{}
			raiseUp = e.wan.State == "down"
			e.wan.State = "up"
		}
		e.wan.Interface = wanIface
		for _, r := range rows {
			if r.iface == wanIface {
				e.wan.RxBps, e.wan.TxBps = r.rx, r.tx
			}
		}
	}
	e.mu.Unlock()

	// The WAN interface's own counters, for today's router figure and the
	// WAN minutes (spec §10, P2). Outside the engine's lock: the unit has a
	// lock of its own and never calls back into the engine.
	if haveWAN {
		if u := e.Usage(); u != nil {
			u.ObserveWAN(obs.At, wanStats.RxBytes, wanStats.TxBytes)
		}
	}

	for _, r := range rows {
		if err := e.store.Metrics.InsertIfaceRates(ctx, obs.At, r.iface, r.rx, r.tx); err != nil {
			return err
		}
	}
	if raiseDown {
		// A paired state alarm acknowledges its open counterpart on raise
		// (I1): otherwise a still-"new" wan_down from a previous outage would
		// dedupe-suppress every later outage forever (both share dedupe key
		// "wan").
		if _, err := e.store.Alarms.AckOpen(ctx, "wan_up", "wan"); err != nil {
			return err
		}
		if err := e.raise(ctx, store.NewAlarm{Type: "wan_down", DedupeKey: "wan", At: obs.At,
			Payload: map[string]string{"interface": wanIface}}); err != nil {
			return err
		}
	}
	if raiseUp {
		if _, err := e.store.Alarms.AckOpen(ctx, "wan_down", "wan"); err != nil {
			return err
		}
		if err := e.raise(ctx, store.NewAlarm{Type: "wan_up", DedupeKey: "wan", At: obs.At,
			Payload: map[string]string{"interface": wanIface}}); err != nil {
			return err
		}
	}
	e.emit(Event{Name: "status", Data: e.Status()})
	return nil
}

// processConntrack hands the poll to the usage unit and flushes what it
// counted (spec §8): one transaction per poll, at most a few hundred rows.
func (e *Engine) processConntrack(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	if u := e.Usage(); u != nil {
		u.Observe(ctx, obs)
		u.Flush(ctx)
	}
	return nil
}

// processLeases counts a lease as a sighting only by its own last-seen (D16,
// finding 28). RouterOS keeps a dynamic lease bound until it expires — a day
// on the main network — so a bound row is not evidence the device is still
// there; its last-seen is the time since the device last spoke DHCP, and the
// sighting is dated there. A lease whose last-seen came back "never" or
// unreadable is no evidence at all, and one that is not bound is a row the
// router is not serving that address from (yet).
//
// The poll time is still what the observation reports: the address history
// and the new_device alarm are facts about what Amberwall read and when (see
// seen).
func (e *Engine) processLeases(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	for _, l := range obs.Leases {
		if l.Status != "bound" || !l.LastSeenOK {
			continue
		}
		ip := l.ActiveAddress
		if ip == "" {
			ip = l.Address
		}
		seenAt := obs.At.Add(-l.LastSeen)
		if _, err := e.seen(ctx, l.MAC, l.Hostname, ip, seenAt, obs.At); err != nil {
			return err
		}
	}
	return nil
}

// processWGPeers records what the router last said about each WireGuard peer
// (M4b spec §8). Status only: who the peers are, what they may reach and
// what they are called are the intent document's business, and this table is
// overwritten wholesale by the next poll.
func (e *Engine) processWGPeers(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	for _, p := range obs.WGPeers {
		// endpoint_address carries host:port joined although the router
		// reports the address bare and the port as its own property: the
		// column already exists, and a second migration is not this
		// milestone's.
		endpoint := p.EndpointAddress
		if p.EndpointPort != "" {
			endpoint += ":" + p.EndpointPort
		}
		if err := e.store.VPNStatus.Upsert(ctx, store.PeerStatus{
			PublicKey:       p.PublicKey,
			PeerKey:         strings.TrimPrefix(p.Comment, "aw:vpn:peer:"),
			LastHandshake:   p.LastHandshake,
			RX:              p.RX,
			TX:              p.TX,
			EndpointAddress: endpoint,
			UpdatedAt:       obs.At,
		}); err != nil {
			return err
		}
	}
	return nil
}

// processCloud retains the router's MikroTik DDNS name (M4b spec §7), the
// same retention task 8b built for the WAN address. The two evidence rules
// are the WAN ones exactly: a read that answers with an empty name is real
// evidence — DDNS off, or the name not handed out (yet) — and clears the
// retained value; an observation that carries no cloud data at all (a device
// without the /ip/cloud menu) is silence, and silence is not evidence, so
// the retained name survives it. Forgetting on silence would flap every
// cloud-mode endpoint between a working name and "try again in a minute".
func (e *Engine) processCloud(_ context.Context, obs collect.Observation) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if obs.Cloud != nil {
		e.cloudName = obs.Cloud.DNSName
	}
	return nil
}
