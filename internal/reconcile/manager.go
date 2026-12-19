package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/hardware"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Settings keys the Manager owns.
const (
	SettingManaged        = "router.managed"
	SettingCurrentVersion = "router.current_version"
	// SettingWANInterface is the current version's WAN interface name: the
	// ARP poller's fallback for filtering WAN-side neighbours out of the
	// device inventory before /interface/list/member's WAN list exists (M1
	// carry-forward, spec §12), and the interface whose own DHCP client the
	// interface poller reads the WAN address from (M5c spec §5.2). Written
	// wherever the current version changes (recordVersion's applied branch
	// below), so a renamed WAN interface never leaves a stale fallback
	// behind.
	SettingWANInterface = "router.wan_interface"
	SettingHostIP       = "render.host_ip"
	SettingCertName     = "render.cert_name"
	// SettingPrevCertName is the certificate a hardening fix superseded and
	// deliberately left on the router: removing the one /ip/service www-ssl
	// is currently serving, in the same apply that replaces it, is how you
	// lose REST mid-apply. It is Amberwall's own certificate too, so the
	// audit's CA-bundle item must not count it as somebody's certificate
	// authority and turn a household with no bundle from a warning into a
	// pass (fix round 1, important 2). Empty whenever nothing was superseded.
	SettingPrevCertName   = "render.prev_cert_name"
	SettingSSHKeyFile     = "render.ssh_key_file"
	SettingAdminPassword  = "render.admin_password" // secret; generated, never sent (P7/P18)
	SettingRouterPassword = "router.password"       // secret; written by M1's Connect flow
	// SettingBackupPassword is the password the take-over's snapshot locked
	// the before-Amberwall backup with, the copy it leaves on the router
	// (launch-safety spec T12). A secret, and a render.* setting, so
	// Disconnect keeps it: the copy stays on the router after a disconnect
	// too. RecordTakeover writes it.
	SettingBackupPassword = "render.backup_password"
	SettingDriftDailyAt   = "drift.dailyAt"
	// SettingRestoreVersion is the version the router was running when
	// Amberwall last disconnected from it (M5c spec §3.9, ⚑2). A render.*
	// setting, so Disconnect keeps it: the take-over offers to restore that
	// version's settings, and RecordTakeover clears it.
	SettingRestoreVersion = "render.restore_version"
)

// Sentinel errors the API maps to status codes.
var (
	ErrNotManaged      = errors.New("reconcile: this router is not managed by Amberwall yet")
	ErrDifferentRouter = errors.New("reconcile: the router connected is not the one Amberwall manages")
	ErrNoDraft         = errors.New("reconcile: there is no pending change")
	ErrApplyInProgress = errors.New("reconcile: an apply is already running")
	ErrStaleHash       = errors.New("reconcile: the router changed since the preview")
	// ErrInvalidIntent is a write refused for what it asked for. A document
	// that breaks the rules carries every problem as an *intent.Refusal
	// (refuse); a parse failure or a hand-written refusal carries its own
	// words. The API answers 400 either way, and never shows this sentinel's
	// own text.
	ErrInvalidIntent = errors.New("reconcile: invalid intent")
	// ErrNothingToChange is a write that would leave the document exactly as
	// it is. It is an ErrInvalidIntent, so everything that answered 400 for
	// it still does, and the API gives it one sentence wherever it came from
	// (spec §2.4).
	ErrNothingToChange = fmt.Errorf("%w: nothing to change", ErrInvalidIntent)
	// ErrVersionNotFound is returned by version lookups keyed by id that miss.
	ErrVersionNotFound = errors.New("reconcile: version not found")
	// ErrVersionNotApplied is returned by Rollback for a version whose State
	// is not "applied": a failed or aborted attempt never produced a live
	// state, so there is nothing for a rollback to go back to.
	ErrVersionNotApplied = errors.New("reconcile: that version never applied, so there is nothing to go back to")
	// ErrFatalFinding is returned by StartApply when Predict raised a fatal
	// finding (a change that would lock Amberwall out of the router). It
	// wraps the specific finding's own message, so the API can map it to a
	// 409 that names the actual problem rather than falling through to the
	// generic 502 an unwrapped error would get.
	ErrFatalFinding = errors.New("reconcile: this change would lock Amberwall out of the router")
	// ErrAlreadyManaged is returned by Adopt when the router already has a
	// current version (I4, whole-branch review). Re-posting adopt against an
	// already-managed router used to re-run render → read → diff with no
	// previous rendered set — and because a write-only property is never
	// compared without one (changedProps), an intent differing only in a
	// passphrase/WireGuard key/PPPoE password could install a new current
	// version claiming values the router was never actually given, with no
	// preview and no apply. A configuration change to an already-managed
	// router goes through a pending change (PUT /draft) instead.
	ErrAlreadyManaged = errors.New("reconcile: this router is already managed by Amberwall — make a change through a pending change instead")
)

// Event is republished by the API on SSE.
type Event struct {
	Name string // "apply" | "drift" | "versions"
	Data any
}

// ManagerConfig wires the Manager's collaborators. Client and SSH are functions
// so a re-pin or a reconnect is picked up without rebuilding the Manager; Pause
// and Resume gate the collectors during an apply (master §4.5).
type ManagerConfig struct {
	Store  *store.Store
	Client func() (routeros.Client, error)
	SSH    func(ctx context.Context) (*routeros.SSH, error)
	Pause  func()
	Resume func()
	Now    func() time.Time
	// ApplyStarted/ApplyFinished let a caller outside this package track a
	// running apply's goroutine lifetime (M6, whole-branch review):
	// StartApply launches runApply with `go` and context.WithoutCancel, so
	// it deliberately outlives the request that started it — but nothing
	// then made a process shutdown (cmd/amberwalld's own WaitGroup) wait for
	// it too, so a SIGTERM during an apply could let the store close while
	// finishApply was still writing the version row. ApplyStarted is called
	// synchronously, in StartApply's own goroutine, before the `go` — the
	// same reason a caller normally calls wg.Add(1) before spawning, not
	// inside the spawned goroutine, to avoid a Wait that returns before Add
	// ever ran. ApplyFinished is deferred inside runApply, so it fires
	// exactly once whichever way runApply exits, including a recovered
	// panic. Both are optional; nil is fine.
	ApplyStarted  func()
	ApplyFinished func()
	// WANInterfaceSet names the WAN on the live pollers: recordVersion calls
	// it with the value it just wrote into router.wan_interface, at the one
	// place a version becomes current — both Adopt's straight-to-applied
	// path and finishApply funnel through there, and the runner the Connect
	// or start launched is already polling by then (a fresh install's first
	// version is Adopt's, so without this call the engine watches no
	// internet port until a restart). Optional; nil is fine.
	WANInterfaceSet func(name string)
	// RepinREST re-pins the router's REST certificate to the one named
	// certName and rebuilds the client Client returns. It is the one seam
	// the audit's certificate fix needs: that fix replaces the certificate
	// /ip/service www-ssl serves, which invalidates the fingerprint this
	// process's own REST session is pinned to, and nothing inside reconcile
	// can dial the router's TLS port itself.
	//
	// It is the verified check (M5c §3.7): the pin moves only when the
	// router's secure shell answers that www-ssl serves certName, with the
	// fingerprint the router presents. A router that still presents the
	// pinned certificate needs no re-pin. Anything else is an error, in the
	// household's words: it fails closed, and certName "" can confirm
	// nothing. It waits for the router's connection to be free within ctx.
	//
	// pinnedBefore is "" for the fix's own re-pin. The rollback's, once the
	// guard has put the change back, is handed the fingerprint pinned when
	// the fix began. A re-pin that confirms it puts the router back on a
	// certificate Amberwall trusted already: it is recorded as any re-pin
	// is, but raises no router_certificate_changed, and the one the fix's
	// own re-pin raised is retired (ruling PW-67, the owner's decision).
	//
	// Called between the fix's last operation and the probe (see
	// draftPlan.certPin), so everything read afterwards — the probe, the
	// version's /export, the post-apply drift check — goes over a connection
	// that trusts the certificate the router is now serving.
	//
	// Nil refuses that fix outright rather than attempting it: REST pinning
	// is per connection, so a change nothing can re-learn commits over
	// whatever connection happens to still be open and leaves Amberwall
	// unable to reach the router afterwards (fix round 1, critical 1). Every
	// other fix, and every ordinary apply, is unaffected by a nil here.
	RepinREST  func(ctx context.Context, certName, pinnedBefore string) error
	SyslogPort int // remote-port the renderer writes; default 514
	// SyslogTarget is where the router sends its log when that is not
	// Amberwall's own address: AW_BIND_ADDR, when it names one IPv4 address
	// and AW_HOST_IP is unset (cmd/amberwalld's syslogTarget). Empty sends
	// the log to Amberwall's own address. Every render and the security
	// check's log item read it through render.Params.LogTarget.
	SyslogTarget string
	// HostIPOverride is AW_HOST_IP, Amberwall's own address as the operator
	// gives it. When it is set, every review renders with it and asks the
	// router nothing; "" reads the address from the router at every review
	// (hostAddress, launch-safety spec T4).
	HostIPOverride string
	// DNSAddr returns the probe resolver target ("host:53"); "" (or a nil
	// func) skips the DNS check. A func, not a plain string, so it is read
	// fresh on every apply rather than frozen at construction time — a
	// fresh install's daemon starts before the first Connect, so the
	// address is not known yet when ManagerConfig is built (I5,
	// whole-branch review).
	DNSAddr func() string
	// CheckLookup sends one real name lookup to the address DNSAddr names
	// and says what came back. Nil means CheckLookup itself; tests put a
	// fake here.
	CheckLookup func(ctx context.Context, addr string) LookupResult
	DailyAt     string // daily drift check, default "04:00"
	// TLSProvided and BoundToLAN feed audit item seventeen's reading of
	// Amberwall's own posture (Task 26): whether the operator supplied a real
	// certificate (AW_TLS_CERT/AW_TLS_KEY, api.Config.TLSProvided reads the
	// same fact for HSTS) and whether the API is bound to an address on
	// their own network rather than every interface (cmd/amberwalld's
	// boundToLAN). Plain bools, not funcs, because — unlike LastSyslogAt
	// below — neither changes without a restart: both are read once from
	// serveConfig at start-up.
	TLSProvided bool
	BoundToLAN  bool
	// BindAddrUnspecific says AW_BIND_ADDR is set to a wildcard (docs spec
	// §6.7 N1): item seventeen's advice then names .env's AW_BIND_ADDR, the
	// household's fix under the compose file, instead of AW_LISTEN, which
	// the compose file pins and changing would stop the container.
	BindAddrUnspecific bool
	// LastSyslogAt is the same store-backed closure takeover.Config's field
	// of the same name uses (cmd/amberwalld's lastSyslogAt): the syslog
	// receiver's most recently stored line, for item seventeen's "has
	// Manager.selfFacts actually run" signal and item eleven's "has the
	// router talked to us" check. Nil is fine, like ApplyStarted/
	// ApplyFinished above — selfFacts treats a nil func exactly like a store
	// with no rows yet.
	LastSyslogAt func() time.Time
	// LogDroppedAsDocker says the syslog receiver drops lines from Docker's
	// own address and has accepted none, read each time the security check
	// runs. Nil is fine: selfFacts then reads it as false.
	LogDroppedAsDocker func() bool
	// Feeds is internal/feeds' Service, reached through an interface so a
	// manager test never makes a network call. Nil is fine: paramsFor then
	// renders the cache floor and no resolver entries, which is exactly what
	// a router with no lists should get.
	Feeds FeedsSource
	// QueryLog is the engine's DNSLog, reached the same way, so reconcile
	// still does not import engine (decision P27). Nil is fine: the setting
	// is still stored and the view still reports it.
	QueryLog QueryLogControl
	// RuleCounters is the engine's snapshot of the router's own rule
	// counters, reached through a func so reconcile still does not import
	// engine (decision P41; QueryLogControl above is the same device, and a
	// map's value type is the one thing structural satisfaction cannot
	// express). Nil is fine: every feed's routerDrops is then null, which is
	// exactly what "the router cannot be read" looks like on the card.
	RuleCounters func() map[string]RuleCount
	// WANAddress is the engine's last observed WAN address, reached through a
	// func so reconcile still does not import engine (the same reason
	// RuleCounters above is a func). Nil is fine: the VPN view then falls back
	// to the document's configured address, and reports no carrier-NAT verdict
	// when there is none.
	WANAddress func() string
	// CloudName is the engine's last observed MikroTik DDNS name from
	// /ip/cloud, reached through a func for the same reason WANAddress above
	// is one. It is the endpoint a cloud-mode VPN is reached at (M4b spec
	// §7): the document stores only the mode, the name is the router's own.
	// Nil is fine: a cloud-mode VPN then has no host until the name arrives,
	// and AddPeer refuses with ErrNoEndpointYet — the honest "try again
	// shortly".
	CloudName func() string
}

// Manager orchestrates read → diff → predict → guarded apply → probe → version.
//
// mu guards state and the cached device-mode: StartApply takes it only to
// check-and-set the apply lock (buildDraftPlan itself runs unlocked, so two
// Previews or a Preview alongside a running apply never block each other).
// Task 19/20 add the drift-poke channel and due-time alongside the code that
// actually reads them, so golangci-lint's unused check stays a real signal
// instead of noise to suppress.
type Manager struct {
	cfg    ManagerConfig
	events chan Event

	mu    sync.Mutex
	state ApplyState

	// draftMu is the draft lock (M5c spec §5.5). Every draft writer holds it
	// from its busy check and its read of the pending change through its
	// write, and a discard holds it across its delete, so two saves in the
	// same moment build on each other instead of the second replacing the
	// first. A plan holds it while it reads the pending change and the
	// choice beside it (pendingChange), and an apply from recording its
	// version through the pending change's flip or clear (finishApply). It is
	// held across store reads and writes only, never across a read of the
	// router (R6), and it is taken before mu, never while mu is held.
	// lockDraft is the one way to take it.
	draftMu sync.Mutex

	// deviceMode caches /system/device-mode: it decides whether the scheduler
	// fallback guard is available at all (spec §4.1), and is worth reading at
	// most once per connection rather than on every preview. A routeros.Object
	// (not just the "mode" string) so SchedulerAvailable can also read the
	// scheduler flag, the same row shape the audit's AuditInput.Mode already
	// reads unrestricted.
	deviceMode      routeros.Object
	deviceModeKnown bool
	// deviceModeGen counts ResetDeviceMode calls, under mu. deviceModeOf
	// notes it before it unlocks for the router read, and caches its answer
	// only if no reset moved it meanwhile (M5c spec §5.4, B4): an answer
	// read over the old connection must not outlive the reset.
	deviceModeGen uint64

	// hostAddr is the router's last answer to hostAddress, Amberwall's own
	// address (launch-safety spec T4), under mu.
	hostAddr hostAddrCache

	// hostQueued is the moved address an update was last queued for
	// (checkHostAddress), under mu: the same address is not queued twice, so
	// a discarded update stays discarded.
	hostQueued string

	// seams: replaced in tests only.
	newGuard         func(kind GuardKind, stamp int64) Guard
	probeFor         func(ctx context.Context, doc *intentDocForProbe, plan Plan) (probe func(context.Context) ProbeResult, before func(context.Context))
	planSizeOverride int
	// pruneListBlock holds pruneOrphans open between the listing and the
	// deletes, which is the only way a test can land a write in that window.
	pruneListBlock func()
	// logHitsReadBlock holds LogHits open between its read of the store and
	// its cache write, which is the only way a test can land a version in
	// that window.
	logHitsReadBlock func()
	// deviceModeReadBlock holds deviceModeOf open between the router's
	// answer and its cache write, which is the only way a test can land a
	// ResetDeviceMode in that window.
	deviceModeReadBlock func()

	// draftWriteBlock holds the next draft write open, once: at the top of
	// putDraft, or in a discard just before its delete. That is the window
	// between a writer's read of the pending change and its write, where the
	// save race lives (M5c spec §5.5, §6.2). draftLockHook runs each time
	// lockDraft is about to take the draft lock, so a test can tell that a
	// second writer has come as far as it can. Both are nil outside tests.
	draftWriteBlock func()
	draftLockHook   func()
	// draftReadBlock holds buildDraftPlan open between its read of the
	// pending change and its read of re-assert's "also remove additions"
	// choice beside it, which is the only way a test can land a save in that
	// window (M5c spec §5.5). Nil outside tests.
	draftReadBlock func()

	// drift scheduling (Task 20): driftMu guards driftDueAt, the time the
	// syslog-debounced check is next due; driftPoke wakes Run immediately
	// when NoteAccountEvent changes it, rather than waiting for the next 1 s
	// tick. driftClock is a seam separate from cfg.Now: cfg.Now is routinely
	// frozen in tests for deterministic version timestamps (helpers_test.go's
	// testManager), but the debounce itself must still advance in real wall-
	// clock time underneath that freeze, or Run could never observe it
	// elapsing (see manager_drift_test.go's login test).
	driftMu       sync.Mutex
	driftDueAt    time.Time
	driftPoke     chan struct{}
	driftDebounce time.Duration
	driftClock    func() time.Time
	// lastAccountCheck is when the last check that account lines started
	// began, and firstPendingLogin the first "logged in" line since then
	// (launch-safety spec S2): the floor and the cap NoteAccountEvent keeps
	// to. Both are on driftClock, and driftMu guards them.
	lastAccountCheck  time.Time
	firstPendingLogin time.Time

	// driftCheckMu serialises checkDriftNow's body (Task 20 review, defect
	// 2): nothing else did — Run's schedule, POST /drift/check and
	// finishApply's post-apply check could all reach it at once — so two
	// concurrent checks could read the same "previous hash", each raise
	// their own alarm, and leave the stored report and the alarm state
	// disagreeing about what is actually open. applyIgnoresToStoredReport
	// (manager_drift.go) touches the same rows and alarms without reading
	// the router at all, so it takes the same lock.
	driftCheckMu sync.Mutex

	// The list sync (spec §5). listPoke is the buffered poke channel Run
	// drains — one slot, the driftPoke pattern, so two pokes while a sync
	// runs collapse into one further run. listDeferred records a poke that
	// could not take the apply hold, for ApplyFinished to re-queue;
	// listSyncBlock is a test seam that holds the sync open.
	listSync      *ListSync
	listPoke      chan struct{}
	listDeferred  bool
	listSyncBlock func()

	// logHits caches the current version's Protect.LogHits for LogHits (M5b
	// spec §4.3): nil until LogHits first reads the store, then replaced by
	// every version that becomes current.
	logHits atomic.Pointer[bool]

	// resumesWaiting is set once ResumeDue has said that timed resumes are
	// waiting for the router Amberwall manages (resumesWait), and cleared by
	// the first tick that finds that router connected again: one line per
	// episode (launch-safety spec O1).
	resumesWaiting atomic.Bool
}

// AdoptRequest is POST /router/adopt.
type AdoptRequest struct {
	Intent     string `json:"intent"` // YAML (or JSON, which is valid YAML)
	HostIP     string `json:"hostIp"`
	CertName   string `json:"certName"`
	SSHKeyFile string `json:"sshKeyFile"`
}

// AdoptResult reports whether the router became managed, or what it would take.
type AdoptResult struct {
	Managed bool     `json:"managed"`
	Version int64    `json:"version"`
	Preview *Preview `json:"preview,omitempty"`
	// Board is the board name the router Adopt read answered with (Any
	// MikroTik spec D1): the part fit the document against, and what the
	// adopt audit line names (D3).
	Board string `json:"board,omitempty"`
}

// Preview is what the user confirms before an apply (spec §4).
type Preview struct {
	OpCount   int         `json:"opCount"`
	Lines     []Line      `json:"lines"`
	Ops       []string    `json:"ops"`
	Changes   []Change    `json:"changes"`
	Findings  []Finding   `json:"findings"`
	Guard     GuardKind   `json:"guard"`
	GuardText string      `json:"guardText"`
	Refused   string      `json:"refused,omitempty"`
	LiveHash  string      `json:"liveHash"`
	Drift     []DriftItem `json:"drift"`
}

// DraftInfo is the API view of the pending change: the document with its
// secrets redacted, because the API never echoes a passphrase after save.
type DraftInfo struct {
	At          time.Time `json:"at"`
	User        string    `json:"user"`
	Source      string    `json:"source"`
	BaseVersion int64     `json:"baseVersion"`
	Intent      string    `json:"intent"`
}

// ApplyState is GET /apply/current.
type ApplyState struct {
	Running   bool      `json:"running"`
	StartedAt time.Time `json:"startedAt"`
	Version   int64     `json:"version"`
	Progress  Progress  `json:"progress"`
	Result    *Result   `json:"result,omitempty"`
}

// NewManager builds a Manager. It performs no I/O.
func NewManager(cfg ManagerConfig) *Manager {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SyslogPort == 0 {
		cfg.SyslogPort = 514
	}
	if cfg.DailyAt == "" {
		cfg.DailyAt = "04:00"
	}
	m := &Manager{cfg: cfg, events: make(chan Event, 64),
		driftPoke: make(chan struct{}, 1), driftClock: time.Now,
		listPoke: make(chan struct{}, 1)}
	m.listSync = NewListSync(ListSyncConfig{Store: cfg.Store, Client: cfg.Client,
		SSH: cfg.SSH, Now: cfg.Now})
	// newGuard builds the real guard for an apply, chosen by SelectGuard's
	// kind: safe mode is the default (also covers an empty kind — buildDraftPlan
	// never asks for one when it refused the plan), the scheduler needs a REST
	// client and a fixed-format timestamped backup name, and "none" is the
	// forced, unprotected fallback.
	m.newGuard = func(kind GuardKind, stamp int64) Guard {
		switch kind {
		case GuardScheduler:
			c, err := cfg.Client()
			if err != nil {
				return NoGuard()
			}
			return NewSchedulerGuard(c, fmt.Sprintf("%s%d", restorePointPrefix, stamp), cfg.Now)
		case GuardNone:
			return NoGuard()
		case GuardNothingToSend:
			return NothingToSendGuard()
		default:
			return NewSafeModeGuard(cfg.SSH)
		}
	}
	m.probeFor = m.defaultProbe
	return m
}

// renderManaged is render.Managed as a package-level var, so Task 20's drift
// check (which runs far more often than a preview/apply) does not re-read the
// catalogue on every call.
var renderManaged = render.Managed

// errorsIsNotManaged reports whether err is (or wraps) ErrNotManaged, so
// Run's daily/debounced schedule can stay quiet before the router has been
// adopted rather than emitting an empty drift event every tick.
func errorsIsNotManaged(err error) bool { return errors.Is(err, ErrNotManaged) }

// Events is the SSE-bound stream; it drops when nobody is listening, exactly
// like engine.Events().
func (m *Manager) Events() <-chan Event { return m.events }

func (m *Manager) emit(ev Event) {
	select {
	case m.events <- ev:
	default:
	}
}

// errAlarmNotLogged is what raise returns when the alert was stored and its
// notification sent, but its entry on the event timeline could not be stored.
var errAlarmNotLogged = errors.New("the alert was raised, but its event could not be stored")

// raise records an alarm with dedupe, mirrors it to the event timeline and
// SSE — exactly engine.raise's own shape (Task 20 review, defect 3):
// internal/api/server.go's notification dispatch only ever listens for an
// "alarms" event, so every alarm the Manager raises (config_drift,
// apply_failed) must go through this, or it can never reach a notification
// channel in production no matter how the alarm text itself reads. The
// timeline comes last, after the "alarms" event, so its error is wrapped in
// errAlarmNotLogged: the household was told all the same.
func (m *Manager) raise(ctx context.Context, a store.NewAlarm) error {
	al, raised, err := m.cfg.Store.Alarms.Raise(ctx, a)
	if err != nil {
		return err
	}
	if !raised {
		return nil
	}
	m.emit(Event{Name: "alarms", Data: al})
	if err := m.cfg.Store.Events.Append(ctx, "alarm", al); err != nil {
		return fmt.Errorf("%w: %w", errAlarmNotLogged, err)
	}
	return nil
}

// raiseUnlessSeen is raise's twin for the alarms re-evaluated at every check
// (config_drift, unfinished_changes; M5c spec §5.1). The store raises nothing
// while the same alarm is new or acknowledged, so an acknowledgement lasts
// until the cause changes. What it does raise reaches SSE, a push and the
// timeline exactly as raise's does.
func (m *Manager) raiseUnlessSeen(ctx context.Context, a store.NewAlarm) error {
	al, raised, err := m.cfg.Store.Alarms.RaiseUnlessSeen(ctx, a)
	if err != nil {
		return err
	}
	if !raised {
		return nil
	}
	m.emit(Event{Name: "alarms", Data: al})
	return m.cfg.Store.Events.Append(ctx, "alarm", al)
}

// lockDraft takes the draft lock (draftMu) and returns what releases it. Its
// caller holds no other Manager lock: the order is the draft lock, then mu,
// never the other way round (M5c spec §5.5).
func (m *Manager) lockDraft() func() {
	if m.draftLockHook != nil {
		m.draftLockHook()
	}
	m.draftMu.Lock()
	return m.draftMu.Unlock
}

// draftWriteSeam runs draftWriteBlock, if a test set it, and forgets it
// first, so the window opens for one write only.
func (m *Manager) draftWriteSeam() {
	if block := m.draftWriteBlock; block != nil {
		m.draftWriteBlock = nil
		block()
	}
}

// putDraft is the single place every draft write goes through (Task 20
// review, defect 4): re-assert's "remove additions" flag
// (SettingRemoveAdditions) rides along in settings, not in store.Draft
// itself, so it can only ever be scoped correctly if every writer agrees on
// when it applies. It is set only for a "reassert" draft with removeAdditions
// true, and cleared for every other draft — including a fresh reassert with
// the box unticked — so it can never survive from one draft into a
// completely unrelated one (an import, a rollback, a network edit).
//
// Its caller holds the draft lock (lockDraft), taken before the caller read
// whatever this write is built on (M5c spec §5.5).
func (m *Manager) putDraft(ctx context.Context, d store.Draft, removeAdditions bool) error {
	m.draftWriteSeam()
	if err := m.cfg.Store.Drafts.Put(ctx, d); err != nil {
		return err
	}
	if d.Source == "reassert" && removeAdditions {
		return m.cfg.Store.Settings.Set(ctx, SettingRemoveAdditions, "1")
	}
	return m.cfg.Store.Settings.Delete(ctx, SettingRemoveAdditions)
}

// paramsFor assembles the render parameters from settings. The admin password
// is generated once and stored: an adopted router's real admin password is
// unknown to Amberwall, and /user's password is NeverSet, so this value is
// never sent to the router — it only keeps the rendered script well-formed.
//
// It takes the document it is about to render because two of the parameters
// depend on it: the DNS cache size follows the enabled lists' entry counts,
// and the resolver addresses are only rendered when bypass blocking is on.
// A document, rather than a second near-identical method, because all four
// callers already have one in hand. Nil is accepted and means "settings
// only" — the cache floor and no resolver addresses.
func (m *Manager) paramsFor(ctx context.Context, doc *intent.Document) (render.Params, error) {
	s := m.cfg.Store.Settings
	get := func(key, def string) (string, error) {
		v, ok, err := s.Get(ctx, key)
		if err != nil {
			return "", err
		}
		if !ok || v == "" {
			return def, nil
		}
		return v, nil
	}
	hostIP, err := get(SettingHostIP, "")
	if err != nil {
		return render.Params{}, err
	}
	if hostIP == "" {
		return render.Params{}, errors.New("reconcile: no Amberwall host address recorded — adopt the router first")
	}
	certName, err := storedCertName(ctx, s)
	if err != nil {
		return render.Params{}, err
	}
	keyFile, err := get(SettingSSHKeyFile, "amberwall.pub")
	if err != nil {
		return render.Params{}, err
	}
	routerPW, ok, err := s.GetSecret(ctx, SettingRouterPassword)
	if err != nil {
		return render.Params{}, err
	}
	if !ok {
		return render.Params{}, errors.New("reconcile: no router password recorded — connect to the router first")
	}
	adminPW, ok, err := s.GetSecret(ctx, SettingAdminPassword)
	if err != nil {
		return render.Params{}, err
	}
	if !ok || adminPW == "" {
		if adminPW, err = routeros.GeneratePassword(); err != nil {
			return render.Params{}, err
		}
		if err := s.SetSecret(ctx, SettingAdminPassword, adminPW); err != nil {
			return render.Params{}, err
		}
	}
	p := render.Params{HostIP: hostIP, SyslogTarget: m.cfg.SyslogTarget, SyslogPort: m.cfg.SyslogPort, AmberwallPassword: routerPW,
		AdminPassword: adminPW, SSHPublicKeyFile: keyFile, CertName: certName}
	// The cache size is computed here, at render time, from the host's own
	// copies (D7): a refresh between applies never creates drift, because
	// nothing is rendered until the next apply. An apply nobody reviews
	// replaces it with the size already applied (startInstant, bench finding
	// 32). The resolver addresses used to be read here too; the list sync
	// owns those rows now (M3b spec §5).
	if m.cfg.Feeds != nil && doc != nil {
		rows, err := m.cfg.Feeds.Rows(ctx)
		if err != nil {
			return render.Params{}, err
		}
		entries := map[string]int{}
		for _, r := range rows {
			entries[r.Key] = r.Entries
		}
		total := 0
		for _, a := range doc.DNS.Adlists {
			if !a.Enabled {
				continue
			}
			if n := entries[a.Key]; n > 0 {
				total += n
				continue
			}
			// Nothing fetches a list before it is applied — the feeds service
			// only ever holds the APPLIED document — so on the very apply that
			// switches a list on, its count is 0. Sizing from that alone would
			// send cache-size=2048 in the same transaction that adds a 79 491
			// name adlist, and would drop every already-adopted router from
			// 64 MiB to 2 MiB on its next apply of anything at all. The
			// catalogue's rough size stands in until the first fetch, exactly
			// as spec §4 says and as protectView already does (ruling R30). A
			// custom list's rough size is genuinely 0: nobody knows how big
			// somebody else's list is.
			if e, ok := feeds.Curated(a.Key); ok {
				total += e.RoughEntries
			}
		}
		p.DNSCacheKiB = feeds.CacheKiB(total)
	}
	return p, nil
}

// loadIntentErr wraps an intent parse failure in ErrInvalidIntent, with the
// parse's own sentence, so the API answers it with a 400 in the parser's own
// words rather than the 502 an unwrapped error would get. The rules come
// after, in the doors that fit a document from outside (Adopt, PutDraft).
func loadIntentErr(err error) error {
	return fmt.Errorf("%w: %s", ErrInvalidIntent, err.Error())
}

// refuse is every writer's refusal of a document that breaks the rules: every
// problem, in the order Validate found them, behind ErrInvalidIntent (spec
// §2.4). The API answers it with the first problem's sentence and every
// problem's path.
func refuse(problems []intent.Problem) error {
	return fmt.Errorf("%w: %w", ErrInvalidIntent, &intent.Refusal{Problems: problems})
}

// redact returns a copy of the document with every secret blanked, for the
// draft view the API hands back (the API never echoes a passphrase after save).
func redact(doc *intent.Document) *intent.Document {
	cp := *doc
	cp.Wifi.SSIDs = append([]intent.SSID(nil), doc.Wifi.SSIDs...)
	for i := range cp.Wifi.SSIDs {
		cp.Wifi.SSIDs[i].Passphrase = ""
	}
	cp.VPN.WireGuard.PrivateKey = ""
	if doc.WAN.PPPoE != nil {
		pppoe := *doc.WAN.PPPoE
		pppoe.Password = ""
		cp.WAN.PPPoE = &pppoe
	}
	return &cp
}

// planFor renders the document, reads the router and diffs the two. It also
// hands back the render parameters it built (notably HostIP), so a caller
// that goes on to call Predict never has to read settings a second time.
func (m *Manager) planFor(ctx context.Context, doc *intent.Document, prev *render.ResourceSet, opts Options) (*render.ResourceSet, Live, Plan, render.Params, error) {
	params, err := m.paramsFor(ctx, doc)
	if err != nil {
		return nil, Live{}, Plan{}, render.Params{}, err
	}
	set, live, plan, err := m.planWith(ctx, doc, params, prev, opts)
	if err != nil {
		return nil, Live{}, Plan{}, render.Params{}, err
	}
	return set, live, plan, params, nil
}

// planWith is planFor with the render parameters already built, for a caller
// that must change one of them first: buildDraftPlan renders with the address
// the router sees Amberwall at now (launch-safety spec T4).
func (m *Manager) planWith(ctx context.Context, doc *intent.Document, params render.Params, prev *render.ResourceSet, opts Options) (*render.ResourceSet, Live, Plan, error) {
	set, err := render.Render(doc, params)
	if err != nil {
		return nil, Live{}, Plan{}, err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return nil, Live{}, Plan{}, err
	}
	live, err := ReadLive(ctx, c, render.Managed())
	if err != nil {
		return nil, Live{}, Plan{}, err
	}
	opts.Previous = prev
	return set, live, Diff(live, set, opts), nil
}

// buildPreview assembles what the user confirms. findings is Task 9's
// Predict output; the guard fields stay empty until Task 13 fills them in —
// the shape never changes.
func buildPreview(plan Plan, doc *intent.Document, liveHash string, findings []Finding) Preview {
	lines := Describe(plan, doc)
	ops := make([]string, 0, len(plan.Ops))
	for _, o := range plan.Ops {
		ops = append(ops, o.Line())
	}
	// Findings and Drift must never serialise as JSON null: a Preview is
	// fully-shaped API output even when there is nothing to report there
	// (Findings is empty whenever Predict raised nothing against the plan;
	// Drift is empty whenever a plan has ops but no foreign changes, the
	// common case) — same class of fix as recordVersion's nil-ops
	// normalisation above.
	if findings == nil {
		findings = []Finding{}
	}
	drift := plan.Drift
	if drift == nil {
		drift = []DriftItem{}
	}
	// Describe emits one line per op followed by one per drift item, so the
	// first len(Ops) lines are the op lines the UI pairs with Ops. A plan with
	// no ops has no lines at all, and a nil slice would serialise as JSON null
	// — which the Maintain screen crashed on during the M2a bench run.
	//
	// Capped at its own length, so a caller that appends to Lines — Preview
	// adds the two DNS notes — allocates rather than writing over the drift
	// lines still sitting in the spare capacity behind it.
	n := len(plan.Ops)
	opLines := lines[:n:n]
	if opLines == nil {
		opLines = []Line{}
	}
	// Same null rule for Changes (spec §5.2): fully-shaped API output.
	changes := changesOf(plan)
	if changes == nil {
		changes = []Change{}
	}
	return Preview{OpCount: plan.OpCount(), Lines: opLines, Ops: ops,
		Changes: changes, Findings: findings, LiveHash: liveHash, Drift: drift}
}

// liveExport reads the router's own configuration snapshot. RouterOS exposes
// /export on the console only, so this is the one read that needs SSH; a
// version without it is still valid and carries a warning instead. A read
// that worked returns no warning: its Words are "".
func (m *Manager) liveExport(ctx context.Context) (string, Warning) {
	if m.cfg.SSH == nil {
		return "", Warning{Words: "Amberwall kept no copy of your router's own configuration with this change, " +
			"because it has no secure connection to your router."}
	}
	s, err := m.cfg.SSH(ctx)
	if err != nil {
		return "", snapshotWarning(err)
	}
	defer func() { _ = s.Close() }()
	// ExecRaw, not Exec: /export output legitimately contains words the
	// script-error marker scan looks for.
	out, err := s.ExecRaw(ctx, "/export terse show-sensitive")
	if err != nil {
		return "", snapshotWarning(err)
	}
	return out, Warning{}
}

// snapshotWarning is liveExport's warning for a read that failed, logged as
// well. Its detail and the log line say only what kind of failure it was
// (routeros.SafeReason): ExecRaw's error holds what the router printed before
// the failure, and what it was printing is an export with show-sensitive on it
// (launch-safety spec S5).
func snapshotWarning(err error) Warning {
	reason := routeros.SafeReason(err)
	slog.Warn("could not read the router's configuration snapshot", "reason", reason)
	return Warning{Words: "Amberwall could not keep a copy of your router's own configuration with this change.",
		Detail: reason}
}

type versionInput struct {
	user, source, state, guard, liveHash string
	doc                                  *intent.Document
	set                                  *render.ResourceSet
	// inputs are the render parameters set was rendered with (M5b spec
	// §6.1). Nil records none, which the leftovers pass reads as older.
	inputs  *render.Inputs
	ops     []Op
	probe   ProbeResult
	summary []string
	// export is the router's configuration snapshot (liveExport). The
	// caller reads it before recording: it is a read of the router, and
	// finishApply records under the draft lock, which never spans one (M5c
	// spec §5.5, R6). "" records none.
	export string
}

// recordVersion writes one append-only version row and, when it applied,
// makes it current. It reads the store only, never the router: its caller
// has already read the configuration snapshot (versionInput.export).
func (m *Manager) recordVersion(ctx context.Context, in versionInput) (store.Version, error) {
	intentJSON, err := in.doc.CanonicalJSON()
	if err != nil {
		return store.Version{}, err
	}
	rendered, err := json.Marshal(in.set)
	if err != nil {
		return store.Version{}, err
	}
	// ops is marshalled from a possibly-nil slice (an adoption has no op log):
	// json.Marshal(nil []Op) encodes the JSON literal null, not "[]", so a nil
	// log is normalised to an empty slice first — the store only defaults an
	// empty *byte slice*, and "null" is four bytes, not zero.
	ops := in.ops
	if ops == nil {
		ops = []Op{}
	}
	opsJSON, err := json.Marshal(ops)
	if err != nil {
		return store.Version{}, err
	}
	probeJSON, err := json.Marshal(in.probe)
	if err != nil {
		return store.Version{}, err
	}
	var inputsJSON []byte
	if in.inputs != nil {
		if inputsJSON, err = json.Marshal(in.inputs); err != nil {
			return store.Version{}, err
		}
	}
	v, err := m.cfg.Store.Versions.Create(ctx, store.NewVersion{
		At: m.cfg.Now(), User: in.user, Source: in.source, State: in.state, Guard: in.guard,
		LiveHash: in.liveHash, Summary: in.summary, Intent: intentJSON, Rendered: rendered,
		Ops: opsJSON, Probe: probeJSON, Inputs: inputsJSON, Export: in.export,
	})
	if err != nil {
		return store.Version{}, err
	}
	if in.state == "applied" {
		if err := m.cfg.Store.Versions.SetCurrent(ctx, v.ID); err != nil {
			return store.Version{}, err
		}
		m.noteLogHits(in.doc)
		// Spec §2.5: a version that becomes current logs the settings in it
		// that need attention. RecordTakeover does the same for version 1.
		m.LogAttention(ctx)
		if err := m.cfg.Store.Settings.Set(ctx, SettingManaged, "1"); err != nil {
			return store.Version{}, err
		}
		if err := m.cfg.Store.Settings.Set(ctx, SettingCurrentVersion, strconv.FormatInt(v.ID, 10)); err != nil {
			return store.Version{}, err
		}
		// This is the one place a version becomes current — both Adopt's
		// straight-to-applied path and finishApply's success path funnel
		// through here — so it is also the one place the live pollers learn
		// the WAN's name (WANInterfaceSet, just below): a take-over
		// relaunches its runner anyway, but the runner a Connect or start
		// launched is already polling when Adopt records the first version.
		if err := m.cfg.Store.Settings.Set(ctx, SettingWANInterface, in.doc.WAN.Interface); err != nil {
			return store.Version{}, err
		}
		if m.cfg.WANInterfaceSet != nil {
			m.cfg.WANInterfaceSet(in.doc.WAN.Interface)
		}
		v.Current = true
		m.emit(Event{Name: "versions", Data: v})
	}
	return v, nil
}

// TakeoverRecord is everything internal/takeover knows after a successful
// take-over. It is a separate entry point rather than a second copy of the
// apply pipeline: the take-over ran through run-after-reset, not through
// Apply, so there is no plan, no guard and no op list to record — but the
// version row, the settings and the SSE event must be written by exactly the
// code that writes them for every other version.
type TakeoverRecord struct {
	Doc *intent.Document
	Set *render.ResourceSet
	// Inputs are the render parameters Set was rendered with, less the
	// passwords (M5b spec §6.1). Version 1 records them like every other
	// version.
	Inputs render.Inputs
	// Export is the router's own configuration as the take-over left it,
	// read by the job over the connection it already holds. finishApply and
	// Adopt read their own through this Manager's SSH connection
	// (liveExport), which at this point is still pointed at credentials the
	// reset threw away.
	Export string
	// Host is the address the job ended up talking to, which replaces
	// whatever Connect had: after a reset the router may answer somewhere
	// else entirely (the intent's new gateway, on the LAN-side wiring).
	Host                           string
	HostIP, WANInterface, CertName string
	SSHKeyFile                     string
	ServicePassword, AdminPassword string
	// BackupPassword locks the before-Amberwall backup the take-over left on
	// the router (launch-safety spec T12). A take-over retried after an
	// earlier one reached step 8 carries none: that one kept it already.
	BackupPassword string
	// SSHPrivateKeyPEM is the private half of the key pair the take-over
	// generated and the rendered script imported. cmd/amberwalld's dialSSH
	// reads it back out of router.ssh_key, and without it the safe-mode guard
	// can never open — so a take-over that did not store it would leave every
	// later apply unguardable.
	SSHPrivateKeyPEM                string
	RESTFingerprint, SSHFingerprint string
	// RouterID is the router the take-over set up (routeros.RouterID), which
	// RecordTakeover binds (launch-safety spec O1).
	RouterID string
	Probe    ProbeResult
}

// RecordTakeover writes version 1 (source "takeover", state "applied", guard
// "reset" — no guard protected it, spec deviation 5), stores the render
// parameters and the new credentials, binds the router the take-over set up
// in place of the pending change (launch-safety spec O1), and emits the same
// "versions" event any other commit emits. internal/takeover's step 8 is its
// only caller.
func (m *Manager) RecordTakeover(ctx context.Context, user string, r TakeoverRecord) (store.Version, error) {
	doc, err := r.Doc.CanonicalJSON()
	if err != nil {
		return store.Version{}, err
	}
	set, err := json.Marshal(r.Set)
	if err != nil {
		return store.Version{}, err
	}
	// A take-over has no op log at all, and json.Marshal of a nil slice is the
	// literal null rather than "[]" — the same normalisation recordVersion
	// does for an adoption.
	ops, err := json.Marshal([]Op{})
	if err != nil {
		return store.Version{}, err
	}
	probe, err := json.Marshal(r.Probe)
	if err != nil {
		return store.Version{}, err
	}
	inputs, err := json.Marshal(r.Inputs)
	if err != nil {
		return store.Version{}, err
	}
	v, err := m.cfg.Store.Versions.Create(ctx, store.NewVersion{
		At: m.cfg.Now(), User: user, Source: "takeover", State: "applied", Guard: "reset",
		LiveHash: "", Summary: []string{"Set up from scratch"},
		Intent: doc, Rendered: set, Ops: ops, Probe: probe, Inputs: inputs, Export: r.Export,
	})
	if err != nil {
		return store.Version{}, err
	}
	if err := m.cfg.Store.Versions.SetCurrent(ctx, v.ID); err != nil {
		return store.Version{}, err
	}
	m.noteLogHits(r.Doc)
	// O1: a pending change was made for the router before the reset, or for
	// another router, and it goes before this one is bound (dropDraft).
	if err := m.dropDraft(ctx); err != nil {
		return store.Version{}, err
	}
	settings := map[string]string{
		SettingManaged: "1", SettingCurrentVersion: strconv.FormatInt(v.ID, 10),
		SettingWANInterface: r.WANInterface, SettingHostIP: r.HostIP,
		SettingCertName: r.CertName, SettingSSHKeyFile: r.SSHKeyFile,
		"router.host": r.Host, "router.user": takeoverServiceUser,
		"router.rest_fingerprint": r.RESTFingerprint, "router.ssh_fingerprint": r.SSHFingerprint,
	}
	// O1: the take-over binds the router it set up, as the one connected and
	// the one Amberwall manages.
	if r.RouterID != "" {
		settings[SettingRouterID], settings[SettingBoundRouterID] = r.RouterID, r.RouterID
	}
	// Written before the lists are refreshed: the list sync that refresh
	// starts passes O1's gate only once router.managed and the ID are written.
	for k, val := range settings {
		if err := m.cfg.Store.Settings.Set(ctx, k, val); err != nil {
			return store.Version{}, err
		}
	}
	// Version 1 is the applied document, and no apply ran to hand it to the
	// lists (M5c spec §5.4, B9): refreshNewLists does what finishApply does
	// for every other version.
	m.refreshNewLists(ctx, r.Doc)
	// Spec §2.5, as recordVersion does for every other version.
	m.LogAttention(ctx)
	// Pinned afresh: the certificate the last confirmed change replaced is
	// no longer the one before these pins, so the Router screen's
	// "Previously …" goes (M5c §3.6).
	for _, k := range []string{"router.previous_rest_fingerprint", "router.rest_fingerprint_changed_at"} {
		if err := m.cfg.Store.Settings.Delete(ctx, k); err != nil {
			return store.Version{}, err
		}
	}
	// router.ssh_key is the one cmd/amberwalld's dialSSH reads, so the
	// safe-mode guard can open on the very first apply after a take-over
	// rather than failing with "no key configured".
	secrets := map[string]string{
		SettingRouterPassword: r.ServicePassword,
		SettingAdminPassword:  r.AdminPassword,
		"router.ssh_key":      r.SSHPrivateKeyPEM,
	}
	// The backup's password only when the record has one: a record with none
	// is a retry whose first run kept it here, for the copy that is still on
	// the router, and writing "" would lose it.
	if r.BackupPassword != "" {
		secrets[SettingBackupPassword] = r.BackupPassword
	}
	for k, val := range secrets {
		if err := m.cfg.Store.Settings.SetSecret(ctx, k, val); err != nil {
			return store.Version{}, err
		}
	}
	// The offer to restore saved settings is withdrawn once a take-over
	// completes (M5c spec §3.9): the router runs the settings just recorded,
	// whichever way the household chose them.
	if err := m.cfg.Store.Settings.Delete(ctx, SettingRestoreVersion); err != nil {
		return store.Version{}, err
	}
	v.Current = true
	m.emit(Event{Name: "versions", Data: v})
	return v, nil
}

// takeoverServiceUser is the user the take-over's rendered script creates and
// every later connection signs in as. It is RouterOS's side of the same name
// internal/takeover renders with; the two agree by test, not by import
// (reconcile never imports takeover).
const takeoverServiceUser = "amberwall"

// Adopt makes a router that already runs Amberwall's rendered configuration
// managed (spec §5). An empty diff becomes version 1; a non-empty one becomes
// the converge plan, parked as a draft, leaving the router unmanaged until the
// user applies it. Either way the router connected now is the one Amberwall
// manages from then on (launch-safety spec O1).
func (m *Manager) Adopt(ctx context.Context, user string, req AdoptRequest) (AdoptResult, error) {
	// The router's own hardware, read over REST before anything is saved (Any
	// MikroTik spec D1): the part the document is fitted against, from the
	// router the adoption will bind to. A router that cannot be read is a
	// router that cannot be adopted.
	c, err := m.cfg.Client()
	if err != nil {
		return AdoptResult{}, err
	}
	facts, err := routeros.GetFacts(ctx, c)
	if err != nil {
		return AdoptResult{}, err
	}
	hw, _ := hardware.FromFacts(facts)
	doc, fit, err := intent.LoadFor([]byte(req.Intent), hw)
	if err != nil {
		return AdoptResult{}, loadIntentErr(err)
	}
	// M5c spec §2.7: fully strict, and before anything is saved (N14). Every
	// problem Check finds in the document, then every problem in the three
	// values saved beside it (the Adopt form asks for the document first),
	// in one refusal. None is let through as grandfathered: an adoption
	// starts from no document of Amberwall's, so every problem is its own.
	// The names are checked as they will be saved, Adopt's own filled in.
	certName := orDefault(req.CertName, routeros.DefaultCertName)
	keyFile := orDefault(req.SSHKeyFile, "amberwall.pub")
	// The fit's problem is refused ahead of the rules' (Any MikroTik spec
	// D1's doors table): the settings name another router before anything
	// else in them is blamed.
	var problems []intent.Problem
	problems = append(problems, fit...)
	problems = append(problems, intent.Check(doc)...)
	problems = append(problems, intent.CheckAdopt(req.HostIP, certName, keyFile)...)
	if len(problems) > 0 {
		return AdoptResult{}, refuse(problems)
	}
	if managed, _, err := m.cfg.Store.Settings.Get(ctx, SettingManaged); err != nil {
		return AdoptResult{}, err
	} else if managed == "1" {
		return AdoptResult{}, ErrAlreadyManaged
	}
	s := m.cfg.Store.Settings
	for _, kv := range []struct{ k, v string }{
		{SettingHostIP, req.HostIP},
		{SettingCertName, certName},
		{SettingSSHKeyFile, keyFile},
	} {
		if err := s.Set(ctx, kv.k, kv.v); err != nil {
			return AdoptResult{}, err
		}
	}
	set, live, plan, params, err := m.planFor(ctx, doc, nil, Options{})
	if err != nil {
		return AdoptResult{}, err
	}
	// O1: the router connected now is the one Amberwall manages from here
	// on, whichever way the adoption goes.
	if err := m.bindConnected(ctx); err != nil {
		return AdoptResult{}, err
	}
	if plan.OpCount() == 0 {
		// O1: a pending change was made for the router bound before, and it
		// goes (dropDraft). The converge draft below replaces it instead.
		if err := m.dropDraft(ctx); err != nil {
			return AdoptResult{}, err
		}
		inputs := params.Inputs()
		// The snapshot's warning is dropped, as it always was here: an
		// adoption has no Result to carry it.
		export, _ := m.liveExport(ctx)
		v, err := m.recordVersion(ctx, versionInput{user: user, source: "adopt", state: "applied",
			liveHash: live.Hash(), doc: doc, set: set, inputs: &inputs, ops: nil,
			summary: []string{"Adopted the router as it is"}, export: export})
		if err != nil {
			return AdoptResult{}, err
		}
		// The adopted document is the applied one now, and no apply ran to
		// hand it to the lists (M5c spec §5.4, B9): the lists it switches on
		// are fetched now and credited now, not after the next apply or
		// restart.
		m.refreshNewLists(ctx, doc)
		return AdoptResult{Managed: true, Version: v.ID, Board: hw.Board}, nil
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return AdoptResult{}, err
	}
	// The draft lock covers the write alone (M5c spec §5.5). Adopt reads no
	// pending change to build on, and planFor above reads the router, which
	// the lock never spans (R6).
	unlock := m.lockDraft()
	err = m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "adopt-converge", Intent: raw}, false)
	unlock()
	if err != nil {
		return AdoptResult{}, err
	}
	findings := Predict(PredictInput{Doc: doc, Desired: set, Live: live, Plan: plan, HostIP: params.HostIP})
	p := buildPreview(plan, doc, live.Hash(), findings)
	return AdoptResult{Preview: &p, Board: hw.Board}, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// Draft returns the pending change with its secrets redacted.
func (m *Manager) Draft(ctx context.Context) (DraftInfo, bool, error) {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil || !ok {
		return DraftInfo{}, ok, err
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		return DraftInfo{}, false, err
	}
	yaml, err := redact(doc).YAML()
	if err != nil {
		return DraftInfo{}, false, err
	}
	return DraftInfo{At: d.At, User: d.User, Source: d.Source, BaseVersion: d.BaseVersion, Intent: string(yaml)}, true, nil
}

// PutDraft replaces the draft with a full intent document.
func (m *Manager) PutDraft(ctx context.Context, user, intentYAML string) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	// I3, whole-branch review: StartApply snapshots the draft at build
	// time, and finishApply's success branch deletes whatever draft is
	// there once it commits — so a draft write that lands while an apply is
	// running is unrelated to that apply and would simply vanish the moment
	// it finishes. "The draft is frozen while an APPLY runs" is the rule;
	// every draft-mutating entry point (PutDraft, PatchNetwork, Rollback,
	// Reassert, DeleteDraft) enforces it the same way, and none of them
	// freezes it for the list sync, which snapshots and deletes nothing
	// (decision P40).
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	// The import starts from the document Amberwall holds (spec §2.1 ⚑7) and
	// is fitted against that document's hardware part (Any MikroTik spec D1):
	// a document from outside either carries this router's shape or is
	// refused, hardware-not-this-router first. With nothing to start from,
	// the document's own part stands, and Validate refuses a missing one.
	start, err := m.importStart(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	// intent.Load normalises what it reads (spec §2.2), so the document
	// checked and stored below is already the normalised one; LoadFor is the
	// same load, plus the fit against the part it fills in.
	var doc *intent.Document
	var fit []intent.Problem
	if start != nil {
		doc, fit, err = intent.LoadFor([]byte(intentYAML), start.Router.Hardware)
	} else {
		doc, err = intent.Load([]byte(intentYAML))
	}
	if err != nil {
		return DraftInfo{}, fmt.Errorf("%w: %s", ErrInvalidIntent, err.Error())
	}
	// Strict on change (spec §2.1): Validate's problems refuse as they always
	// have, and the strict tier's refuse only when this import introduced
	// them (⚑7). start is a document of its own, read from the store, so
	// nothing here can change it. The fit's problem is refused ahead of the
	// rules' (Any MikroTik spec D1's doors table).
	var problems []intent.Problem
	problems = append(problems, fit...)
	problems = append(problems, intent.CheckChange(start, doc)...)
	if len(problems) > 0 {
		return DraftInfo{}, refuse(problems)
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	base := int64(0)
	if cur, ok, err := m.cfg.Store.Versions.Current(ctx); err != nil {
		return DraftInfo{}, err
	} else if ok {
		base = cur.ID
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "import", BaseVersion: base, Intent: raw}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// importStart is the document a PUT draft starts from, for spec §2.1's ⚑7:
// the pending change if there is one, otherwise the current version. It is
// nil when nothing has been adopted yet. It is nil too when the stored
// document will not load, where workingDoc would fail: an import is how a
// household replaces a document Amberwall can no longer read, so that
// document must not stand in its way. With nothing to start from, every
// problem the import carries is its own.
func (m *Manager) importStart(ctx context.Context) (*intent.Document, error) {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil {
		return nil, err
	}
	raw := d.Intent
	if !ok {
		v, ok, err := m.cfg.Store.Versions.Current(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
		raw = v.Intent
	}
	if doc, err := intent.Load(raw); err == nil {
		return doc, nil
	}
	return nil, nil
}

// DeleteDraft discards the pending change. It also clears re-assert's
// "remove additions" flag (SettingRemoveAdditions): store.Draft has no
// options column of its own, so that choice rides along in settings between
// the click and the apply (Task 20) — discarding the draft it belongs to
// must not leave it behind to silently apply to whatever unrelated draft
// comes next.
//
// It holds the draft lock across the delete (M5c spec §5.5, ⚑5). A save
// already between its read and its write lands first and is discarded
// with the rest; without the lock it would land after the discard and
// write the discarded change straight back.
func (m *Manager) DeleteDraft(ctx context.Context) error {
	unlock := m.lockDraft()
	defer unlock()
	// I3: see PutDraft's doc comment — the draft is frozen while an APPLY
	// runs, discarding included (a list sync does not freeze it, P40).
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return err
	}
	m.draftWriteSeam()
	if err := m.cfg.Store.Drafts.Delete(ctx); err != nil {
		return err
	}
	return m.cfg.Store.Settings.Delete(ctx, SettingRemoveAdditions)
}

// LogHits reports whether the household has "Tell me about hits" on, as the
// current version says: the engine asks it before raising threat_hit (M5b
// spec §4.3). It answers from a cache every version that becomes current
// replaces, so it reads the store once and never the router; with nothing
// applied yet there is no choice to honour, and the answer is on.
func (m *Manager) LogHits(ctx context.Context) (bool, error) {
	if on := m.logHits.Load(); on != nil {
		return *on, nil
	}
	doc, _, err := m.currentDoc(ctx)
	if m.logHitsReadBlock != nil {
		m.logHitsReadBlock()
	}
	if errors.Is(err, ErrNotManaged) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	on := doc.Protect.LogHits
	// A version that became current while the store was being read has
	// already stored its own answer, which is the newer one.
	if !m.logHits.CompareAndSwap(nil, &on) {
		return *m.logHits.Load(), nil
	}
	return on, nil
}

// noteLogHits is how a version that has just become current replaces
// LogHits' answer.
func (m *Manager) noteLogHits(doc *intent.Document) {
	on := doc.Protect.LogHits
	m.logHits.Store(&on)
}

// currentDoc is the intent of the current version.
func (m *Manager) currentDoc(ctx context.Context) (*intent.Document, store.Version, error) {
	v, ok, err := m.cfg.Store.Versions.Current(ctx)
	if err != nil {
		return nil, store.Version{}, err
	}
	if !ok {
		return nil, store.Version{}, ErrNotManaged
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		return nil, store.Version{}, err
	}
	return doc, v, nil
}

// CurrentDocForTest is currentDoc, exported for internal/takeover's CHR
// integration suite, which lives in a different package and so cannot reach an
// export_test.go of this one — a _test.go file's symbols never leave their own
// package. It has to be here rather than in a test file for the same reason.
//
// Nothing in production calls it; the name is the guard, and the one caller is
// internal/takeover/integration_test.go's reboot-mid-apply test, which needs
// the managed router's own document to build a draft big enough to still be
// applying when the reboot lands.
func (m *Manager) CurrentDocForTest(ctx context.Context) (*intent.Document, store.Version, error) {
	return m.currentDoc(ctx)
}

// Rendered is "Show RouterOS": the current version's take-over script with
// every secret masked. There is no reveal — the script is a teaching aid, and
// the secrets in it are already available where they belong (the export).
func (m *Manager) Rendered(ctx context.Context) (string, error) {
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		return "", err
	}
	params, err := m.paramsFor(ctx, doc)
	if err != nil {
		return "", err
	}
	script, err := render.TakeoverScript(doc, params)
	if err != nil {
		return "", err
	}
	return MaskSecrets(script), nil
}

// Export returns the live configuration snapshot stored with the current
// version, masked unless the caller asks to reveal it (the handler audits that).
func (m *Manager) Export(ctx context.Context, reveal bool) (string, error) {
	_, v, err := m.currentDoc(ctx)
	if err != nil {
		return "", err
	}
	if reveal {
		return v.Export, nil
	}
	return MaskSecrets(v.Export), nil
}

// Versions lists the history, newest first.
func (m *Manager) Versions(ctx context.Context, limit int) ([]store.Version, error) {
	return m.cfg.Store.Versions.List(ctx, limit)
}

// Version returns one version.
func (m *Manager) Version(ctx context.Context, id int64) (store.Version, bool, error) {
	return m.cfg.Store.Versions.Get(ctx, id)
}

// VersionIntent exports a version's intent as YAML, with every secret blanked
// unless reveal says otherwise (ruling R57).
//
// Masked is the default because this is a whole document: every Wi-Fi
// passphrase, the PPPoE password and the WireGuard private key, for any
// version the history holds. It is the same redact the draft view uses, so the
// two agree about what a secret is. Revealed, it is the household's own backup
// copy and keeps them, because a copy that cannot be re-imported is not a
// backup — and that is the door the handler audits.
func (m *Manager) VersionIntent(ctx context.Context, id int64, reveal bool) (string, error) {
	v, ok, err := m.cfg.Store.Versions.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%w: version %d", ErrVersionNotFound, id)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		return "", err
	}
	if !reveal {
		doc = redact(doc)
	}
	yaml, err := doc.YAML()
	return string(yaml), err
}
