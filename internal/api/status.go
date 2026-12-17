package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
)

// ConnectRequest is what the Router screen's Connect card sends.
type ConnectRequest struct {
	Host, User, Password string
	// Fingerprint is the router's web certificate fingerprint, from the
	// sign-in details the household saved (AW_ROUTER_FINGERPRINT), as 64
	// lower-case hex digits, or "". Connect uses it only to clear
	// Amberwall's old key, when the router takes only a key for Amberwall's
	// account.
	Fingerprint string
	// ConfirmNotSetUp is the household's answer to D21's question: the
	// router holds none of Amberwall's own rows, and they meant to connect
	// it anyway. Every other connect answers ErrNotSetUpByAmberwall instead
	// of writing anything.
	ConfirmNotSetUp bool
}

// RouterManager is implemented by cmd/amberwalld (env-based in Task 1, the
// full connect/bootstrap/re-pin flow in Task 11).
type RouterManager interface {
	// Connect signs in with what the household typed, sets the router up
	// for Amberwall's own account and starts watching it. A router that
	// takes only a key for that account is unlocked first, over its web
	// service, with req.Fingerprint (ErrFingerprintNeeded without one).
	Connect(ctx context.Context, req ConnectRequest) (RouterInfo, error)
	Info(ctx context.Context) (RouterInfo, error)
	// CheckAgain is the Router screen's Check again (M5c §3.6): it checks the
	// router's identity at once, or waits for the check already under way,
	// and answers where it stands. It never trusts anything the router did
	// not confirm.
	CheckAgain(ctx context.Context) (TrustCheck, error)
	// Disconnect forgets the router: the router.* settings go and the runner
	// stops. It refuses with ErrRouterBusy while an apply or a take-over is
	// under way, and with ErrRouterFromEnvironment when the host comes from
	// AW_ROUTER_HOST — the settings are not where that router lives — and it
	// never touches what is already on the router (D21).
	Disconnect(ctx context.Context) error
}

// ErrAlreadyConnecting is returned by RouterManager.Connect and Disconnect
// when another Connect or Disconnect — or the take-over's own reconnect once
// step 8 has handed the router back, or the audit fix's re-pin, if that path
// runs through the same manager — is already in flight. Each of them changes
// the one stored router configuration or the one runner, so two running at
// once could persist two different fingerprints or bootstrap the router
// twice; the implementation single-flights them instead, and a second
// concurrent caller gets this error immediately rather than queuing silently
// behind the first, which can take up to two minutes (M1 carry-forward, Task
// 28). CheckAgain never returns it: a check that finds the lock taken
// answers "busy" (M5c §3.6).
var ErrAlreadyConnecting = errors.New("api: a connect or re-pin is already in progress")

// ErrNotSetUpByAmberwall is returned by RouterManager.Connect when the router
// holds none of Amberwall's own rows and the caller did not confirm that it
// meant to connect it anyway (D21). Pointing the connect screen at a router
// Amberwall has never set up used to succeed — it bootstrapped the router,
// pinned its certificate and left the household with a dashboard of drift for
// a configuration Amberwall never wrote, and with no way to undo it. The check
// runs before the bootstrap, so this refusal writes nothing at all: no
// bootstrap, no setting.
var ErrNotSetUpByAmberwall = errors.New("api: this router has not been set up by Amberwall")

// ErrFingerprintNeeded is returned by RouterManager.Connect when the router
// takes only a key for Amberwall's account over the secure shell, and the
// request carried no web certificate fingerprint to clear that key with. It
// is a question, as ErrNotSetUpByAmberwall is: nothing has been written.
var ErrFingerprintNeeded = errors.New("api: the router takes only a key for Amberwall's account, and no fingerprint was given")

// ErrServicePasswordRefused is Connect's answer when the router refused the
// password for Amberwall's own account, over the secure shell or its web
// service. It wraps the refusal.
var ErrServicePasswordRefused = errors.New("api: the router refused the password for Amberwall's account")

// ErrFingerprintMismatch is Connect's answer when the router's web
// certificate is not the one the fingerprint names, so the password was never
// sent to it. It keeps the failure's words and drops its chain.
var ErrFingerprintMismatch = errors.New("api: the router's web certificate does not match the fingerprint given")

// ErrUnlockREST is Connect's answer when the router's web service, needed to
// clear Amberwall's old key, could not be reached. It keeps the failure's
// words and drops its chain, so a refused web service never reads as an SSH
// service switched off.
var ErrUnlockREST = errors.New("api: could not reach the router's web service to clear Amberwall's old key")

// ErrStillKeyOnly is Connect's answer when the router still takes only a key
// for Amberwall's account once Amberwall's own old key has been cleared. It
// wraps the refusal.
var ErrStillKeyOnly = errors.New("api: the router still takes only a key for Amberwall's account")

// ErrRouterBusy is returned by RouterManager.Disconnect while an apply or a
// take-over is under way, so the router cannot be forgotten now: both are
// reading and writing the very settings a disconnect deletes, and the runner
// it stops is the one they poll through. A take-over record that is only a
// preflight the wizard stopped on (takeover.BlockedPreflight) is not busy —
// that one has no step after it and nothing to wait for.
var ErrRouterBusy = errors.New("api: a change or a set-up is running on this router")

// ErrRouterFromEnvironment is returned by RouterManager.Disconnect when the
// router's host comes from AW_ROUTER_HOST rather than from the store. There is
// nothing in the settings to forget on that path — load falls back to the
// environment the moment router.host is gone — so a disconnect that went ahead
// would stop the runner, empty the syslog allow-list and delete the settings
// while Info went on reporting configured: a half-forgotten router with no
// screen able to say so. The refusal comes BEFORE anything is deleted, and the
// household's change is the environment variable (and a restart), which is
// what the API's own sentence names.
//
// It is a separate sentinel rather than ErrRouterBusy because the two want
// opposite things said: one is "wait for it to finish", this one is "this
// cannot be done from here at all".
var ErrRouterFromEnvironment = errors.New("api: this router was set by AW_ROUTER_HOST")

// ErrCertificateNotVouched is returned by RouterManager.Connect when the
// router, asked over the secure shell Connect signed in to, names a web
// certificate other than the one Amberwall's own handshake was shown (M5c
// spec §3.8): something on the network may be answering in the router's
// place. The refusal comes before the service password is sent over that
// certificate and before anything is stored.
var ErrCertificateNotVouched = errors.New("api: the router did not vouch for the certificate it presented")

// ErrConnectREST is Connect's failure after its sign-in over the secure shell
// worked: the router's web service could not be reached, its certificate could
// not be read, or the REST read that proves the service user failed
// (launch-safety spec T8). The bootstrap has written to the router by then, so
// the household's sentence does not say that nothing changed. Wrap such a
// failure with ConnectRESTError (routererr.go), not with %w.
var ErrConnectREST = errors.New("api: signed in to the router, but could not reach its web service")

// RouterInfo describes the router connection for /api/v1/router.
type RouterInfo struct {
	Configured      bool                   `json:"configured"`
	Host            string                 `json:"host"`
	User            string                 `json:"user"`
	RESTFingerprint string                 `json:"restFingerprint"`
	SSHFingerprint  string                 `json:"sshFingerprint"`
	Reachable       bool                   `json:"reachable"`
	LastPollAt      time.Time              `json:"lastPollAt"`
	Collectors      []collect.PollerStatus `json:"collectors"`
	// VersionWarning is the Router screen's line for a router that runs a
	// RouterOS newer than any Amberwall has been tested with
	// (routeros.TestedVersion, launch-safety spec T11), and empty for any
	// other router.
	VersionWarning string `json:"versionWarning,omitempty"`
	// Board is the board the router last named itself by, and Experimental
	// says Amberwall has not been tested on it (Any MikroTik spec D3). Both
	// come from the engine's last read, not the stored settings, so the
	// screen describes the router that is connected.
	Board        string `json:"board,omitempty"`
	Experimental bool   `json:"experimental,omitempty"`
	// FailedRadios is each radio Amberwall sets up that last said it has
	// failed, with the router's reason, from the engine's last radio read.
	// A radio switched off, or waiting on a radar check, is never in it.
	FailedRadios []engine.FailedRadio `json:"failedRadios,omitempty"`
	// PreviousRESTFingerprint and RESTFingerprintChangedAt record the last
	// confirmed change of the router's web certificate (M5c §3.4). Both are
	// router.* settings, so a Disconnect forgets them.
	PreviousRESTFingerprint  string     `json:"previousRestFingerprint,omitempty"`
	RESTFingerprintChangedAt *time.Time `json:"restFingerprintChangedAt,omitempty"`
	// Trust is where the router's identity stands.
	Trust TrustInfo `json:"trust"`
	// Managed is the router.managed flag: a take-over, an adoption and every
	// apply set it with the version they make current, Disconnect clears it,
	// and the list schedule and Adopt read it. The Router screen says from it
	// what Amberwall does to the router (bench 2026-09-27 finding 35).
	Managed bool `json:"managed"`
	// DifferentRouter is set when the router connected is not the one
	// Amberwall set up (launch-safety spec O1): both IDs are known and they
	// differ. Amberwall only reads from it, and the pending change waits for
	// the first router.
	DifferentRouter bool `json:"differentRouter"`
	// SetUpSerial is the serial of the router Amberwall set up, while a
	// different router is connected, for Maintain's frozen banner. It is
	// empty for a router bound by its host key, which means nothing to a
	// household.
	SetUpSerial string `json:"setUpSerial,omitempty"`
}

// TrustInfo is where the router's identity stands, as the Router screen
// shows it (M5c §3.4, §3.6): ok, or unconfirmed with its cause, the
// fingerprint the router presented and when that was concluded.
type TrustInfo struct {
	State     string     `json:"state"`
	Cause     string     `json:"cause,omitempty"`
	Presented string     `json:"presented,omitempty"`
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
}

// TrustInfo's states.
const (
	TrustOK          = "ok"
	TrustUnconfirmed = "unconfirmed"
)

// TrustCheck is Check again's answer, POST /router/repin's body (M5c §3.6).
// Cause is set when State is CheckUnconfirmed.
type TrustCheck struct {
	State string `json:"state"`
	Cause string `json:"cause,omitempty"`
}

// TrustCheck's states. CheckChecking is ruling PW-48's: the check outlasted
// Check again's wait and goes on, and RouterInfo's Trust changes when it
// concludes.
const (
	// CheckMatches: the router presents the pinned certificate.
	CheckMatches = "matches"
	// CheckConfirmed: the router confirmed a new certificate over its secure
	// shell, and Amberwall now trusts it.
	CheckConfirmed = "confirmed"
	// CheckUnconfirmed: the router could not confirm; Cause says why.
	CheckUnconfirmed = "unconfirmed"
	// CheckBusy: an apply or a take-over is running, or the router's
	// connection is being changed. Nothing was checked.
	CheckBusy = "busy"
	// CheckUnreachable: the router's web service did not answer.
	CheckUnreachable = "unreachable"
	// CheckChecking: the check is still running.
	CheckChecking = "checking"
)

// RouterBrief is the status endpoint's short router summary.
type RouterBrief struct {
	Configured bool      `json:"configured"`
	Reachable  bool      `json:"reachable"`
	LastPollAt time.Time `json:"lastPollAt"`
}

// DeviceCounts summarises the inventory.
type DeviceCounts struct {
	Online int `json:"online"`
	Total  int `json:"total"`
}

// AlarmCounts summarises open alarms.
type AlarmCounts struct {
	New int `json:"new"`
}

// ThreatCounts is the Dashboard's second sentence (spec §11). It rides
// GET /status because the Dashboard already reads it and already re-reads it
// live on the "status" SSE kind, so the sentence updates without a second
// route, a second poll, or the bounded router read GET /protect makes.
type ThreatCounts struct {
	BlockedLastDay int `json:"blockedLastDay"`
	DevicesLastDay int `json:"devicesLastDay"`
}

// amberwallBrief is the Dashboard's one sentence about the daemon itself
// (spec §11, P13): the worst problem, or nothing.
type amberwallBrief struct {
	Problem string `json:"problem"`
}

// StatusResponse is GET /api/v1/status and the SSE "status" event payload.
type StatusResponse struct {
	Router    RouterBrief      `json:"router"`
	WAN       engine.WANStatus `json:"wan"`
	Health    *engine.Health   `json:"health"`
	Devices   DeviceCounts     `json:"devices"`
	Alarms    AlarmCounts      `json:"alarms"`
	Threats   ThreatCounts     `json:"threats"`
	Usage     usageStatus      `json:"usage"`
	Amberwall amberwallBrief   `json:"amberwall"`
}

func (s *Server) buildStatus(ctx context.Context) (StatusResponse, error) {
	es := s.cfg.Engine.Status()
	info, err := s.cfg.Router.Info(ctx)
	if err != nil {
		return StatusResponse{}, err
	}
	online, total, err := s.cfg.Store.Devices.Counts(ctx)
	if err != nil {
		return StatusResponse{}, err
	}
	newAlarms, err := s.cfg.Store.Alarms.CountNew(ctx)
	if err != nil {
		return StatusResponse{}, err
	}
	// The last day's blocked connections. A failure here leaves zeroes rather
	// than failing the whole status: every other number on this screen is
	// about the router being up, and none of them depends on this one.
	threats := ThreatCounts{}
	if sum, terr := s.cfg.Store.ThreatHits.Summary(ctx, time.Now().Add(-dnsSummaryWindow), nil); terr == nil {
		threats = ThreatCounts{BlockedLastDay: sum.Outbound + sum.Inbound, DevicesLastDay: sum.Devices}
	}
	// The daemon's worst problem, if any. Like the threat counts, a failure
	// to assemble it leaves the sentence empty rather than failing status.
	brief := amberwallBrief{}
	if h, herr := s.healthCached(ctx, info.Collectors); herr == nil {
		brief.Problem = h.Problem
	}
	return StatusResponse{
		Router:    RouterBrief{Configured: info.Configured, Reachable: es.Reachable, LastPollAt: es.LastPollAt},
		WAN:       es.WAN,
		Health:    es.Health,
		Devices:   DeviceCounts{Online: online, Total: total},
		Alarms:    AlarmCounts{New: newAlarms},
		Threats:   threats,
		Usage:     s.usageStatusView(ctx),
		Amberwall: brief,
	}, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.buildStatus(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ch, cancel := s.hub.subscribe()
	defer cancel()
	write := func(m sseMsg) bool {
		if _, err := w.Write([]byte("event: " + m.name + "\ndata: " + string(m.data) + "\n\n")); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if st, err := s.buildStatus(r.Context()); err == nil { // greet with current state
		b, _ := json.Marshal(st)
		if !write(sseMsg{name: "status", data: b}) {
			return
		}
	}
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m, ok := <-ch:
			// !ok means closeAll closed this subscriber's channel from the
			// shutdown path (Task 29, item 2): return immediately rather
			// than let a zero-value sseMsg through, which would otherwise
			// write an empty event forever in a tight loop instead of
			// ending the handler.
			if !ok {
				return
			}
			if !write(m) {
				return
			}
		case <-ping.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
