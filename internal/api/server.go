// Package api is the HTTP surface: REST under /api/v1, SSE at /api/v1/stream,
// OpenAPI, and the embedded web UI (master §9; M1 design §7).
package api

import (
	"bufio"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/version"
)

// dispatchAlarmTimeout bounds one push's fan-out across all channels (I7,
// whole-branch review): the dispatcher (pushes.go) sends one push at a time,
// so without a bound a black-holed webhook host would hold every push queued
// behind this one.
const dispatchAlarmTimeout = 30 * time.Second

//go:embed skeleton.html skeleton.js
var skeletonFS embed.FS

// Config wires the server's collaborators.
type Config struct {
	Store     *store.Store
	Auth      *auth.Service
	Engine    *engine.Engine
	Notify    *notify.Router
	Router    RouterManager
	Reconcile Reconciler
	Takeover  Takeoverer // nil until cmd/amberwalld wires a Job (Task 10)
	// Feeds is internal/feeds' Service, reached through a two-method
	// interface: the refresh button, and the channel the "protect" SSE kind
	// arrives on (decision P9). Nil in every test that has no lists.
	Feeds Feeder
	// SyslogStats is the receiver's counters, for the health block (M3c spec
	// §11). Nil when the receiver is off (AW_SYSLOG_LISTEN=off), which the
	// block shows as null.
	SyslogStats  func() collect.SyslogStats
	WebFS        fs.FS // built UI (nil → skeleton page)
	BaseURL      string
	InsecureHTTP bool // cookies drop Secure when true
	// TLSProvided is true when the operator supplied their own certificate
	// and key (AW_TLS_CERT / AW_TLS_KEY). HSTS is emitted only then: with the
	// self-signed certificate Amberwall generates at first start, HSTS turns
	// the browser's bypassable warning into a lockout nobody can click
	// through (M1 carry-forward, decision P15).
	TLSProvided bool

	// TrustedProxies are the reverse proxies whose X-Forwarded-For header is
	// believed (S7; AW_TRUSTED_PROXIES). Empty, the default, means none is:
	// the client is always the connection's own peer.
	TrustedProxies []netip.Prefix
}

// routeDef is one route; the table drives both mux registration and the
// OpenAPI parity test (Task 19).
type routeDef struct {
	method  string
	pattern string
	auth    bool
	h       http.HandlerFunc
}

// Server is the API server.
type Server struct {
	cfg     Config
	hub     *hub
	routes  []routeDef
	handler http.Handler

	// The push dispatcher (pushes.go), which Run starts. pushQueue carries
	// new alarms to it from publishAlarm, and pushUrgent those of the types
	// that always go, which it takes first. pushLimit is the dispatcher's
	// alone. pushNow is the clock the limiter and the drop log read, and
	// pushTickEvery how often the dispatcher sends the summaries that are
	// due: time.Now and pushTick outside tests. pushDrops counts what a full
	// queue turned away.
	pushQueue     chan store.Alarm
	pushUrgent    chan store.Alarm
	pushLimit     *notify.Limiter
	pushNow       func() time.Time
	pushTickEvery time.Duration
	pushDrops     pushDropLog

	// healthMu guards the daemon's own health block memo (P6): healthCached
	// in health.go reads and fills it; healthMemoAt is the zero time before
	// the first build.
	healthMu     sync.Mutex
	healthMemo   healthView
	healthMemoAt time.Time

	// proxyHint keeps resolveClient's hint about an untrusted proxy to once
	// an hour (S7).
	proxyHint throttle

	// wrongCode keeps handleAuthSetup's Warn about a wrong setup code to once
	// a minute an address (S1).
	wrongCode throttle
	// failedLogin and limitedLogin keep the audit row and the Warn of a
	// failed sign-in, and of one a limit refused, to once a minute an
	// address (S6c).
	failedLogin  throttle
	limitedLogin throttle

	// hashPassword, verifyPassword and disableTOTP are auth's own. They are
	// fields so a test can make them answer auth.ErrRateLimited at once: the
	// real ones answer it only after the Argon2id slots have been busy for
	// 5 s (S6c).
	hashPassword   func(pw string) (string, error)
	verifyPassword func(hash, pw string) (bool, error)
	disableTOTP    func(ctx context.Context, userID int64, password string) error
}

// New builds the Server and its routing table.
func New(cfg Config) *Server {
	s := &Server{cfg: cfg, hub: newHub()}
	s.pushQueue, s.pushLimit = make(chan store.Alarm, pushQueueSize), notify.NewLimiter()
	s.pushUrgent = make(chan store.Alarm, pushQueueSize)
	s.pushNow, s.pushTickEvery = time.Now, pushTick
	s.hashPassword, s.verifyPassword = auth.HashPassword, auth.VerifyPassword
	s.disableTOTP = func(ctx context.Context, userID int64, password string) error {
		return s.cfg.Auth.DisableTOTP(ctx, userID, password)
	}
	s.routes = []routeDef{
		{"GET", "/healthz", false, s.handleHealthz},
		{"GET", "/api/v1/openapi.json", false, s.handleOpenAPI},
		{"POST", "/api/v1/auth/setup", false, s.handleAuthSetup},
		{"GET", "/api/v1/auth/state", false, s.handleAuthState},
		{"POST", "/api/v1/auth/login", false, s.handleAuthLogin},
		{"POST", "/api/v1/auth/logout", true, s.handleAuthLogout},
		{"GET", "/api/v1/auth/me", true, s.handleAuthMe},
		{"GET", "/api/v1/status", true, s.handleStatus},
		{"GET", "/api/v1/stream", true, s.handleStream},
		{"GET", "/api/v1/notify/channels", true, s.handleChannelsList},
		{"POST", "/api/v1/notify/channels", true, s.handleChannelsCreate},
		{"PATCH", "/api/v1/notify/channels/{id}", true, s.handleChannelPatch},
		{"DELETE", "/api/v1/notify/channels/{id}", true, s.handleChannelDelete},
		{"POST", "/api/v1/notify/channels/{id}/test", true, s.handleChannelTest},
		{"GET", "/api/v1/devices", true, s.handleDevicesList},
		{"GET", "/api/v1/devices/{id}", true, s.handleDeviceDetail},
		{"PATCH", "/api/v1/devices/{id}", true, s.handleDevicePatch},
		{"POST", "/api/v1/devices/{id}/merge", true, s.handleDeviceMerge},
		{"DELETE", "/api/v1/devices/{id}/merge", true, s.handleDeviceUnmerge},
		{"GET", "/api/v1/groups", true, s.handleGroupsList},
		{"POST", "/api/v1/groups", true, s.handleGroupsCreate},
		{"PATCH", "/api/v1/groups/{id}", true, s.handleGroupUpdate},
		{"DELETE", "/api/v1/groups/{id}", true, s.handleGroupDelete},
		{"GET", "/api/v1/alarms", true, s.handleAlarmsList},
		{"POST", "/api/v1/alarms/{id}/ack", true, s.handleAlarmAck},
		{"GET", "/api/v1/events", true, s.handleEventsList},
		{"POST", "/api/v1/auth/totp/setup", true, s.handleTOTPSetup},
		{"POST", "/api/v1/auth/totp/verify", true, s.handleTOTPVerify},
		{"DELETE", "/api/v1/auth/totp", true, s.handleTOTPDisable},
		{"GET", "/api/v1/users", true, s.handleUsersList},
		{"POST", "/api/v1/users", true, s.handleUsersCreate},
		{"DELETE", "/api/v1/users/{id}", true, s.handleUserDelete},
		{"POST", "/api/v1/users/self/password", true, s.handleSelfPassword},
		{"GET", "/api/v1/router", true, s.handleRouterInfo},
		{"DELETE", "/api/v1/router", true, s.handleRouterDisconnect},
		{"POST", "/api/v1/router/connect", true, s.handleRouterConnect},
		{"POST", "/api/v1/router/repin", true, s.handleRouterRepin},
		{"POST", "/api/v1/router/adopt", true, s.handleAdopt},
		{"GET", "/api/v1/router/rendered", true, s.handleRendered},
		{"GET", "/api/v1/router/export", true, s.handleExport},
		{"POST", "/api/v1/takeover", true, s.handleTakeoverStart},
		{"GET", "/api/v1/takeover", true, s.handleTakeoverGet},
		{"DELETE", "/api/v1/takeover", true, s.handleTakeoverAbandon},
		{"POST", "/api/v1/takeover/close", true, s.handleTakeoverClose},
		{"PUT", "/api/v1/takeover/intent", true, s.handleTakeoverIntent},
		{"POST", "/api/v1/takeover/restore-saved", true, s.handleTakeoverRestoreSaved},
		{"POST", "/api/v1/takeover/accept-untested", true, s.handleTakeoverAcceptUntested},
		{"POST", "/api/v1/takeover/review", true, s.handleTakeoverReview},
		{"POST", "/api/v1/takeover/confirm", true, s.handleTakeoverConfirm},
		{"POST", "/api/v1/takeover/recover", true, s.handleTakeoverRecover},
		{"GET", "/api/v1/takeover/snapshot/{which}", true, s.handleTakeoverSnapshot},
		{"GET", "/api/v1/versions", true, s.handleVersionsList},
		{"GET", "/api/v1/versions/{id}", true, s.handleVersionDetail},
		{"GET", "/api/v1/versions/{id}/intent", true, s.handleVersionIntent},
		{"GET", "/api/v1/versions/{id}/diff", true, s.handleVersionDiff},
		{"POST", "/api/v1/versions/{id}/rollback", true, s.handleVersionRollback},
		{"GET", "/api/v1/draft", true, s.handleDraftGet},
		{"PUT", "/api/v1/draft", true, s.handleDraftPut},
		{"DELETE", "/api/v1/draft", true, s.handleDraftDelete},
		{"POST", "/api/v1/draft/preview", true, s.handleDraftPreview},
		{"POST", "/api/v1/draft/apply", true, s.handleDraftApply},
		{"GET", "/api/v1/apply/current", true, s.handleApplyCurrent},
		{"GET", "/api/v1/intent/choices", true, s.handleIntentChoices},
		{"GET", "/api/v1/intent/attention", true, s.handleIntentAttention},
		{"GET", "/api/v1/network", true, s.handleNetworkGet},
		{"PATCH", "/api/v1/network", true, s.handleNetworkPatch},
		{"GET", "/api/v1/network/ssids/{key}/share", true, s.handleSSIDShare},
		{"GET", "/api/v1/protect", true, s.handleProtectGet},
		{"PATCH", "/api/v1/protect", true, s.handleProtectPatch},
		{"PATCH", "/api/v1/protect/log", true, s.handleProtectLog},
		{"GET", "/api/v1/rules", true, s.handleRulesList},
		{"POST", "/api/v1/rules", true, s.handleRulesCreate},
		{"PATCH", "/api/v1/rules/{key}", true, s.handleRulePatch},
		{"DELETE", "/api/v1/rules/{key}", true, s.handleRuleDelete},
		{"POST", "/api/v1/devices/{id}/pause", true, s.handleDevicePause},
		{"DELETE", "/api/v1/devices/{id}/pause", true, s.handleDeviceResume},
		{"POST", "/api/v1/rules/{key}/pause", true, s.handleRulePause},
		{"DELETE", "/api/v1/rules/{key}/pause", true, s.handleRuleResume},
		{"PATCH", "/api/v1/devices/{id}/schedule", true, s.handleDeviceSchedule},
		{"GET", "/api/v1/dns/queries", true, s.handleDNSQueries},
		{"GET", "/api/v1/dns/summary", true, s.handleDNSSummary},
		{"GET", "/api/v1/threats/hits", true, s.handleThreatHits},
		{"POST", "/api/v1/dns/queries/allow", true, s.handleDNSAction(true)},
		{"POST", "/api/v1/dns/queries/block", true, s.handleDNSAction(false)},
		{"POST", "/api/v1/feeds/refresh", true, s.handleFeedsRefresh},
		{"GET", "/api/v1/drift", true, s.handleDriftGet},
		{"POST", "/api/v1/drift/check", true, s.handleDriftCheck},
		{"POST", "/api/v1/drift/reassert", true, s.handleDriftReassert},
		{"POST", "/api/v1/drift/finish", true, s.handleDriftFinish},
		{"POST", "/api/v1/drift/ignore", true, s.handleDriftIgnore},
		{"DELETE", "/api/v1/drift/ignore/{id}", true, s.handleDriftUnignore},
		{"GET", "/api/v1/audit", true, s.handleAuditGet},
		{"POST", "/api/v1/audit/check", true, s.handleAuditCheck},
		{"POST", "/api/v1/audit/fix/{id}", true, s.handleAuditFix},
		{"GET", "/api/v1/settings/retention", true, s.handleRetentionGet},
		{"PATCH", "/api/v1/settings/retention", true, s.handleRetentionPatch},
		{"GET", "/api/v1/settings/updates", true, s.handleUpdatesGet},
		{"PATCH", "/api/v1/settings/updates", true, s.handleUpdatesPatch},
		{"GET", "/api/v1/vpn", true, s.handleVPNGet},
		{"POST", "/api/v1/vpn/enable", true, s.handleVPNEnable},
		{"POST", "/api/v1/vpn/disable", true, s.handleVPNDisable},
		{"POST", "/api/v1/vpn/peers", true, s.handleVPNPeerCreate},
		{"DELETE", "/api/v1/vpn/peers/{key}", true, s.handleVPNPeerDelete},
	}
	mux := http.NewServeMux()
	for _, rt := range s.routes {
		h := http.Handler(rt.h)
		if rt.auth {
			h = cfg.Auth.Middleware(auth.CSRF(h))
		}
		mux.Handle(rt.method+" "+rt.pattern, h)
	}
	// An /api/ path no route above claims is a 404 in both builds. The built
	// UI's fallback answers any path it has no file for with index.html and
	// a 200, so without this a removed route (T6's admin password) still
	// seemed to answer.
	mux.Handle("/api/", http.NotFoundHandler())
	mux.Handle("/", s.uiHandler())
	s.handler = securityHeaders(s.resolveClient(crossOrigin(mux)), cfg.TLSProvided)
	return s
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler { return s.handler }

// CloseStreams closes every open SSE subscriber (GET /api/v1/stream), so
// that shutdown does not have to wait for a stalled or merely long-open
// client to notice on its own (Task 29, item 2). runServe calls this before
// httpSrv.Shutdown: a browser left with the stream open used to make
// Shutdown wait out its full grace period on every exit, with nothing
// logged while it did.
func (s *Server) CloseStreams() { s.hub.closeAll() }

// Run consumes engine and reconcile events: republishing to SSE and
// queueing new alarms for the push dispatcher it starts. Blocks until ctx is
// done. cfg.Reconcile is nil in a few tests that never call Run (e.g. the
// OpenAPI parity test only inspects the route table), so reconcileEvents
// stays a nil channel for them — a nil channel is never selectable, which
// disables that case exactly like leaving it out, rather than panicking on a
// nil interface's Events().
func (s *Server) Run(ctx context.Context) {
	var reconcileEvents <-chan reconcile.Event
	if s.cfg.Reconcile != nil {
		reconcileEvents = s.cfg.Reconcile.Events()
	}
	var takeoverEvents <-chan reconcile.Event
	if s.cfg.Takeover != nil {
		takeoverEvents = s.cfg.Takeover.Events()
	}
	var feedsEvents <-chan feeds.Event
	if s.cfg.Feeds != nil {
		feedsEvents = s.cfg.Feeds.Events()
	}
	go s.runPushes(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.cfg.Engine.Events():
			switch ev.Name {
			case "status":
				if st, err := s.buildStatus(ctx); err == nil {
					s.hub.publish("status", st)
				}
			case "alarms":
				s.publishAlarm(ev.Data)
			default:
				s.hub.publish(ev.Name, ev.Data)
			}
		case ev := <-reconcileEvents:
			switch ev.Name {
			case "alarms":
				// config_drift, apply_failed (Task 20 review, defect 3): the
				// reconcile Manager raises through the same "alarms" shape
				// the engine does (Manager.raise mirrors engine.raise), so it
				// gets the same SSE-and-notify treatment here.
				s.publishAlarm(ev.Data)
			default:
				// apply | drift | versions | audit — one JSON object per event,
				// exactly like the engine's own kinds.
				s.hub.publish(ev.Name, ev.Data)
			}
		case ev := <-takeoverEvents:
			// One kind, one payload: takeover.Progress, exactly as the
			// reconcile branch publishes reconcile.Progress (plan decision
			// P7). A nil channel is never selectable, so a Config without a
			// Takeover — every api test that does not need one — simply
			// never takes this arm.
			s.hub.publish(ev.Name, ev.Data)
		case ev := <-feedsEvents:
			// One kind, one payload: feeds.Summary, published after every
			// fetch cycle with the refreshed counts (spec §10, decision P9).
			s.hub.publish(ev.Name, ev.Data)
		}
	}
}

// publishAlarm is the "alarms" event's one handling path, shared by the
// engine and reconcile branches of Run's select (Task 20 review, defect 3):
// publish it to SSE, and queue it for the push dispatcher when the store
// reports it as newly raised (never on a dedupe-suppressed repeat, which
// still reaches SSE — a client needs the payload even if nothing new
// happened underneath — but must never re-notify).
func (s *Server) publishAlarm(data any) {
	s.hub.publish("alarms", data)
	if al, ok := data.(store.Alarm); ok && al.State == "new" {
		s.queuePush(al)
	}
}

// dispatchAlarm sends al's push to the channels routed for its type.
func (s *Server) dispatchAlarm(ctx context.Context, al store.Alarm) {
	fields := map[string]string{}
	_ = json.Unmarshal(al.Payload, &fields)
	s.dispatch(ctx, notify.Format(al.Type, fields, s.cfg.BaseURL))
}

// dispatch sends m to the channels routed for m.AlarmType, and records each
// failure as a notify_error event.
func (s *Server) dispatch(ctx context.Context, m notify.Message) {
	// The timeout bounds only the sends: ctx itself (the server's lifetime
	// context) still backs the Events.Append below, so a slow/expired send
	// deadline can never also fail the error write that reports it.
	sendCtx, cancel := context.WithTimeout(ctx, dispatchAlarmTimeout)
	defer cancel()
	for _, err := range s.cfg.Notify.Dispatch(sendCtx, m) {
		_ = s.cfg.Store.Events.Append(ctx, "notify_error", map[string]string{"error": err.Error()})
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": version.Version,
		"commit":  version.Commit,
	})
}

// uiHandler serves the built UI, or the functional skeleton page without it.
func (s *Server) uiHandler() http.Handler {
	if s.cfg.WebFS != nil {
		return spaHandler(s.cfg.WebFS)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/index.html":
			serveEmbedded(w, "skeleton.html", "text/html; charset=utf-8")
		case "/skeleton.js":
			serveEmbedded(w, "skeleton.js", "text/javascript; charset=utf-8")
		default:
			http.NotFound(w, r)
		}
	})
}

func serveEmbedded(w http.ResponseWriter, name, contentType string) {
	data, err := skeletonFS.ReadFile(name)
	if err != nil {
		http.Error(w, "missing asset", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}

// --- JSON helpers -----------------------------------------------------------

type apiError struct {
	Error string `json:"error"`
}

// apiErrorCode is apiError plus the machine-readable code a screen branches
// on rather than shows (D21's connect 409 is the first): the sentence goes to
// the household, and the code is what lets Connect.tsx tell "this router has
// not been set up" apart from "a connect is already in progress" — the two
// answers share a status and need different screens.
type apiErrorCode struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// apiErrorDetail is apiErrorCode plus the error behind the sentence, masked:
// what a screen shows under "Technical details" when Amberwall could not reach
// the router, sign in to it or finish talking to it (launch-safety spec T8).
type apiErrorDetail struct {
	Error  string `json:"error"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{Error: msg})
}

// writeErrCode is writeErr with a code beside the message, for the one refusal
// a screen must tell apart from its neighbours instead of showing (D21's
// connect 409). writeErr keeps its own signature and its many callers: every
// other error site is a message and nothing more.
func writeErrCode(w http.ResponseWriter, status int, msg, code string) {
	writeJSON(w, status, apiErrorCode{Error: msg, Code: code})
}

// writeErrDetail is writeErrCode with the error behind the sentence beside it,
// for routerFailure's answers (launch-safety spec T8). detail goes to the
// browser as it is given, so it must already be masked: routerFailure's is.
func writeErrDetail(w http.ResponseWriter, status int, msg, code, detail string) {
	writeJSON(w, status, apiErrorDetail{Error: msg, Code: code, Detail: detail})
}

// notJSONMessage is the 415 a body that is not JSON gets (S1).
const notJSONMessage = "Amberwall only accepts JSON here."

// isJSON reports whether the request says its body is application/json.
// Parameters, such as "; charset=utf-8", are allowed.
func isJSON(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}

// readJSON decodes the request body (limit 1 MiB), replying 400 on junk. A
// body that does not say it is JSON gets 415 before it is read at all (S1):
// a page on another website can post text/plain without a preflight, and the
// API must not take that for a request.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if !isJSON(r) {
		writeErrCode(w, http.StatusUnsupportedMediaType, notJSONMessage, "content-type")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// readOptionalJSON is readJSON for a route whose body is entirely optional: a
// POST whose only field is optional is legitimately sent with no body at all,
// and answering 400 to that would refuse the ordinary case (POST
// /takeover/review is exactly this — the password is needed only after a
// server restart). Anything that *is* sent must still parse, so junk is still
// a 400. A body that was sent must say it is JSON, as readJSON's must (S1);
// no body needs no Content-Type.
func readOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body := bufio.NewReader(r.Body)
	if _, err := body.Peek(1); errors.Is(err, io.EOF) {
		return true // no body: every field keeps its zero value
	}
	if !isJSON(r) {
		writeErrCode(w, http.StatusUnsupportedMediaType, notJSONMessage, "content-type")
		return false
	}
	if err := json.NewDecoder(body).Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true // white space only: no body either
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// auditClipLen bounds a piece of caller-supplied free text before it goes
// into an audit detail (fix round 1, minor 4): a URL path segment (an SSID
// key, say) carries no length limit of its own and is not itself something
// to trust, and an audit row is meant to be a short, readable fact, not
// whatever an attacker chose to put in the URL.
const auditClipLen = 64

// auditDetailLen bounds a whole assembled detail, which the pieces alone
// cannot: a row naming the fields that moved is one clipped name per field,
// and nothing stops a caller sending a hundred of them. Long enough for every
// detail this API writes on purpose, short enough that no row is ever a
// payload.
const auditDetailLen = 512

// clipForAudit trims and bounds s to auditClipLen for exactly that reason.
func clipForAudit(s string) string { return clipTo(s, auditClipLen) }

func clipTo(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// audit records a mutating call (master §9: who, what, from where); failures
// are logged, never fatal to the request.
//
// The detail is bounded here, at the one place every row goes through, rather
// than left to each handler to remember: most details are assembled from
// something the caller chose — a row key, the names of the fields that moved,
// the host a take-over was pointed at — and none of those carries a length
// limit of its own.
func (s *Server) audit(r *http.Request, action, detail string) {
	user := ""
	if u, ok := auth.UserFrom(r.Context()); ok {
		user = u.Name
	}
	s.auditAs(r, user, action, detail)
}

// auditAs is audit with the user named by the caller (§5.1): a route that has
// no session yet, such as setup, names the account it acted for.
func (s *Server) auditAs(r *http.Request, user, action, detail string) {
	detail = clipTo(detail, auditDetailLen)
	if err := s.cfg.Store.Audit.Append(r.Context(), user, action, detail, clientIP(r)); err != nil {
		slog.Error("audit append", "action", action, "err", err)
	}
}

// authUserFrom is auth.UserFrom reduced to the name the handlers need.
func authUserFrom(r *http.Request) (string, bool) {
	u, ok := auth.UserFrom(r.Context())
	return u.Name, ok
}

// crossOrigin refuses a request that a page on another website sent (S1),
// with Go's own http.CrossOriginProtection: GET, HEAD and OPTIONS pass;
// other methods pass when Sec-Fetch-Site is same-origin or none, or, with no
// Sec-Fetch-Site, when Origin matches Host; with neither header, as from
// curl or Go's own client, they pass too.
func crossOrigin(h http.Handler) http.Handler {
	c := http.NewCrossOriginProtection()
	c.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeErrCode(w, http.StatusForbidden, "This request came from another website, so Amberwall refused it.", "cross-origin")
	}))
	return c.Handler(h)
}

// securityHeaders applies master §9's headers: a CSP without inline scripts
// (styles allow inline for React style attributes and the skeleton page),
// nosniff, no referrer leakage, no framing. hsts is Config.TLSProvided (M1
// carry-forward, decision P15): Strict-Transport-Security is set only when
// the operator supplied their own certificate, never against the self-signed
// one Amberwall generates at first start, where it would turn the browser's
// bypassable warning into a lockout nobody can click through.
//
// Every answer under /api/ is Cache-Control: no-store (launch-safety spec
// S6e), so neither the browser's HTTP cache nor its back/forward cache keeps
// a copy of one: the reveals (the export, a network's password, the
// snapshot, the TOTP secret) are among them. The UI's files keep their
// caching.
func securityHeaders(next http.Handler, hsts bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		if hsts {
			// One year, no subdomains, no preload: this is a LAN service on
			// an address the operator chose, not a public site.
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// spaHandler serves the built UI; unknown paths fall back to index.html so
// react-router deep links (and PWA shortcuts) work.
func spaHandler(dist fs.FS) http.Handler {
	fileServer := http.FileServerFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(dist, p); err != nil {
			http.ServeFileFS(w, r, dist, "index.html")
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}
