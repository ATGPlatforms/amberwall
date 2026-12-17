package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Reconciler is the reconcile.Manager surface the API needs. It is an
// interface so handler tests can drive the HTTP contract without a router.
type Reconciler interface {
	Adopt(ctx context.Context, user string, req reconcile.AdoptRequest) (reconcile.AdoptResult, error)
	Rendered(ctx context.Context) (string, error)
	Export(ctx context.Context, reveal bool) (string, error)
	Versions(ctx context.Context, limit int) ([]store.Version, error)
	Version(ctx context.Context, id int64) (store.Version, bool, error)
	// VersionIntent is a version's document as YAML, masked unless the caller
	// asks to reveal it; see handleVersionIntent.
	VersionIntent(ctx context.Context, id int64, reveal bool) (string, error)
	Draft(ctx context.Context) (reconcile.DraftInfo, bool, error)
	PutDraft(ctx context.Context, user, intentYAML string) (reconcile.DraftInfo, error)
	DeleteDraft(ctx context.Context) error
	Events() <-chan reconcile.Event
	Preview(ctx context.Context) (reconcile.Preview, error)
	StartApply(ctx context.Context, user, liveHash string, force bool) error
	ApplyState() reconcile.ApplyState
	Network(ctx context.Context) (reconcile.NetworkView, error)
	PatchNetwork(ctx context.Context, user string, p reconcile.NetworkPatch) (reconcile.DraftInfo, error)
	VersionDiff(ctx context.Context, id, against int64) ([]reconcile.Line, error)
	Rollback(ctx context.Context, user string, id int64) (reconcile.DraftInfo, reconcile.RollbackNotes, error)
	Drift(ctx context.Context) (reconcile.DriftReport, error)
	CheckDrift(ctx context.Context) (reconcile.DriftReport, error)
	Reassert(ctx context.Context, user string, removeAdditions bool) (reconcile.DraftInfo, error)
	Finish(ctx context.Context, user string) (reconcile.DraftInfo, error)
	IgnoreDrift(ctx context.Context, menu, key, fingerprint, note string) (int64, error)
	UnignoreDrift(ctx context.Context, id int64) error
	// SSIDShare is what a Wi-Fi sharing QR code is built from; see
	// handleSSIDShare.
	SSIDShare(ctx context.Context, key string) (reconcile.SSIDShare, error)
	// Audit runs the hardening check against the router now, stores the
	// result and returns it; see handleAuditCheck.
	Audit(ctx context.Context) (reconcile.AuditReport, error)
	// AuditReport serves the stored result of the last check, with no
	// router in the room; see handleAuditGet.
	AuditReport(ctx context.Context) (reconcile.AuditReport, error)
	// AuditFix acts on one item of the *stored* report; see handleAuditFix.
	AuditFix(ctx context.Context, user, id string) (reconcile.AuditFixResult, error)
	// Protect is the Protect screen's whole view; see handleProtectGet.
	Protect(ctx context.Context) (reconcile.ProtectView, error)
	// PatchProtect carries exactly one section; see handleProtectPatch.
	PatchProtect(ctx context.Context, user string, p reconcile.ProtectPatch) (reconcile.DraftInfo, error)
	// SetQueryLog is the Lookups card's switch and retention; switching it
	// off deletes what is stored before it answers (D3).
	SetQueryLog(ctx context.Context, enabled *bool, retentionDays *int) (reconcile.LogView, error)
	// Rules is the Rules screen's whole view, joined to the router's own hit
	// counts; see handleRulesList. The counters are a parameter rather than
	// something the manager reads for itself, because the caller holds one
	// snapshot for the life of a request (decision P41 keeps internal/reconcile
	// from importing internal/engine, which is why this is reconcile's own
	// RuleCount and the handler converts).
	Rules(ctx context.Context, counters map[string]reconcile.RuleCount) (reconcile.RulesView, error)
	// PatchRules carries exactly one section and parks a draft, exactly as
	// PatchProtect does. Its notes are what the web says before the draft is
	// parked: how many devices were given a fixed address on the way (D10), and
	// whether a blocklist already covers the rule's own target (decision 6).
	// See handleRulesCreate.
	PatchRules(ctx context.Context, user string, p reconcile.RulesPatch) (reconcile.DraftInfo, reconcile.PatchNotes, error)
	// SetPause writes the deadline row and starts the instant apply behind
	// it (spec §6: the row first, so a failed apply leaves nothing paused
	// with no automatic resume). See handleDevicePause.
	SetPause(ctx context.Context, user string, req reconcile.PauseRequest) error
	// ClearPause deletes the deadline row and applies the reverse flip; see
	// handleDeviceResume. key is the INTENT key, which is why a device
	// resume resolves through DeviceIntents first.
	ClearPause(ctx context.Context, user, kind, key string) error
	// DeviceIntents is the working document's devices by upper-case MAC: the
	// API's one door to the intent's device list, for the device page's
	// managed/reservedIp/paused/schedule fields, the list's paused mark, and
	// the intent key a device resume needs. See handleDeviceDetail.
	DeviceIntents(ctx context.Context) (map[string]intent.Device, error)
	// Attention is the settings in the current version that need attention
	// (spec §2.5): the strict tier's problems, empty when nothing is applied
	// yet. See handleIntentAttention.
	Attention(ctx context.Context) ([]intent.Problem, error)
	// VPNView is the VPN screen's whole read model, assembled from the
	// document and the peer-status table; see handleVPNGet.
	VPNView(ctx context.Context) (reconcile.VPNView, error)
	// EnableVPN parks the draft that turns WireGuard on; see handleVPNEnable.
	EnableVPN(ctx context.Context, user string, in reconcile.EnableVPNInput) (reconcile.DraftInfo, error)
	// DisableVPN parks the draft that turns WireGuard off; see
	// handleVPNDisable.
	DisableVPN(ctx context.Context, user string) (reconcile.DraftInfo, error)
	// AddPeer creates a peer on the router now and answers its client config
	// exactly once; see handleVPNPeerCreate.
	AddPeer(ctx context.Context, user, name string, allowLAN bool) (reconcile.PeerCreated, error)
	// RemovePeer takes a peer off the router now; see handleVPNPeerDelete.
	RemovePeer(ctx context.Context, user, key string) error
}

// userName is the signed-in account, for audit rows and version authorship.
func userName(r *http.Request) string {
	if u, ok := authUserFrom(r); ok {
		return u
	}
	return ""
}

// reconcilePackagePrefix is the prefix every sentinel in internal/reconcile
// bakes into its own Error() string (Go convention: a package-qualified,
// lower-case, unpunctuated error value). That is correct for an error read
// in a log line or wrapped by %w, but it is a Go-ism no caller-facing message
// should leak — master §10's no-jargon rule extends to accidental
// implementation detail, not just RouterOS vocabulary.
const reconcilePackagePrefix = "reconcile: "

// clientErrorMessage strips reconcilePackagePrefix so a message built from
// err.Error() reads as a plain sentence. It is a no-op (returns the string
// unchanged) for an error that never carried the prefix, so it is safe to use
// on every case below that forwards err.Error(), not just the ones a
// reconcile sentinel is known to reach.
func clientErrorMessage(err error) string {
	return strings.TrimPrefix(err.Error(), reconcilePackagePrefix)
}

// differentRouterMessage is ErrDifferentRouter's 409 (launch-safety spec O1).
const differentRouterMessage = "This isn't the router Amberwall set up, so Amberwall only reads from it. " +
	"To manage it, set it up from scratch, or adopt it on Maintain. Your settings are kept."

// listsSyncingMessage is reconcile.ErrListsSyncing's 409, which says how long
// to wait. reconcileError and takeoverError both answer it.
const listsSyncingMessage = "Amberwall is updating the router's lists, try again in a minute"

// reconcileError maps the manager's sentinels onto status codes.
func (s *Server) reconcileError(w http.ResponseWriter, err error) {
	var unrenderable *render.UnrenderableError
	switch {
	case errors.As(err, &unrenderable):
		// Render refused the settings (spec §2.4, N1): they are what is
		// wrong, not the router, so this is a 409 with a sentence and never
		// the 502 it used to fall through to.
		writeUnrenderable(w, unrenderable)
	case errors.Is(err, reconcile.ErrNoFreeAddress):
		// Above ErrInvalidIntent for the reason ErrListsSyncing sits above
		// ErrApplyInProgress: a patch that ran out of addresses may well be
		// wrapped as an invalid intent too, and the more specific sentence —
		// which names the network and the range it exhausted — has to win.
		// A 400 rather than a 409: nothing is busy and nothing will free up,
		// the household asked for something this network has no room for.
		writeErr(w, http.StatusBadRequest, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrLeasesUnreadable):
		// The router could not say which address a device already has, and the
		// save cannot be made without it (D2, P3) — a router failure, not the
		// household's, and worth retrying as soon as the router answers. The
		// sentinel's own wording never reaches the browser: it names the menu
		// Amberwall reads, which is RouterOS vocabulary (master §10).
		writeErr(w, http.StatusBadGateway,
			"Amberwall could not read the router's address leases, so it cannot tell "+
				"which address this device already has. Try again when the router answers.")
	case errors.Is(err, reconcile.ErrPauseDuration):
		// The handler catches this before the manager is called, so this
		// case is for the manager returning it on its own. It is a 400
		// either way: a duration nobody chose is the caller's to fix, and
		// falling through to the default 502 would blame the router for it.
		writeErr(w, http.StatusBadRequest, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrVPNNotEnabled):
		// The three refusals of the add-a-device route (M4b §10), in the
		// exact words the brief pins: each names the one thing to do about
		// it. All 409: the router is fine and nothing is busy, the request
		// only arrived in a state that cannot be served yet. They sit above
		// ErrInvalidIntent because a refusal wrapped as an invalid intent
		// would read as a document problem, which none of these is.
		// §4.3's household name for the VPN is "Remote access" (Wave C §8,
		// fix round 1 extends it to the subnet-full refusal beside it): the
		// household refusals name Remote access, never the VPN.
		writeErr(w, http.StatusConflict, "Switch remote access on before adding a device.")
	case errors.Is(err, reconcile.ErrNoEndpointYet):
		writeErr(w, http.StatusConflict,
			"The router has not been given its internet name yet. Try again in a minute.")
	case errors.Is(err, reconcile.ErrVPNSubnetFull):
		writeErr(w, http.StatusConflict,
			"Every address in the remote-access range is in use. Remove a device first.")
	case errors.Is(err, reconcile.ErrNothingToChange):
		// Above ErrInvalidIntent, which it wraps: every save that would
		// change nothing reads the same, whichever route it came in by
		// (spec §2.4, A7).
		writeErr(w, http.StatusBadRequest, nothingNewToSave)
	case errors.Is(err, reconcile.ErrInvalidIntent):
		// Settings that break the rules answer every problem, so a form can
		// place each one; a parse error or a hand-written refusal answers
		// its own words. Neither carries the sentinel's "reconcile: invalid
		// intent: " in front (spec §2.4, N3).
		writeRefusal(w, err, strings.TrimPrefix(err.Error(), reconcile.ErrInvalidIntent.Error()+": "))
	case errors.Is(err, reconcile.ErrVersionNotFound):
		writeErr(w, http.StatusNotFound, "no such version")
	case errors.Is(err, reconcile.ErrVersionNotApplied):
		writeErr(w, http.StatusConflict, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrDifferentRouter):
		// O1. The code is how a screen tells this from "not managed": Maintain
		// keeps the pending change, frozen, for the router Amberwall set up.
		writeErrCode(w, http.StatusConflict, differentRouterMessage, "different-router")
	case errors.Is(err, reconcile.ErrNotManaged):
		writeErrCode(w, http.StatusConflict, "this router is not managed by Amberwall yet", "not-managed")
	case errors.Is(err, reconcile.ErrAlreadyManaged):
		writeErr(w, http.StatusConflict, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrNoDraft):
		writeErr(w, http.StatusNotFound, "there is no pending change")
	case errors.Is(err, reconcile.ErrDraftPending):
		// Finish would overwrite the change waiting for review (M5b spec
		// §6.5). The card's own sentence (§6.6) says what to do instead.
		writeErr(w, http.StatusConflict, "You have a change waiting for review. Applying it will finish these too.")
	case errors.Is(err, reconcile.ErrListsSyncing):
		// Spec §5's own words. "A change is already being applied" would be
		// untrue and would offer a retry that fails the same way; this
		// sentence tells a household how long to wait. It is above the apply
		// case because a sync IS an apply as far as the hold is concerned,
		// and the more specific sentinel has to win.
		writeErr(w, http.StatusConflict, listsSyncingMessage)
	case errors.Is(err, reconcile.ErrApplyInProgress):
		writeErr(w, http.StatusConflict, "a change is already being applied")
	case errors.Is(err, reconcile.ErrStaleHash):
		writeErr(w, http.StatusConflict, "the router changed since this preview — review it again")
	case errors.Is(err, reconcile.ErrTooLarge):
		writeErr(w, http.StatusConflict, "this change is too large to apply safely: "+clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrRestorePending):
		writeErr(w, http.StatusConflict, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrFatalFinding):
		writeErr(w, http.StatusConflict, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrNoSuchAuditItem):
		writeErr(w, http.StatusNotFound, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrNothingToFix):
		writeErr(w, http.StatusConflict, clientErrorMessage(err))
	case errors.Is(err, reconcile.ErrCertificateRepinUnavailable):
		// No re-pin seam configured (Task 21 dispatch notes): a conflict with
		// this server's own configuration, not the router refusing to
		// answer, so this is carved out of the default 502 below.
		writeErr(w, http.StatusConflict, clientErrorMessage(err))
	default:
		// A refusal on one of the router's pins answers what an apply's
		// result says (M5c ruling PW-65): its own words carry both
		// fingerprints and a URL. It stays a 502, the status of every other
		// answer from the router Amberwall could not use: a 409 would keep
		// Maintain's progress line on the screen for an apply that never
		// started, and a 503 would promise the refusal passes by itself,
		// which a changed host key never does.
		if words, ok := reconcile.MismatchWords(err); ok {
			writeErr(w, http.StatusBadGateway, words)
			return
		}
		writeErr(w, http.StatusBadGateway, clientErrorMessage(err))
	}
}

func (s *Server) handleAdopt(w http.ResponseWriter, r *http.Request) {
	var req reconcile.AdoptRequest
	if !readJSON(w, r, &req) {
		return
	}
	if req.Intent == "" || req.HostIP == "" {
		writeErr(w, http.StatusBadRequest, "intent and hostIp are required")
		return
	}
	res, err := s.cfg.Reconcile.Adopt(r.Context(), userName(r), req)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "router.adopt", fmt.Sprintf("hostIp=%s managed=%v version=%d board=%s",
		req.HostIP, res.Managed, res.Version, clipForAudit(res.Board)))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRendered(w http.ResponseWriter, r *http.Request) {
	script, err := s.cfg.Reconcile.Rendered(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"script": script})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	reveal := r.URL.Query().Get("reveal") == "1"
	text, err := s.cfg.Reconcile.Export(r.Context(), reveal)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if reveal {
		s.audit(r, "router.export.reveal", "the stored router export was revealed in clear text")
	}
	writeJSON(w, http.StatusOK, map[string]any{"export": text, "revealed": reveal})
}

// hiddenOverride reports whether v is one of the override versions
// GET /versions leaves out by default (decision 1, 2026-09-17). A pause and a
// resume each record a version, by design — StartInstant records the CHANGED
// document so the intent and the router agree afterwards — and a week of
// school-night pauses is fourteen rows burying the configuration changes a
// household came to read.
//
// The CURRENT version is never one of them, whatever its source: it is what
// the router is running, the history's "Current" mark belongs on it, and the
// Maintain screen reads this list's length to decide the router is managed at
// all. A filter able to empty a managed router's history would put the adopt
// form back on screen.
func hiddenOverride(v store.Version) bool {
	return !v.Current && (v.Source == "pause" || v.Source == "resume")
}

// handleVersionsList is GET /versions, newest first.
//
// ?overrides=include asks for the pause and resume versions too; anything
// else, and their absence, leaves them out. The default therefore changes what
// an existing caller receives, which is the point of decision 1 — and an
// override is still a real version: /versions/{id}, its diff and its rollback
// all reach it exactly as before, so one shown is one that can be rolled back
// to.
//
// ?limit is applied by the manager, BEFORE this filter, so a limited request
// can come back with fewer rows than it asked for. No caller sends both today
// — the Maintain screen sends neither — and making the two agree would mean
// over-reading the table by an unknown amount.
func (s *Server) handleVersionsList(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	list, err := s.cfg.Reconcile.Versions(r.Context(), limit)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if r.URL.Query().Get("overrides") != "include" {
		kept := make([]store.Version, 0, len(list))
		for _, v := range list {
			if !hiddenOverride(v) {
				kept = append(kept, v)
			}
		}
		list = kept
	}
	if list == nil {
		list = []store.Version{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleVersionDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	v, found, err := s.cfg.Reconcile.Version(r.Context(), id)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such version")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleVersionIntent is GET /versions/{id}/intent: one version's document as
// YAML, masked by default and revealed only when asked (ruling R57).
//
// It is handleExport's pattern, for the same reason: this route can hand back
// every Wi-Fi passphrase, the PPPoE password and the WireGuard private key of
// any version in the history, and it was the one route in this API that did so
// without a reveal. Both calls stay audited — a download is a download — and
// a reveal leaves the one extra row that says the secrets went with it.
func (s *Server) handleVersionIntent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	reveal := r.URL.Query().Get("reveal") == "1"
	yaml, err := s.cfg.Reconcile.VersionIntent(r.Context(), id, reveal)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "version.intent.export", fmt.Sprintf("version=%d", id))
	if reveal {
		s.audit(r, "version.intent.reveal", fmt.Sprintf("version=%d was saved with its secrets in clear text", id))
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("amberwall-intent-v%d.yaml", id)))
	_, _ = w.Write([]byte(yaml))
}

func (s *Server) handleDraftGet(w http.ResponseWriter, r *http.Request) {
	d, ok, err := s.cfg.Reconcile.Draft(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "there is no pending change")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleDraftPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Intent string `json:"intent"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Intent == "" {
		writeErr(w, http.StatusBadRequest, "intent is required")
		return
	}
	d, err := s.cfg.Reconcile.PutDraft(r.Context(), userName(r), req.Intent)
	if err != nil {
		// Same mapping handleAdopt uses: an invalid document is 400 (with the
		// problem text), anything else falls to reconcileError's own cases.
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "draft.put", "source="+d.Source)
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleDraftDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Reconcile.DeleteDraft(r.Context()); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "draft.delete", "the pending change was discarded")
	w.WriteHeader(http.StatusNoContent)
}

// handleVersionDiff is a read: the difference between two stored rendered
// sets, described in plain language, with no router contact at all (spec §5).
// The "against" query parse failure is the one bespoke status here — every
// other failure, including an unknown id on either side, routes through
// reconcileError like every other reconcile handler.
func (s *Server) handleVersionDiff(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var against int64
	if v := r.URL.Query().Get("against"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "against must be a version number")
			return
		}
		against = n
	}
	lines, err := s.cfg.Reconcile.VersionDiff(r.Context(), id, against)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if lines == nil {
		lines = []reconcile.Line{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

// rollbackResponse is what POST /versions/{id}/rollback answers: the parked
// change, and the one thing about the document being replayed that the draft's
// own diff cannot show. A pause with nothing left to end it — no deadline row,
// or a row that carries no deadline — comes back with no end time behind it,
// because a deadline lives in the pauses table and never in the document. The
// manager decides that and phrases it (reconcile.RollbackNotes, M4a sweep Task
// 8), and the sentence rides here the way rulesPatchResponse's warning does,
// omitted entirely when there is nothing to say.
type rollbackResponse struct {
	Draft   reconcile.DraftInfo `json:"draft"`
	Warning string              `json:"warning,omitempty"`
}

// handleVersionRollback fills the draft with an older version's configuration;
// the ordinary preview → apply path does the rest, so this never touches the
// router itself. A version that never applied (failed/aborted) is refused by
// the manager (ErrVersionNotApplied → 409), mapped through the same
// reconcileError every other handler here uses.
func (s *Server) handleVersionRollback(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	d, notes, err := s.cfg.Reconcile.Rollback(r.Context(), userName(r), id)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "version.rollback", fmt.Sprintf("version=%d", id))
	writeJSON(w, http.StatusOK, rollbackResponse{Draft: d, Warning: notes.Warning})
}
