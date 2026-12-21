package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// Takeoverer is the internal/takeover.Job surface this task's ten routes
// need. It is an interface so handler tests can drive the HTTP contract with
// a fake, no router involved — the same reason Reconciler exists.
type Takeoverer interface {
	Status(ctx context.Context) (takeover.Status, error)
	Start(ctx context.Context, user string, req takeover.StartRequest) (takeover.Status, error)
	PutIntent(ctx context.Context, user, intentYAML string) (takeover.Status, error)
	// RestoreSaved is the first screen's "Restore your saved settings" (spec
	// §3.9): the set-up's settings become the ones Amberwall kept when it
	// last disconnected.
	RestoreSaved(ctx context.Context, user string) (takeover.Status, error)
	// AcceptUntested is the first screen's tick on an untested model (Any
	// MikroTik spec D3): the set-up may go ahead on a board Amberwall has
	// not been tested on.
	AcceptUntested(ctx context.Context, user string) (takeover.Status, error)
	Review(ctx context.Context, user, password string) (takeover.ReviewResult, error)
	Confirm(ctx context.Context, user, phrase, password string, wifiAcknowledged bool) error
	Recover(ctx context.Context, user string, jobID int64, action, password string) (takeover.Status, error)
	Abandon(ctx context.Context, user string) error
	Close(ctx context.Context, jobID int64) error
	// Snapshot returns one of the pair kept before Amberwall touched the
	// router — the decrypted text export or the binary backup — plus the
	// filename a browser should save it as; see handleTakeoverSnapshot. A
	// jobID of 0 means the latest set-up, unbound.
	Snapshot(ctx context.Context, jobID int64, which string) ([]byte, string, error)
	Events() <-chan reconcile.Event
}

// takeoverPackagePrefix is the prefix every sentinel in internal/takeover
// bakes into its own Error() string, the same Go convention
// reconcilePackagePrefix strips.
const takeoverPackagePrefix = "takeover: "

// clientTakeoverMessage strips takeoverPackagePrefix — and reconcilePackagePrefix
// too, unlike clientErrorMessage: takeoverError also maps
// reconcile.ErrApplyInProgress (Confirm and Review both take reconcile's
// apply lock via Manager.HoldApply), and that sentinel carries reconcile's
// own prefix rather than takeover's, so reconcileError's own strip never runs
// on a path through here.
func clientTakeoverMessage(err error) string {
	return strings.TrimPrefix(strings.TrimPrefix(err.Error(), takeoverPackagePrefix), reconcilePackagePrefix)
}

// boardOf reads a Status's board name for an audit detail, without a nil
// pointer when Start's own preflight hit a blocker before it had a board to
// report — Facts is nil exactly then (takeover.Preflight's zero value never
// leaves this package, so nil is the only other state a caller sees). The
// board is the router's own text, so it is clipped like the host and the
// user (Any MikroTik spec D3).
func boardOf(st takeover.Status) string {
	if st.Facts == nil {
		return ""
	}
	return st.Facts.Board
}

// wifiNotAcknowledgedMessage is the confirm route's 409 for a computer on the
// router's Wi-Fi when the confirm step's box was not ticked (launch-safety spec
// T7). Other clients meet it when the box is unticked; the web keeps Confirm
// disabled until it is ticked, and the wizard meets it when Confirm's own look
// finds the computer on the Wi-Fi after the review, then reads the status
// again to show the box (G2).
const wifiNotAcknowledgedMessage = "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi."

// reviewExpiredMessage is the confirm route's 409 for a review nobody confirmed
// within takeover.ReviewExpiry (launch-safety spec T3). The confirm step
// answers it by offering Check it again.
const reviewExpiredMessage = "This review has expired. Check it again."

// notAnsweringYetMessage is the recover route's 409 for a retry whose job
// holds two sign-ins and a router that answers neither yet. Both sets stay;
// Check again is the button that asks the router once more.
const notAnsweringYetMessage = "The router isn't answering yet, so Amberwall can't tell which sign-in it takes. Give it another minute, then press Check again."

// jobChangedMessage is the 409 Close, Recover and the snapshot download answer
// when the request named a set-up other than the current one (the review of
// #17, A2, A3): the page that sent it was out of date. Nothing was done.
const jobChangedMessage = "Nothing was done, because this page was out of date: its set-up has been closed, or a new one has started, perhaps in another window."

// takeoverError maps the job's sentinels the way reconcileError maps
// reconcile's: 400 for something the request itself got wrong, 404 for
// "there is nothing to act on", 409 for state the request cannot satisfy
// right now. Anything else is a failure to reach the router, sign in to it or
// finish talking to it, which routerFailure words for op, the route's
// operation (launch-safety spec T8).
func (s *Server) takeoverError(w http.ResponseWriter, op string, err error) {
	var unrenderable *render.UnrenderableError
	switch {
	case errors.As(err, &unrenderable):
		// Review's render refused the wizard's settings (spec §2.4, N1), as
		// reconcileError's own first case answers a change's.
		writeUnrenderable(w, unrenderable)
	case errors.Is(err, takeover.ErrWrongPhrase):
		writeErr(w, http.StatusBadRequest, "type the confirmation phrase exactly as it is shown")
	case errors.Is(err, takeover.ErrInvalidIntent):
		// Settings that break the rules answer every problem, exactly as
		// reconcile.ErrInvalidIntent's own case does; a parse error and the
		// "type the Wi-Fi password again" refusal answer their own words.
		writeRefusal(w, err, clientTakeoverMessage(err))
	case errors.Is(err, takeover.ErrNoAdminPassword):
		writeErrCode(w, http.StatusBadRequest,
			"Amberwall needs the router's admin password. If your router has none, give it one first, in WinBox or in WebFig at the router's address, then sign in with it.",
			"no-admin-password")
	case errors.Is(err, takeover.ErrNoRouterAddress):
		writeErrCode(w, http.StatusBadRequest,
			"Type your router's address first. A MikroTik fresh from a reset is at 192.168.88.1.",
			"no-router-address")
	case errors.Is(err, takeover.ErrNoJob):
		writeErr(w, http.StatusNotFound, clientTakeoverMessage(err))
	// Confirm, and Recover's restore and finish, take the apply lock, which a
	// list sync holding it refuses with ErrListsSyncing. That is a wait, not a
	// router failure, so it answers what reconcileError answers.
	case errors.Is(err, reconcile.ErrListsSyncing):
		writeErr(w, http.StatusConflict, listsSyncingMessage)
	// Close, Recover and the snapshot download for a set-up other than the
	// one named: the page that sent it was out of date (the review of #17,
	// A2, A3). Its own sentence and code, so the wizard can drop the old
	// set-up and show the status again; nothing was done.
	case errors.Is(err, takeover.ErrJobChanged):
		writeErrCode(w, http.StatusConflict, jobChangedMessage, "job-changed")
	case errors.Is(err, takeover.ErrJobActive), errors.Is(err, takeover.ErrWrongState),
		errors.Is(err, takeover.ErrNeedPassword), errors.Is(err, reconcile.ErrApplyInProgress):
		writeErr(w, http.StatusConflict, clientTakeoverMessage(err))
	// Confirm for a computer on the router's Wi-Fi, with the box not ticked
	// (launch-safety spec T7). Its own code, so a client can tell it apart.
	case errors.Is(err, takeover.ErrWifiNotAcknowledged):
		writeErrCode(w, http.StatusConflict, wifiNotAcknowledgedMessage, "wifi-not-acknowledged")
	// A take-over whose look at the router predates the hardware part (Any
	// MikroTik spec D5). Its own code, so the wizard's Check again can tell
	// it apart from every other conflict.
	case errors.Is(err, takeover.ErrFactsOutOfDate):
		writeErrCode(w, http.StatusConflict,
			"Amberwall has been updated since it looked at this router, so it needs to look again. Sign in to the router once more.",
			"facts-out-of-date")
	// Review and Confirm for a model Amberwall has not been tested on, until
	// the first screen's box is ticked (Any MikroTik spec D3). Its own code,
	// so the wizard can tell it apart from every other conflict.
	case errors.Is(err, takeover.ErrUntestedNotAccepted):
		writeErrCode(w, http.StatusConflict,
			"Amberwall hasn't been tested on this model. Tick the box that says you understand, then try again.",
			"untested-not-accepted")
	// Confirm for a review older than takeover.ReviewExpiry (launch-safety
	// spec T3). Its own code too: the confirm step offers Check it again on it.
	case errors.Is(err, takeover.ErrReviewExpired):
		writeErrCode(w, http.StatusConflict, reviewExpiredMessage, "review-expired")
	// Try again with two sets kept and a router that answered neither: a
	// router that is not there is not a failure to finish talking to it, so
	// this is not the 502. Its own code, so the wizard can offer Check again.
	case errors.Is(err, takeover.ErrNotAnsweringYet):
		writeErrCode(w, http.StatusConflict, notAnsweringYetMessage, "router-not-answering")
	// A router this take-over cannot run on is not an error at all: the
	// preflight answers 200 with Facts.Blocker naming what is in the way, and
	// the wizard shows that rather than a status code. So the only bad-request
	// sentinel left here is a recovery asked for by a name that does not exist.
	case errors.Is(err, takeover.ErrUnknownAction):
		writeErr(w, http.StatusBadRequest, clientTakeoverMessage(err))
	case errors.Is(err, takeover.ErrNoBackup):
		writeErr(w, http.StatusConflict, clientTakeoverMessage(err))
	// The restore's refusal (spec §3.9): there are no saved settings to
	// restore.
	case errors.Is(err, takeover.ErrNoSavedSettings):
		writeErr(w, http.StatusConflict, clientTakeoverMessage(err))
	default:
		// The household reads the sentence, and the error's own words, masked,
		// are the detail. routerFailure logs the failure.
		status, code, sentence, detail := routerFailure(op, err)
		writeErrDetail(w, status, sentence, code, detail)
	}
}

// handleTakeoverStart is POST /takeover, spec §5 step 1: sign in with the
// typed admin credentials and read the router. It is synchronous — Start
// itself takes only a few seconds and changes nothing on the router.
func (s *Server) handleTakeoverStart(w http.ResponseWriter, r *http.Request) {
	var req takeover.StartRequest
	if !readJSON(w, r, &req) {
		return
	}
	st, err := s.cfg.Takeover.Start(r.Context(), userName(r), req)
	if err != nil {
		s.takeoverError(w, opTakeoverStart, err)
		return
	}
	// The router's admin password is in the request body and must never
	// reach the audit log; the host and what Start found are what matter.
	// Host and user are the caller's own text, and the board is the router's
	// own — each clipped like every other free string that reaches a row.
	// The password is not here at all, and never is.
	s.audit(r, "takeover.start",
		"host="+clipForAudit(req.Host)+" user="+clipForAudit(req.User)+" board="+clipForAudit(boardOf(st)))
	writeJSON(w, http.StatusOK, st)
}

// handleTakeoverGet is GET /takeover: the catch-up endpoint for a client that
// reconnected, which after a reset is every client. A read, so no audit —
// and it never fails for want of a job, so nothing here maps an error to
// "nothing is in progress".
func (s *Server) handleTakeoverGet(w http.ResponseWriter, r *http.Request) {
	st, err := s.cfg.Takeover.Status(r.Context())
	if err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleTakeoverAbandon is DELETE /takeover: stop a set-up that has not been
// confirmed. Refused from the reset onwards, and once an attempt has cleared
// the router (ErrWrongState) — see Job.Abandon.
func (s *Server) handleTakeoverAbandon(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Takeover.Abandon(r.Context(), userName(r)); err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	s.audit(r, "takeover.abandon", "the set-up was abandoned before it was confirmed")
	w.WriteHeader(http.StatusNoContent)
}

// handleTakeoverClose is POST /takeover/close: hide a set-up that failed or
// was put back. Nothing on the router changes, and the job keeps its
// credentials and "before Amberwall" copy — see Job.Close. The body is
// {"jobId": N}, the id of the set-up the page shows.
func (s *Server) handleTakeoverClose(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JobID int64 `json:"jobId"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.cfg.Takeover.Close(r.Context(), req.JobID); err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	s.audit(r, "takeover.close", "a set-up that had ended was closed; nothing on the router changed")
	w.WriteHeader(http.StatusNoContent)
}

// handleTakeoverIntent is PUT /takeover/intent: the configuration the wizard
// has settled on, validated but not yet rendered or sent to the router.
func (s *Server) handleTakeoverIntent(w http.ResponseWriter, r *http.Request) {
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
	st, err := s.cfg.Takeover.PutIntent(r.Context(), userName(r), req.Intent)
	if err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	// Field names only, never values: the submitted document is a whole
	// configuration and may carry a Wi-Fi passphrase or a WireGuard private
	// key in clear, exactly the concern handleNetworkPatch already states for
	// a single SSID edit. The state this PUT moved the job to is a safe,
	// useful fact that names nothing from inside the document itself.
	s.audit(r, "takeover.intent", "state="+string(st.State))
	writeJSON(w, http.StatusOK, st)
}

// handleTakeoverRestoreSaved is POST /takeover/restore-saved, the first
// screen's "Restore your saved settings" (M5c spec §3.9): the set-up's
// settings become the ones Amberwall kept when it last disconnected. The
// answer is the set-up with them, their passwords masked and anything that
// doesn't fit this router listed in problems. There is no body.
func (s *Server) handleTakeoverRestoreSaved(w http.ResponseWriter, r *http.Request) {
	st, err := s.cfg.Takeover.RestoreSaved(r.Context(), userName(r))
	if err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	// As handleTakeoverIntent: the state the job moved to, and nothing from
	// inside the settings.
	s.audit(r, "takeover.restore_saved", "state="+string(st.State))
	writeJSON(w, http.StatusOK, st)
}

// handleTakeoverAcceptUntested is POST /takeover/accept-untested: the first
// screen's tick, recorded against the job's look at the router (Any MikroTik
// spec D3). No body, and the answer is the Status.
func (s *Server) handleTakeoverAcceptUntested(w http.ResponseWriter, r *http.Request) {
	st, err := s.cfg.Takeover.AcceptUntested(r.Context(), userName(r))
	if err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	// The board is the router's own text, clipped like every other
	// caller-chosen string that reaches a row; nothing else about the
	// household's choice is worth a row.
	s.audit(r, "takeover.accept_untested", "board="+clipForAudit(boardOf(st)))
	writeJSON(w, http.StatusOK, st)
}

// handleTakeoverReview is POST /takeover/review, spec §5 steps 2 and 3: keep
// a copy of the router as it is, then render, upload and dry-run the new
// configuration. Nothing on the router's own configuration changes here.
//
// The body is optional and carries two optional fields, so a review sent with
// no body at all is the ordinary case rather than a 400.
func (s *Server) handleTakeoverReview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// Password is the router's admin password, typed again. It is needed
		// only by a job that outlived the process that started it: every step
		// a review runs signs in as admin, and that password is never stored
		// (spec §4, Persistence). Used for this job, never written down.
		Password string `json:"password"`
		// Again says the confirm step's Check it again sent the review. That
		// step has no More settings, so a failure is worded for it.
		Again bool `json:"again"`
	}
	if !readOptionalJSON(w, r, &req) {
		return
	}
	res, err := s.cfg.Takeover.Review(r.Context(), userName(r), req.Password)
	if err != nil {
		op := opTakeoverReview
		if req.Again {
			op = opTakeoverReviewAgain
		}
		s.takeoverError(w, op, err)
		return
	}
	// The copy kept on the router is the whole detail: the password in this
	// body is the router's own and must never reach the audit log, exactly as
	// handleTakeoverStart's and handleTakeoverRecover's must not.
	s.audit(r, "takeover.review", "routerBackup="+res.Backup)
	writeJSON(w, http.StatusOK, res)
}

// handleTakeoverConfirm is POST /takeover/confirm: arms the reset with the
// typed phrase and returns 202 immediately. The reset drops the network the
// browser is talking over, so everything from there on runs in the
// background; progress arrives on the "takeover" SSE stream, and GET
// /takeover is the catch-up endpoint for a client that reconnected.
func (s *Server) handleTakeoverConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Phrase string `json:"phrase"`
		// Password is the router's admin password, typed again, on the same
		// terms as the review route's: the reset is issued as admin, and a
		// job whose server restarted since the review no longer holds it.
		Password string `json:"password"`
		// WifiAcknowledged is the confirm step's tick box: the household will
		// reconnect the computer running Amberwall to the new Wi-Fi
		// themselves (launch-safety spec T7). Absent reads as not ticked.
		WifiAcknowledged bool `json:"wifiAcknowledged"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.cfg.Takeover.Confirm(r.Context(), userName(r), req.Phrase, req.Password, req.WifiAcknowledged); err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	// Never the password that may have come with it, for the same reason the
	// other three routes that take one do not audit theirs.
	s.audit(r, "takeover.confirm", "the set-up was confirmed and is now running")
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}

// handleTakeoverRecover is POST /takeover/recover: the four actions the
// wizard's "something went wrong" screen offers — restore, retry, check and
// finish. It is synchronous in the same sense confirm is: a restore reboots
// the router and returns as soon as the command is away, and the waiting
// shows up on the "takeover" SSE stream and in GET /takeover.
func (s *Server) handleTakeoverRecover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// JobID is the set-up the page shows (the review of #17, A2): the id
		// GET /takeover gave it. Absent reads as 0, which names no set-up.
		JobID  int64  `json:"jobId"`
		Action string `json:"action"`
		// Password is the router's admin password, typed again. It is
		// optional, and only "Put back what you had" needs it: the job drops
		// the one the user typed when it ends, and a restore is confirmed by
		// signing back in with it (spec §4). Used for this call, never stored.
		Password string `json:"password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	st, err := s.cfg.Takeover.Recover(r.Context(), userName(r), req.JobID, req.Action, req.Password)
	if err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	// Audited after the fact, so a refused action is not written down as one
	// that ran. The action is the whole detail: the password in this body is
	// the router's own and must never reach the audit log, exactly as
	// handleTakeoverStart's must not (spec §4, Recovery actions).
	s.audit(r, "takeover.recover", "action="+req.Action)
	writeJSON(w, http.StatusOK, st)
}

// handleTakeoverSnapshot is GET /takeover/snapshot/{which}: the "before
// Amberwall" copies design decision D8 keeps as their own record rather than
// a version (spec deviation 11 for the single route with a {which} path
// parameter instead of two literal ones). Both are downloads, not JSON, so
// this writes bytes with a Content-Disposition rather than calling writeJSON.
//
// which is validated as a closed set before anything else runs (fix round 1,
// Critical): an unrecognised value used to fall through Job.Snapshot's own
// default branch to the export, which then only masked when
// which == "export" — so a typo'd or malicious {which} served the clear
// pre-Amberwall configuration with no ?reveal=1 and no audit row. Masking
// below now keys on !reveal alone, not on which, so it holds for every value
// which is allowed to be, not just the one this handler happens to check for
// today.
//
// ?job=N names the set-up the page shows, the id GET /takeover gave it
// (the review of #17, A3); without it the latest set-up's copy is served. A
// job that is present, even empty, and is not a whole number above 0 answers
// 404, as an unknown which does, before the job is consulted (the review of
// #18, B3). A query that cannot be read answers 404 too, before anything else
// reads it: a malformed pair may have been job (the review of #18, B3).
func (s *Server) handleTakeoverSnapshot(w http.ResponseWriter, r *http.Request) {
	which := r.PathValue("which")
	if which != "export" && which != "backup" {
		writeErr(w, http.StatusNotFound, "there is no such copy")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeErr(w, http.StatusNotFound, "there is no such copy")
		return
	}
	var jobID int64
	if q.Has("job") {
		id, err := strconv.ParseInt(q.Get("job"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusNotFound, "there is no such copy")
			return
		}
		jobID = id
	}
	reveal := q.Get("reveal") == "1"
	// Snapshot first (fix round 1, minor 9): a job with no snapshot at all
	// must answer 404 the same way whether the caller asked for the backup
	// or the export, rather than a backup request seeing 403 before the 404
	// underneath it ever gets a chance to apply.
	data, name, err := s.cfg.Takeover.Snapshot(r.Context(), jobID, which)
	if err != nil {
		s.takeoverError(w, opTakeoverOther, err)
		return
	}
	// A RouterOS .backup is binary: there is no masking that means anything,
	// so it is reveal-or-nothing rather than a silently useless download.
	if which == "backup" && !reveal {
		writeErr(w, http.StatusForbidden, "this file cannot be shown safely without confirming — it holds your router's real settings")
		return
	}
	if !reveal {
		data = []byte(reconcile.MaskSecrets(string(data)))
	}
	if reveal {
		s.audit(r, "takeover.snapshot.reveal", "which="+which)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(data)
}
