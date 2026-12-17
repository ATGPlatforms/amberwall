package api

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

// routerInfoResponse is GET /router: the manager's own fields, flat, and the
// daemon's health beside them (P17). Connect answers a bare RouterInfo.
type routerInfoResponse struct {
	RouterInfo
	Health healthView `json:"health"`
}

func (s *Server) handleRouterInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.cfg.Router.Info(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	health, herr := s.healthCached(r.Context(), info.Collectors)
	if herr != nil {
		// Spec §12: a read never fails for a usage problem. This is the page
		// that explains trouble, so it answers with the router's state and an
		// empty health block rather than a 500 that leaves it loading for ever.
		slog.Warn("the daemon's health block could not be assembled", "err", herr)
		health = emptyHealth()
	}
	writeJSON(w, http.StatusOK, routerInfoResponse{RouterInfo: info, Health: health})
}

// routerBusyMessage is ErrAlreadyConnecting's caller-facing text — plain,
// rather than the Go-ism in Error(), matching clientErrorMessage's rationale
// in reconcile.go for every other sentinel-mapped message in this package.
const routerBusyMessage = "a connect or re-pin is already in progress"

// notSetUpMessage is ErrNotSetUpByAmberwall's caller-facing text: the sentence
// Connect.tsx shows above D21's question, and the reason that refusal carries a
// code — the status alone cannot tell it from routerBusyMessage's 409.
const notSetUpMessage = "This router has not been set up by Amberwall."

// fingerprintNeededMessage is ErrFingerprintNeeded's question, answered like
// not-set-up: a 409 with a code, which Connect.tsx reads to keep the password
// and move to the fingerprint field.
const fingerprintNeededMessage = "This router lets Amberwall's account in only with the key Amberwall put there before. " +
	"To clear that key, Amberwall needs the web certificate fingerprint from the sign-in details you saved, " +
	"the AW_ROUTER_FINGERPRINT line. Paste it in, then choose Connect again."

// The two sentences of a fingerprint normalizeFingerprint can't read.
const (
	sshFingerprintPastedMessage  = "That is the router's SSH key fingerprint. Paste the AW_ROUTER_FINGERPRINT line instead."
	fingerprintUnreadableMessage = "That isn't a web certificate fingerprint. " +
		"Paste the value after AW_ROUTER_FINGERPRINT= from the sign-in details you saved."
)

// normalizeFingerprint reads the web certificate fingerprint the household
// pasted: the line `amberwalld router credentials` prints, the value after
// its =, quoted or not, with colons, spaces or capitals. It answers the 64
// lower-case hex digits Connect pins, or "" and the sentence that says why
// the value can't be one.
func normalizeFingerprint(raw string) (fp, refusal string) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "AW_ROUTER_SSH_FINGERPRINT") {
		return "", sshFingerprintPastedMessage
	}
	s = strings.TrimPrefix(s, "AW_ROUTER_FINGERPRINT=")
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	s = strings.ToLower(strings.Map(func(r rune) rune {
		if r == ':' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s))
	if _, err := hex.DecodeString(s); err != nil || len(s) != 64 {
		return "", fingerprintUnreadableMessage
	}
	return s, ""
}

// disconnectBusyMessage is ErrRouterBusy's caller-facing text, shown on the
// Router screen's error line.
const disconnectBusyMessage = "A change or a set-up is running on this router; wait for it to finish."

// disconnectEnvMessage is ErrRouterFromEnvironment's caller-facing text. It
// says what the household has to CHANGE rather than what they have to wait
// for: the host lives in the daemon's environment, which no screen can edit,
// so a half-disconnect that left Info reporting configured is refused instead
// (finding 4 of the whole-branch review).
const disconnectEnvMessage = "This router was set by AW_ROUTER_HOST, so Amberwall cannot forget it here. " +
	"Remove that setting and restart Amberwall."

// disconnectFailedMessage is Disconnect's answer to any other failure
// (launch-safety spec T8). Disconnect never contacts the router, so what
// failed is Amberwall's own store.
const disconnectFailedMessage = "Amberwall could not save that change. Nothing on the router changed. Try again."

// certificateNotVouchedMessage is ErrCertificateNotVouched's caller-facing
// text: M5c spec §3.3's interception sentence, its last sentence changed
// because the Router screen has no Check again button. It is shown whole,
// with nothing of the error behind it appended.
const certificateNotVouchedMessage = "Your router says it is using a different certificate from the one Amberwall was shown. " +
	"Something on your network may be answering in its place. Amberwall has stopped sending anything to it. " +
	"Try again once your network is back to normal."

// missingConnectFields is Connect's refusal of a form with a field left
// empty: one sentence that names every missing field, in the form's order,
// or "" when none is. An address of spaces only counts as empty; the user
// name and password are taken as typed.
func missingConnectFields(host, username, password string) string {
	var missing []string
	if strings.TrimSpace(host) == "" {
		missing = append(missing, "address")
	}
	if username == "" {
		missing = append(missing, "user name")
	}
	if password == "" {
		missing = append(missing, "password")
	}
	switch len(missing) {
	case 0:
		return ""
	case 1:
		return "Type the router's " + missing[0] + "."
	default:
		return "Type the router's " + strings.Join(missing[:len(missing)-1], ", ") + " and " + missing[len(missing)-1] + "."
	}
}

func (s *Server) handleRouterConnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host, Username, Password, Fingerprint string
		ConfirmNotSetUp                       bool
	}
	if !readJSON(w, r, &req) {
		return
	}
	if missing := missingConnectFields(req.Host, req.Username, req.Password); missing != "" {
		writeErrCode(w, http.StatusBadRequest, missing, "missing-fields")
		return
	}
	// Read before anything reaches the router, so a pasted value that can't
	// be a fingerprint is said at once.
	fp := ""
	if req.Fingerprint != "" {
		var refusal string
		if fp, refusal = normalizeFingerprint(req.Fingerprint); refusal != "" {
			writeErrCode(w, http.StatusBadRequest, refusal, "fingerprint-unreadable")
			return
		}
	}
	info, err := s.cfg.Router.Connect(r.Context(), ConnectRequest{Host: req.Host, User: req.Username,
		Password: req.Password, Fingerprint: fp, ConfirmNotSetUp: req.ConfirmNotSetUp})
	if err != nil {
		if errors.Is(err, ErrAlreadyConnecting) {
			writeErr(w, http.StatusConflict, routerBusyMessage)
			return
		}
		if errors.Is(err, ErrNotSetUpByAmberwall) {
			writeErrCode(w, http.StatusConflict, notSetUpMessage, "not-set-up")
			return
		}
		if errors.Is(err, ErrFingerprintNeeded) {
			writeErrCode(w, http.StatusConflict, fingerprintNeededMessage, "fingerprint-needed")
			return
		}
		if errors.Is(err, ErrCertificateNotVouched) {
			writeErr(w, http.StatusBadGateway, certificateNotVouchedMessage)
			return
		}
		// Anything else is a failure to reach the router, sign in to it or
		// finish talking to it (launch-safety spec T8): a refused connection,
		// a wrong password, a RouterOS too old. The household reads the
		// sentence, and the error's own words, masked, are the detail.
		// routerFailure logs the failure.
		status, code, sentence, detail := routerFailure(opConnect, err)
		writeErrDetail(w, status, sentence, code, detail)
		return
	}
	s.audit(r, "router.connect", "host="+req.Host)
	writeJSON(w, http.StatusOK, info)
}

// handleRouterDisconnect is DELETE /router (D21): forget this router in
// Amberwall. What is already on the router is untouched — the amberwall
// account, its certificate and the web service it uses all stay — which is
// why the screen's confirm says so.
func (s *Server) handleRouterDisconnect(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Router.Disconnect(r.Context()); err != nil {
		if errors.Is(err, ErrAlreadyConnecting) {
			writeErr(w, http.StatusConflict, routerBusyMessage)
			return
		}
		if errors.Is(err, ErrRouterBusy) {
			writeErr(w, http.StatusConflict, disconnectBusyMessage)
			return
		}
		if errors.Is(err, ErrRouterFromEnvironment) {
			writeErr(w, http.StatusConflict, disconnectEnvMessage)
			return
		}
		// Disconnect never contacts the router: any other failure is the
		// store's (launch-safety spec T8). Its words go to the log, masked,
		// and not to the household.
		slog.Error("the router could not be disconnected", "err", reconcile.MaskSecrets(err.Error()))
		writeErr(w, http.StatusInternalServerError, disconnectFailedMessage)
		return
	}
	s.audit(r, "router.disconnect", "")
	w.WriteHeader(http.StatusNoContent)
}

// handleRouterRepin is POST /router/repin, the Router screen's Check again
// (M5c §3.6): the manager checks the router's identity at once, or waits for
// the check under way, and the answer is {state, cause}. A press that could
// not check answers through routerFailure (launch-safety spec T8), with the
// manager's words as the detail. Its audit row keeps the route's old name,
// and says what the check found.
func (s *Server) handleRouterRepin(w http.ResponseWriter, r *http.Request) {
	res, err := s.cfg.Router.CheckAgain(r.Context())
	if err != nil {
		status, code, sentence, detail := routerFailure(opRepin, err)
		writeErrDetail(w, status, sentence, code, detail)
		return
	}
	detail := "state=" + res.State
	if res.Cause != "" {
		detail += " cause=" + res.Cause
	}
	s.audit(r, "router.repin", detail)
	writeJSON(w, http.StatusOK, res)
}
