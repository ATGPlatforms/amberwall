package api

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
)

type userResponse struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	TOTPEnabled bool   `json:"totpEnabled"`
}

func (s *Server) setSessionCookies(w http.ResponseWriter, token, csrf string) {
	secure := !s.cfg.InsecureHTTP
	http.SetCookie(w, &http.Cookie{Name: auth.SessionCookie, Value: token, Path: "/",
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionTTL.Seconds())})
	http.SetCookie(w, &http.Cookie{Name: auth.CSRFCookie, Value: csrf, Path: "/",
		Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionTTL.Seconds())})
}

func (s *Server) clearSessionCookies(w http.ResponseWriter) {
	for _, name := range []string{auth.SessionCookie, auth.CSRFCookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1})
	}
}

// setupCompleteMessage is the one sentence "setup is already complete"
// reaches a caller in, whichever of two places decides it: handleAuthSetup's
// own NeedsSetup pre-check (the common case), or a race lost inside Setup
// itself (auth.ErrSetupComplete, from store.UsersRepo.CreateFirst's atomic
// guard — Task 28 review round 1, minor 7). Two call sites, one string, so
// they cannot drift apart.
const setupCompleteMessage = "setup is already complete"

// The setup refusals S1 adds, in the words the screen shows beside the field.
const (
	setupCodeMessage    = "That setup code is not right. Use the code Amberwall printed when it started."
	setupLimitedMessage = "Too many setup attempts. Wait a minute, then try again."
)

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username, Password string
		SetupCode          string `json:"setupCode"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	needs, err := s.cfg.Auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !needs {
		writeErr(w, http.StatusConflict, setupCompleteMessage)
		return
	}
	u, err := s.cfg.Auth.Setup(r.Context(), req.Username, req.Password, req.SetupCode, limiterKey(r))
	// Only auth's own refusals are the caller's to fix. Anything else is
	// this server failing — a store that would not write, most likely — and
	// answering 400 with the Go error attached told a household to correct
	// something they had not got wrong (P4 minor 4). The wording of the 400
	// is POST /users' own, so the identical rule reads identically wherever
	// it is met.
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrRateLimited):
		writeErrCode(w, http.StatusTooManyRequests, setupLimitedMessage, "rate_limited")
		return
	case errors.Is(err, auth.ErrSetupCode):
		if s.wrongCode.allow(limiterKey(r), time.Minute) {
			slog.Warn("a setup attempt used the wrong setup code", "from", clientIP(r))
		}
		writeErrCode(w, http.StatusForbidden, setupCodeMessage, "setup-code")
		return
	case errors.Is(err, auth.ErrSetupComplete):
		writeErr(w, http.StatusConflict, setupCompleteMessage)
		return
	case errors.Is(err, auth.ErrWeakCredentials):
		writeErr(w, http.StatusBadRequest, "username and a password of at least 8 characters are required")
		return
	default:
		slog.Error("could not create the first account", "err", err)
		writeErr(w, http.StatusInternalServerError, "Amberwall could not create the first account")
		return
	}
	s.auditAs(r, u.Name, "auth.setup", "")
	slog.Info("the first account was created", "user", u.Name, "from", clientIP(r))
	writeJSON(w, http.StatusCreated, userResponse{ID: u.ID, Name: u.Name})
}

// authStateResponse is GET /auth/state's body (P16): unauthenticated, so
// the web's first-run screen can tell "show setup" from "show login"
// without probing POST /auth/setup with empty credentials and reading its
// 409 (m1.md:277-280).
type authStateResponse struct {
	SetupDone bool `json:"setupDone"`
}

// handleAuthState answers whether the first admin has been created yet —
// the same predicate handleAuthSetup's own pre-check uses, so the two
// routes can never disagree.
func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	needs, err := s.cfg.Auth.NeedsSetup(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, authStateResponse{SetupDone: !needs})
}

// Login's refusals, in the words the screen shows (S6c). The word each one
// answered before is its code now. A refused sign-in that carried a code is
// answered loginBadCodeMessage, as its password may have been right (final
// review, M2): the choice turns on the request alone, never on the account.
const (
	loginBadCredentialsMessage = "That user name and password don't match."
	loginBadCodeMessage        = "That user name, password or code doesn't match."
	loginLimitedMessage        = "Too many sign-in attempts. Wait a minute, then try again."
	loginTOTPMessage           = "Enter the 6-digit code from your authenticator app."
)

// busyMessage is the 429 of the routes other than Login and Setup that hash
// or check a password, when the Argon2id slots stayed busy for 5 s (S6c).
const busyMessage = "Amberwall is busy checking other passwords. Try again in a few seconds."

// writeBusy answers a password route whose Argon2id run gave up on busy
// slots.
func writeBusy(w http.ResponseWriter) {
	writeErrCode(w, http.StatusTooManyRequests, busyMessage, "rate_limited")
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password, TOTP string }
	if !readJSON(w, r, &req) {
		return
	}
	token, csrf, err := s.cfg.Auth.Login(r.Context(), req.Username, req.Password, req.TOTP, limiterKey(r))
	switch {
	case errors.Is(err, auth.ErrTOTPRequired):
		s.signInRefused(r, req.Username, "totp_required")
		writeErrCode(w, http.StatusUnauthorized, loginTOTPMessage, "totp_required")
	case errors.Is(err, auth.ErrRateLimited):
		s.signInRefused(r, req.Username, "rate_limited")
		writeErrCode(w, http.StatusTooManyRequests, loginLimitedMessage, "rate_limited")
	case errors.Is(err, auth.ErrBadCredentials):
		s.signInRefused(r, req.Username, "bad_credentials")
		msg := loginBadCredentialsMessage
		if req.TOTP != "" {
			msg = loginBadCodeMessage
		}
		writeErrCode(w, http.StatusUnauthorized, msg, "bad_credentials")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "internal error")
	default:
		s.setSessionCookies(w, token, csrf)
		s.auditAs(r, req.Username, "auth.login", "")
		slog.Info("signed in", "user", req.Username, "from", clientIP(r))
		u, _, _ := s.cfg.Store.Users.GetByName(r.Context(), req.Username)
		writeJSON(w, http.StatusOK, map[string]any{"user": userResponse{ID: u.ID, Name: u.Name, TOTPEnabled: u.TOTPEnabled}})
	}
}

// signInRefused records a sign-in Login refused (S6c): an audit row and a
// Warn, naming the user name tried, cut to 32 characters, and the code Login
// answered with. A refusal by a limit is auth.login.limited, and any other
// auth.login.failed. Each is kept to the first a minute from an address, so
// a guesser fills neither the audit log nor the log. The password, and any
// code sent with it, are in neither.
func (s *Server) signInRefused(r *http.Request, name, code string) {
	action, once := "auth.login.failed", &s.failedLogin
	if code == "rate_limited" {
		action, once = "auth.login.limited", &s.limitedLogin
	}
	if !once.allow(limiterKey(r), time.Minute) {
		return
	}
	if n := []rune(name); len(n) > 32 {
		name = string(n[:32])
	}
	s.auditAs(r, name, action, "reason="+code)
	slog.Warn("a sign-in failed", "user", name, "from", clientIP(r), "reason", code)
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookie); err == nil {
		_ = s.cfg.Auth.Logout(r.Context(), c.Value)
	}
	s.clearSessionCookies(w)
	s.audit(r, "auth.logout", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	u, ok := auth.UserFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, userResponse{ID: u.ID, Name: u.Name, TOTPEnabled: u.TOTPEnabled})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	secret, uri, err := s.cfg.Auth.StartTOTP(r.Context(), u.ID)
	// StartTOTP's only refusal is an absent row, which is a 404 everywhere
	// else in this package; everything else is this server failing (M4a
	// sweep). The middleware already proves the caller's row exists, so the
	// 404 is a race lost between that check and this one — the same
	// absent-row answer either way, rather than a 500 saying "try again"
	// about a row that is not coming back.
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrNoSuchUser):
		writeErr(w, http.StatusNotFound, "no such user")
		return
	default:
		slog.Error("could not start two-factor setup", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "auth.totp.setup", "")
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret, "uri": uri})
}

func (s *Server) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	var req struct{ Code string }
	if !readJSON(w, r, &req) {
		return
	}
	err := s.cfg.Auth.ConfirmTOTP(r.Context(), u.ID, req.Code)
	// Every failure here is one of two things: something the caller can put
	// right — the code itself, or an enrolment that lapsed or was never
	// started — or this server failing. Answering all of them 400 with the
	// Go error attached told a household to correct something they had not
	// got wrong, and carried whatever the store underneath had said into the
	// page (M4a sweep).
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrNoTOTPInProgress):
		writeErr(w, http.StatusBadRequest, "no TOTP setup in progress — call setup first")
		return
	case errors.Is(err, auth.ErrTOTPExpired):
		writeErr(w, http.StatusBadRequest, "TOTP setup expired — start again")
		return
	case errors.Is(err, auth.ErrTOTPTooManyAttempts):
		writeErr(w, http.StatusBadRequest, "too many wrong codes — start TOTP setup again")
		return
	case errors.Is(err, auth.ErrWrongCode):
		writeErr(w, http.StatusBadRequest, "wrong code")
		return
	default:
		slog.Error("could not confirm the two-factor code", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "auth.totp.enable", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	var req struct{ Password string }
	if !readJSON(w, r, &req) {
		return
	}
	err := s.disableTOTP(r.Context(), u.ID, req.Password)
	// As above: a wrong password is the caller's to fix, an absent row is the
	// 404 this package gives every other absent row, busy Argon2id slots are
	// the 429 every password route gives (S6c), and anything else — a stored
	// hash this server cannot verify, a store that would not read — is this
	// server failing rather than the household's password (M4a sweep).
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrNoSuchUser):
		writeErr(w, http.StatusNotFound, "no such user")
		return
	case errors.Is(err, auth.ErrWrongPassword):
		writeErr(w, http.StatusBadRequest, "wrong password")
		return
	case errors.Is(err, auth.ErrRateLimited):
		writeBusy(w)
		return
	default:
		slog.Error("could not turn off two-factor sign-in", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "auth.totp.disable", "")
	w.WriteHeader(http.StatusNoContent)
}
