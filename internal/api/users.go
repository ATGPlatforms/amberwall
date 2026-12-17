package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/ATGPlatforms/amberwall/internal/auth"
)

func (s *Server) handleUsersList(w http.ResponseWriter, r *http.Request) {
	users, err := s.cfg.Store.Users.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]userResponse, 0, len(users))
	for _, u := range users {
		out = append(out, userResponse{ID: u.ID, Name: u.Name, TOTPEnabled: u.TOTPEnabled})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUsersCreate(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if !readJSON(w, r, &req) {
		return
	}
	if req.Username == "" || len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "username and a password of at least 8 characters are required")
		return
	}
	hash, err := s.hashPassword(req.Password)
	if errors.Is(err, auth.ErrRateLimited) {
		writeBusy(w)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	u, err := s.cfg.Store.Users.Create(r.Context(), req.Username, hash)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "could not create user (duplicate name?)")
		return
	}
	s.audit(r, "user.create", fmt.Sprintf("id=%d name=%s", u.ID, u.Name))
	writeJSON(w, http.StatusCreated, userResponse{ID: u.ID, Name: u.Name})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	me, _ := auth.UserFrom(r.Context())
	if id == me.ID {
		writeErr(w, http.StatusBadRequest, "you cannot delete your own account")
		return
	}
	deleted, err := s.cfg.Store.Users.Delete(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !deleted {
		// The guard inside Delete already decided atomically; this read only
		// disambiguates the response message and can't reopen the race the
		// guard closes.
		_, found, err := s.cfg.Store.Users.GetByID(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		if found {
			writeErr(w, http.StatusBadRequest, "cannot delete the last user")
			return
		}
		w.WriteHeader(http.StatusNoContent) // unknown id: idempotent, as with other deletes
		return
	}
	s.audit(r, "user.delete", fmt.Sprintf("id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSelfPassword(w http.ResponseWriter, r *http.Request) {
	me, _ := auth.UserFrom(r.Context())
	var req struct{ Old, New string }
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.New) < 8 {
		writeErr(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	okPw, err := s.verifyPassword(me.PasswordHash, req.Old)
	if errors.Is(err, auth.ErrRateLimited) {
		writeBusy(w)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !okPw {
		writeErr(w, http.StatusBadRequest, "wrong current password")
		return
	}
	hash, err := s.hashPassword(req.New)
	if errors.Is(err, auth.ErrRateLimited) {
		writeBusy(w)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.cfg.Store.Users.SetPassword(r.Context(), me.ID, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// A changed password must not leave the account's other sessions alive
	// (Task 9 review). Sibling sessions are dropped by name below; the
	// caller's own session — identified by the cookie that got them past
	// auth.Middleware for this very request — is rotated further down
	// instead of being left alone: a password is changed because it might be
	// known, and the caller's own token is the one an attacker would be
	// holding (M1 carry-forward, Task 28).
	detail := fmt.Sprintf("id=%d", me.ID)
	c, cerr := r.Cookie(auth.SessionCookie)
	var ownDeleteErr error
	if cerr == nil && c.Value != "" {
		n, derr := s.cfg.Store.Sessions.DeleteForUserExcept(r.Context(), me.ID, c.Value)
		if derr != nil {
			slog.Error("invalidate other sessions on password change", "user", me.ID, "err", derr)
		} else {
			detail += fmt.Sprintf(" sessions_invalidated=%d", n)
		}
		ownDeleteErr = s.cfg.Store.Sessions.Delete(r.Context(), c.Value)
		if ownDeleteErr != nil {
			slog.Error("invalidate the caller's own pre-change session", "user", me.ID, "err", ownDeleteErr)
		}
	} else {
		// No current-token plumbing available: disclose a full invalidation
		// rather than silently leaving other sessions alive.
		if derr := s.cfg.Store.Sessions.DeleteForUser(r.Context(), me.ID); derr != nil {
			slog.Error("invalidate all sessions on password change", "user", me.ID, "err", derr)
		} else {
			detail += " sessions_invalidated=all(no-current-token)"
		}
	}
	// The substantive half (above) is done; the caller must leave this
	// request with a session that still works, just not the one they came
	// in with.
	token, csrf, rotateErr := s.cfg.Auth.RotateSession(r.Context(), me.ID)
	if rotateErr != nil {
		slog.Error("rotate the caller's own session on password change", "user", me.ID, "err", rotateErr)
	}
	fragment, ok := selfPasswordRotationFragment(ownDeleteErr, rotateErr)
	detail += " " + fragment
	if !ok {
		// The password change itself has already committed and every prior
		// session is gone: it must not go unaudited just because minting the
		// caller's own new session failed (review round 1, important 3) — the
		// audit row is written before this early return, not after it.
		s.audit(r, "user.password", detail)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.setSessionCookies(w, token, csrf)
	s.audit(r, "user.password", detail)
	w.WriteHeader(http.StatusNoContent)
}

// selfPasswordRotationFragment decides handleSelfPassword's audit-detail
// "own_session=" fragment, and whether the caller's own session was
// actually rotated (ok=false only when RotateSession itself failed — the
// request must still be audited before answering 500, not silently).
// ownDeleteErr is nil unless deleting the caller's OLD session failed: that
// alone must not still claim "rotated", because the old cookie then still
// authenticates, even if a new session was minted successfully alongside it
// (review round 1, important 2 and 3).
func selfPasswordRotationFragment(ownDeleteErr, rotateErr error) (fragment string, ok bool) {
	if rotateErr != nil {
		return "own_session=rotation-failed", false
	}
	if ownDeleteErr != nil {
		return "own_session=rotation-failed", true
	}
	return "own_session=rotated", true
}
