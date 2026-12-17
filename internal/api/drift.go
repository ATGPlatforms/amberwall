package api

import (
	"net/http"
	"strconv"
)

func (s *Server) handleDriftGet(w http.ResponseWriter, r *http.Request) {
	rep, err := s.cfg.Reconcile.Drift(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDriftCheck(w http.ResponseWriter, r *http.Request) {
	rep, err := s.cfg.Reconcile.CheckDrift(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "drift.check", "")
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDriftReassert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RemoveAdditions bool `json:"removeAdditions"`
	}
	if r.ContentLength > 0 && !readJSON(w, r, &req) {
		return
	}
	d, err := s.cfg.Reconcile.Reassert(r.Context(), userName(r), req.RemoveAdditions)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "drift.reassert", "removeAdditions="+boolText(req.RemoveAdditions))
	writeJSON(w, http.StatusOK, d)
}

// handleDriftFinish is "Finish these changes" (M5b spec §6.5): it drafts the
// current version's own choices, as Put back does, for the household to
// review. It never removes additions, so it takes no body.
func (s *Server) handleDriftFinish(w http.ResponseWriter, r *http.Request) {
	d, err := s.cfg.Reconcile.Finish(r.Context(), userName(r))
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "drift.finish", "")
	writeJSON(w, http.StatusOK, d)
}

// handleDriftIgnore validates the request itself and answers with the plain
// sentence a person would read (Task 20 review): the manager keeps its own
// defensive check too (belt and braces for any other caller), but a
// well-formed HTTP client is caught here, before the manager — or a real
// store round-trip — is ever reached, so a bare "reconcile: " manager error
// can never become the client-facing message for this, the one mistake a
// person is actually likely to make from the UI (clicking "Ignore this"
// with nothing to identify the item by).
func (s *Server) handleDriftIgnore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Menu, Key, Fingerprint, Note string
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Menu == "" || (req.Key == "" && req.Fingerprint == "") {
		writeErr(w, http.StatusBadRequest, "choose what to ignore: a menu and either a key or a fingerprint")
		return
	}
	id, err := s.cfg.Reconcile.IgnoreDrift(r.Context(), req.Menu, req.Key, req.Fingerprint, req.Note)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "drift.ignore", "menu="+req.Menu+" note="+req.Note)
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleDriftUnignore(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Reconcile.UnignoreDrift(r.Context(), id); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "drift.unignore", "id="+itoa64(id))
	w.WriteHeader(http.StatusNoContent)
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func itoa64(id int64) string { return strconv.FormatInt(id, 10) }
