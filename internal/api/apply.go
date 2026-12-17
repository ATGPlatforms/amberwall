package api

import (
	"fmt"
	"net/http"
)

// handleDraftPreview is a read: the plan, findings, guard and live hash the
// user is about to confirm. Never audited (nothing changes on the router).
func (s *Server) handleDraftPreview(w http.ResponseWriter, r *http.Request) {
	p, err := s.cfg.Reconcile.Preview(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// handleDraftApply starts the apply in the background and returns 202
// immediately; progress arrives on the "apply" SSE stream and GET
// apply/current is the catch-up endpoint for a client that reconnected.
func (s *Server) handleDraftApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LiveHash string `json:"liveHash"`
		Force    bool   `json:"force"`
	}
	if r.ContentLength > 0 && !readJSON(w, r, &req) {
		return
	}
	if err := s.cfg.Reconcile.StartApply(r.Context(), userName(r), req.LiveHash, req.Force); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "apply.start", fmt.Sprintf("liveHash=%s force=%v", req.LiveHash, req.Force))
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}

// handleApplyCurrent is the running or last apply — a read, so no audit.
func (s *Server) handleApplyCurrent(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.cfg.Reconcile.ApplyState())
}
