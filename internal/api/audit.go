package api

import (
	"fmt"
	"net/http"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

// handleAuditGet is GET /audit: the stored result of the last hardening
// check, with no router in the room (spec §6) — the card must be able to
// open without waiting on a round trip, and without triggering one either.
func (s *Server) handleAuditGet(w http.ResponseWriter, r *http.Request) {
	rep, err := s.cfg.Reconcile.AuditReport(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// handleAuditCheck is POST /audit/check: run the nineteen checks now,
// read-only, and return the fresh report.
//
// While the apply lock is held, an apply reads and writes the router over the
// same client this would read from, so this refuses up front, as Manager.Audit
// itself does. A list sync holds the same lock, and ApplyBusyError tells the
// two apart: a press during a sync is told the lists are being updated, not
// that a change is being applied.
func (s *Server) handleAuditCheck(w http.ResponseWriter, r *http.Request) {
	if err := reconcile.ApplyBusyError(s.cfg.Reconcile.ApplyState()); err != nil {
		s.reconcileError(w, err)
		return
	}
	rep, err := s.cfg.Reconcile.Audit(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	// A check reads the router and nothing else, but it is a deliberate act
	// against the device and the audit log is where "who looked, and when"
	// lives.
	s.audit(r, "audit.check", fmt.Sprintf("pass=%d warn=%d notchecked=%d fail=%d", rep.Pass, rep.Warn, rep.NotChecked, rep.Fail))
	writeJSON(w, http.StatusOK, rep)
}

// handleAuditFix is POST /audit/fix/{id}: act on one item of the stored
// report, in whichever of the three shapes that item's fix kind is (apply,
// maintenance or instruction — reconcile.AuditFixResult's own doc comment).
func (s *Server) handleAuditFix(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := s.cfg.Reconcile.AuditFix(r.Context(), userName(r), id)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "audit.fix", "item="+id+" kind="+res.Kind)
	writeJSON(w, http.StatusOK, res)
}
