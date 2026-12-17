package api

import "net/http"

// attentionView is GET /intent/attention's body (spec §2.5): every setting in
// the current version that needs attention, each as a refusal places one, by
// its path and its sentence. The list is never null, so an empty one reads
// as nothing to attend to.
type attentionView struct {
	Problems []problemView `json:"problems"`
}

// handleIntentAttention answers the Maintain card's list. A read that fails
// answers reconcileError's 502, never an empty list: a failed read must not
// say that nothing needs attention.
func (s *Server) handleIntentAttention(w http.ResponseWriter, r *http.Request) {
	problems, err := s.cfg.Reconcile.Attention(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, attentionView{Problems: problemViews(problems)})
}
