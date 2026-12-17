package api

import (
	"net/http"
	"strconv"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

func (s *Server) handleEventsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	var before int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid before")
			return
		}
		before = n
	}
	events, err := s.cfg.Store.Events.List(r.Context(), limit, before)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if events == nil {
		events = []store.Event{}
	}
	writeJSON(w, http.StatusOK, events)
}
