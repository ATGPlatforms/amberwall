package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

func (s *Server) handleAlarmsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AlarmFilter{State: q.Get("state"), Type: q.Get("type")}
	if v := q.Get("device"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid device")
			return
		}
		f.DeviceID = &id
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		f.Limit = n
	}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid before")
			return
		}
		f.BeforeID = n
	}
	alarms, err := s.cfg.Store.Alarms.List(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if alarms == nil {
		alarms = []store.Alarm{}
	}
	writeJSON(w, http.StatusOK, alarms)
}

func (s *Server) handleAlarmAck(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	a, err := s.cfg.Store.Alarms.Ack(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "no such alarm")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "alarm.ack", fmt.Sprintf("id=%d type=%s", a.ID, a.Type))
	s.hub.publish("alarms", a)
	writeJSON(w, http.StatusOK, a)
}
