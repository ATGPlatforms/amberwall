package api

import (
	"fmt"
	"net/http"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func (s *Server) handleGroupsList(w http.ResponseWriter, r *http.Request) {
	groups, err := s.cfg.Store.Groups.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if groups == nil {
		groups = []store.Group{}
	}
	writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleGroupsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Icon string }
	if !readJSON(w, r, &req) {
		return
	}
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	// A promote copies a group's name into the document, so the every-string
	// rule (spec §2.3) refuses a hidden character here, where it is typed. A
	// new group is called what was typed. The icon never reaches the document.
	if problems := intent.CheckText("name", "groups[].name", req.Name, req.Name); len(problems) > 0 {
		writeRefusal(w, &intent.Refusal{Problems: problems}, "")
		return
	}
	g, err := s.cfg.Store.Groups.Create(r.Context(), req.Name, req.Icon)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "could not create group (duplicate name?)")
		return
	}
	s.audit(r, "group.create", fmt.Sprintf("id=%d name=%s", g.ID, g.Name))
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleGroupUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct{ Name, Icon string }
	if !readJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	cur, found, err := s.cfg.Store.Groups.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	} else if !found {
		writeErr(w, http.StatusNotFound, "no such group")
		return
	}
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	// As a new group's name, but the group is called what it is called now.
	if problems := intent.CheckText("name", "groups[].name", cur.Name, req.Name); len(problems) > 0 {
		writeRefusal(w, &intent.Refusal{Problems: problems}, "")
		return
	}
	if err := s.cfg.Store.Groups.Update(ctx, id, req.Name, req.Icon); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "group.update", fmt.Sprintf("id=%d name=%s", id, req.Name))
	writeJSON(w, http.StatusOK, store.Group{ID: id, Name: req.Name, Icon: req.Icon})
}

func (s *Server) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Store.Groups.Delete(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "group.delete", fmt.Sprintf("id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}
