package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// channelTestTimeout bounds handleChannelTest's send (I7, whole-branch
// review): shoutrrr's generic service has no HTTP timeout of its own, so
// without this a black-holed webhook host would wedge the request (and the
// caller's browser) indefinitely.
const channelTestTimeout = 15 * time.Second

// channelsKey is the settings key holding the encrypted channel list (URLs
// carry tokens — secrets per master §12).
const channelsKey = "notify.channels"

// channelResponse is the redacted wire shape: never exposes URL (secret with tokens).
type channelResponse struct {
	ID      int64                  `json:"id"`
	Name    string                 `json:"name"`
	Routing map[string]notify.Mode `json:"routing,omitempty"`
}

func toChannelResponse(ch notify.Channel) channelResponse {
	return channelResponse{
		ID:      ch.ID,
		Name:    ch.Name,
		Routing: ch.Routing,
	}
}

// LoadChannels reads the stored channel list (empty when unset). Exported for
// cmd/amberwalld's boot wiring.
func LoadChannels(ctx context.Context, st *store.Store) ([]notify.Channel, error) {
	raw, ok, err := st.Settings.GetSecret(ctx, channelsKey)
	if err != nil || !ok {
		return nil, err
	}
	var chs []notify.Channel
	if err := json.Unmarshal([]byte(raw), &chs); err != nil {
		return nil, err
	}
	return chs, nil
}

func (s *Server) saveChannels(ctx context.Context, chs []notify.Channel) error {
	b, err := json.Marshal(chs)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.Settings.SetSecret(ctx, channelsKey, string(b)); err != nil {
		return err
	}
	s.cfg.Notify.SetChannels(chs)
	return nil
}

func (s *Server) handleChannelsList(w http.ResponseWriter, r *http.Request) {
	chs, err := LoadChannels(r.Context(), s.cfg.Store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	resps := []channelResponse{}
	for _, ch := range chs {
		resps = append(resps, toChannelResponse(ch))
	}
	writeJSON(w, http.StatusOK, resps)
}

func (s *Server) handleChannelsCreate(w http.ResponseWriter, r *http.Request) {
	var req notify.Channel
	if !readJSON(w, r, &req) {
		return
	}
	if req.Name == "" || req.URL == "" {
		writeErr(w, http.StatusBadRequest, "name and url are required")
		return
	}
	// I3 (whole-branch review): handleChannelPatch already guards routing
	// with validRouting; create did not, so
	// {"routing":{"new_device":"loud"}} was stored verbatim and silently
	// muted that alarm type for the channel forever (Dispatch treats any
	// mode other than "notify" as "don't send", with no error surfaced
	// anywhere).
	if req.Routing != nil && !validRouting(req.Routing) {
		writeErr(w, http.StatusBadRequest, "routing keys must be alarm types; values must be notify, alarm_only or mute")
		return
	}
	chs, err := LoadChannels(r.Context(), s.cfg.Store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	var maxID int64
	for _, c := range chs {
		if c.ID > maxID {
			maxID = c.ID
		}
	}
	req.ID = maxID + 1
	chs = append(chs, req)
	if err := s.saveChannels(r.Context(), chs); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// I3: every other mutation on the branch audits (notify.channel.update/
	// delete/test, device.*, group.*, user.*, ...) — create was the one
	// endpoint design §7's "mutating calls audit-logged" missed.
	s.audit(r, "notify.channel.create", fmt.Sprintf("id=%d name=%s", req.ID, req.Name))
	writeJSON(w, http.StatusCreated, toChannelResponse(req))
}

// validAlarmTypes returns the canonical set of alarm types.
func validAlarmTypes() map[string]bool {
	valid := make(map[string]bool)
	for key := range notify.DefaultRouting() {
		valid[key] = true
	}
	return valid
}

// validRouting guards routing values: keys must be canonical alarm types,
// and values must be valid modes.
func validRouting(routing map[string]notify.Mode) bool {
	validTypes := validAlarmTypes()
	for key, m := range routing {
		if !validTypes[key] {
			return false
		}
		if m != notify.ModeNotify && m != notify.ModeAlarmOnly && m != notify.ModeMute {
			return false
		}
	}
	return true
}

func (s *Server) findChannel(chs []notify.Channel, id int64) int {
	for i, c := range chs {
		if c.ID == id {
			return i
		}
	}
	return -1
}

func (s *Server) handleChannelPatch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Name    *string                `json:"name"`
		URL     *string                `json:"url"`
		Routing map[string]notify.Mode `json:"routing"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	chs, err := LoadChannels(r.Context(), s.cfg.Store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	i := s.findChannel(chs, id)
	if i < 0 {
		writeErr(w, http.StatusNotFound, "no such channel")
		return
	}
	if req.Name != nil {
		chs[i].Name = *req.Name
	}
	if req.URL != nil {
		chs[i].URL = *req.URL
	}
	if req.Routing != nil {
		if !validRouting(req.Routing) {
			writeErr(w, http.StatusBadRequest, "routing keys must be alarm types; values must be notify, alarm_only or mute")
			return
		}
		chs[i].Routing = req.Routing
	}
	if chs[i].Name == "" || chs[i].URL == "" {
		writeErr(w, http.StatusBadRequest, "name and url are required")
		return
	}
	if err := s.saveChannels(r.Context(), chs); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "notify.channel.update", fmt.Sprintf("id=%d", id))
	writeJSON(w, http.StatusOK, toChannelResponse(chs[i]))
}

func (s *Server) handleChannelDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	chs, err := LoadChannels(r.Context(), s.cfg.Store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	i := s.findChannel(chs, id)
	if i < 0 {
		writeErr(w, http.StatusNotFound, "no such channel")
		return
	}
	chs = append(chs[:i], chs[i+1:]...)
	if err := s.saveChannels(r.Context(), chs); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "notify.channel.delete", fmt.Sprintf("id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleChannelTest(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	chs, err := LoadChannels(r.Context(), s.cfg.Store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	i := s.findChannel(chs, id)
	if i < 0 {
		writeErr(w, http.StatusNotFound, "no such channel")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), channelTestTimeout)
	defer cancel()
	if err := s.cfg.Notify.Test(ctx, chs[i]); err != nil {
		writeErr(w, http.StatusBadGateway, "test send failed: "+err.Error())
		return
	}
	s.audit(r, "notify.channel.test", fmt.Sprintf("id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}
