package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// deviceResponse is the wire shape of a device.
type deviceResponse struct {
	ID               int64     `json:"id"`
	MAC              string    `json:"mac"`
	Name             string    `json:"name"`
	Icon             string    `json:"icon"`
	Vendor           string    `json:"vendor"`
	Hostname         string    `json:"hostname"`
	GroupID          *int64    `json:"groupId"`
	FirstSeen        time.Time `json:"firstSeen"`
	LastSeen         time.Time `json:"lastSeen"`
	Online           bool      `json:"online"`
	Randomized       bool      `json:"randomized"`
	MergedInto       *int64    `json:"mergedInto"`
	Notes            string    `json:"notes"`
	NotifyPresence   bool      `json:"notifyPresence"`
	PresenceOnlineS  *int      `json:"presenceOnlineS"`
	PresenceOfflineS *int      `json:"presenceOfflineS"`

	// The five M4a fields (spec §9). Four are omitempty and the fifth is
	// not, and that is exactly the difference between the two routes:
	// GET /devices/{id} resolves all five from the working document, while
	// GET /devices resolves only `paused` — enough to mark a paused row
	// without a request each, and no more. omitempty keeps the other four
	// off the list's rows entirely rather than emitting four zero values
	// that would each read as a fact ("managed": false on a device the
	// intent knows perfectly well). A browser reads an absent boolean and an
	// explicit false identically, so nothing downstream has to care.
	Managed     bool             `json:"managed,omitempty"`
	ReservedIP  string           `json:"reservedIp,omitempty"`
	Paused      bool             `json:"paused"`
	PausedUntil *time.Time       `json:"pausedUntil,omitempty"`
	Schedule    *intent.Schedule `json:"schedule,omitempty"`
}

func toDeviceResponse(d store.Device) deviceResponse {
	return deviceResponse{ID: d.ID, MAC: d.MAC, Name: d.Name, Icon: d.Icon, Vendor: d.Vendor,
		Hostname: d.Hostname, GroupID: d.GroupID, FirstSeen: d.FirstSeen, LastSeen: d.LastSeen,
		Online: d.Online, Randomized: d.Randomized, MergedInto: d.MergedInto, Notes: d.Notes,
		NotifyPresence: d.NotifyPresence, PresenceOnlineS: d.PresenceOnlineS, PresenceOfflineS: d.PresenceOfflineS}
}

// withIntent fills the five M4a fields from the working document's device of
// the same MAC and, when that device is paused, from the deadline row behind
// it. A MAC the intent does not carry is simply not managed, which is every
// device on a router nobody has adopted.
//
// The deadline is read only for a device the document says is paused: the
// document is what the router renders from, so it is the authority on whether
// a device is paused at all, and the pauses table only ever says until when
// (D6 — a deadline renders to nothing and has no business in the document).
func (s *Server) withIntent(ctx context.Context, resp deviceResponse, devs map[string]intent.Device) deviceResponse {
	d, ok := devs[strings.ToUpper(resp.MAC)]
	if !ok {
		return resp
	}
	resp.Managed, resp.ReservedIP, resp.Paused, resp.Schedule = true, d.ReservedIP, d.Paused, d.Schedule
	if !d.Paused {
		return resp
	}
	if p, found, err := s.cfg.Store.Pauses.Get(ctx, "device", d.Key); err == nil && found {
		resp.PausedUntil = p.Until
	}
	return resp
}

// deviceRow is toDeviceResponse plus withIntent for a single device: the
// shape every route that answers ONE device uses, so none of them can
// understate a paused device. The list does not use it — it reads the intent
// map once for the whole page instead of once per row.
func (s *Server) deviceRow(ctx context.Context, d store.Device) deviceResponse {
	return s.withIntent(ctx, toDeviceResponse(d), s.deviceIntents(ctx))
}

// pathID parses the {id} path value; replies 400/404 style errors itself.
func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

// deviceForWrite resolves the device a write route is really about, writing
// the failure response itself and answering false when it cannot.
//
// A row merged into another is one of several ways the same physical device
// connects (decision 7), and a pause, a bedtime and a rule scope are facts
// about the DEVICE: the row they are written against is the one every address
// it holds hangs off, so the manager covers all of them rather than the single
// network the alias's MAC joined. Handing an alias row on would pause the
// device on the SSID it is not using and leave its real entry alone —
// silently, because the two rows are one device on every screen.
//
// One hop, because Merge refuses to build a chain
// (store.DevicesRepo.MergedTarget). M3d's rule still holds for the target: a
// store fault is a 500 and a row that is not there a 404, never one answer
// standing in for the other. The target is a row nothing deletes — the store
// has no delete — so that 404 is a database somebody edited by hand rather
// than a state this product reaches.
func (s *Server) deviceForWrite(ctx context.Context, w http.ResponseWriter, d store.Device) (store.Device, bool) {
	t, ok, err := s.cfg.Store.Devices.MergedTarget(ctx, d)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return store.Device{}, false
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no such device")
		return store.Device{}, false
	}
	return t, true
}

func (s *Server) handleDevicesList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.DeviceFilter{Query: q.Get("q"), IncludeMerged: q.Get("merged") == "1"}
	if v := q.Get("online"); v != "" {
		b := v == "true"
		f.Online = &b
	}
	if q.Get("new") == "1" {
		f.NewSince = time.Now().Add(-24 * time.Hour)
	}
	if v := q.Get("group"); v != "" {
		gid, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid group")
			return
		}
		f.GroupID = &gid
	}
	devs, err := s.cfg.Store.Devices.List(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	// One read of the intent for the whole page, not one per row. The list
	// takes `paused` from it and nothing else (spec §9).
	intents := s.deviceIntents(r.Context())
	out := make([]deviceResponse, 0, len(devs))
	for _, d := range devs {
		item := toDeviceResponse(d)
		item.Paused = intents[strings.ToUpper(d.MAC)].Paused
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// deviceThreats is the device page's own Threats section (spec §10, §11).
// LastAt is Go's zero time when nothing has ever been blocked, which is what
// "Nothing has been blocked for this device." is built from.
type deviceThreats struct {
	BlockedLastDay int       `json:"blockedLastDay"`
	BypassLastDay  int       `json:"bypassLastDay"`
	LastAt         time.Time `json:"lastAt"`
}

// deviceDetail is GET /devices/{id}.
type deviceDetail struct {
	Device       deviceResponse        `json:"device"`
	IPs          []store.IPRange       `json:"ips"`
	Wifi         *store.WifiState      `json:"wifi"`
	Presence     []store.PresenceEvent `json:"presence"`
	Threats      deviceThreats         `json:"threats"`
	Usage        deviceUsage           `json:"usage"`
	Destinations []destinationView     `json:"destinations"`
}

func (s *Server) handleDeviceDetail(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	d, found, err := s.cfg.Store.Devices.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such device")
		return
	}
	ips, err := s.cfg.Store.Devices.IPs(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ips == nil {
		ips = []store.IPRange{}
	}
	var wifi *store.WifiState
	if wst, ok, err := s.cfg.Store.Devices.Wifi(ctx, id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	} else if ok {
		wifi = &wst
	}
	pres, err := s.cfg.Store.Presence.History(ctx, id, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if pres == nil {
		pres = []store.PresenceEvent{}
	}
	// The last day's blocked connections for this device (spec §10). A
	// failure here is not a failure of the page: the rest of it is a
	// household's own record of the device and does not depend on this.
	threats := deviceThreats{}
	if sum, serr := s.cfg.Store.ThreatHits.Summary(ctx, time.Now().Add(-dnsSummaryWindow), &id); serr == nil {
		// Outbound and inbound together, which for ONE device is the
		// outbound ones: an inbound hit has no device.
		threats = deviceThreats{BlockedLastDay: sum.Outbound + sum.Inbound,
			BypassLastDay: sum.Bypass, LastAt: sum.LastAt}
	}
	// The usage blocks (spec §12). Like the threat counts, a failure here is
	// not a failure of the page: it answers with zeroes and no rows.
	usage, dests, uerr := s.deviceUsageView(ctx, id)
	if uerr != nil {
		usage, dests = deviceUsage{}, nil
	}
	if dests == nil {
		dests = []destinationView{}
	}
	writeJSON(w, http.StatusOK, deviceDetail{Device: s.deviceRow(ctx, d), IPs: ips,
		Wifi: wifi, Presence: pres, Threats: threats, Usage: usage, Destinations: dests})
}

// devicePatch distinguishes absent from explicit-null via RawMessage.
type devicePatch struct {
	Name             *string         `json:"name"`
	GroupID          json.RawMessage `json:"groupId"`
	NotifyPresence   *bool           `json:"notifyPresence"`
	Notes            *string         `json:"notes"`
	PresenceOnlineS  json.RawMessage `json:"presenceOnlineS"`
	PresenceOfflineS json.RawMessage `json:"presenceOfflineS"`
}

// nullableInt64 decodes a RawMessage that is absent (nil), null, or a number.
func nullableInt64(raw json.RawMessage) (present bool, val *int64, err error) {
	if raw == nil {
		return false, nil, nil
	}
	if string(raw) == "null" {
		return true, nil, nil
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return false, nil, err
	}
	return true, &v, nil
}

// devicePatchPlan is a devicePatch fully parsed and validated. Building it is
// the only step that can fail with a 400; once built, every field in it is
// known-good and the handler can write them all without a mid-flight abort
// (a review fix: writing fields as they were parsed let an early field's
// mutation — and no audit entry for it — survive a later field's parse
// error, an unaudited partial mutation).
type devicePatchPlan struct {
	name           *string
	groupPresent   bool
	groupID        *int64
	notifyPresence *bool
	notes          *string
	onlinePresent  bool
	onlineS        *int64
	offlinePresent bool
	offlineS       *int64
}

// presenceWindowMinS/MaxS bound presenceOnlineS/presenceOfflineS (I6,
// whole-branch review). Below the floor -- 0 included -- the online
// staleness gate e.now().Sub(at) > window (internal/engine/presence.go) is
// almost always true, so the device could never be marked online again;
// above the ceiling, an unbounded value overflows time.Duration's int64
// nanoseconds when multiplied by time.Second, silently flipping the
// comparison's sign. A day comfortably covers any real presence window.
const (
	presenceWindowMinS = 10
	presenceWindowMaxS = 86400
)

// presenceWindowInRange reports whether an explicit (non-null) presence
// window value is acceptable. nil always passes: absent means "leave
// alone," and explicit null is how a caller clears an override back to the
// engine default -- neither is a value that needs range-checking.
func presenceWindowInRange(v *int64) bool {
	return v == nil || (*v >= presenceWindowMinS && *v <= presenceWindowMaxS)
}

// parseDevicePatch builds the plan. shown is the name the device's page
// calls it by (deviceName), which names the device in a refusal.
func parseDevicePatch(p devicePatch, shown string) (devicePatchPlan, error) {
	plan := devicePatchPlan{name: p.Name, notifyPresence: p.NotifyPresence, notes: p.Notes}
	var err error
	if plan.groupPresent, plan.groupID, err = nullableInt64(p.GroupID); err != nil {
		return devicePatchPlan{}, errors.New("invalid groupId")
	}
	if plan.onlinePresent, plan.onlineS, err = nullableInt64(p.PresenceOnlineS); err != nil {
		return devicePatchPlan{}, errors.New("invalid presenceOnlineS")
	}
	if !presenceWindowInRange(plan.onlineS) {
		return devicePatchPlan{}, errors.New("invalid presenceOnlineS")
	}
	if plan.offlinePresent, plan.offlineS, err = nullableInt64(p.PresenceOfflineS); err != nil {
		return devicePatchPlan{}, errors.New("invalid presenceOfflineS")
	}
	if !presenceWindowInRange(plan.offlineS) {
		return devicePatchPlan{}, errors.New("invalid presenceOfflineS")
	}
	// A promote copies the name and the note into the document, so the
	// every-string rule (spec §2.3) refuses a hidden character here, where it
	// is typed, rather than at a later save that never touched it.
	var problems []intent.Problem
	if p.Name != nil {
		problems = append(problems, intent.CheckText("name", "devices[].name", shown, *p.Name)...)
	}
	if p.Notes != nil {
		problems = append(problems, intent.CheckText("notes", "devices[].notes", shown, *p.Notes)...)
	}
	if len(problems) > 0 {
		return devicePatchPlan{}, &intent.Refusal{Problems: problems}
	}
	return plan, nil
}

func (s *Server) handleDevicePatch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var p devicePatch
	if !readJSON(w, r, &p) {
		return
	}
	ctx := r.Context()
	if _, found, err := s.cfg.Store.Devices.Get(ctx, id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	} else if !found {
		writeErr(w, http.StatusNotFound, "no such device")
		return
	}
	// Parse and validate every field before writing anything: a validation
	// failure below must never leave an earlier field's write in place.
	plan, err := parseDevicePatch(p, s.deviceName(ctx, id))
	if err != nil {
		writeRefusal(w, err, err.Error())
		return
	}
	var changed []string
	if plan.name != nil {
		if err := s.cfg.Store.Devices.Rename(ctx, id, *plan.name); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		changed = append(changed, "name")
	}
	if plan.groupPresent {
		if err := s.cfg.Store.Devices.SetGroup(ctx, id, plan.groupID); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		changed = append(changed, "groupId")
	}
	if plan.notifyPresence != nil {
		if err := s.cfg.Store.Devices.SetNotifyPresence(ctx, id, *plan.notifyPresence); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		changed = append(changed, "notifyPresence")
	}
	if plan.notes != nil {
		if err := s.cfg.Store.Devices.SetNotes(ctx, id, *plan.notes); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		changed = append(changed, "notes")
	}
	if plan.onlinePresent || plan.offlinePresent {
		cur, _, err := s.cfg.Store.Devices.Get(ctx, id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		on, off := cur.PresenceOnlineS, cur.PresenceOfflineS
		if plan.onlinePresent {
			on = intPtr(plan.onlineS)
		}
		if plan.offlinePresent {
			off = intPtr(plan.offlineS)
		}
		if err := s.cfg.Store.Devices.SetPresenceWindows(ctx, id, on, off); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		changed = append(changed, "presenceWindows")
	}
	d, _, err := s.cfg.Store.Devices.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "device.update", fmt.Sprintf("id=%d fields=%v", id, changed))
	s.hub.publish("devices", engine.DeviceEvent{ID: d.ID, MAC: d.MAC, Name: d.Name,
		Hostname: d.Hostname, Vendor: d.Vendor, Online: d.Online, Kind: "updated"})
	writeJSON(w, http.StatusOK, s.deviceRow(ctx, d))
}

func intPtr(v *int64) *int {
	if v == nil {
		return nil
	}
	i := int(*v)
	return &i
}

// storePackagePrefix is the prefix internal/store's own sentinels bake into
// their Error() strings (Go convention: a package-qualified, lower-case,
// unpunctuated error value). That is correct for an error read in a log line
// or wrapped by %w, but it is a Go-ism no caller-facing message should leak —
// master §10's no-jargon rule extends to accidental implementation detail,
// not just RouterOS vocabulary.
const storePackagePrefix = "store: "

// clientStoreMessage strips storePackagePrefix so a message built from
// err.Error() reads as a plain sentence. It is a no-op (returns the string
// unchanged) for an error that never carried the prefix, so it is safe on
// every path that forwards err.Error().
func clientStoreMessage(err error) string {
	return strings.TrimPrefix(err.Error(), storePackagePrefix)
}

func (s *Server) handleDeviceMerge(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		Into int64 `json:"into"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	if err := s.cfg.Store.Devices.Merge(ctx, id, req.Into); err != nil {
		writeErr(w, http.StatusBadRequest, clientStoreMessage(err))
		return
	}
	s.audit(r, "device.merge", fmt.Sprintf("id=%d into=%d", id, req.Into))
	d, _, err := s.cfg.Store.Devices.Get(ctx, req.Into)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.hub.publish("devices", engine.DeviceEvent{ID: d.ID, MAC: d.MAC, Name: d.Name,
		Hostname: d.Hostname, Vendor: d.Vendor, Online: d.Online, Kind: "updated"})
	writeJSON(w, http.StatusOK, s.deviceRow(ctx, d))
}

func (s *Server) handleDeviceUnmerge(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if _, found, err := s.cfg.Store.Devices.Get(ctx, id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	} else if !found {
		writeErr(w, http.StatusNotFound, "no such device")
		return
	}
	if err := s.cfg.Store.Devices.Unmerge(ctx, id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r, "device.unmerge", fmt.Sprintf("id=%d", id))
	d, _, err := s.cfg.Store.Devices.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.hub.publish("devices", engine.DeviceEvent{ID: d.ID, MAC: d.MAC, Name: d.Name,
		Hostname: d.Hostname, Vendor: d.Vendor, Online: d.Online, Kind: "updated"})
	writeJSON(w, http.StatusOK, s.deviceRow(ctx, d))
}
