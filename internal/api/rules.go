package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

// rulesPatchResponse is what every PatchRules-backed route answers. PATCH
// /protect and PATCH /network answer a bare DraftInfo, and that shape has
// nowhere to carry what D10's sentence needs — "Tim's laptop and three other
// devices will be given fixed addresses" — so the pending change moves under
// `draft` and the count sits beside it. `warning` joined it in the M4a sweep
// (decision 6) and is omitted entirely when there is nothing to say;
// `addressed` keeps its place and its name so nothing reading it breaks.
// `nextJoin` joined it in the 2026-09-19 bench round (D2): the devices a save
// had to put on a BAND address, which a rule scoped to them reaches only once
// they next speak DHCP. It is omitted with nobody to name — a save that used
// every device's own lease says nothing — and the bedtime route leaves it
// unset, because the Bedtime card never reads the save's address notes
// (web/src/api.ts). One shape for all five routes, so web/src/api.ts has one
// type rather than two.
type rulesPatchResponse struct {
	Draft     reconcile.DraftInfo `json:"draft"`
	Addressed int                 `json:"addressed"`
	NextJoin  []string            `json:"nextJoin,omitempty"`
	Warning   string              `json:"warning,omitempty"`
}

// handleRulesList is GET /rules (spec §7, §9): the working document's rules,
// joined here to the router's own counters.
//
// The engine is where those counters live and api.Config already holds it
// (status.go and usage.go dereference it the same way), so there is no new
// seam. The map is rebuilt key for key because internal/reconcile does not
// import internal/engine (decision P41) and keeps a field-for-field RuleCount
// of its own; cmd/amberwalld does exactly this conversion where it wires
// ManagerConfig.RuleCounters.
func (s *Server) handleRulesList(w http.ResponseWriter, r *http.Request) {
	live := s.cfg.Engine.RuleCounters()
	counters := make(map[string]reconcile.RuleCount, len(live))
	for k, v := range live {
		counters[k] = reconcile.RuleCount{Packets: v.Packets, Bytes: v.Bytes, Since: v.Since}
	}
	view, err := s.cfg.Reconcile.Rules(r.Context(), counters)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if view.Rules == nil {
		// The screen's empty state is a list of none, not a missing list.
		view.Rules = []reconcile.RuleView{}
	}
	writeJSON(w, http.StatusOK, view)
}

// ruleFieldNames is what a rule body may carry (spec §4.1). A key outside it
// would otherwise be silently dropped by the marshal/unmarshal round trip
// below — Go ignores unknown JSON fields — and read back as an ordinary
// "nothing to change": ruling R51's rule, that a typo gets a 400 that names
// it rather than a refusal that never says why.
var ruleFieldNames = []string{"key", "name", "enabled", "action", "target", "scope", "schedule", "remove"}

// readRulePatch decodes the body twice, for the reason handleProtectPatch
// does: once into a raw map so the audit line can name which fields were
// present on the wire (a *string that is nil and one set to "" are different
// things, and only the wire says which), and once — via that same map,
// re-marshalled — into the RulePatch the manager understands.
func readRulePatch(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, reconcile.RulePatch, bool) {
	var raw map[string]json.RawMessage
	if !readJSON(w, r, &raw) {
		return nil, reconcile.RulePatch{}, false
	}
	for key := range raw {
		if !slices.Contains(ruleFieldNames, key) {
			// Clipped: the name came from the caller and is being quoted
			// straight back into a sentence a browser shows.
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("there is no field called %q", clipForAudit(key)))
			return nil, reconcile.RulePatch{}, false
		}
	}
	var p reconcile.RulePatch
	body, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(body, &p)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "that is not a change this can read")
		return nil, reconcile.RulePatch{}, false
	}
	return raw, p, true
}

// ruleFields names the fields a body carried — never a value. A target's
// value is a domain or an address somebody typed, and spec §10 keeps those
// out of the log for the reason protectDetail keeps a blocked list's contents
// out of it.
//
// Unlike changedFields it KEEPS a field sent as an explicit null: on a
// protect section a null field was simply not touched, but here a null is a
// value a caller really put on the wire — a clear is an EMPTY window, not a
// null (RuleTimePatch's comment), so naming the field is the honest reading
// of the body that arrived. Dropping it would say nothing moved when the body
// said something. It serves the bedtime body beside it (Task 16) for the same
// reason.
//
// identity names the fields that identify the row rather than edit it, in
// changedFields' own convention: "key" for a rule body and "deviceId" for a
// bedtime one, both of which the route's address already spells out. A rule
// body alone would not need the parameter — its key is the one name that is
// never an edit — but a shared helper with one caller's identity baked in
// would put the other caller's subject into its own audit line, and that is
// the kind of line an operator reads as "the device was changed".
func ruleFields(raw map[string]json.RawMessage, identity ...string) []string {
	out := make([]string, 0, len(raw))
	for k := range raw {
		// An identity identifies the row; it is not an edit. And these
		// names come off the wire with nothing rejecting an odd one, so
		// only names shaped like a field get in, clipped like every
		// caller-chosen string that reaches a row.
		if slices.Contains(identity, k) || !plainFieldName(k) {
			continue
		}
		out = append(out, clipForAudit(k))
	}
	sort.Strings(out) // a stable audit line, whatever order the client sent
	return out
}

// patchRules is the body every PatchRules-backed route shares: call the
// manager, map its sentinels through the one reconcileError every reconcile
// route uses, write the audit row, answer. detail is built by the caller from
// the RAW body, before the typed decode, so the row can name which fields
// were present without ever carrying one of their values.
func (s *Server) patchRules(w http.ResponseWriter, r *http.Request, p reconcile.RulesPatch, detail string) {
	info, notes, err := s.cfg.Reconcile.PatchRules(r.Context(), userName(r), p)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if notes.Addressed > 0 {
		// The one number in this row that is not a field name: it is what
		// the web's "and three other devices will be given fixed addresses"
		// was built from, and an operator reading the log afterwards needs
		// to know a patch allocated.
		detail += fmt.Sprintf(" addressed=%d", notes.Addressed)
	}
	if notes.Warning != "" {
		// The FACT of the warning, never its text: the sentence quotes the
		// domain the household typed, and spec §10 keeps those out of the log
		// for the reason ruleFields keeps every other value out of it.
		detail += " warned=blocklist"
	}
	s.audit(r, "rules.patch", detail)
	writeJSON(w, http.StatusOK, rulesPatchResponse{Draft: info,
		Addressed: notes.Addressed, NextJoin: notes.NextJoin, Warning: notes.Warning})
}

// handleRulesCreate is POST /rules: a RulePatch with no key. The key is
// minted from the name by the manager and is immutable afterwards (master
// §5), so a caller has no business choosing one.
func (s *Server) handleRulesCreate(w http.ResponseWriter, r *http.Request) {
	raw, p, ok := readRulePatch(w, r)
	if !ok {
		return
	}
	if p.Key != "" {
		writeErr(w, http.StatusBadRequest,
			"a new rule is named, not keyed — do not send a key")
		return
	}
	s.patchRules(w, r, reconcile.RulesPatch{Rule: &p},
		"key=new fields=["+strings.Join(ruleFields(raw, "key"), ",")+"]")
}

// handleRulePatch is PATCH /rules/{key}. The address is the identity; a body
// naming a different rule is refused rather than silently overridden,
// because two rules in one request has no honest error message when the
// second one is the invalid half — the reason PatchProtect takes one section
// at a time.
func (s *Server) handleRulePatch(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	raw, p, ok := readRulePatch(w, r)
	if !ok {
		return
	}
	if p.Key != "" && p.Key != key {
		writeErr(w, http.StatusBadRequest, "the rule in the body is not the rule in the address")
		return
	}
	p.Key = key
	s.patchRules(w, r, reconcile.RulesPatch{Rule: &p},
		"key="+clipForAudit(key)+" fields=["+strings.Join(ruleFields(raw, "key"), ",")+"]")
}

// handleRuleDelete is DELETE /rules/{key}: the same one pending change every
// other edit lands in, with the patch shape's own "remove" flag set. No body
// is read at all — a DELETE carries its subject in the address.
func (s *Server) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	s.patchRules(w, r, reconcile.RulesPatch{Rule: &reconcile.RulePatch{Key: key, Remove: true}},
		"key="+clipForAudit(key)+" fields=[remove]")
}

// pauseBody is a pause request. RawMessage for the reason devicePatch
// (devices.go:163) uses it: absent, explicit-null and a real value are three
// different things on the wire, and only RawMessage keeps them apart. A
// `*int` would read `{"minutes": null}` as an absent minutes and, beside an
// `"open": true`, would agree by luck; alone, it would be indistinguishable
// from an empty body — which is the same 400 either way, but for a reason
// nothing in the code would have stated.
type pauseBody struct {
	Minutes       json.RawMessage `json:"minutes"`
	UntilTomorrow json.RawMessage `json:"untilTomorrow"`
	Open          json.RawMessage `json:"open"`
}

// pauseResponse is what a pause or a resume answers beside its 202. The apply
// itself runs behind the response and reports on the existing `apply` SSE
// event, exactly as every other apply does (spec §9), so there is nothing
// here for the caller to poll.
type pauseResponse struct {
	Paused bool       `json:"paused"`
	Until  *time.Time `json:"until"`
}

// rawSet reports whether a field was present and is not JSON null.
func rawSet(raw json.RawMessage) bool { return raw != nil && !isNull(raw) }

// pauseDeadline resolves a pause body to a deadline through
// reconcile.PauseUntil, which owns the "exactly one" rule and D13's four
// durations. now is this daemon's own clock, because "until tomorrow" is the
// next local 06:00 in the daemon's timezone resolved at the moment the pause
// is taken and not at render time (spec §9).
//
// Every failure here is the one sentinel, so every failure is the one
// sentence: a household that pressed a button with nothing selected, or a
// client that sent two, gets told to say how long for.
func pauseDeadline(now time.Time, b pauseBody) (*time.Time, error) {
	minutes := 0
	if rawSet(b.Minutes) {
		if err := json.Unmarshal(b.Minutes, &minutes); err != nil {
			return nil, reconcile.ErrPauseDuration
		}
	}
	tomorrow, open := false, false
	if rawSet(b.UntilTomorrow) {
		if err := json.Unmarshal(b.UntilTomorrow, &tomorrow); err != nil {
			return nil, reconcile.ErrPauseDuration
		}
	}
	if rawSet(b.Open) {
		if err := json.Unmarshal(b.Open, &open); err != nil {
			return nil, reconcile.ErrPauseDuration
		}
	}
	// A zero minutes is not a duration; PauseUntil reads 0 as "not set", so
	// `{"minutes": 0}` falls through to its own "say how long for".
	return reconcile.PauseUntil(now, minutes, tomorrow, open)
}

// untilForAudit is a deadline as an audit row says it. A pause with no
// deadline is "until I say" (D13), and a row that simply left the field out
// would leave an operator unable to tell that apart from a row this code
// forgot to fill.
func untilForAudit(until *time.Time) string {
	if until == nil {
		return "open"
	}
	return until.UTC().Format(time.RFC3339)
}

// handleDevicePause is POST /devices/{id}/pause. It answers 202: the apply
// runs behind the response and reports on the existing `apply` SSE event,
// exactly as every other apply does (spec §9).
//
// The store device goes to the manager whole, not just its id: promotion is
// by MAC and silent (D9), so the manager needs the row to mint the intent
// entry a MAC-matched pause rule is rendered from.
//
// And it is the DEVICE's row, never the one the URL happened to name: an id
// belonging to a merged entry follows the merge to its target first
// (deviceForWrite), so a pause taken on one of a device's addresses pauses
// every address it holds. The alternative is the device rejoining on the
// network the pause never named.
func (s *Server) handleDevicePause(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var b pauseBody
	if !readJSON(w, r, &b) {
		return
	}
	ctx := r.Context()
	d, found, err := s.cfg.Store.Devices.Get(ctx, id)
	if err != nil {
		// M3d's rule: a 404 means the row is genuinely
		// absent, and a store fault is a 500 with the existing body. The two
		// must never collapse into one answer.
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such device")
		return
	}
	if d, found = s.deviceForWrite(ctx, w, d); !found {
		return
	}
	until, err := pauseDeadline(time.Now(), b)
	if err != nil {
		writeErr(w, http.StatusBadRequest, clientErrorMessage(err))
		return
	}
	if err := s.cfg.Reconcile.SetPause(ctx, userName(r),
		reconcile.PauseRequest{Kind: "device", Device: d, Until: until}); err != nil {
		// A pause pressed while an apply is running is the 409 the Protect
		// screen already shows, and a pause against an unadopted router is
		// ErrNotManaged's 409: both come out of the one mapping.
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "device.pause", fmt.Sprintf("id=%d until=%s", id, untilForAudit(until)))
	writeJSON(w, http.StatusAccepted, pauseResponse{Paused: true, Until: until})
}

// deviceIntents is the working document's devices by upper-case MAC, or an
// empty map when there is no document to read. It is the one call three
// places share: this file's device resume, and devices.go's detail page and
// list.
//
// ErrNotManaged is silent, because a router nobody has adopted genuinely has
// no intent and that is not a failure of anything. Any OTHER error is logged
// and then swallowed, which is the rule handleDeviceDetail already applies to
// its threat counts and its usage blocks: a household looking at their own
// devices must not get an error page because one join could not be made.
func (s *Server) deviceIntents(ctx context.Context) map[string]intent.Device {
	devs, err := s.cfg.Reconcile.DeviceIntents(ctx)
	if err != nil {
		if !errors.Is(err, reconcile.ErrNotManaged) {
			slog.Warn("the configured devices could not be read", "err", err)
		}
		return map[string]intent.Device{}
	}
	return devs
}

// handleDeviceResume is DELETE /devices/{id}/pause. The pause row is filed
// under the INTENT key, which only the document knows, so the store device is
// resolved through it first.
//
// The row it is filed under is the DEVICE's, because that is where a pause
// was written (deviceForWrite): an id belonging to a merged entry resumes the
// device it is merged into, which is the row the deadline actually hangs off.
// Resolving the alias instead would clear the alias's own entry, leave the
// device's entry paused and leave the row in place — a half resume that
// answers 202 and reads as done.
func (s *Server) handleDeviceResume(w http.ResponseWriter, r *http.Request) {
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
	if d, found = s.deviceForWrite(ctx, w, d); !found {
		return
	}
	in, known := s.deviceIntents(ctx)[strings.ToUpper(d.MAC)]
	if !known {
		// A device the document has never heard of has never been paused
		// either, so there is nothing to resume and nothing to fail: the
		// card settles on "not paused", which is already true.
		writeJSON(w, http.StatusAccepted, pauseResponse{})
		return
	}
	if err := s.cfg.Reconcile.ClearPause(ctx, userName(r), "device", in.Key); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "device.resume", fmt.Sprintf("id=%d", id))
	writeJSON(w, http.StatusAccepted, pauseResponse{})
}

// handleRulePause is POST /rules/{key}/pause. D8: a paused rule is a disabled
// rule, and D13 gives it the same four durations a device gets.
func (s *Server) handleRulePause(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	var b pauseBody
	if !readJSON(w, r, &b) {
		return
	}
	until, err := pauseDeadline(time.Now(), b)
	if err != nil {
		writeErr(w, http.StatusBadRequest, clientErrorMessage(err))
		return
	}
	if err := s.cfg.Reconcile.SetPause(r.Context(), userName(r),
		reconcile.PauseRequest{Kind: "rule", RuleKey: key, Until: until}); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "rule.pause", "key="+clipForAudit(key)+" until="+untilForAudit(until))
	writeJSON(w, http.StatusAccepted, pauseResponse{Paused: true, Until: until})
}

// handleRuleResume is DELETE /rules/{key}/pause. A rule's pause row is filed
// under the rule's own key, so there is nothing to resolve.
func (s *Server) handleRuleResume(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if err := s.cfg.Reconcile.ClearPause(r.Context(), userName(r), "rule", key); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "rule.resume", "key="+clipForAudit(key))
	writeJSON(w, http.StatusAccepted, pauseResponse{})
}

// scheduleFieldNames is what a bedtime body may carry. deviceId is NOT one of
// them: the address is the identity, so a body naming a second device cannot
// exist. A typo gets a 400 that names it, ruling R51's rule again.
var scheduleFieldNames = []string{"enabled", "weekdays", "weekends"}

// scheduleDetail is the bedtime route's audit line: the section, the device
// the ADDRESS names, and the fields that moved — protectDetail's shape, for
// protectDetail's reason.
//
// deviceId is passed as the body's identity rather than listed as a change,
// and it is spelled out here rather than inside ruleFields: the schedule is
// ruleFields' second caller, and a device id in fields=[...] would read as
// "the device was edited" in the one row an operator has to go on. The route
// refuses a body that carries one (scheduleFieldNames), so this is also the
// only place the exclusion can be pinned at all.
func scheduleDetail(raw map[string]json.RawMessage, id int64) string {
	return fmt.Sprintf("section=schedule deviceId=%d fields=[%s]", id,
		strings.Join(ruleFields(raw, "deviceId"), ","))
}

// handleDeviceSchedule is PATCH /devices/{id}/schedule: the Bedtime card. It
// parks a draft rather than applying, because a bedtime is configuration and
// configuration goes through the review step (D3), and it goes through the
// same PatchRules call a rule does — one pending change, whichever door an
// edit came in by.
//
// The id is resolved the way the pause route resolves it — a row merged into
// another answers with the device it is merged into (deviceForWrite) — so a
// bedtime set on one of a device's addresses is the device's own bedtime, on
// every network it uses.
func (s *Server) handleDeviceSchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	// Decoded twice, for the reason handleProtectPatch is: the raw map is
	// what the audit line names its fields from, and only the wire can say
	// whether a field was present at all. An empty weekdays is "allow all
	// day" and an absent one is "leave it alone", which a *string alone
	// could not tell apart on the way to the row.
	var raw map[string]json.RawMessage
	if !readJSON(w, r, &raw) {
		return
	}
	for key := range raw {
		if !slices.Contains(scheduleFieldNames, key) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("there is no field called %q", clipForAudit(key)))
			return
		}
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
	if d, found = s.deviceForWrite(ctx, w, d); !found {
		return
	}
	var sp reconcile.SchedulePatch
	body, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(body, &sp)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "that is not a change this can read")
		return
	}
	sp.DeviceID = d.ID
	s.patchRules(w, r, reconcile.RulesPatch{Schedule: &sp}, scheduleDetail(raw, id))
}
