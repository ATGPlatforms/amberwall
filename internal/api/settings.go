package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// retentionView is GET and PATCH /settings/retention (M3c spec §9): the six
// numbers the Settings screen shows, in days.
type retentionView struct {
	LookupsDays       int `json:"lookupsDays"`
	LookupRollupsDays int `json:"lookupRollupsDays"`
	UsageMinutesDays  int `json:"usageMinutesDays"`
	UsageHoursDays    int `json:"usageHoursDays"`
	UsageDaysDays     int `json:"usageDaysDays"`
	DestinationsDays  int `json:"destinationsDays"`
}

// retentionField binds one wire name to its setting, its default and its
// range. lookupsDays keeps M3a's cap of a year (P5): reconcile refuses more
// on the Protect card's field, and two routes writing one key with two
// ranges would let the card show a number it will not save. Only the daily
// table takes zero, which means "for ever".
type retentionField struct {
	name     string
	key      string
	def      int
	min, max int
}

var retentionFields = []retentionField{
	{"lookupsDays", store.SettingDNSQueryLogRetentionDays, store.DefaultQueryLogRetentionDays, 1, 365},
	{"lookupRollupsDays", store.SettingDNSRollupRetentionDays, store.DefaultRollupRetentionDays, 1, 3650},
	{"usageMinutesDays", store.SettingUsageMinutesRetentionDays, store.DefaultUsageMinutesRetentionDays, 1, 3650},
	{"usageHoursDays", store.SettingUsageHoursRetentionDays, store.DefaultUsageHoursRetentionDays, 1, 3650},
	{"usageDaysDays", store.SettingUsageDaysRetentionDays, store.DefaultUsageDaysRetentionDays, 0, 3650},
	{"destinationsDays", store.SettingUsageDestinationsRetentionDays, store.DefaultUsageDestinationsRetentionDays, 1, 3650},
}

// retentionView reads the six settings by the field's own name, not by its
// position in retentionFields: a slice indexed positionally would silently
// misassign a value if the slice were ever reordered (m3c.md:364-365).
func (s *Server) retentionView(r *http.Request) retentionView {
	var v retentionView
	for _, f := range retentionFields {
		n := s.cfg.Store.Settings.DaysOr(r.Context(), f.key, f.def)
		switch f.name {
		case "lookupsDays":
			v.LookupsDays = n
		case "lookupRollupsDays":
			v.LookupRollupsDays = n
		case "usageMinutesDays":
			v.UsageMinutesDays = n
		case "usageHoursDays":
			v.UsageHoursDays = n
		case "usageDaysDays":
			v.UsageDaysDays = n
		case "destinationsDays":
			v.DestinationsDays = n
		}
	}
	return v
}

func (s *Server) handleRetentionGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.retentionView(r))
}

// updatesView is GET and PATCH /settings/updates (M4b spec §9): the one
// switch behind the daily RouterOS update check.
type updatesView struct {
	CheckDaily bool `json:"checkDaily"`
}

func (s *Server) handleUpdatesGet(w http.ResponseWriter, r *http.Request) {
	raw, _, err := s.cfg.Store.Settings.Get(r.Context(), store.SettingUpdateCheckDaily)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updatesView{CheckDaily: raw == "1"})
}

// handleUpdatesPatch writes the switch. Anything but exactly "1" reads as
// off, so a hand-edited or legacy value cannot turn the router's contacts
// with MikroTik on by accident.
func (s *Server) handleUpdatesPatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CheckDaily *bool `json:"checkDaily"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.CheckDaily == nil {
		writeErr(w, http.StatusBadRequest, "checkDaily is required")
		return
	}
	v := ""
	if *body.CheckDaily {
		v = "1"
	}
	if err := s.cfg.Store.Settings.Set(r.Context(), store.SettingUpdateCheckDaily, v); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updatesView{CheckDaily: *body.CheckDaily})
}

// handleRetentionPatch takes any subset of the six fields. Every value is
// checked before anything is written, so a refused patch writes nothing;
// the refusal names the field (spec §9).
func (s *Server) handleRetentionPatch(w http.ResponseWriter, r *http.Request) {
	var raw map[string]json.RawMessage
	if !readJSON(w, r, &raw) {
		return
	}
	if len(raw) == 0 {
		writeErr(w, http.StatusBadRequest, nothingNewToSave)
		return
	}
	byName := map[string]retentionField{}
	for _, f := range retentionFields {
		byName[f.name] = f
	}
	for name := range raw {
		if _, ok := byName[name]; !ok {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("there is no retention setting called %q", clipForAudit(name)))
			return
		}
	}
	values := map[string]int{}
	for _, f := range retentionFields { // in field order, so the audit line is stable
		body, ok := raw[f.name]
		if !ok {
			continue
		}
		// A null is not a number and must never be read as one: Go's
		// unmarshal leaves an int at zero and reports no error, which for
		// usageDaysDays is a valid value — "for ever" — so a serializer
		// sending null for an untouched field would silently promise to
		// keep the daily table for ever.
		if isNull(body) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s must be a whole number of days", f.name))
			return
		}
		var n int
		if err := json.Unmarshal(body, &n); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s must be a whole number of days", f.name))
			return
		}
		if n < f.min || n > f.max {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("keep %s for between %d and %d days", f.name, f.min, f.max))
			return
		}
		values[f.name] = n
	}
	var detail []string
	for _, f := range retentionFields {
		n, ok := values[f.name]
		if !ok {
			continue
		}
		if err := s.cfg.Store.Settings.Set(r.Context(), f.key, strconv.Itoa(n)); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		detail = append(detail, fmt.Sprintf("%s=%d", f.name, n))
	}
	s.audit(r, "settings.retention", strings.Join(detail, " "))
	writeJSON(w, http.StatusOK, s.retentionView(r))
}
