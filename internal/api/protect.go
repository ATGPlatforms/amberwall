package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// protectSections is the six names PATCH /protect understands (spec §9).
var protectSections = []string{"upstream", "adlist", "switches", "blockedDomain", "allowedDomain", "threats"}

func (s *Server) handleProtectGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.cfg.Reconcile.Protect(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleProtectPatch(w http.ResponseWriter, r *http.Request) {
	// Decoded twice, for the reason handleNetworkPatch is: once into a raw
	// map so the audit line can name which fields were present on the wire,
	// and once into the sectioned struct the manager understands.
	var raw map[string]json.RawMessage
	if !readJSON(w, r, &raw) {
		return
	}
	for key := range raw {
		if !slices.Contains(protectSections, key) {
			// Clipped: the name came from the caller and is being quoted
			// straight back into a sentence a browser shows.
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("there is no section called %q", clipForAudit(key)))
			return
		}
	}
	var p reconcile.ProtectPatch
	body, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(body, &p)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "that is not a change this can read")
		return
	}
	info, err := s.cfg.Reconcile.PatchProtect(r.Context(), userName(r), p)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "protect.patch", protectDetail(raw))
	writeJSON(w, http.StatusOK, info)
}

// protectDetail names the section, the row it applies to and the fields that
// moved — never a value, and never a list's contents (spec §10).
func protectDetail(raw map[string]json.RawMessage) string {
	for _, section := range protectSections {
		body, ok := raw[section]
		// A section sent as null must not shadow the one that carries the
		// edit; patchDetail's own rule.
		if !ok || isNull(body) {
			continue
		}
		if section == "threats" {
			return threatsDetail(body)
		}
		detail := "section=" + section
		var ident struct {
			Key    string `json:"key"`
			Domain string `json:"domain"`
		}
		_ = json.Unmarshal(body, &ident)
		if ident.Key != "" {
			detail += " key=" + clipForAudit(ident.Key)
		}
		if ident.Domain != "" {
			detail += " domain=" + clipForAudit(ident.Domain)
		}
		return detail + " fields=[" + strings.Join(changedFields(body, "key", "domain"), ",") + "]"
	}
	return "section=none"
}

// threatsDetail is the threats section's audit line (spec §10:
// "section=threats key=feodo fields=[enabled]"). The key lives inside the
// feeds array rather than at the top level, and the field that moved is
// always `enabled` — the array carries nothing else. A list's CONTENTS never
// appear here, and neither does an address: there is nothing in this section
// that could carry one.
func threatsDetail(body json.RawMessage) string {
	var parsed struct {
		Feeds []struct {
			Key string `json:"key"`
		} `json:"feeds"`
	}
	_ = json.Unmarshal(body, &parsed)
	detail := "section=threats"
	fields := changedFields(body, "feeds")
	if len(parsed.Feeds) > 0 {
		detail += " key=" + clipForAudit(parsed.Feeds[0].Key)
		fields = append([]string{"enabled"}, fields...)
	}
	return detail + " fields=[" + strings.Join(fields, ",") + "]"
}

// handleProtectLog is PATCH /protect/log: the Lookups card's switch and its
// retention. Both fields are optional and an omitted one is not a change, so
// they are pointers all the way to the manager.
func (s *Server) handleProtectLog(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled       *bool `json:"enabled"`
		RetentionDays *int  `json:"retentionDays"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	// Read before the call, because the call is what empties the table:
	// switching the log off deletes every stored lookup and every rollup row
	// (D3), and an audit row that said only "enabled=false" would leave an
	// operator to already know that.
	stored := 0
	if body.Enabled != nil && !*body.Enabled {
		if n, cerr := s.cfg.Store.DNS.Count(r.Context()); cerr == nil {
			stored = n
		}
	}
	v, err := s.cfg.Reconcile.SetQueryLog(r.Context(), body.Enabled, body.RetentionDays)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	detail := ""
	if body.Enabled != nil {
		detail = fmt.Sprintf("enabled=%v", *body.Enabled)
	}
	if body.RetentionDays != nil {
		if detail != "" {
			detail += " "
		}
		detail += fmt.Sprintf("retentionDays=%d", *body.RetentionDays)
	}
	if body.Enabled != nil && !*body.Enabled {
		detail += fmt.Sprintf(" deleted=%d", stored)
	}
	if detail == "" {
		detail = "nothing"
	}
	s.audit(r, "protect.log", detail)
	writeJSON(w, http.StatusOK, v)
}

// dnsQueryItem is one row of GET /dns/queries. It carries the device's name
// as well as its id: the screen shows the name (or the bare address when
// nobody owned it), and a second request per page to look it up would be a
// request per page too many.
type dnsQueryItem struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	DeviceID   *int64    `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	ClientIP   string    `json:"clientIp"`
	Name       string    `json:"name"`
	QType      string    `json:"qtype"`
	Verdict    string    `json:"verdict"`
	ListKey    string    `json:"listKey"`
	// ListName is the list's display name, so a row can say "Blocked by
	// HaGeZi Light" without every screen carrying a copy of the catalogue.
	// For a rule's key ("rule:<key>") it is the rule's name. Empty for the
	// keys that are not lists at all, and for a rule that is gone.
	ListName string `json:"listName"`
	Outcome  string `json:"outcome"`
}

// listNameFor turns a stored list or feed key into the name a household
// reads. The four synthetic query-log keys are not lists and the two bypass
// keys are not feeds — the screen has its own words for all six — and a
// custom adlist is displayed by its key (M3a decision P24). A rule's key is
// not a list either: handleDNSQueries names the rule (finding 33).
func listNameFor(key string) string {
	switch key {
	case "", "blocked-domain", "allowed-domain", "safe-search", "private-relay", "dot", "doh":
		return ""
	}
	if e, ok := feeds.Curated(key); ok {
		return e.Name
	}
	return key
}

// dnsSummaryWindow is the window GET /dns/summary reports over (spec §10).
const dnsSummaryWindow = 24 * time.Hour

// optionalInt64 reads a query parameter that narrows a filter. An unreadable
// value is no filter at all rather than a 500: a household never types these,
// and a stale bookmark must not be an error page.
func optionalInt64(r *http.Request, key string) *int64 {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func (s *Server) handleDNSQueries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit")) // 0 and junk both mean "the default"
	filter := store.DNSFilter{
		DeviceID: optionalInt64(r, "device"),
		Verdict:  q.Get("verdict"),
		Q:        q.Get("q"),
		Limit:    limit,
	}
	if before := optionalInt64(r, "before"); before != nil {
		filter.Before = *before
	}
	rows, next, err := s.cfg.Store.DNS.List(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the lookup log could not be read")
		return
	}
	names, err := s.deviceNames(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the devices could not be read")
		return
	}
	// The rules are read once per page, and only for a page that holds a
	// rule's row (finding 33).
	var ruleNames map[string]string
	items := make([]dnsQueryItem, 0, len(rows))
	for _, row := range rows {
		item := dnsQueryItem{ID: row.ID, At: row.At, DeviceID: row.DeviceID, ClientIP: row.ClientIP,
			Name: row.Name, QType: row.QType, Verdict: row.Verdict, ListKey: row.ListKey,
			ListName: listNameFor(row.ListKey), Outcome: row.Outcome}
		if row.DeviceID != nil {
			item.DeviceName = names[*row.DeviceID]
		}
		if key, ok := strings.CutPrefix(row.ListKey, "rule:"); ok {
			if ruleNames == nil {
				ruleNames = s.ruleNames(r.Context())
			}
			item.ListName = ruleNames[key]
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": next})
}

// ruleNames maps each rule's key to its name, for the lookup log's rows. A
// failed read is an empty map rather than a failed page: the name is a
// label, and without it the screen says "one of your rules".
func (s *Server) ruleNames(ctx context.Context) map[string]string {
	view, err := s.cfg.Reconcile.Rules(ctx, nil)
	if err != nil {
		slog.Warn("the rules could not be read for the lookup log", "err", err)
		return map[string]string{}
	}
	out := make(map[string]string, len(view.Rules))
	for _, rv := range view.Rules {
		out[rv.Key] = rv.Name
	}
	return out
}

// threatHitItem is one row of GET /threats/hits. It carries the device's name
// as well as its id, and the feed's name as well as its key, for the reason
// dnsQueryItem does: the screen shows names, and a second request per page to
// resolve them would be a request per page too many.
type threatHitItem struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	DeviceID   *int64    `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	Kind       string    `json:"kind"`
	Direction  string    `json:"direction"`
	Src        string    `json:"src"`
	Dst        string    `json:"dst"`
	DstPort    int       `json:"dstPort"`
	Proto      string    `json:"proto"`
	Feed       string    `json:"feed"`
	FeedName   string    `json:"feedName"`
}

func (s *Server) handleThreatHits(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit")) // 0 and junk both mean "the default"
	filter := store.ThreatHitFilter{
		DeviceID:  optionalInt64(r, "device"),
		Kind:      q.Get("kind"),
		Direction: q.Get("direction"),
		Limit:     limit,
	}
	if before := optionalInt64(r, "before"); before != nil {
		filter.Before = *before
	}
	rows, next, err := s.cfg.Store.ThreatHits.List(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the blocked connections could not be read")
		return
	}
	names, err := s.deviceNames(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the devices could not be read")
		return
	}
	items := make([]threatHitItem, 0, len(rows))
	for _, row := range rows {
		item := threatHitItem{ID: row.ID, At: row.At, DeviceID: row.DeviceID, Kind: row.Kind,
			Direction: row.Direction, Src: row.Src, Dst: row.Dst, DstPort: row.DstPort,
			Proto: row.Proto, Feed: row.Feed, FeedName: listNameFor(row.Feed)}
		if row.DeviceID != nil {
			item.DeviceName = names[*row.DeviceID]
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": next})
}

// deviceNames is id → the name a household would recognise, falling back the
// way every other screen does: the custom name, then the hostname, then the
// MAC. An address nobody owned has no entry and the row shows the address.
func (s *Server) deviceNames(ctx context.Context) (map[int64]string, error) {
	devs, err := s.cfg.Store.Devices.List(ctx, store.DeviceFilter{IncludeMerged: true})
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(devs))
	for _, d := range devs {
		switch {
		case d.Name != "":
			out[d.ID] = d.Name
		case d.Hostname != "":
			out[d.ID] = d.Hostname
		default:
			out[d.ID] = d.MAC
		}
	}
	return out, nil
}

func (s *Server) handleDNSSummary(w http.ResponseWriter, r *http.Request) {
	since := time.Now().Add(-dnsSummaryWindow)
	sum, err := s.cfg.Store.DNS.Summary(r.Context(), since, optionalInt64(r, "device"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the lookup log could not be read")
		return
	}
	// Store.DNS.Summary's Name is the devices table's custom name column
	// only (COALESCE(d.name, '')), so a device that was seen but never
	// given one would otherwise be a blank row here — a blank option in the
	// Protect screen's Device select. Ruling R24: fall back the same way
	// the log rows beside it already do (custom name → hostname → MAC),
	// fetched lazily since most summaries need it for no row at all.
	// DeviceID 0 is the aggregate of addresses nobody owns (decision P15)
	// and stays nameless.
	var names map[int64]string
	devices := make([]map[string]any, 0, len(sum.Devices))
	for _, d := range sum.Devices {
		name := d.Name
		if name == "" && d.DeviceID != 0 {
			if names == nil {
				names, err = s.deviceNames(r.Context())
				if err != nil {
					writeErr(w, http.StatusInternalServerError, "the devices could not be read")
					return
				}
			}
			name = names[d.DeviceID]
		}
		devices = append(devices, map[string]any{"deviceId": d.DeviceID, "name": name,
			"total": d.Total, "blocked": d.Blocked})
	}
	top := make([]map[string]any, 0, len(sum.TopBlocked))
	for _, n := range sum.TopBlocked {
		top = append(top, map[string]any{"name": n.Name, "count": n.Count, "listKey": n.ListKey})
	}
	writeJSON(w, http.StatusOK, map[string]any{"window": "24h", "total": sum.Total,
		"blocked": sum.Blocked, "devices": devices, "topBlocked": top})
}

// handleDNSAction is POST /dns/queries/allow and /block: sugar for the two
// domain sections of PATCH /protect, so a row in the log can be acted on
// without the screen having to know which section it belongs to. It lands in
// the one pending change like every other edit (D4).
func (s *Server) handleDNSAction(allow bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Domain string `json:"domain"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		domain := strings.TrimSpace(body.Domain)
		if domain == "" {
			writeErr(w, http.StatusBadRequest, "which name?")
			return
		}
		p := reconcile.ProtectPatch{BlockedDomain: &reconcile.DomainPatch{Domain: domain}}
		section := "blockedDomain"
		if allow {
			p = reconcile.ProtectPatch{AllowedDomain: &reconcile.DomainPatch{Domain: domain}}
			section = "allowedDomain"
		}
		info, err := s.cfg.Reconcile.PatchProtect(r.Context(), userName(r), p)
		if err != nil {
			s.reconcileError(w, err)
			return
		}
		// The same shape PATCH /protect audits, so one search of the log
		// finds every change to the domain lists whichever door it came in by.
		s.audit(r, "protect.patch", "section="+section+" domain="+clipForAudit(domain)+" fields=[]")
		writeJSON(w, http.StatusOK, info)
	}
}

// Feeder is the slice of internal/feeds the API needs: the button, and the
// channel its results arrive on.
type Feeder interface {
	Start(ctx context.Context) error
	Events() <-chan feeds.Event
}

// handleFeedsRefresh is POST /feeds/refresh: run the whole cycle now. It
// answers before the work is done — a cycle is up to sixty seconds a list —
// and the refreshed counts arrive later on the "protect" SSE kind.
func (s *Server) handleFeedsRefresh(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Feeds == nil {
		writeErr(w, http.StatusConflict, "this server is not keeping copies of the lists")
		return
	}
	// Detached from the request: the response is written immediately and the
	// cycle outlives it. Start detaches again on its own — the cycle belongs
	// to the service's lifetime, not this one's (ruling R15) — and saying so
	// here as well costs nothing and keeps the intent at the call site.
	if err := s.cfg.Feeds.Start(context.WithoutCancel(r.Context())); err != nil {
		if errors.Is(err, feeds.ErrRefreshRunning) {
			writeErr(w, http.StatusConflict, "the lists are already being fetched")
			return
		}
		// A daemon on its way out is a 503 and not a 502: nothing is wrong
		// with the list's host, and 503 is what a monitor or a reverse proxy
		// in front reads as "ask again shortly". The sentinel carries the
		// sentence itself (feeds.ErrStopping).
		if errors.Is(err, feeds.ErrStopping) {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		// Everything else is unexpected, so it answers a sentence of ours
		// rather than whatever the error carries: the two errors that can
		// really arrive are handled above, and a future one must not put its
		// own words — or an address — in front of a household. The detail
		// stays where a detail belongs.
		slog.Warn("a list refresh could not be started", "err", err)
		writeErr(w, http.StatusBadGateway, "the lists could not be fetched just now")
		return
	}
	s.audit(r, "feeds.refresh", "started")
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}
