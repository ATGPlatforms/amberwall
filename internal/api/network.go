package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

func (s *Server) handleNetworkGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.cfg.Reconcile.Network(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleNetworkPatch(w http.ResponseWriter, r *http.Request) {
	// Decoded twice, deliberately: once into a raw map so the audit line can
	// name which fields were present on the wire (a *string that is nil and
	// one set to "" are different things, and only the wire says which), and
	// once — via that same map, re-marshalled — into the sectioned struct the
	// manager actually understands. readJSON is this package's ordinary
	// "400 on bad JSON" idiom; it works here because a JSON object decodes
	// into either shape equally well.
	var raw map[string]json.RawMessage
	if !readJSON(w, r, &raw) {
		return
	}
	// A key outside the four sections the manager knows would otherwise be
	// silently dropped by the marshal/unmarshal round trip below (Go ignores
	// unknown JSON fields by default) and read back as an ordinary "nothing
	// to change" — fix round 1, ruling R51: a typo in the section name gets
	// a 400 that names it, not a refusal that never says why. A *known*
	// section sent as null is not a typo and is left alone here; patchDetail
	// and changedFields are what treat that as absent (item 1 below).
	for key := range raw {
		switch key {
		case "wan", "network", "radio", "ssid":
		default:
			// Clipped: the name came from the caller, and it is being quoted
			// straight back into a sentence a browser shows.
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("there is no section called %q", clipForAudit(key)))
			return
		}
	}
	var p reconcile.NetworkPatch
	body, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(body, &p)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "that is not a change this can read")
		return
	}
	info, err := s.cfg.Reconcile.PatchNetwork(r.Context(), userName(r), p)
	if err != nil {
		// Same mapping handleAdopt/handleDraftPut use: PatchNetwork wraps its
		// own validation failures with reconcile.ErrInvalidIntent — including
		// "nothing to change" — so this handler no longer needs (or gets to
		// have) a mapping of its own; an unmanaged router comes back 409 like
		// every other reconcile route, not a stray 400 with the raw sentinel
		// text.
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "network.patch", patchDetail(raw))
	writeJSON(w, http.StatusOK, info)
}

// isNull reports whether raw is the JSON literal null. Some serializers send
// null for a field their form never touched rather than omitting it, and
// that must count as absent — exactly as if the key were missing from the
// body altogether — because every apply*Patch in reconcile already treats a
// nil pointer as "not sent" (fix round 1, Critical: the audit line must
// agree with what the manager actually changed, or a null field or section
// audits as changed when nothing about it was).
func isNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

// changedFields lists the keys actually present — and actually non-null — in
// the section object, so the audit row says which fields moved without ever
// carrying their values. identity names the keys that identify the row rather
// than edit it ("key" and "band" for a network patch, "key" and "domain" for
// a protect one); those are never listed as changes. It reads the raw JSON
// rather than the decoded struct because a *string that is nil and one set to
// "" are different things, and only the wire says which.
func changedFields(raw json.RawMessage, identity ...string) []string {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil
	}
	skip := map[string]bool{}
	for _, k := range identity {
		skip[k] = true
	}
	out := make([]string, 0, len(fields))
	for k, v := range fields {
		// The identity fields identify the row; they are not edits. A field
		// sent as an explicit null was not touched either.
		if skip[k] || isNull(v) {
			continue
		}
		// These names come off the wire and nothing rejects an unknown one —
		// there is no strict decode anywhere in this package — so a caller
		// could otherwise put a line break, a hundred characters of noise or
		// a sentence of its own into the row. Only names shaped like the
		// fields this API has get in, and they are clipped like every other
		// caller-chosen string that reaches a row.
		if !plainFieldName(k) {
			continue
		}
		out = append(out, clipForAudit(k))
	}
	sort.Strings(out) // a stable audit line, whatever order the client sent
	return out
}

// plainFieldName reports whether k looks like one of this API's own JSON
// field names: letters, digits and underscores, and nothing else. Every field
// in every patch this package decodes is camelCase, so the rule costs nothing
// real and keeps a caller's invention out of an operator's log line.
func plainFieldName(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
		default:
			return false
		}
	}
	return true
}

// patchDetail names the section, the row it applies to and the fields that
// moved — never a value. An audit log full of Wi-Fi passwords would be a
// second copy of every secret in the product.
func patchDetail(raw map[string]json.RawMessage) string {
	for _, section := range []string{"wan", "network", "radio", "ssid"} {
		body, ok := raw[section]
		// A section sent as null (a serializer's "I have nothing here"
		// rather than omitting the key) must not shadow whichever section
		// actually carries the edit.
		if !ok || isNull(body) {
			continue
		}
		detail := "section=" + section
		var ident struct {
			Key  string `json:"key"`
			Band string `json:"band"`
		}
		_ = json.Unmarshal(body, &ident)
		if ident.Key != "" {
			detail += " key=" + clipForAudit(ident.Key)
		}
		if ident.Band != "" {
			detail += " band=" + clipForAudit(ident.Band)
		}
		return detail + " fields=[" + strings.Join(changedFields(body, "key", "band"), ",") + "]"
	}
	// Unreachable: reached only once PatchNetwork has succeeded, and it
	// refuses ("nothing to change") whenever every section is absent or null.
	// Logged rather than panicked, because by now the draft is parked and
	// the audit row is still owed.
	slog.Error("patchDetail: no section present after a successful PatchNetwork")
	return "section=unknown"
}

// handleSSIDShare is GET /network/ssids/{key}/share: what a Wi-Fi sharing QR
// code is drawn from, masked unless the caller asks to reveal it —
// handleExport's twin. The take-over wizard's done step uses it as the
// confirmed fallback once it no longer holds the passphrase in memory
// (Task 17); the Network screen reuses the same route later.
func (s *Server) handleSSIDShare(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	reveal := r.URL.Query().Get("reveal") == "1"
	share, err := s.cfg.Reconcile.SSIDShare(r.Context(), key)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	if !reveal {
		share.Passphrase = ""
	} else {
		// The network's key, never its password: an audit log full of Wi-Fi
		// passwords is a second copy of every secret in the product. The key
		// is clipped (fix round 1, minor 4): it comes straight from the URL
		// path with no length limit of its own.
		s.audit(r, "network.ssid.share", "ssid="+clipForAudit(key))
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": share.Key, "name": share.Name,
		"security": share.Security, "hidden": share.Hidden,
		"passphrase": share.Passphrase, "revealed": reveal})
}
