package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

var takeoverRouteOps = []struct{ path, method string }{
	{"/api/v1/takeover", "post"}, {"/api/v1/takeover", "delete"}, {"/api/v1/takeover", "get"},
	{"/api/v1/takeover/intent", "put"}, {"/api/v1/takeover/restore-saved", "post"},
	{"/api/v1/takeover/close", "post"},
	{"/api/v1/takeover/review", "post"}, {"/api/v1/takeover/confirm", "post"},
	{"/api/v1/takeover/recover", "post"}, {"/api/v1/takeover/snapshot/{which}", "get"},
}

var reconcileRouteOps = []struct{ path, method string }{
	{"/api/v1/audit", "get"}, {"/api/v1/audit/check", "post"}, {"/api/v1/audit/fix/{id}", "post"},
	{"/api/v1/dns/queries/allow", "post"}, {"/api/v1/dns/queries/block", "post"},
	{"/api/v1/devices/{id}/pause", "post"}, {"/api/v1/devices/{id}/pause", "delete"},
	{"/api/v1/devices/{id}/schedule", "patch"}, {"/api/v1/draft", "get"}, {"/api/v1/draft", "put"},
	{"/api/v1/draft", "delete"}, {"/api/v1/draft/apply", "post"}, {"/api/v1/draft/preview", "post"},
	{"/api/v1/drift", "get"}, {"/api/v1/drift/check", "post"}, {"/api/v1/drift/finish", "post"},
	{"/api/v1/drift/ignore", "post"}, {"/api/v1/drift/reassert", "post"},
	{"/api/v1/drift/ignore/{id}", "delete"}, {"/api/v1/intent/attention", "get"},
	{"/api/v1/network", "get"}, {"/api/v1/network", "patch"},
	{"/api/v1/network/ssids/{key}/share", "get"}, {"/api/v1/protect", "get"},
	{"/api/v1/protect", "patch"}, {"/api/v1/protect/log", "patch"},
	{"/api/v1/router/adopt", "post"}, {"/api/v1/router/export", "get"},
	{"/api/v1/router/rendered", "get"}, {"/api/v1/rules", "get"}, {"/api/v1/rules", "post"},
	{"/api/v1/rules/{key}", "patch"}, {"/api/v1/rules/{key}", "delete"},
	{"/api/v1/rules/{key}/pause", "post"}, {"/api/v1/rules/{key}/pause", "delete"},
	{"/api/v1/versions", "get"}, {"/api/v1/versions/{id}", "get"},
	{"/api/v1/versions/{id}/diff", "get"}, {"/api/v1/versions/{id}/intent", "get"},
	{"/api/v1/versions/{id}/rollback", "post"}, {"/api/v1/vpn", "get"},
	{"/api/v1/vpn/disable", "post"}, {"/api/v1/vpn/enable", "post"}, {"/api/v1/vpn/peers", "post"},
	{"/api/v1/vpn/peers/{key}", "delete"},
}

// TestOpenAPIDocumentsLaunchChanges (docs spec DL6) walks a table copied
// from the launch-safety spec's §5.3 rows: route, status and codes, or route
// and field. Each row checks that the route lists the status and that the
// status's description — its own, or the component it references — names
// each code; or that the operation's summary or description names each
// field. The base document fails every row.
func TestOpenAPIDocumentsLaunchChanges(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: engine.New(st, engine.Config{}),
		Notify: notify.NewRouter(nullSender{}), Router: &fakeRouterManager{}, InsecureHTTP: true})
	if len(srv.routes) < 90 {
		t.Fatalf("only %d routes registered", len(srv.routes))
	}

	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Responses map[string]struct {
				Description string `json:"description"`
			} `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}

	type op struct {
		words       string
		responses   map[string]string
		requestBody string
	}
	ops := map[string]map[string]op{}
	for path, entry := range spec.Paths {
		ops[path] = map[string]op{}
		for method, raw := range entry {
			var o struct {
				Summary     string `json:"summary"`
				Description string `json:"description"`
				Responses   map[string]struct {
					Description string `json:"description"`
					Ref         string `json:"$ref"`
				} `json:"responses"`
				RequestBody json.RawMessage `json:"requestBody"`
			}
			if err := json.Unmarshal(raw, &o); err != nil {
				t.Fatalf("%s %s does not parse: %v", method, path, err)
			}
			got := op{words: o.Summary + " " + o.Description, requestBody: string(o.RequestBody), responses: map[string]string{}}
			for status, r := range o.Responses {
				text := r.Description
				if r.Ref != "" {
					name := strings.TrimPrefix(r.Ref, "#/components/responses/")
					c, ok := spec.Components.Responses[name]
					if !ok {
						t.Fatalf("%s %s references %s, which does not exist", method, path, r.Ref)
					}
					text = c.Description
				}
				got.responses[status] = text
			}
			ops[path][method] = got
		}
	}

	hasStatusCodes := func(t *testing.T, path, method, status string, codes ...string) {
		t.Helper()
		o, ok := ops[path][method]
		if !ok {
			t.Errorf("%s %s is not documented", strings.ToUpper(method), path)
			return
		}
		r, ok := o.responses[status]
		if !ok {
			t.Errorf("%s %s does not document %s", strings.ToUpper(method), path, status)
			return
		}
		for _, code := range codes {
			if !strings.Contains(r, code) {
				t.Errorf("%s %s's %s description does not name the code %q: %q", strings.ToUpper(method), path, status, code, r)
			}
		}
	}
	namesField := func(t *testing.T, path, method string, fields ...string) {
		t.Helper()
		o, ok := ops[path][method]
		if !ok {
			t.Errorf("%s %s is not documented", strings.ToUpper(method), path)
			return
		}
		for _, f := range fields {
			if !strings.Contains(o.words, f) {
				t.Errorf("%s %s does not name %q in its summary or description", strings.ToUpper(method), path, f)
			}
		}
	}

	// §5.3's first row, as a walk: every mutating route documents the
	// cross-origin 403. The content-type 415 that went with it is checked
	// in TestOpenAPIDocumentsWhatTheWireAnswers415 (openapi_wire_test.go),
	// over the set of routes the wire itself answers 415 on — the stronger
	// of the two lists (V-a2).
	cross := 0
	for _, rt := range srv.routes {
		if rt.method == "GET" || rt.method == "HEAD" || rt.method == "OPTIONS" {
			continue
		}
		hasStatusCodes(t, rt.pattern, strings.ToLower(rt.method), "403", "cross-origin")
		cross++
	}
	if cross < 55 {
		t.Fatalf("walked only %d mutating routes; too few to be the API", cross)
	}

	// S1 and S6c.
	hasStatusCodes(t, "/api/v1/auth/setup", "post", "403", "setup-code")
	hasStatusCodes(t, "/api/v1/auth/setup", "post", "429", "rate_limited")
	namesField(t, "/api/v1/auth/setup", "post", "setupCode")
	hasStatusCodes(t, "/api/v1/auth/login", "post", "401", "bad_credentials", "totp_required")
	// F11: login answers rate_limited only as a 429 — the 429 row pins it —
	// so the 401 must stop claiming it.
	hasStatusCodes(t, "/api/v1/auth/login", "post", "429", "rate_limited")
	if strings.Contains(ops["/api/v1/auth/login"]["post"].responses["401"], "rate_limited") {
		t.Errorf("login's 401 still names rate_limited, which it answers only as 429")
	}
	namesField(t, "/api/v1/auth/login", "post", "totp")
	for _, p := range []struct{ path, method string }{
		{"/api/v1/users", "post"}, {"/api/v1/users/self/password", "post"}, {"/api/v1/auth/totp", "delete"},
	} {
		hasStatusCodes(t, p.path, p.method, "429", "rate_limited")
	}

	// T8's router failures, on every take-over route and on connect and repin.
	// The routes that never dial the router stop owing the dial codes (docs
	// spec §5's re-derivation): intent refuses the settings, restore-saved
	// reads what was saved, and confirm only checks the row, holds the apply
	// lock and starts the run in the background — it never signs in. Status
	// reads the store alone, and Abandon's only router work is best-effort,
	// its refusal being the state, so the sign-in and version codes are not
	// theirs either. The map is keyed by method and path, for POST
	// /takeover does dial.
	noDial := map[string]bool{
		"put /api/v1/takeover/intent": true, "post /api/v1/takeover/restore-saved": true,
		"post /api/v1/takeover/confirm": true, "get /api/v1/takeover": true,
		"delete /api/v1/takeover": true, "get /api/v1/takeover/snapshot/{which}": true,
		"post /api/v1/takeover/close": true,
	}
	routerFail := func(path, method string) {
		t.Helper()
		if !noDial[method+" "+path] {
			hasStatusCodes(t, path, method, "400", "sign-in-refused")
		}
		hasStatusCodes(t, path, method, "502", "ssh-refused", "stopped-answering", "unreachable", "rest", "router", "detail")
	}
	for _, p := range takeoverRouteOps {
		routerFail(p.path, p.method)
	}
	routerFail("/api/v1/router/connect", "post")
	hasStatusCodes(t, "/api/v1/router/connect", "post", "409", "routeros-too-old")
	hasStatusCodes(t, "/api/v1/router/connect", "post", "400", "ssh-key-only", "fingerprint-unreadable", "missing-fields")
	hasStatusCodes(t, "/api/v1/router/connect", "post", "409", "not-set-up", "fingerprint-needed")
	hasStatusCodes(t, "/api/v1/router/connect", "post", "502", "fingerprint-mismatch", "unlock-rest")
	namesField(t, "/api/v1/router/connect", "post", "fingerprint", "AW_ROUTER_FINGERPRINT")
	// The certificate refusal is a 502 (router.go), so it is said there, and
	// not under the 409.
	if o, ok := ops["/api/v1/router/connect"]["post"]; !ok || !strings.Contains(o.responses["502"], "vouched for") ||
		strings.Contains(o.responses["409"], "vouched for") {
		t.Errorf("connect's certificate refusal is not documented under its 502 alone")
	}
	hasStatusCodes(t, "/api/v1/router/repin", "post", "502", "ssh-refused", "stopped-answering", "unreachable", "rest",
		"router", "detail")
	if o, ok := ops["/api/v1/router"]["delete"]; !ok || o.responses["500"] == "" {
		t.Errorf("DELETE /api/v1/router does not document its 500")
	}

	// T3 and T7 on confirm; T1's recover action.
	hasStatusCodes(t, "/api/v1/takeover/confirm", "post", "409", "review-expired", "wifi-not-acknowledged")
	namesField(t, "/api/v1/takeover/confirm", "post", "wifiAcknowledged")
	namesField(t, "/api/v1/takeover/recover", "post", "finish")
	// The review's mark for the confirm step's Check it again.
	namesField(t, "/api/v1/takeover/review", "post", "again: true")

	// The Status's new fields on GET /takeover.
	namesField(t, "/api/v1/takeover", "get", "unchecked", "warnings", "facts.host", "facts.notes", "each radio the set-up leaves alone", "facts.warnings", "facts.adminOffBefore", "facts.serial")

	// T11 and O1 on GET /router.
	namesField(t, "/api/v1/router", "get", "versionWarning", "differentRouter")

	// O1's reconcile 409s, as a walk over every served method. Rollback,
	// adopt and rendered are not walked: rollback only parks a draft, and
	// apply's 409 gates ownership; adopt is the one route that makes a router
	// Amberwall's, so it answers neither code — its refusal for an existing
	// set-up is ErrAlreadyManaged; and rendered reads the current version's
	// document (currentDoc), which can say not-managed but never reaches an
	// ownership gate (docs spec §5's re-derivation).
	for _, p := range reconcileRouteOps {
		if p.path == "/api/v1/versions/{id}/rollback" || p.path == "/api/v1/router/adopt" ||
			p.path == "/api/v1/router/rendered" {
			continue
		}
		hasStatusCodes(t, p.path, p.method, "409", "different-router", "not-managed")
	}

	// O3's pause and peer refusals.
	for _, p := range []struct{ path, method string }{
		{"/api/v1/devices/{id}/pause", "post"}, {"/api/v1/devices/{id}/pause", "delete"},
		{"/api/v1/rules/{key}/pause", "post"}, {"/api/v1/rules/{key}/pause", "delete"},
		{"/api/v1/vpn/peers", "post"}, {"/api/v1/vpn/peers/{key}", "delete"},
	} {
		if o, ok := ops[p.path][p.method]; !ok || !strings.Contains(o.responses["409"], "fatal") {
			t.Errorf("%s %s's 409 does not name the fatal finding", p.method, p.path)
		}
	}

	// O6 on GET /vpn.
	namesField(t, "/api/v1/vpn", "get", "natKind", "wanAddress")
	if o, ok := ops["/api/v1/vpn"]["get"]; ok && strings.Contains(o.words, "carrierNat") {
		t.Errorf("GET /vpn still names carrierNat")
	}

	// O5's refusals on the rules writes.
	for _, p := range []struct{ path, method string }{
		{"/api/v1/rules", "post"}, {"/api/v1/rules/{key}", "patch"},
	} {
		if o, ok := ops[p.path][p.method]; !ok || !strings.Contains(o.responses["400"], "problem") {
			t.Errorf("%s %s's 400 does not name the refusal problems", p.method, p.path)
		}
	}

	// The two request bodies, and /healthz's 200 schema.
	for _, tc := range []struct{ path, method string }{
		{"/api/v1/auth/setup", "post"}, {"/api/v1/auth/login", "post"},
	} {
		o, ok := ops[tc.path][tc.method]
		if !ok || o.requestBody == "" {
			t.Errorf("%s %s has no requestBody schema", tc.method, tc.path)
			continue
		}
		for _, f := range []string{"username", "password"} {
			if !strings.Contains(o.requestBody, f) {
				t.Errorf("%s %s's requestBody does not name %s", tc.method, tc.path, f)
			}
		}
	}
	if o, ok := ops["/healthz"]["get"]; !ok {
		t.Errorf("/healthz is not documented")
	} else if r, ok := o.responses["200"]; !ok || !strings.Contains(r, "status") || !strings.Contains(r, "version") || !strings.Contains(r, "commit") {
		t.Errorf("/healthz's 200 does not describe status, version and commit: %q", r)
	}
}
