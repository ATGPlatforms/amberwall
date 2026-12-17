package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// twoRefused is a refusal with two problems, as intent.Validate words them.
var twoRefused = []intent.Problem{
	{Path: "router.identity", Rule: "identity-required", Message: "The router needs a name."},
	{Path: "dns.upstream.mode", Rule: "dns-mode", Message: "Lookups must be doh (encrypted) or plain, not ''."},
}

// twoRefusedJSON is what the API answers for twoRefused: every problem's path
// and sentence, and nothing else.
var twoRefusedJSON = []any{
	map[string]any{"path": "router.identity", "message": "The router needs a name."},
	map[string]any{"path": "dns.upstream.mode", "message": "Lookups must be doh (encrypted) or plain, not ''."},
}

// TestARefusalAnswersEveryProblem is spec §2.4: a write the rules refuse
// answers 400 with the first problem's sentence as the error, for screens
// that show one line, and every problem's path and sentence beside it, for
// forms that place them. Nothing goes in front of the sentence.
func TestARefusalAnswersEveryProblem(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		rec                      *fakeReconciler
		tk                       *fakeTakeover
	}{
		{"a reconcile write", "PATCH", "/api/v1/network", `{"ssid":{"key":"home","name":"x"}}`,
			&fakeReconciler{patchErr: fmt.Errorf("%w: %w", reconcile.ErrInvalidIntent,
				&intent.Refusal{Problems: twoRefused})}, nil},
		{"the take-over", "PUT", "/api/v1/takeover/intent", `{"intent":"x"}`, nil,
			&fakeTakeover{intentErr: fmt.Errorf("%w: %w", takeover.ErrInvalidIntent,
				&intent.Refusal{Problems: twoRefused})}},
		// Review checks the settings again (spec §2.6) and refuses through
		// reviewFailed, whose masked error still unwraps to the refusal.
		{"the take-over's review", "POST", "/api/v1/takeover/review", "", nil,
			&fakeTakeover{reviewErr: fmt.Errorf("masked: %w", fmt.Errorf("%w: %w", takeover.ErrInvalidIntent,
				&intent.Refusal{Problems: twoRefused}))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c := refusalServer(t, tc.rec, tc.tk)
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.path, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%v)", resp.StatusCode, out)
			}
			want := map[string]any{"error": "The router needs a name.", "problems": twoRefusedJSON}
			if !reflect.DeepEqual(out, want) {
				t.Errorf("body = %v, want %v", out, want)
			}
		})
	}
}

// TestAHandWrittenRefusalKeepsItsOwnWords: a refusal with no problems to
// place is one sentence, as before, minus reconcile's "invalid intent:". The
// take-over's own refusals already read as plain words and are unchanged.
func TestAHandWrittenRefusalKeepsItsOwnWords(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		rec                      *fakeReconciler
		tk                       *fakeTakeover
		want                     string
	}{
		{"a reconcile write", "PATCH", "/api/v1/network", `{"ssid":{"key":"home","name":"x"}}`,
			&fakeReconciler{patchErr: fmt.Errorf("%w: send one section at a time", reconcile.ErrInvalidIntent)},
			nil, "send one section at a time"},
		{"the take-over", "PUT", "/api/v1/takeover/intent", `{"intent":"x"}`, nil,
			&fakeTakeover{intentErr: fmt.Errorf("%w: type the Wi-Fi password for %q again", takeover.ErrInvalidIntent, "Studio")},
			`that configuration cannot be used: type the Wi-Fi password for "Studio" again`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c := refusalServer(t, tc.rec, tc.tk)
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.path, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%v)", resp.StatusCode, out)
			}
			if want := map[string]any{"error": tc.want}; !reflect.DeepEqual(out, want) {
				t.Errorf("body = %v, want %v", out, want)
			}
		})
	}
}

// TestARefusalWithNoProblemToPlaceAnswersItsWords: writeRefusal places
// problems only when there are some. A refusal that carries none answers the
// words it was given, rather than reaching for a first problem that is not
// there.
func TestARefusalWithNoProblemToPlaceAnswersItsWords(t *testing.T) {
	rec := httptest.NewRecorder()
	writeRefusal(rec, fmt.Errorf("%w: %w", reconcile.ErrInvalidIntent, &intent.Refusal{}), "send one section at a time")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"error": "send one section at a time"}; !reflect.DeepEqual(out, want) {
		t.Errorf("body = %v, want %v", out, want)
	}
}

// TestAConfigurationThatCannotRenderIs409 is spec §2.4 (N1): Render's refusal
// is a 409 with a sentence, never the raw 502 it used to fall through to.
func TestAConfigurationThatCannotRenderIs409(t *testing.T) {
	const lead = "Amberwall can't turn these settings into a configuration for the router."
	rules := &render.UnrenderableError{Problems: twoRefused}
	marker := &render.UnrenderableError{Err: fmt.Errorf("%w: /system/identity name (aw:identity)", render.ErrMisplacedNotSet)}
	open := &render.UnrenderableError{Err: fmt.Errorf("%w: /interface/wifi/security authentication-types (aw:wifi:sec:home)", render.ErrOpenWifi)}
	for _, tc := range []struct {
		name, method, path string
		rec                *fakeReconciler
		tk                 *fakeTakeover
		want               map[string]any
	}{
		{"the rules, reviewing a change", "POST", "/api/v1/draft/preview", &fakeReconciler{previewErr: rules}, nil,
			map[string]any{"error": lead + " The router needs a name.", "problems": twoRefusedJSON}},
		{"the marker, reviewing a change", "POST", "/api/v1/draft/preview", &fakeReconciler{previewErr: marker}, nil,
			map[string]any{"error": lead + " One of them holds text Amberwall keeps for its own use."}},
		{"an open Wi-Fi network, reviewing a change", "POST", "/api/v1/draft/preview", &fakeReconciler{previewErr: open}, nil,
			map[string]any{"error": lead + " A Wi-Fi network would be on the air with no password, so anyone nearby could join it."}},
		{"an open Wi-Fi network, reviewing a take-over", "POST", "/api/v1/takeover/review", nil,
			&fakeTakeover{reviewErr: fmt.Errorf("masked: %w", open)},
			map[string]any{"error": lead + " A Wi-Fi network would be on the air with no password, so anyone nearby could join it."}},
		{"the rules, reviewing a take-over", "POST", "/api/v1/takeover/review", nil,
			&fakeTakeover{reviewErr: fmt.Errorf("masked: %w", rules)},
			map[string]any{"error": lead + " The router needs a name.", "problems": twoRefusedJSON}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c := refusalServer(t, tc.rec, tc.tk)
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.path, "")
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d, want 409 (%v)", resp.StatusCode, out)
			}
			if !reflect.DeepEqual(out, tc.want) {
				t.Errorf("body = %v, want %v", out, tc.want)
			}
		})
	}
}

// TestNothingNewToSaveIsOneSentence is spec §2.4 (A7): every save that would
// change nothing answers the same sentence, whichever route it came in by.
func TestNothingNewToSaveIsOneSentence(t *testing.T) {
	nothing := reconcile.ErrNothingToChange
	for _, tc := range []struct {
		name, method, path, body string
		rec                      *fakeReconciler
	}{
		{"the Network screen", "PATCH", "/api/v1/network", `{"ssid":{"key":"home","name":"x"}}`, &fakeReconciler{patchErr: nothing}},
		{"the Protect screen", "PATCH", "/api/v1/protect", `{"switches":{"safeSearch":true}}`, &fakeReconciler{protectErr: nothing}},
		{"the lookup log", "PATCH", "/api/v1/protect/log", `{"retentionDays":30}`, &fakeReconciler{logErr: nothing}},
		{"the Rules screen", "POST", "/api/v1/rules", `{"name":"x"}`, &fakeReconciler{rulesPatchErr: nothing}},
		{"remote access on", "POST", "/api/v1/vpn/enable", `{"endpointMode":"mikrotik-cloud"}`, &fakeReconciler{vpnEnableErr: nothing}},
		{"remote access off", "POST", "/api/v1/vpn/disable", "", &fakeReconciler{vpnDisableErr: nothing}},
		{"the retention settings", "PATCH", "/api/v1/settings/retention", `{}`, &fakeReconciler{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c := refusalServer(t, tc.rec, nil)
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.path, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%v)", resp.StatusCode, out)
			}
			if want := map[string]any{"error": "There's nothing new to save."}; !reflect.DeepEqual(out, want) {
				t.Errorf("body = %v, want %v", out, want)
			}
		})
	}
}

// refusalServer is a signed-in test server on the fake reconciler, or on the
// fake take-over when tk is set.
func refusalServer(t *testing.T, rec *fakeReconciler, tk *fakeTakeover) (*httptest.Server, *http.Client) {
	t.Helper()
	if tk != nil {
		ts, c, _ := testServerWithTakeover(t, tk)
		setupAndLogin(t, c, ts.URL)
		return ts, c
	}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	return ts, c
}

// TestOpenAPIDocumentsTheRefusals is spec §2.4's shape where every client
// reads it: each route a rule can refuse documents its 400 as a Refusal, and
// each route that renders documents its 409 as one.
func TestOpenAPIDocumentsTheRefusals(t *testing.T) {
	type ref struct {
		Ref         string `json:"$ref"`
		Description string `json:"description"`
	}
	var spec struct {
		Paths      map[string]map[string]struct{ Responses map[string]ref } `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Required   []string `json:"required"`
				Properties map[string]struct {
					Type  string `json:"type"`
					Items struct {
						Required   []string                   `json:"required"`
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"items"`
				} `json:"properties"`
			} `json:"schemas"`
			Responses map[string]struct {
				Content map[string]struct {
					Schema ref `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	s := spec.Components.Schemas["Refusal"]
	if s.Properties["error"].Type != "string" || s.Properties["problems"].Type != "array" ||
		!reflect.DeepEqual(s.Required, []string{"error"}) {
		t.Fatalf("components.schemas.Refusal = %+v, want error (required) and problems", s)
	}
	items := s.Properties["problems"].Items
	_, hasPath := items.Properties["path"]
	_, hasMessage := items.Properties["message"]
	if !hasPath || !hasMessage || len(items.Properties) != 2 ||
		!reflect.DeepEqual(items.Required, []string{"path", "message"}) {
		t.Fatalf("a problem = %+v, want exactly path and message", items)
	}
	for _, name := range []string{"Refused", "Unrenderable"} {
		if got := spec.Components.Responses[name].Content["application/json"].Schema.Ref; got != "#/components/schemas/Refusal" {
			t.Errorf("components.responses.%s's schema = %q, want the Refusal", name, got)
		}
	}
	for _, tc := range []struct {
		code, ref string
		floor     int
		routes    []string
	}{
		{"400", "#/components/responses/Refused", 24, []string{
			"PUT /api/v1/draft", "POST /api/v1/router/adopt", "PATCH /api/v1/network", "PATCH /api/v1/protect",
			"POST /api/v1/dns/queries/allow", "POST /api/v1/dns/queries/block",
			"POST /api/v1/rules", "PATCH /api/v1/rules/{key}", "DELETE /api/v1/rules/{key}",
			"PATCH /api/v1/devices/{id}/schedule", "POST /api/v1/vpn/enable", "POST /api/v1/vpn/disable",
			"POST /api/v1/vpn/peers", "DELETE /api/v1/vpn/peers/{key}",
			"POST /api/v1/devices/{id}/pause", "DELETE /api/v1/devices/{id}/pause",
			"POST /api/v1/rules/{key}/pause", "DELETE /api/v1/rules/{key}/pause",
			"POST /api/v1/audit/fix/{id}", "PUT /api/v1/takeover/intent", "POST /api/v1/takeover/review",
			"PATCH /api/v1/devices/{id}", "POST /api/v1/groups", "PATCH /api/v1/groups/{id}"}},
		{"409", "#/components/responses/Unrenderable", 12, []string{
			"POST /api/v1/draft/preview", "POST /api/v1/draft/apply", "GET /api/v1/router/rendered",
			"POST /api/v1/router/adopt", "POST /api/v1/audit/fix/{id}",
			"POST /api/v1/vpn/peers", "DELETE /api/v1/vpn/peers/{key}",
			"POST /api/v1/devices/{id}/pause", "DELETE /api/v1/devices/{id}/pause",
			"POST /api/v1/rules/{key}/pause", "DELETE /api/v1/rules/{key}/pause",
			"POST /api/v1/takeover/review"}},
	} {
		seen := 0
		for _, route := range tc.routes {
			var method, path string
			if _, err := fmt.Sscan(route, &method, &path); err != nil {
				t.Fatal(err)
			}
			op, ok := spec.Paths[path][strings.ToLower(method)]
			if !ok {
				t.Errorf("%s is not documented", route)
				continue
			}
			seen++
			// The docs lane's one-entry-per-status rule (spec §5.3) merges a
			// route's refusals into one description when a status can carry more
			// than one of them, so the shared component is either referenced or
			// named in the entry's own words. The match is exact (a6, the
			// second half's follow-up): a merged 409 opens with the
			// Unrenderable words and carries the state clause as its last
			// arm, and a merged 400 says the problems are listed with the
			// field each is about — anything looser let descriptions drift
			// past the check.
			got := op.Responses[tc.code]
			if got.Ref != tc.ref {
				d := got.Description
				merged := (tc.code == "409" && strings.HasPrefix(d, "The settings cannot be rendered") &&
					strings.HasSuffix(d, "or the request cannot be served in the state things are in.")) ||
					(tc.code == "400" && (strings.Contains(d, "refused (error plus problems)") ||
						strings.Contains(d, "every problem listed with the field it is about")))
				if !merged {
					t.Errorf("%s documents %s as %q (%q), want %q or the refusal named in the description", route, tc.code, got.Ref, d, tc.ref)
				}
			}
		}
		// The floor is how many routes the list held when it was written, so
		// the walk cannot pass by checking fewer.
		if seen < tc.floor {
			t.Errorf("%s: checked %d routes, want at least %d", tc.code, seen, tc.floor)
		}
	}
}
