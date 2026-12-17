package api

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestOpenAPIRouteParity keeps openapi.json honest in both directions: every
// registered route is documented, and every documented operation exists.
func TestOpenAPIRouteParity(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: engine.New(st, engine.Config{}),
		Notify: notify.NewRouter(nullSender{}), Router: &fakeRouterManager{}, InsecureHTTP: true})
	var spec struct {
		OpenAPI string                                `json:"openapi"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.1") {
		t.Fatalf("openapi version = %q", spec.OpenAPI)
	}
	documented := map[string]bool{}
	for path, ops := range spec.Paths {
		for method := range ops {
			documented[strings.ToUpper(method)+" "+path] = true
		}
	}
	registered := map[string]bool{}
	for _, rt := range srv.routes {
		key := rt.method + " " + rt.pattern
		registered[key] = true
		if !documented[key] {
			t.Errorf("route %s is not documented in openapi.json", key)
		}
	}
	for key := range documented {
		if !registered[key] {
			t.Errorf("openapi.json documents %s but no such route is registered", key)
		}
	}
}

// TestOpenAPIAcceptedRoutesDocument202 pins the four routes that answer 202
// and apply behind the answer (M4a spec §9). Parity only asks that an
// operation exists; this asks that it says what the route really does, which
// is the difference between a documented route and a documented answer.
func TestOpenAPIAcceptedRoutesDocument202(t *testing.T) {
	accepted := []struct{ method, path string }{
		{"post", "/api/v1/devices/{id}/pause"},
		{"delete", "/api/v1/devices/{id}/pause"},
		{"post", "/api/v1/rules/{key}/pause"},
		{"delete", "/api/v1/rules/{key}/pause"},
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Summary   string                     `json:"summary"`
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	for _, a := range accepted {
		op, ok := spec.Paths[a.path][a.method]
		if !ok {
			t.Errorf("%s %s is not documented at all", a.method, a.path)
			continue
		}
		if _, ok := op.Responses["202"]; !ok {
			t.Errorf("%s %s answers 202 and applies behind it; openapi.json documents %v",
				a.method, a.path, documentedCodes(op.Responses))
		}
		if op.Summary == "" {
			t.Errorf("%s %s has no summary", a.method, a.path)
		}
	}
}

func documentedCodes(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestOpenAPIVersionMatchesChangelog (docs spec DL6): the document's
// info.version is the version the CHANGELOG is about to release — the
// newest version heading that is not [Unreleased] itself (a heading may
// carry "- Unreleased" before its tag; ⚑2). Release check step 3 holds the
// same number against the tag; this holds it against the document between
// releases.
func TestOpenAPIVersionMatchesChangelog(t *testing.T) {
	raw, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	newest := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "## [") || strings.HasPrefix(line, "## [Unreleased]") {
			continue
		}
		rest := strings.TrimPrefix(line, "## [")
		end := strings.Index(rest, "]")
		if end < 0 {
			continue
		}
		newest = rest[:end]
		break
	}
	if newest == "" {
		t.Fatal("CHANGELOG.md has no version heading (## [X.Y.Z…])")
	}
	var spec struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Info.Version != newest {
		t.Fatalf("openapi.json info.version = %q, want the CHANGELOG's newest version %q", spec.Info.Version, newest)
	}
}
