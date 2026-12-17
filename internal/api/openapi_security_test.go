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

// TestOpenAPISecurityMatchesRoutes (docs spec DL6) walks srv.routes the way
// the parity test does and holds every operation's `security` against what
// the server enforces: the five public routes carry none, signed-in reads
// carry the session cookie alone, and signed-in writes carry the session and
// the CSRF header together (auth.CSRF checks every non-GET/HEAD/OPTIONS).
// There is no top-level default security: an operation without its own entry
// reads as public, so the key must be there, explicitly, on every operation —
// an absent key and a present empty array are told apart by reading the raw
// JSON.
func TestOpenAPISecurityMatchesRoutes(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: engine.New(st, engine.Config{}),
		Notify: notify.NewRouter(nullSender{}), Router: &fakeRouterManager{}, InsecureHTTP: true})
	if len(srv.routes) < 90 {
		t.Fatalf("only %d routes registered; the walk must cover the API", len(srv.routes))
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Security json.RawMessage `json:"security"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, rt := range srv.routes {
		op, ok := spec.Paths[rt.pattern][strings.ToLower(rt.method)]
		if !ok {
			t.Errorf("%s %s is not documented", rt.method, rt.pattern)
			continue
		}
		if len(op.Security) == 0 {
			t.Errorf("%s %s has no security entry of its own; with no top-level default it would read as public", rt.method, rt.pattern)
			continue
		}
		var got []map[string][]string
		if err := json.Unmarshal(op.Security, &got); err != nil {
			t.Errorf("%s %s security does not parse: %v", rt.method, rt.pattern, err)
			continue
		}
		want := "[]"
		if rt.auth {
			want = "session"
			if rt.method != "GET" && rt.method != "HEAD" && rt.method != "OPTIONS" {
				want = "session+csrf"
			}
		}
		shape := "malformed"
		switch {
		case len(got) == 0:
			shape = "[]"
		case len(got) == 1 && len(got[0]) == 1 && len(got[0]["session"]) == 0:
			shape = "session"
		case len(got) == 1 && len(got[0]) == 2 && len(got[0]["session"]) == 0 && len(got[0]["csrf"]) == 0:
			shape = "session+csrf"
		}
		if shape != want {
			t.Errorf("%s %s security = %s, want %s", rt.method, rt.pattern, strings.TrimSpace(string(op.Security)), want)
		}
		checked++
	}
	if checked < 90 {
		t.Fatalf("only %d operations checked", checked)
	}
}
