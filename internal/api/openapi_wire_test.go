package api

// F11 (final review): the 415 list is derived from the wire, both ways —
// every mutating route that answers 415 to a signed-in, CSRF-correct,
// non-JSON request documents it, and every route that documents 415 answers
// it on the wire. The hand-copied list this replaces could not fail when a
// JSON-reading route stopped answering or a non-reading route started
// claiming to. Serve always wires a Takeover (serve.go does), so the walk
// runs against a stub: the three takeover routes that take no body walk
// straight into it, and on a nil interface they would close the connection.

import (
	"context"
	"encoding/json"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// stubTakeover is the Takeover the walk aims at. No walk request reaches
// these methods with a body read first — the 415 answer precedes every one
// of them — so each answers the plainest wrong-state error and the walk only
// needs the response to be *a* response.
type stubTakeover struct{}

func (stubTakeover) Status(context.Context) (takeover.Status, error) {
	return takeover.Status{}, takeover.ErrWrongState
}
func (stubTakeover) Start(context.Context, string, takeover.StartRequest) (takeover.Status, error) {
	return takeover.Status{}, takeover.ErrWrongState
}
func (stubTakeover) PutIntent(context.Context, string, string) (takeover.Status, error) {
	return takeover.Status{}, takeover.ErrInvalidIntent
}
func (stubTakeover) RestoreSaved(context.Context, string) (takeover.Status, error) {
	return takeover.Status{}, takeover.ErrWrongState
}
func (stubTakeover) AcceptUntested(context.Context, string) (takeover.Status, error) {
	return takeover.Status{}, takeover.ErrUntestedNotAccepted
}
func (stubTakeover) Review(context.Context, string, string) (takeover.ReviewResult, error) {
	return takeover.ReviewResult{}, takeover.ErrWrongState
}
func (stubTakeover) Confirm(context.Context, string, string, string, bool) error {
	return takeover.ErrWrongState
}
func (stubTakeover) Recover(context.Context, string, int64, string, string) (takeover.Status, error) {
	return takeover.Status{}, takeover.ErrWrongState
}
func (stubTakeover) Abandon(context.Context, string) error { return takeover.ErrWrongState }
func (stubTakeover) Close(context.Context, int64) error    { return takeover.ErrWrongState }
func (stubTakeover) Snapshot(context.Context, int64, string) ([]byte, string, error) {
	return nil, "", reconcile.ErrNotManaged
}
func (stubTakeover) Events() <-chan reconcile.Event { return nil }

// TestOpenAPIDocumentsWhatTheWireAnswers415 walks every mutating route with
// a signed-in session, the CSRF header, and a text/plain body, and requires
// the 415 answers and the 415 documents to be the same set of routes.
func TestOpenAPIDocumentsWhatTheWireAnswers415(t *testing.T) {
	ts, c, _, srv := newTestServer(t)
	srv.cfg.Takeover = stubTakeover{}
	setupAndLogin(t, c, ts.URL)
	var spec struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Ref         string `json:"$ref"`
				Description string `json:"description"`
			} `json:"responses"`
		} `json:"paths"`
		Components struct {
			Responses map[string]struct {
				Description string `json:"description"`
			} `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	sub := strings.NewReplacer("{id}", "1", "{key}", "x", "{which}", "export")
	var answers, documents []string
	for _, rt := range srv.routes {
		if rt.method == http.MethodGet || rt.method == http.MethodHead || rt.method == http.MethodOptions {
			continue
		}
		key := rt.method + " " + rt.pattern
		// Skipping logout: signing out mid-walk would 401 every later
		// request. It takes no body and documents no 415.
		if rt.pattern == "/api/v1/auth/logout" {
			continue
		}
		if _, documented := spec.Paths[rt.pattern][strings.ToLower(rt.method)].Responses["415"]; documented {
			documents = append(documents, key)
		}
		req, _ := http.NewRequest(rt.method, ts.URL+sub.Replace(rt.pattern), strings.NewReader("{}"))
		req.Header.Set("Content-Type", "text/plain")
		u, _ := neturl.Parse(ts.URL)
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == auth.CSRFCookie {
				req.Header.Set("X-CSRF-Token", ck.Value)
			}
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("%s: transport error: %v", key, err)
			continue
		}
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			t.Fatalf("%s: the walk was signed out mid-way", key)
		}
		if resp.StatusCode == http.StatusUnsupportedMediaType {
			answers = append(answers, key)
		}
	}
	sort.Strings(answers)
	sort.Strings(documents)
	in := func(list []string, k string) bool {
		for _, x := range list {
			if x == k {
				return true
			}
		}
		return false
	}
	t.Logf("the wire answers 415 on %d routes; the document lists %d", len(answers), len(documents))
	for _, k := range answers {
		if !in(documents, k) {
			t.Errorf("%s answers 415 but documents none", k)
		}
	}
	checkedCodes := 0
	for _, k := range documents {
		if !in(answers, k) {
			t.Errorf("%s documents 415 but did not answer it on the wire", k)
		}
		// V-a2 (the first half's follow-up): every documented 415 names its
		// code. F11's rewrite deleted that check from the launch test though
		// its comment still claimed it, and the wire-derived set here is the
		// right place: these are exactly the routes that answer it.
		method, pattern, _ := strings.Cut(k, " ")
		resp := spec.Paths[pattern][strings.ToLower(method)].Responses["415"]
		words := resp.Description
		if name := strings.TrimPrefix(resp.Ref, "#/components/responses/"); name != "" {
			words = spec.Components.Responses[name].Description
		}
		if !strings.Contains(words, "content-type") {
			t.Errorf("%s documents 415 without the content-type code (%q)", k, words)
		}
		checkedCodes++
	}
	if checkedCodes < 37 {
		t.Fatalf("checked the code on only %d documented 415s; too few to be the API (37 at 64c4569)", checkedCodes)
	}
}
