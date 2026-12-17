package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// checkingRouterManager answers Check again with what the test gives it, and
// counts the presses.
type checkingRouterManager struct {
	fakeRouterManager
	check   TrustCheck
	err     error
	presses int
}

func (m *checkingRouterManager) CheckAgain(context.Context) (TrustCheck, error) {
	m.presses++
	return m.check, m.err
}

// TestCheckAgainAnswersTheManagersCheck is M5c §3.6 at the route: POST
// /router/repin runs Check again and answers {state, cause}, the cause only
// when there is one. Its audit row keeps the route's name, router.repin, and
// says what the check found.
func TestCheckAgainAnswersTheManagersCheck(t *testing.T) {
	rm := &checkingRouterManager{check: TrustCheck{State: CheckUnconfirmed, Cause: "disagrees"}}
	ts, c, st := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct {
		check  TrustCheck
		body   map[string]any
		detail string
	}{
		{TrustCheck{State: CheckUnconfirmed, Cause: "disagrees"},
			map[string]any{"state": "unconfirmed", "cause": "disagrees"}, "state=unconfirmed cause=disagrees"},
		{TrustCheck{State: CheckMatches}, map[string]any{"state": "matches"}, "state=matches"},
		{TrustCheck{State: CheckChecking}, map[string]any{"state": "checking"}, "state=checking"},
	} {
		rm.check = tc.check
		resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/repin", "")
		if resp.StatusCode != http.StatusOK || !maps.Equal(body, tc.body) {
			t.Errorf("Check again answering %+v = %d %v, want 200 %v", tc.check, resp.StatusCode, body, tc.body)
		}
		rows, err := st.Audit.List(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Action != "router.repin" || rows[0].Detail != tc.detail || rows[0].User != "ajay" {
			t.Errorf("audit rows %+v, want router.repin by ajay with %q", rows, tc.detail)
		}
	}
	if rm.presses != 3 {
		t.Errorf("the manager was asked %d times, want once per press", rm.presses)
	}
}

// TestCheckAgainErrorsReachTheScreen: a Check again that could not run
// answers through launch-safety spec T8's rows, with the manager's words as
// the detail, and writes no audit row.
func TestCheckAgainErrorsReachTheScreen(t *testing.T) {
	rm := &checkingRouterManager{err: errors.New("no router is connected yet")}
	ts, c, st := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/repin", "")
	want := map[string]any{"error": wantRouterFailed, "code": "router", "detail": "no router is connected yet"}
	if resp.StatusCode != http.StatusBadGateway || !maps.Equal(body, want) {
		t.Fatalf("Check again with no router = %d %v, want 502 %v", resp.StatusCode, body, want)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Action == "router.repin" {
			t.Errorf("audit row %+v for a Check again that did not run", row)
		}
	}
}

// TestTheOpenAPIDocumentsCheckAgainsAnswer: the route's 200 names each of
// Check again's states, and nothing else (M5c §3.6, ruling PW-48).
func TestTheOpenAPIDocumentsCheckAgainsAnswer(t *testing.T) {
	var spec struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema struct {
						Ref string `json:"$ref"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []string `json:"enum"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	ref := spec.Paths["/api/v1/router/repin"]["post"].Responses["200"].Content["application/json"].Schema.Ref
	name, ok := strings.CutPrefix(ref, "#/components/schemas/")
	if !ok {
		t.Fatalf("POST /api/v1/router/repin's 200 schema is %q, want a reference to a component", ref)
	}
	got := slices.Sorted(slices.Values(spec.Components.Schemas[name].Properties["state"].Enum))
	want := slices.Sorted(slices.Values([]string{CheckMatches, CheckConfirmed, CheckUnconfirmed,
		CheckBusy, CheckUnreachable, CheckChecking}))
	if len(want) != 6 || !slices.Equal(got, want) {
		t.Errorf("%s's state enum = %q, want %q", name, got, want)
	}
	if _, ok := spec.Components.Schemas[name].Properties["cause"]; !ok {
		t.Errorf("%s has no cause", name)
	}
}

// TestRouterInfoCarriesTheTrustRecord is RouterInfo's JSON, as GET /router
// answers it (M5c §3.4): trust always; the previous fingerprint and the time
// only once a change was confirmed; a cause, a fingerprint and a time only
// when there is one.
func TestRouterInfoCarriesTheTrustRecord(t *testing.T) {
	at := time.Date(2026, 9, 26, 10, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		info RouterInfo
		want map[string]any
		gone []string
	}{
		{"nothing checked, nothing changed", RouterInfo{Trust: TrustInfo{State: TrustOK}},
			map[string]any{"trust": map[string]any{"state": "ok"}},
			[]string{"previousRestFingerprint", "restFingerprintChangedAt"}},
		{"a confirmed change, and the identity unconfirmed since", RouterInfo{
			PreviousRESTFingerprint: "aa11", RESTFingerprintChangedAt: &at,
			Trust: TrustInfo{State: TrustUnconfirmed, Cause: "disagrees", Presented: "cc33", CheckedAt: &at}},
			map[string]any{"previousRestFingerprint": "aa11", "restFingerprintChangedAt": "2026-09-26T10:30:00Z",
				"trust": map[string]any{"state": "unconfirmed", "cause": "disagrees", "presented": "cc33",
					"checkedAt": "2026-09-26T10:30:00Z"}}, nil},
	} {
		b, err := json.Marshal(tc.info)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		for k, v := range tc.want {
			if g, ok := got[k]; !ok || !jsonEqual(g, v) {
				t.Errorf("%s: %s = %v, want %v", tc.name, k, g, v)
			}
		}
		for _, k := range tc.gone {
			if _, ok := got[k]; ok {
				t.Errorf("%s: %s = %v, want it left out", tc.name, k, got[k])
			}
		}
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// TestRouterInfoAlwaysSaysWhetherItIsManaged: the Router screen picks its
// sentence from managed (bench 2026-09-27 finding 35), so the key is on the
// wire in both states. An omitted false would be a missing fact, not a no.
func TestRouterInfoAlwaysSaysWhetherItIsManaged(t *testing.T) {
	for _, managed := range []bool{false, true} {
		b, err := json.Marshal(RouterInfo{Managed: managed})
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if g, ok := got["managed"]; !ok || g != managed {
			t.Errorf("managed = %v (present %v), want %v on the wire", g, ok, managed)
		}
	}
}

// TestRouterInfoAlwaysSaysWhetherTheRouterIsADifferentOne is launch-safety
// spec O1 on the wire. differentRouter is there in both states, for the
// reason managed is: the Router screen and Maintain pick their words from it.
// setUpSerial is there only when there is a serial for Maintain's frozen
// banner to show.
func TestRouterInfoAlwaysSaysWhetherTheRouterIsADifferentOne(t *testing.T) {
	for _, tc := range []struct {
		info   RouterInfo
		serial any // nil: setUpSerial is not on the wire
	}{
		{RouterInfo{}, nil},
		{RouterInfo{DifferentRouter: true}, nil},
		{RouterInfo{DifferentRouter: true, SetUpSerial: "TESTSERIAL013"}, "TESTSERIAL013"},
	} {
		b, err := json.Marshal(tc.info)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if g, ok := got["differentRouter"]; !ok || g != tc.info.DifferentRouter {
			t.Errorf("differentRouter = %v (present %v), want %v on the wire", g, ok, tc.info.DifferentRouter)
		}
		if g := got["setUpSerial"]; g != tc.serial {
			t.Errorf("setUpSerial = %v, want %v", g, tc.serial)
		}
	}
}

// TestOpenAPINamesEveryTrustCause: Check again's cause, as the document
// describes it, names every cause the router trust watch can conclude.
func TestOpenAPINamesEveryTrustCause(t *testing.T) {
	var spec struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Description string `json:"description"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	desc := spec.Components.Schemas["TrustCheck"].Properties["cause"].Description
	causes := []string{"env_configured", "disagrees", "hostkey_changed", "auth_refused", "password_refused",
		"ssh_unreachable", "answer_unreadable"}
	for _, c := range causes {
		if !strings.Contains(desc, c) {
			t.Errorf("TrustCheck's cause, %q, does not name %s", desc, c)
		}
	}
}
