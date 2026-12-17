package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestDriftGetReturnsTheStoredReport(t *testing.T) {
	rec := &fakeReconciler{driftReport: reconcile.DriftReport{
		CheckedAt: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC),
		Items: []reconcile.DriftItem{{Menu: "/ip/firewall/filter", Kind: reconcile.DriftUntagged,
			Fingerprint: "abc", Summary: "Someone added a protection rule outside Amberwall"}},
		Ignores: []reconcile.Ignore{},
		Hash:    "hash-1",
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/drift", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("drift = %d %v", resp.StatusCode, out)
	}
	items, ok := out["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("items = %v", out["items"])
	}
	if out["hash"] != "hash-1" {
		t.Errorf("hash = %v", out["hash"])
	}
}

// TestDriftGetMapsManagerErrorsThroughReconcileError proves the read route
// goes through the same sentinel mapping every other reconcile handler uses
// (Task 20 review: "every manager error in all five handlers goes through
// s.reconcileError"), rather than a bespoke status code of its own.
func TestDriftGetMapsManagerErrorsThroughReconcileError(t *testing.T) {
	rec := &fakeReconciler{driftErr: reconcile.ErrNotManaged}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/drift", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("drift on an unmanaged router = %d %v, want 409", resp.StatusCode, out)
	}
}

func TestDriftCheckIsAuditedAndReturnsFreshReport(t *testing.T) {
	rec := &fakeReconciler{driftReport: reconcile.DriftReport{Hash: "fresh", Items: []reconcile.DriftItem{}, Ignores: []reconcile.Ignore{}}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/check", "")
	if resp.StatusCode != http.StatusOK || out["hash"] != "fresh" {
		t.Fatalf("check = %d %v", resp.StatusCode, out)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "drift.check" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

func TestDriftReassertReachesTheManagerWithTheFlagAndIsAudited(t *testing.T) {
	rec := &fakeReconciler{reassertDraft: reconcile.DraftInfo{Source: "reassert"}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/reassert", `{"removeAdditions":true}`)
	if resp.StatusCode != http.StatusOK || out["source"] != "reassert" {
		t.Fatalf("reassert = %d %v", resp.StatusCode, out)
	}
	if !rec.reassertFlag {
		t.Error("removeAdditions must reach the manager")
	}
	if rec.reassertUser != "ajay" {
		t.Errorf("reassert user = %q", rec.reassertUser)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "drift.reassert" || entries[0].Detail != "removeAdditions=true" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

// TestDriftReassertDefaultsRemoveAdditionsFalseWithNoBody proves an empty
// body (a plain "put it back" click, box unticked) never reaches readJSON at
// all — it must not turn into a 400 for the ordinary case.
func TestDriftReassertDefaultsRemoveAdditionsFalseWithNoBody(t *testing.T) {
	rec := &fakeReconciler{reassertDraft: reconcile.DraftInfo{Source: "reassert"}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/reassert", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reassert with no body = %d %v", resp.StatusCode, out)
	}
	if rec.reassertFlag {
		t.Error("removeAdditions must default to false with no body")
	}
}

// "Finish these changes" (M5b spec §6.5) reaches the manager as the signed-in
// user, answers with the draft, and is audited.
func TestDriftFinishReachesTheManagerAndIsAudited(t *testing.T) {
	rec := &fakeReconciler{finishDraft: reconcile.DraftInfo{Source: "finish"}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/finish", "")
	if resp.StatusCode != http.StatusOK || out["source"] != "finish" {
		t.Fatalf("finish = %d %v", resp.StatusCode, out)
	}
	if rec.finishUser != "ajay" {
		t.Errorf("finish user = %q, want ajay", rec.finishUser)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "drift.finish" || entries[0].Detail != "" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

// Finish refuses with a 409 in words the household can act on (M5b spec
// §6.5), and a refused Finish is not audited.
func TestDriftFinishRefusalsAre409(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{reconcile.ErrDraftPending, "You have a change waiting for review. Applying it will finish these too."},
		{reconcile.ErrApplyInProgress, "a change is already being applied"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			rec := &fakeReconciler{finishErr: tc.err}
			ts, c, st := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/finish", "")
			if resp.StatusCode != http.StatusConflict || out["error"] != tc.want {
				t.Fatalf("finish = %d %v, want 409 %q", resp.StatusCode, out, tc.want)
			}
			entries, err := st.Audit.List(context.Background(), 5)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if e.Action == "drift.finish" {
					t.Errorf("a refused Finish was audited: %+v", e)
				}
			}
		})
	}
}

// Finish needs a session and the CSRF token (M5b spec §6.5), and a refused
// request never reaches the manager.
func TestDriftFinishNeedsASessionAndTheCSRFToken(t *testing.T) {
	rec := &fakeReconciler{finishDraft: reconcile.DraftInfo{Source: "finish"}}
	ts, c, _ := testServerWithReconciler(t, rec)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/finish", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("finish with no session = %d %v, want 401", resp.StatusCode, out)
	}
	setupAndLogin(t, c, ts.URL)
	req, err := http.NewRequest("POST", ts.URL+"/api/v1/drift/finish", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = c.Do(req) // no X-CSRF-Token
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("finish without the CSRF token = %d, want 403", resp.StatusCode)
	}
	if rec.finishCalls != 0 {
		t.Errorf("the manager was reached %d times, want never", rec.finishCalls)
	}
}

func TestDriftIgnoreCreatesAndAudits(t *testing.T) {
	rec := &fakeReconciler{ignoreID: 7}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/ignore",
		`{"menu":"/ip/firewall/filter","fingerprint":"abc","note":"my VPN box needs it"}`)
	if resp.StatusCode != http.StatusCreated || out["id"] != float64(7) {
		t.Fatalf("ignore = %d %v", resp.StatusCode, out)
	}
	if rec.ignoreMenu != "/ip/firewall/filter" || rec.ignoreFP != "abc" || rec.ignoreNote != "my VPN box needs it" {
		t.Errorf("ignore call = %+v", rec)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "drift.ignore" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

// TestDriftIgnoreWithoutAKeyOrFingerprintIs400 is the controller's ruling
// (Task 20 review, defect 2): the brief's handler let a bare manager error
// ("reconcile: ...") reach the client. The handler now validates the
// request itself and answers with a plain sentence, never reaching the
// manager — and never a Go-style "reconcile:" prefix — for a malformed
// request.
func TestDriftIgnoreWithoutAKeyOrFingerprintIs400(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/ignore", `{"menu":"/ip/firewall/filter"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ignore without key/fingerprint = %d %v", resp.StatusCode, out)
	}
	if msg, _ := out["error"].(string); msg != "choose what to ignore: a menu and either a key or a fingerprint" {
		t.Errorf("error = %q", msg)
	}
	if rec.ignoreMenu != "" {
		t.Error("a malformed request must never reach the manager")
	}
}

// TestDriftIgnoreWithoutAMenuIs400 is the same validation's other half.
func TestDriftIgnoreWithoutAMenuIs400(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/drift/ignore", `{"fingerprint":"abc"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ignore without a menu = %d %v", resp.StatusCode, out)
	}
	if rec.ignoreMenu != "" && rec.ignoreFP != "" {
		t.Error("a malformed request must never reach the manager")
	}
}

func TestDriftUnignoreIsNoContentAndAudited(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "DELETE", ts.URL+"/api/v1/drift/ignore/7", "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("unignore = %d", resp.StatusCode)
	}
	if rec.unignoreID != 7 {
		t.Errorf("unignore id = %d, want 7", rec.unignoreID)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "drift.unignore" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

// captureSender records notification sends, for
// TestReconcileAlarmEventReachesNotifyAndSSE.
type captureSender struct{ ch chan notify.Message }

func (c *captureSender) Send(_ context.Context, _ string, m notify.Message) error {
	c.ch <- m
	return nil
}

// TestReconcileAlarmEventReachesNotifyAndSSE is fix round 1, item 3: before
// this, Run's reconcile-event branch republished every event verbatim under
// its own name, with no special handling for "alarms" the way the engine
// branch has always had — so a manager-raised alarm (config_drift,
// apply_failed) could reach neither a notification channel nor be recognised
// as a real, dispatchable alarm on the SSE stream. Manager.raise (mirroring
// engine.raise) is what actually emits this shape; this test drives it from
// the reconcile side of Run directly, the same way TestReconcileEventsReachTheStream
// (apply_test.go) drives the "apply" case, so it does not depend on the
// manager's own alarm logic under test elsewhere.
func TestReconcileAlarmEventReachesNotifyAndSSE(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sender := &captureSender{ch: make(chan notify.Message, 4)}
	rec := &fakeReconciler{events: make(chan reconcile.Event, 4)}
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: engine.New(st, engine.Config{}),
		Notify: notify.NewRouter(sender), Router: &fakeRouterManager{}, Reconcile: rec, InsecureHTTP: true})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	registerServer(t, ts, srv)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar}
	setupAndLogin(t, c, ts.URL)
	// config_drift defaults to notify, so a channel with no explicit routing
	// override already receives it.
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		`{"name":"phone","url":"ntfy://ntfy.sh/aw-test"}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel = %d", resp.StatusCode)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)

	req, err := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	for i := 0; i < 3; i++ { // skip the greeting status event's two lines + blank
		if _, err := br.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}

	rec.events <- reconcile.Event{Name: "alarms", Data: store.Alarm{
		ID: 1, Type: "config_drift", State: "new", DedupeKey: "h1",
		Payload: json.RawMessage(`{"count":"1","summary":"Someone added a protection rule outside Amberwall"}`),
	}}

	select {
	case m := <-sender.ch:
		if m.AlarmType != "config_drift" || m.Title != "Someone changed your router outside Amberwall" {
			t.Fatalf("notification = %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the reconcile alarm never reached the notifier")
	}

	deadline := time.Now().Add(3 * time.Second)
	saw := ""
	for time.Now().Before(deadline) && !strings.Contains(saw, `"type":"config_drift"`) {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		saw += line
	}
	if !strings.Contains(saw, "event: alarms") || !strings.Contains(saw, `"type":"config_drift"`) {
		t.Fatalf("stream = %q", saw)
	}
}
