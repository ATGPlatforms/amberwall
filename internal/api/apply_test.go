package api

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

func TestPreviewReturnsThePlanTheUserConfirms(t *testing.T) {
	rec := &fakeReconciler{preview: reconcile.Preview{
		OpCount:   2,
		Lines:     []reconcile.Line{{Text: "Change address handout 'Home': addresses now last 12h", Detail: "/ip/dhcp-server set …", Kind: "set"}},
		Ops:       []string{"/ip/dhcp-server set aw:net:main:dhcp lease-time=12h"},
		Findings:  []reconcile.Finding{{Level: "risky", Rule: "host-dhcp-range", Message: "devices have to ask for a new address"}},
		Guard:     reconcile.GuardSafeMode,
		GuardText: "Protected by safe mode — if anything goes wrong, the router undoes every change by itself.",
		LiveHash:  "abc123",
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/preview", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("preview = %d %v", resp.StatusCode, out)
	}
	if out["opCount"] != float64(2) || out["liveHash"] != "abc123" || out["guard"] != "safe-mode" {
		t.Fatalf("body = %v", out)
	}
	findings := out["findings"].([]any)
	if len(findings) != 1 || findings[0].(map[string]any)["level"] != "risky" {
		t.Errorf("findings = %v", findings)
	}
}

func TestPreviewWithoutADraftIs404(t *testing.T) {
	rec := &fakeReconciler{previewErr: reconcile.ErrNoDraft}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/preview", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("preview = %d, want 404", resp.StatusCode)
	}
}

func TestApplyIsAcceptedAndAudited(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/apply", `{"liveHash":"abc123","force":false}`)
	if resp.StatusCode != http.StatusAccepted || out["started"] != true {
		t.Fatalf("apply = %d %v", resp.StatusCode, out)
	}
	if rec.applyHash != "abc123" || rec.applyForce || rec.applyUser != "ajay" {
		t.Errorf("apply args = %q %v %q", rec.applyHash, rec.applyForce, rec.applyUser)
	}
	entries, _ := st.Audit.List(context.Background(), 5)
	if len(entries) == 0 || entries[0].Action != "apply.start" || !strings.Contains(entries[0].Detail, "abc123") {
		t.Fatalf("audit = %+v", entries)
	}
}

func TestApplyWithAStaleHashIs409(t *testing.T) {
	rec := &fakeReconciler{applyErr: reconcile.ErrStaleHash}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/apply", `{"liveHash":"stale"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply = %d %v", resp.StatusCode, out)
	}
	if !strings.Contains(out["error"].(string), "review it again") {
		t.Errorf("error = %v, want plain-language copy telling the user to re-check", out)
	}
}

func TestApplyWhileOneIsRunningIs409(t *testing.T) {
	rec := &fakeReconciler{applyErr: reconcile.ErrApplyInProgress}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/apply", `{}`); resp.StatusCode != http.StatusConflict {
		t.Fatalf("second apply = %d, want 409", resp.StatusCode)
	}
}

func TestApplyTooLargeIs409AndNamesTheSize(t *testing.T) {
	rec := &fakeReconciler{applyErr: reconcile.ErrTooLarge}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/apply", `{}`)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(out["error"].(string), "too large") {
		t.Fatalf("apply = %d %v", resp.StatusCode, out)
	}
}

// TestOwnershipRefusalsAnswer409WithTheirCodes is launch-safety spec O1 at
// the routes: ErrDifferentRouter answers 409 with the spec's sentence and the
// code "different-router", and ErrNotManaged's 409 keeps its sentence and
// gains the code "not-managed". The code is how a screen tells the two apart:
// a different router keeps the pending change, frozen, for the router
// Amberwall set up.
func TestOwnershipRefusalsAnswer409WithTheirCodes(t *testing.T) {
	const different = "This isn't the router Amberwall set up, so Amberwall only reads from it. " +
		"To manage it, set it up from scratch, or adopt it on Maintain. Your settings are kept."
	for _, tc := range []struct {
		name, path, body string
		rec              *fakeReconciler
		code, error      string
	}{
		{"a review, on a different router", "/api/v1/draft/preview", "",
			&fakeReconciler{previewErr: reconcile.ErrDifferentRouter}, "different-router", different},
		{"an apply, on a different router", "/api/v1/draft/apply", `{"liveHash":"abc123"}`,
			&fakeReconciler{applyErr: reconcile.ErrDifferentRouter}, "different-router", different},
		{"a drift check, on a router Amberwall does not manage", "/api/v1/drift/check", "",
			&fakeReconciler{checkErr: reconcile.ErrNotManaged}, "not-managed", "this router is not managed by Amberwall yet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, _ := testServerWithReconciler(t, tc.rec)
			setupAndLogin(t, c, ts.URL)
			resp, out := doJSON(t, c, "POST", ts.URL+tc.path, tc.body)
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("%s = %d %v, want 409", tc.path, resp.StatusCode, out)
			}
			if out["code"] != tc.code || out["error"] != tc.error {
				t.Errorf("body = %v, want code %q and error %q", out, tc.code, tc.error)
			}
		})
	}
}

func TestApplyCurrentReportsTheRunningApply(t *testing.T) {
	rec := &fakeReconciler{state: reconcile.ApplyState{Running: true, Version: 3,
		Progress: reconcile.Progress{Phase: "op", Index: 2, Total: 5, Op: "/ip/dhcp-server set …"}}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/apply/current", "")
	if resp.StatusCode != http.StatusOK || out["running"] != true {
		t.Fatalf("current = %d %v", resp.StatusCode, out)
	}
	p := out["progress"].(map[string]any)
	if p["phase"] != "op" || p["index"] != float64(2) || p["total"] != float64(5) {
		t.Errorf("progress = %v", p)
	}
}

// TestApplyCurrentReturnsTheMaskedPlaceholderForAFailedOpsSecret is I1
// (whole-branch review): GET /apply/current hands the whole ApplyState back
// verbatim, with no audit row, unlike the two other places the API
// deliberately reveals a secret (the intent export and the router export).
// The manager masks FailedOp.Props at construction — pinned directly by
// internal/reconcile's own TestFailedOpMasksWriteOnlyPropertiesAtConstruction
// — and this is the paired HTTP-contract test that the wire format really
// does carry the masked placeholder through to the JSON body.
func TestApplyCurrentReturnsTheMaskedPlaceholderForAFailedOpsSecret(t *testing.T) {
	rec := &fakeReconciler{state: reconcile.ApplyState{Result: &reconcile.Result{
		OK: false, Error: "the router rejected the change",
		FailedOp: &reconcile.Op{Kind: reconcile.OpSet, Menu: "/interface/wifi/security", Ref: "aw:wifi:sec:home",
			Props: map[string]string{"passphrase": "***", "authentication-types": "wpa2-psk"}},
	}}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/apply/current", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply/current = %d %v", resp.StatusCode, out)
	}
	result, ok := out["result"].(map[string]any)
	if !ok {
		t.Fatalf("result = %v", out["result"])
	}
	failedOp, ok := result["failedOp"].(map[string]any)
	if !ok {
		t.Fatalf("failedOp = %v", result["failedOp"])
	}
	props, ok := failedOp["props"].(map[string]any)
	if !ok {
		t.Fatalf("props = %v", failedOp["props"])
	}
	if props["passphrase"] != "***" {
		t.Errorf("props[passphrase] = %v, want the masked placeholder", props["passphrase"])
	}
	if props["authentication-types"] != "wpa2-psk" {
		t.Errorf("a non-secret prop must survive: %v", props)
	}
}

func TestReconcileEventsReachTheStream(t *testing.T) {
	rec := &fakeReconciler{events: make(chan reconcile.Event, 4)}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serverOf(t, ts).Run(ctx) // the same loop serve runs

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
	// skip the greeting status event
	for i := 0; i < 3; i++ {
		if _, err := br.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	rec.events <- reconcile.Event{Name: "apply", Data: reconcile.Progress{Phase: "op", Index: 1, Total: 3}}
	deadline := time.Now().Add(3 * time.Second)
	saw := ""
	// Wait for the payload line, not just "event: apply": the two arrive as
	// separate lines from one Write on the server side, but bufio.ReadString
	// returns one line at a time, so stopping as soon as "event: apply" shows
	// up would exit before its paired "data: " line is ever read.
	for time.Now().Before(deadline) && !strings.Contains(saw, `"phase":"op"`) {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		saw += line
	}
	if !strings.Contains(saw, "event: apply") || !strings.Contains(saw, `"phase":"op"`) {
		t.Fatalf("stream = %q", saw)
	}
}

// TestApplyFatalFindingIs409 is the controller ruling for the fatal-finding
// refusal (manager_apply.go's StartApply, when Predict finds a fatal issue
// under the strict/unguarded profile): it must come back 409 with the
// finding's own message, never the generic 502 a plain unwrapped error would
// have fallen through to before this task wrapped it in ErrFatalFinding.
func TestApplyFatalFindingIs409(t *testing.T) {
	rec := &fakeReconciler{applyErr: reconcile.ErrFatalFinding}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/apply", `{}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply = %d %v, want 409", resp.StatusCode, out)
	}
	if !strings.Contains(out["error"].(string), "lock Amberwall out") {
		t.Errorf("error = %v, want the fatal-finding refusal text", out)
	}
}

// TestApplyRestorePendingIs409WithoutThePackagePrefix is fix round 1, item 3
// (Task 15 review): reconcileError forwarded ErrRestorePending's Error()
// verbatim, so the "reconcile: " prefix — there so the sentinel reads like a
// normal Go error value when logged or wrapped — leaked into the message an
// alert shows the user. The body must read as a plain sentence, never a Go
// package name.
func TestApplyRestorePendingIs409WithoutThePackagePrefix(t *testing.T) {
	rec := &fakeReconciler{applyErr: reconcile.ErrRestorePending}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/draft/apply", `{}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("apply = %d %v, want 409", resp.StatusCode, out)
	}
	msg, _ := out["error"].(string)
	if !strings.HasPrefix(msg, "a restore") {
		t.Errorf("error = %q, want it to start with %q (no \"reconcile: \" package prefix)", msg, "a restore")
	}
}

// TestApplyCurrentServesNoSecret is S5 of the launch-safety spec. GET
// /api/v1/apply/current hands the last write's outcome to every signed-in
// browser, with no reveal step and no audit row. A real Manager publishes what
// a write that held the apply lock reported, and here that is router text
// with a passphrase cut off mid-value: the body holds no part of it.
func TestApplyCurrentServesNoSecret(t *testing.T) {
	var m *reconcile.Manager
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
		m = reconcile.NewManager(reconcile.ManagerConfig{Store: cfg.Store})
		cfg.Reconcile = m
	})
	setupAndLogin(t, c, ts.URL)
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	// The passphrase's last word is not "words", which a warning's own key is.
	const said = `the router said: add name=aw-home passphrase="two pears`
	release(reconcile.Result{Error: said, Warnings: []reconcile.Warning{{Words: said, Detail: said}}})
	resp, err := c.Get(ts.URL + "/api/v1/apply/current")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply/current = %d %s", resp.StatusCode, body)
	}
	for _, part := range []string{"two pears", `\"two`, "pears"} {
		if strings.Contains(body, part) {
			t.Errorf("the body holds %q: %s", part, body)
		}
	}
	// The error, the warning's words and detail, and the progress message: all
	// four are served.
	if n := strings.Count(body, "passphrase=••••••••"); n != 4 {
		t.Errorf("the body has %d masked passphrases, want 4 (the error, the warning's words and detail, "+
			"the progress): %s", n, body)
	}
}
