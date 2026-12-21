package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

func TestStartTakeoverReturnsWhatWeFound(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StatePreflight,
		Facts: &takeover.Preflight{Board: "hAP ax^3", Version: "7.24.1",
			Hardware:          intent.Hardware{Board: "hAP ax^3", Ports: []string{"ether1", "ether2"}},
			ManagementFromWan: true},
		Intent: "schemaVersion: 2\n"}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover",
		`{"host":"192.168.88.1","user":"admin","password":"label-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start = %d %v", resp.StatusCode, out)
	}
	facts := out["facts"].(map[string]any)
	if facts["managementFromWan"] != true {
		t.Fatalf("facts = %v", facts)
	}
	if tk.startReq.Password != "label-password" {
		t.Error("the admin password must reach the job")
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.start" {
		t.Fatalf("audit = %+v", rows)
	}
	// The typed password must never be echoed back or written to the audit row.
	if strings.Contains(rows[0].Detail, "label-password") {
		t.Error("the audit detail must not carry the router's admin password")
	}
}

func TestGetTakeoverIsTheCatchUpEndpoint(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StateRunning,
		Step: takeover.StepWait, Messages: []takeover.Progress{{Step: takeover.StepReset, Status: "ok"}}}}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/takeover", "")
	if resp.StatusCode != http.StatusOK || out["state"] != "running" || out["step"] != "wait" {
		t.Fatalf("get = %d %v", resp.StatusCode, out)
	}
	if len(out["messages"].([]any)) != 1 {
		t.Error("the progress log must be replayable: a client that reconnects after the reset has missed every event")
	}
}

// P11: the wizard has to tell its own job's progress from another tab's, so the
// row id rides the status and every message on it, under the names a browser
// reads. The SSE payload is the same takeover.Progress through the same encoder
// (hub.publish), so the field name proved here is the field name on the stream.
func TestTakeoverStatusNamesTheJobOnTheWire(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{ID: 42, Active: true, State: takeover.StateRunning,
		Step:     takeover.StepWait,
		Messages: []takeover.Progress{{JobID: 42, Step: takeover.StepReset, Status: "ok"}}}}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/takeover", "")
	if resp.StatusCode != http.StatusOK || out["id"] != float64(42) {
		t.Fatalf("get = %d, id = %v, want 200 and the job's row id", resp.StatusCode, out["id"])
	}
	msgs, ok := out["messages"].([]any)
	if !ok || len(msgs) != 1 || msgs[0].(map[string]any)["jobId"] != float64(42) {
		t.Errorf("messages = %v, want one carrying jobId 42", out["messages"])
	}
}

func TestConfirmIs202AndAudited(t *testing.T) {
	tk := &fakeTakeover{}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/confirm", `{"phrase":"take over"}`)
	if resp.StatusCode != http.StatusAccepted || out["started"] != true {
		t.Fatalf("confirm = %d %v", resp.StatusCode, out)
	}
	if tk.phrase != "take over" {
		t.Errorf("phrase = %q", tk.phrase)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Action != "takeover.confirm" {
		t.Fatalf("audit = %+v", rows)
	}
}

func TestConfirmWithTheWrongPhraseIs400(t *testing.T) {
	tk := &fakeTakeover{confirmErr: takeover.ErrWrongPhrase}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/confirm", `{"phrase":"yes"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("confirm = %d", resp.StatusCode)
	}
	if !strings.Contains(out["error"].(string), "confirmation phrase") {
		t.Errorf("error = %v, want the plain reason", out["error"])
	}
	if strings.Contains(out["error"].(string), "takeover:") {
		t.Error("the package prefix must be stripped, as reconcile's errors already are")
	}
}

// TestConfirmWithoutTheWifiTickIs409 is launch-safety spec T7's API row: the
// confirm body's wifiAcknowledged reaches Confirm, and a body without it
// reads as not ticked; ErrWifiNotAcknowledged answers 409 with the spec's
// sentence and the code wifi-not-acknowledged, and nothing else.
func TestConfirmWithoutTheWifiTickIs409(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"phrase":"take over","wifiAcknowledged":true}`, true},
		{`{"phrase":"take over"}`, false},
	} {
		tk := &fakeTakeover{}
		ts, c, _ := testServerWithTakeover(t, tk)
		setupAndLogin(t, c, ts.URL)
		if resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/confirm", tc.body); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("confirm %s = %d %v", tc.body, resp.StatusCode, out)
		}
		if tk.wifiAcknowledged != tc.want {
			t.Errorf("confirm %s reached Confirm ticked %v, want %v", tc.body, tk.wifiAcknowledged, tc.want)
		}
	}
	tk := &fakeTakeover{confirmErr: takeover.ErrWifiNotAcknowledged}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/confirm", `{"phrase":"take over","wifiAcknowledged":false}`)
	const sentence = "Tick the box to say you'll reconnect the computer running Amberwall to the new Wi-Fi."
	if resp.StatusCode != http.StatusConflict || len(out) != 2 || out["error"] != sentence || out["code"] != "wifi-not-acknowledged" {
		t.Errorf("confirm = %d %v, want 409 {error: %q, code: wifi-not-acknowledged}", resp.StatusCode, out, sentence)
	}
}

// TestConfirmAfterTheReviewExpiredIs409 is launch-safety spec T3's API row:
// ErrReviewExpired answers 409 with the spec's sentence and the code
// review-expired, and nothing else.
func TestConfirmAfterTheReviewExpiredIs409(t *testing.T) {
	tk := &fakeTakeover{confirmErr: takeover.ErrReviewExpired}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/confirm", `{"phrase":"take over"}`)
	const sentence = "This review has expired. Check it again."
	if resp.StatusCode != http.StatusConflict || len(out) != 2 || out["error"] != sentence || out["code"] != "review-expired" {
		t.Errorf("confirm = %d %v, want 409 {error: %q, code: review-expired}", resp.StatusCode, out, sentence)
	}
}

// TestTakeoverRecoverNotAnsweringYetIs409: a retry that holds two sign-ins for
// a router answering neither answers 409 with its own sentence and the code
// router-not-answering, and nothing else.
func TestTakeoverRecoverNotAnsweringYetIs409(t *testing.T) {
	tk := &fakeTakeover{recoverErr: takeover.ErrNotAnsweringYet}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/recover", `{"jobId":1,"action":"retry"}`)
	const sentence = "The router isn't answering yet, so Amberwall can't tell which sign-in it takes. Give it another minute, then press Check again."
	if resp.StatusCode != http.StatusConflict || len(out) != 2 || out["error"] != sentence || out["code"] != "router-not-answering" {
		t.Errorf("recover = %d %v, want 409 {error: %q, code: router-not-answering}", resp.StatusCode, out, sentence)
	}
}

func TestTakeoverErrorsMapToStatuses(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{takeover.ErrJobActive, http.StatusConflict},
		{takeover.ErrNoJob, http.StatusNotFound},
		{takeover.ErrWrongState, http.StatusConflict},
		{takeover.ErrNeedPassword, http.StatusConflict},
		{reconcile.ErrApplyInProgress, http.StatusConflict},
	} {
		tk := &fakeTakeover{reviewErr: tc.err}
		ts, c, _ := testServerWithTakeover(t, tk)
		setupAndLogin(t, c, ts.URL)
		if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/review", ""); resp.StatusCode != tc.want {
			t.Errorf("%v = %d, want %d", tc.err, resp.StatusCode, tc.want)
		}
	}
}

// TestTakeoverErrorReconcilePrefixIsStrippedToo covers a case
// TestTakeoverErrorsMapToStatuses only checks the status code for:
// reconcile.ErrApplyInProgress reaches takeoverError carrying reconcile's own
// "reconcile: " prefix, not takeover's, because Confirm and Review both take
// reconcile's apply lock directly. clientTakeoverMessage strips both, so the
// jargon-strip rule reconcileError already follows holds for a route in this
// package too.
func TestTakeoverErrorReconcilePrefixIsStrippedToo(t *testing.T) {
	tk := &fakeTakeover{reviewErr: reconcile.ErrApplyInProgress}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/review", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("review = %d", resp.StatusCode)
	}
	if msg := out["error"].(string); strings.Contains(msg, "reconcile:") || strings.Contains(msg, "takeover:") {
		t.Errorf("error = %q, want the package prefix stripped", msg)
	}
}

// TestStartTakeoverWithABlockerAuditsWithoutABoard covers the preflight
// path TestStartTakeoverReturnsWhatWeFound does not: a router Start refuses
// (RouterOS too old, device-mode home, a gate) is still written
// down and still answered 200 (see Job.Start), but its Status carries no
// Facts at all — boardOf must not panic on that nil, and the audit detail
// simply names no board.
func TestStartTakeoverWithABlockerAuditsWithoutABoard(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StatePreflight,
		Error: "not-enough-memory"}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover",
		`{"host":"192.168.88.1","user":"admin","password":"label-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start = %d", resp.StatusCode)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.start" {
		t.Fatalf("audit = %+v", rows)
	}
	if !strings.Contains(rows[0].Detail, "board=") || strings.Contains(rows[0].Detail, "label-password") {
		t.Errorf("detail = %q", rows[0].Detail)
	}
}

// TestTheStartAuditNamesTheBoard: the router's own text, clipped, and empty
// for a Start that found no facts (Any MikroTik spec D3).
func TestTheStartAuditNamesTheBoard(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StatePreflight,
		Facts: &takeover.Preflight{Board: strings.Repeat("B", 200)}}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover",
		`{"host":"192.168.88.1","user":"admin","password":"label-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start = %d", resp.StatusCode)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.start" {
		t.Fatalf("audit = %+v", rows)
	}
	auditRow := rows[0].Detail
	if !strings.Contains(auditRow, "board=BBBB") || strings.Contains(auditRow, "profile=") {
		t.Errorf("audit = %q", auditRow)
	}
	// And clipped: the board's 200 characters reach the row as clipForAudit's
	// own bound (64), not in full.
	if !strings.Contains(auditRow, "board="+strings.Repeat("B", auditClipLen)) ||
		strings.Contains(auditRow, strings.Repeat("B", 200)) {
		t.Errorf("audit = %q, want the board clipped to %d characters", auditRow, auditClipLen)
	}
}

// TestTakeoverAcceptUntestedAnswersStatusAndIsAudited is the tick route's
// API row (Any MikroTik spec D3): POST with no body answers 200 and the
// Status, and its audit line names the board, clipped like the start
// route's. The untested refusal Review and Confirm raise reaches a client
// as 409 with the sentence and its own code, so the wizard can tell it
// apart from every other conflict.
func TestTakeoverAcceptUntestedAnswersStatusAndIsAudited(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StatePreflight,
		Facts: &takeover.Preflight{Board: strings.Repeat("B", 200)}}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/accept-untested", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("accept-untested = %d", resp.StatusCode)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.accept_untested" {
		t.Fatalf("audit = %+v", rows)
	}
	// The board is the router's own text: clipped to clipForAudit's own
	// bound, never in full.
	if !strings.Contains(rows[0].Detail, "board="+strings.Repeat("B", auditClipLen)) ||
		strings.Contains(rows[0].Detail, strings.Repeat("B", 200)) {
		t.Errorf("audit = %q, want the board clipped to %d characters", rows[0].Detail, auditClipLen)
	}
	// The refusal itself, at Review: 409 with the sentence and the code
	// untested-not-accepted.
	tr := &fakeTakeover{reviewErr: takeover.ErrUntestedNotAccepted}
	ts2, c2, _ := testServerWithTakeover(t, tr)
	setupAndLogin(t, c2, ts2.URL)
	resp2, out := doJSON(t, c2, "POST", ts2.URL+"/api/v1/takeover/review", "")
	const sentence = "Amberwall hasn't been tested on this model. Tick the box that says you understand, then try again."
	if resp2.StatusCode != http.StatusConflict || len(out) != 2 || out["error"] != sentence || out["code"] != "untested-not-accepted" {
		t.Errorf("review = %d %v, want 409 {error: %q, code: untested-not-accepted}", resp2.StatusCode, out, sentence)
	}
}

// TestStartWithAnotherPasswordIs400InPlainWords is launch-safety spec T8's
// failing-first test. Start, against a router whose password is another one,
// answers 400 with the sentence, the code sign-in-refused, and x/crypto's own
// words as the detail. The job is the real one, dialling an sshtest server, so
// the error is the one a real Start returns, wrapped the way Start wraps it.
func TestStartWithAnotherPasswordIs400InPlainWords(t *testing.T) {
	srv := sshtest.Start(t, "the-password-on-the-label")
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
		cfg.Takeover = takeover.New(takeover.Config{Store: cfg.Store, DialSSH: routeros.DialSSH})
	})
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover",
		`{"host":"`+srv.Addr+`","user":"admin","password":"a-mistyped-password"}`)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != wantSignInRefused || out["code"] != "sign-in-refused" {
		t.Fatalf("start = %d %v, want 400 %q with the code sign-in-refused", resp.StatusCode, out, wantSignInRefused)
	}
	detail, _ := out["detail"].(string)
	if !strings.Contains(detail, "unable to authenticate") || strings.Contains(detail, "a-mistyped-password") {
		t.Errorf("detail = %q, want x/crypto's own words, and never the password", detail)
	}
}

// TestStartWithoutAPasswordIs400NoAdminPassword pins the no-admin-password
// refusal's mapping (whole-branch review R24): an empty password never
// reaches a router — a router with none must be given one first (Any
// MikroTik spec D3) — so the answer is 400, the household's sentence, and
// the code no-admin-password, the one the wizard's sign-in form knows.
func TestStartWithoutAPasswordIs400NoAdminPassword(t *testing.T) {
	tk := &fakeTakeover{startErr: takeover.ErrNoAdminPassword}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	const sentence = "Amberwall needs the router's admin password. If your router has none, give it one first, " +
		"in WinBox or in WebFig at the router's address, then sign in with it."
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover",
		`{"host":"192.168.88.1","user":"admin","password":""}`)
	if resp.StatusCode != http.StatusBadRequest || len(out) != 2 || out["error"] != sentence || out["code"] != "no-admin-password" {
		t.Errorf("start = %d %v, want 400 {error: %q, code: no-admin-password}", resp.StatusCode, out, sentence)
	}
}

// TestStartWithoutAnAddressIs400NoRouterAddress: a take-over started with
// no router address answers 400, the household's sentence and its own code,
// as a start without a password does.
func TestStartWithoutAnAddressIs400NoRouterAddress(t *testing.T) {
	tk := &fakeTakeover{startErr: takeover.ErrNoRouterAddress}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	const sentence = "Type your router's address first. A MikroTik fresh from a reset is at 192.168.88.1."
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover",
		`{"host":"","user":"admin","password":"pw"}`)
	if resp.StatusCode != http.StatusBadRequest || len(out) != 2 || out["error"] != sentence || out["code"] != "no-router-address" {
		t.Errorf("start = %d %v, want 400 {error: %q, code: no-router-address}", resp.StatusCode, out, sentence)
	}
}

// TestEveryTakeoverRouteWordsAFailureForItsOp is launch-safety spec T8's
// wiring for the take-over. An error that no explicit arm of takeoverError
// takes answers through routerFailure, for the op of the route it came from:
// Start and Review have ops of their own, Review a second one when the confirm
// step's Check it again sends it, and every other route is takeover-other. The
// sentence tells the two reviews' ops from the rest, and the log line names
// each route's op.
func TestEveryTakeoverRouteWordsAFailureForItsOp(t *testing.T) {
	fail := errors.New("takeover: the router hung up")
	tk := &fakeTakeover{statusErr: fail, startErr: fail, intentErr: fail, restoreErr: fail, reviewErr: fail,
		confirmErr: fail, recoverErr: fail, abandonErr: fail, closeErr: fail, snapshotErr: fail}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	logs := captureLogs(t)
	routes := []struct{ method, path, body, op, sentence string }{
		{"POST", "/api/v1/takeover", `{"host":"192.168.88.1","user":"admin","password":"pw"}`, opTakeoverStart, wantRouterFailed},
		{"GET", "/api/v1/takeover", "", opTakeoverOther, wantRouterFailed},
		{"DELETE", "/api/v1/takeover", "", opTakeoverOther, wantRouterFailed},
		{"POST", "/api/v1/takeover/close", `{"jobId":1}`, opTakeoverOther, wantRouterFailed},
		{"PUT", "/api/v1/takeover/intent", `{"intent":"schemaVersion: 2\n"}`, opTakeoverOther, wantRouterFailed},
		{"POST", "/api/v1/takeover/restore-saved", "", opTakeoverOther, wantRouterFailed},
		{"POST", "/api/v1/takeover/review", "", opTakeoverReview, wantReviewFailed},
		{"POST", "/api/v1/takeover/review", `{"again":true}`, opTakeoverReviewAgain, wantReviewFailed},
		{"POST", "/api/v1/takeover/confirm", `{"phrase":"take over"}`, opTakeoverOther, wantRouterFailed},
		{"POST", "/api/v1/takeover/recover", `{"jobId":1,"action":"retry"}`, opTakeoverOther, wantRouterFailed},
		{"GET", "/api/v1/takeover/snapshot/export", "", opTakeoverOther, wantRouterFailed},
	}
	for i, rt := range routes {
		resp, out := doJSON(t, c, rt.method, ts.URL+rt.path, rt.body)
		if resp.StatusCode != http.StatusBadGateway || out["error"] != rt.sentence || out["code"] != "router" ||
			out["detail"] != fail.Error() {
			t.Errorf("%s %s = %d %v, want 502 %q with the code router and the error's own words",
				rt.method, rt.path, resp.StatusCode, out, rt.sentence)
		}
		lines := logs.matching("a router operation failed")
		if len(lines) != i+1 || !strings.Contains(lines[i], " op="+rt.op+" code=router ") {
			t.Fatalf("after %s %s the log says %q, want a new line for op=%s", rt.method, rt.path, lines, rt.op)
		}
	}
}

// TestTakeoverDuringAListSyncIs409AndSaysHowLongToWait: Confirm, and Recover's
// restore and finish, take the apply lock, and a list sync holding it refuses
// them with reconcile.ErrListsSyncing. That is a wait, not a failure to reach
// the router, so the take-over answers what reconcileError answers: 409 with
// the sentence that says how long to wait, and no code or detail.
func TestTakeoverDuringAListSyncIs409AndSaysHowLongToWait(t *testing.T) {
	tk := &fakeTakeover{confirmErr: reconcile.ErrListsSyncing, recoverErr: reconcile.ErrListsSyncing}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	want := map[string]any{"error": "Amberwall is updating the router's lists, try again in a minute"}
	for _, rt := range []struct{ path, body string }{
		{"/api/v1/takeover/confirm", `{"phrase":"take over"}`},
		{"/api/v1/takeover/recover", `{"jobId":1,"action":"restore"}`},
	} {
		resp, out := doJSON(t, c, "POST", ts.URL+rt.path, rt.body)
		if resp.StatusCode != http.StatusConflict || !maps.Equal(out, want) {
			t.Errorf("POST %s = %d %v, want 409 %v", rt.path, resp.StatusCode, out, want)
		}
	}
}

func TestPutTakeoverIntentAndAbandon(t *testing.T) {
	tk := &fakeTakeover{}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "PUT", ts.URL+"/api/v1/takeover/intent", `{"intent":"schemaVersion: 2\n"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("put intent = %d", resp.StatusCode)
	}
	if tk.intent != "schemaVersion: 2\n" {
		t.Errorf("intent = %q", tk.intent)
	}
	if resp, _ := doJSON(t, c, "DELETE", ts.URL+"/api/v1/takeover", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("abandon = %d", resp.StatusCode)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	actions := []string{rows[0].Action, rows[1].Action}
	if actions[0] != "takeover.abandon" || actions[1] != "takeover.intent" {
		t.Errorf("audit = %v", actions)
	}
}

// TestAbandonRefusedIs409AndNotAudited: a stop the take-over refuses — from
// the reset onwards, and once an attempt has cleared the router (A1) —
// answers 409 with the wrong-state sentence, and is not written down as a
// set-up that was abandoned. A second tab that still shows Stop this set-up
// meets exactly this.
func TestAbandonRefusedIs409AndNotAudited(t *testing.T) {
	tk := &fakeTakeover{abandonErr: takeover.ErrWrongState}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "DELETE", ts.URL+"/api/v1/takeover", "")
	if resp.StatusCode != http.StatusConflict || out["error"] != "that step cannot run yet" {
		t.Fatalf("abandon = %d %v, want 409 that step cannot run yet", resp.StatusCode, out)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Action == "takeover.abandon" {
			t.Errorf("a refused stop was audited as %q", r.Action)
		}
	}
}

// TestCloseTakeoverIs204AndAudited: closing a set-up that had ended changes
// nothing on the router, so the audit row says only that it happened.
func TestCloseTakeoverIs204AndAudited(t *testing.T) {
	tk := &fakeTakeover{}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/close", `{"jobId":1}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("close = %d, want 204", resp.StatusCode)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Action != "takeover.close" {
		t.Fatalf("newest audit row = %+v, want action takeover.close", rows)
	}
}

// TestCloseTakeoverRefusedIsNotAudited: a close the take-over refuses — in a
// state that has not ended, or with no set-up at all — answers its own status
// and is not written down as a set-up that was closed.
func TestCloseTakeoverRefusedIsNotAudited(t *testing.T) {
	tk := &fakeTakeover{closeErr: takeover.ErrWrongState}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/close", `{"jobId":1}`)
	if resp.StatusCode != http.StatusConflict || out["error"] != "that step cannot run yet" {
		t.Fatalf("close in the wrong state = %d %v, want 409 that step cannot run yet", resp.StatusCode, out)
	}
	tk.closeErr = takeover.ErrNoJob
	resp, out = doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/close", `{"jobId":1}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("close with no set-up = %d %v, want 404", resp.StatusCode, out)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Action == "takeover.close" {
			t.Errorf("a refused close was audited as %q", r.Action)
		}
	}
}

// TestTheTakeoverRoutesPassTheSetUpOnScreen is the review of #17, A2 and A3:
// Close and Recover carry the id of the set-up the page shows in their body,
// and the snapshot download in ?job=. A missing id is 0, which names no
// set-up, and a snapshot ?job= that is present — even empty — and is not a
// whole number above 0 answers 404 before the job is consulted (the review of
// #18, B3).
func TestTheTakeoverRoutesPassTheSetUpOnScreen(t *testing.T) {
	tk := &fakeTakeover{exportText: "/system identity"}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)

	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/close", `{"jobId":7}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("close = %d %v, want 204", resp.StatusCode, out)
	}
	if tk.jobID != 7 {
		t.Errorf("close got job id %d, want 7", tk.jobID)
	}

	tk.jobID = -1
	resp, out = doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/recover", `{"jobId":7,"action":"retry"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("recover = %d %v, want 200", resp.StatusCode, out)
	}
	if tk.jobID != 7 || tk.action != "retry" {
		t.Errorf("recover got job id %d and action %q, want 7 and retry", tk.jobID, tk.action)
	}

	tk.jobID = -1
	resp, _ = doJSON(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/export?reveal=1&job=7", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot with job=7 = %d, want 200", resp.StatusCode)
	}
	if tk.jobID != 7 {
		t.Errorf("snapshot with job=7 got job id %d, want 7", tk.jobID)
	}

	tk.jobID = -1
	resp, _ = doJSON(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/export?reveal=1", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot without job = %d, want 200", resp.StatusCode)
	}
	if tk.jobID != 0 {
		t.Errorf("snapshot without job got job id %d, want 0", tk.jobID)
	}

	for _, query := range []string{"reveal=1&job=", "reveal=1&job=0", "reveal=1&job=-1", "reveal=1&job=abc",
		"reveal=1&job=%ZZ", "reveal=1&job", "reveal=1&%ZZ=7"} {
		tk.which = ""
		resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/takeover/snapshot/export?"+query, "")
		if resp.StatusCode != http.StatusNotFound || out["error"] != "there is no such copy" {
			t.Errorf("snapshot with ?%s = %d %v, want 404 there is no such copy", query, resp.StatusCode, out)
		}
		if tk.which != "" {
			t.Errorf("snapshot with ?%s called Snapshot with which=%q, want it not called", query, tk.which)
		}
	}
}

// TestAPageOutOfDateIsToldSo is the review of #17, A2 and A3: Close, Recover
// and the snapshot download answer 409 with the job-changed code and one
// sentence for the household when the request named a set-up other than the
// current one, and write no audit row.
func TestAPageOutOfDateIsToldSo(t *testing.T) {
	const sentence = "Nothing was done, because this page was out of date: its set-up has been closed, or a new one has started, perhaps in another window."
	tk := &fakeTakeover{closeErr: takeover.ErrJobChanged, recoverErr: takeover.ErrJobChanged,
		snapshotErr: takeover.ErrJobChanged}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	for _, rt := range []struct{ method, path, body string }{
		{"POST", "/api/v1/takeover/close", `{"jobId":7}`},
		{"POST", "/api/v1/takeover/recover", `{"jobId":7,"action":"retry"}`},
		{"GET", "/api/v1/takeover/snapshot/export?reveal=1&job=7", ""},
	} {
		resp, out := doJSON(t, c, rt.method, ts.URL+rt.path, rt.body)
		if resp.StatusCode != http.StatusConflict || len(out) != 2 || out["error"] != sentence || out["code"] != "job-changed" {
			t.Errorf("%s %s = %d %v, want 409 {error: %q, code: job-changed}", rt.method, rt.path, resp.StatusCode, out, sentence)
		}
	}
	rows, err := st.Audit.List(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Action == "takeover.close" || r.Action == "takeover.recover" || r.Action == "takeover.snapshot.reveal" {
			t.Errorf("a refused request was audited as %q", r.Action)
		}
	}
}

func TestTakeoverProgressReachesTheStream(t *testing.T) {
	tk := &fakeTakeover{events: make(chan reconcile.Event, 4)}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serverOf(t, ts).Run(ctx)
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/stream", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	tk.events <- reconcile.Event{Name: "takeover",
		Data: takeover.Progress{Step: takeover.StepWait, Status: "running", Message: "this takes about a minute"}}
	sc := bufio.NewScanner(resp.Body)
	deadline := time.Now().Add(5 * time.Second)
	for sc.Scan() && time.Now().Before(deadline) {
		if sc.Text() == "event: takeover" {
			sc.Scan()
			if !strings.Contains(sc.Text(), `"step":"wait"`) {
				t.Fatalf("payload = %q", sc.Text())
			}
			return
		}
	}
	t.Fatal("no takeover event reached the stream")
}

// testServerWithTakeover mirrors testServerWithReconciler exactly — same body,
// one more Config field — and calls registerServer so the stream test can
// reach the *Server to run its event loop.
func testServerWithTakeover(t *testing.T, tk Takeoverer) (*httptest.Server, *http.Client, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: engine.New(st, engine.Config{}),
		Notify: notify.NewRouter(nullSender{}), Router: &fakeRouterManager{},
		Reconcile: &fakeReconciler{}, Takeover: tk, InsecureHTTP: true})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	registerServer(t, ts, srv)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return ts, &http.Client{Jar: jar}, st
}

// fakeTakeover records what it was handed and returns what the test set, in
// the shape fakeReconciler already established.
//
// It implements exactly what Takeoverer declares: each method arrived beside
// the one route that calls it, widening the interface in the same commit
// that added it to Job — as Task 12 did for Recover.
type fakeTakeover struct {
	status     takeover.Status
	review     takeover.ReviewResult
	events     chan reconcile.Event
	exportText string
	backupBlob []byte

	startReq takeover.StartRequest
	intent   string
	phrase   string
	action   string
	password string
	which    string
	// jobID is the set-up id the last Close, Recover or Snapshot was given.
	jobID int64
	// restoredBy is the user RestoreSaved was called for.
	restoredBy string
	// acceptedBy is the user AcceptUntested was called for.
	acceptedBy string
	// wifiAcknowledged is the tick Confirm was called with.
	wifiAcknowledged bool

	statusErr, startErr, intentErr, reviewErr, confirmErr, recoverErr, abandonErr, snapshotErr, restoreErr error
	closeErr                                                                                               error
}

func (f *fakeTakeover) Status(context.Context) (takeover.Status, error) { return f.status, f.statusErr }

func (f *fakeTakeover) Start(_ context.Context, _ string, req takeover.StartRequest) (takeover.Status, error) {
	f.startReq = req
	return f.status, f.startErr
}

func (f *fakeTakeover) PutIntent(_ context.Context, _, intentYAML string) (takeover.Status, error) {
	f.intent = intentYAML
	return f.status, f.intentErr
}

func (f *fakeTakeover) RestoreSaved(_ context.Context, user string) (takeover.Status, error) {
	f.restoredBy = user
	return f.status, f.restoreErr
}

func (f *fakeTakeover) AcceptUntested(_ context.Context, user string) (takeover.Status, error) {
	f.acceptedBy = user
	return f.status, f.statusErr
}

func (f *fakeTakeover) Review(_ context.Context, _, password string) (takeover.ReviewResult, error) {
	f.password = password
	return f.review, f.reviewErr
}

func (f *fakeTakeover) Confirm(_ context.Context, _, phrase, password string, wifiAcknowledged bool) error {
	f.phrase, f.password, f.wifiAcknowledged = phrase, password, wifiAcknowledged
	return f.confirmErr
}

func (f *fakeTakeover) Recover(_ context.Context, _ string, jobID int64, action, password string) (takeover.Status, error) {
	f.jobID, f.action, f.password = jobID, action, password
	return f.status, f.recoverErr
}

func (f *fakeTakeover) Abandon(context.Context, string) error { return f.abandonErr }

func (f *fakeTakeover) Close(_ context.Context, jobID int64) error {
	f.jobID = jobID
	return f.closeErr
}

func (f *fakeTakeover) Snapshot(_ context.Context, jobID int64, which string) ([]byte, string, error) {
	f.jobID, f.which = jobID, which
	if which == "backup" {
		return f.backupBlob, "aw-before-20260904-101500.backup", f.snapshotErr
	}
	return []byte(f.exportText), "aw-before-20260904-101500.rsc", f.snapshotErr
}

func (f *fakeTakeover) Events() <-chan reconcile.Event {
	if f.events == nil {
		f.events = make(chan reconcile.Event)
	}
	return f.events
}

func TestRecoverRunsTheActionAndIsAudited(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StateRunning,
		Step: takeover.StepReset}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/recover",
		`{"jobId":1,"action":"restore","password":"label-password"}`)
	if resp.StatusCode != http.StatusOK || out["state"] != "running" {
		t.Fatalf("recover = %d %v", resp.StatusCode, out)
	}
	if tk.action != "restore" {
		t.Errorf("action = %q", tk.action)
	}
	// A restore signs back in with the password the user typed, so the field
	// has to reach the job.
	if tk.password != "label-password" {
		t.Error("the admin password must reach the job")
	}
	// A restore reboots the router and a retry re-uploads a script with fresh
	// credentials: both are things somebody has to be able to find afterwards
	// (spec §4, Recovery actions).
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.recover" {
		t.Fatalf("audit = %+v", rows)
	}
	if !strings.Contains(rows[0].Detail, "restore") {
		t.Errorf("detail = %q, want the action it ran", rows[0].Detail)
	}
	// And never the password that came with it.
	if strings.Contains(rows[0].Detail, "label-password") {
		t.Error("the audit detail must not carry the router's admin password")
	}
}

func TestRecoverWithAnUnknownActionIs400(t *testing.T) {
	// A client mistake, not a router one: the 502 an unmapped error would get
	// would tell the user their router is broken when their request was.
	tk := &fakeTakeover{recoverErr: fmt.Errorf("%w: %q", takeover.ErrUnknownAction, "reboot")}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/recover", `{"jobId":1,"action":"reboot"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("recover = %d %v", resp.StatusCode, out)
	}
	if msg := out["error"].(string); strings.Contains(msg, "takeover:") {
		t.Errorf("error = %q, want the package prefix stripped", msg)
	}
	// Nothing happened, so nothing is written down.
	rows, _ := st.Audit.List(context.Background(), 10)
	for _, row := range rows {
		if row.Action == "takeover.recover" {
			t.Error("a refused recovery must not be audited as one that ran")
		}
	}
}

func TestRecoverThatCannotRunMapsToAConflict(t *testing.T) {
	// The two refusals the failure screen can actually provoke: a restore on a
	// job with no copy on the router, and one whose password the wizard has to
	// ask for again.
	for _, tc := range []struct {
		err  error
		want string
	}{
		{takeover.ErrNoBackup, "no copy to put back"},
		{takeover.ErrNeedPassword, "admin password"},
	} {
		tk := &fakeTakeover{recoverErr: tc.err}
		ts, c, _ := testServerWithTakeover(t, tk)
		setupAndLogin(t, c, ts.URL)
		resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/recover", `{"jobId":1,"action":"restore"}`)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("recover = %d %v", resp.StatusCode, out)
		}
		if !strings.Contains(out["error"].(string), tc.want) {
			t.Errorf("error = %v, want the plain reason", out["error"])
		}
	}
}

func TestReviewCarriesTheAdminPasswordAndNeverAuditsIt(t *testing.T) {
	// A server that restarted mid-wizard no longer holds the password the user
	// typed, and every step a review runs signs in as admin — so the review's
	// own body carries it back. It is the router's password: it reaches the
	// job and nothing else, least of all the audit log (spec §4, Persistence).
	tk := &fakeTakeover{review: takeover.ReviewResult{Backup: "aw-before-20260904-101500"}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/review", `{"password":"label-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("review = %d", resp.StatusCode)
	}
	if tk.password != "label-password" {
		t.Error("the admin password must reach the job")
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.review" {
		t.Fatalf("audit = %+v", rows)
	}
	if strings.Contains(rows[0].Detail, "label-password") {
		t.Error("the audit detail must not carry the router's admin password")
	}
}

func TestReviewWithNoBodyIsStillAReview(t *testing.T) {
	// The ordinary case, and the one every wizard before this field sent: no
	// body at all. An optional field must not make the body mandatory.
	tk := &fakeTakeover{review: takeover.ReviewResult{Backup: "aw-before-20260904-101500"}}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/review", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("review = %d %v", resp.StatusCode, out)
	}
	if tk.password != "" {
		t.Errorf("password = %q, want none supplied", tk.password)
	}
}

func TestReviewWithAJunkBodyIs400(t *testing.T) {
	// Optional is not the same as ignored: a body that was meant to say
	// something and does not parse is still the request's own mistake.
	tk := &fakeTakeover{}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/review", `{"password":`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("review = %d, want 400", resp.StatusCode)
	}
}

func TestConfirmCarriesTheAdminPasswordAndNeverAuditsIt(t *testing.T) {
	// The reset is issued as admin, so a confirm after a restart carries the
	// password on the same terms the review does — and audits none of it.
	tk := &fakeTakeover{}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/confirm",
		`{"phrase":"take over","password":"label-password"}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("confirm = %d", resp.StatusCode)
	}
	if tk.phrase != "take over" || tk.password != "label-password" {
		t.Errorf("confirm got phrase %q and password %q", tk.phrase, tk.password)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if len(rows) == 0 || rows[0].Action != "takeover.confirm" {
		t.Fatalf("audit = %+v", rows)
	}
	if strings.Contains(rows[0].Detail, "label-password") {
		t.Error("the audit detail must not carry the router's admin password")
	}
}

func TestReviewNeedingThePasswordIs409WithThePlainReason(t *testing.T) {
	// What the wizard's password field is drawn from on the review screen: the
	// job says it needs the typed password again, and the route says so in the
	// words the user reads, without the package prefix.
	tk := &fakeTakeover{reviewErr: takeover.ErrNeedPassword}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/review", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("review = %d, want 409", resp.StatusCode)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "admin password") || strings.Contains(msg, "takeover:") {
		t.Errorf("error = %q, want the plain reason without the package prefix", msg)
	}
}
