package api

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

func TestGetAuditReturnsTheStoredReportWithoutTouchingTheRouter(t *testing.T) {
	rec := &fakeReconciler{auditReport: reconcile.AuditReport{
		CheckedAt: time.Date(2026, 9, 4, 10, 0, 0, 0, time.UTC), Pass: 15, Warn: 1, Fail: 1,
		Items: []reconcile.AuditItem{
			{ID: "admin-disabled", Title: "The router's built-in admin account is switched off", Level: "pass", FixKind: "none"},
			{ID: "services-restricted", Title: "Only the services you need are switched on, and only from your network",
				Level: "fail", Reason: "telnet is switched on", FixKind: "apply"},
		}}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/audit", "")
	if resp.StatusCode != http.StatusOK || out["fail"] != float64(1) {
		t.Fatalf("audit = %d %v", resp.StatusCode, out)
	}
	if rec.auditRan {
		t.Error("GET /audit must serve the stored report, not run a fresh check")
	}
	items := out["items"].([]any)
	first := items[0].(map[string]any)
	if first["fixKind"] != "none" || first["id"] != "admin-disabled" {
		t.Fatalf("item = %v", first)
	}
}

func TestPostAuditCheckRunsItAndIsAudited(t *testing.T) {
	// A non-zero, all-different report (m2b.md carry-forward): a zero-valued
	// fakeReconciler{} made every count 0, so this assertion passed even
	// against a formatter that ignored the real report and always printed
	// "pass=0 warn=0 fail=0". Four distinct, non-zero numbers can tell that
	// bug from a correct one.
	rec := &fakeReconciler{auditReport: reconcile.AuditReport{Pass: 12, Warn: 3, NotChecked: 4, Fail: 2}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/audit/check", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("check = %d", resp.StatusCode)
	}
	if !rec.auditRan {
		t.Error("POST /audit/check must read the router")
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	// fix round 1, minor 7: the detail must actually carry the counts, not
	// just be present — "who looked, and what they found" is the point of
	// this row, and a detail of "" would still have passed the old assertion.
	if rows[0].Action != "audit.check" || rows[0].Detail != "pass=12 warn=3 notchecked=4 fail=2" {
		t.Fatalf("audit = %+v", rows)
	}
}

func TestAuditFixReturnsWhateverKindTheItemIs(t *testing.T) {
	for _, tc := range []struct {
		id     string
		result reconcile.AuditFixResult
		want   func(map[string]any) error
	}{
		{"services-restricted", reconcile.AuditFixResult{Kind: "apply",
			Draft: &reconcile.DraftInfo{Source: "network", Intent: "schemaVersion: 2\n"}},
			func(out map[string]any) error {
				if out["kind"] != "apply" || out["draft"] == nil {
					return fmt.Errorf("body = %v", out)
				}
				return nil
			}},
		{"syslog-arriving", reconcile.AuditFixResult{Kind: "maintenance", Started: true},
			func(out map[string]any) error {
				if out["kind"] != "maintenance" || out["started"] != true {
					return fmt.Errorf("body = %v", out)
				}
				return nil
			}},
		{"device-mode-guard", reconcile.AuditFixResult{Kind: "instruction", Text: "press the reset or mode button"},
			func(out map[string]any) error {
				if out["kind"] != "instruction" || out["text"] == "" {
					return fmt.Errorf("body = %v", out)
				}
				return nil
			}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			rec := &fakeReconciler{fixResult: tc.result}
			ts, c, st := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/audit/fix/"+tc.id, "")
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("fix = %d %v", resp.StatusCode, out)
			}
			if err := tc.want(out); err != nil {
				t.Fatal(err)
			}
			if rec.fixID != tc.id {
				t.Errorf("id = %q", rec.fixID)
			}
			rows, _ := st.Audit.List(context.Background(), 10)
			// fix round 1, minor 7: the kind, not just the item id, must be
			// in the detail — "item=x kind=apply" and "item=x kind=instruction"
			// are different facts about what happened.
			if rows[0].Action != "audit.fix" || !strings.Contains(rows[0].Detail, tc.id) ||
				!strings.Contains(rows[0].Detail, "kind="+tc.result.Kind) {
				t.Fatalf("audit = %+v", rows)
			}
		})
	}
}

// TestGetAuditMapsErrNotManagedTo409 is Task 21 fix round 1, minor 7: GET
// /audit reads through AuditReport, which can fail (an unadopted router, a
// store error) exactly like any other reconcile read, and must map through
// the same reconcileError every other handler here uses.
func TestGetAuditMapsErrNotManagedTo409(t *testing.T) {
	rec := &fakeReconciler{auditErr: reconcile.ErrNotManaged}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/audit", ""); resp.StatusCode != http.StatusConflict {
		t.Fatalf("audit with ErrNotManaged = %d, want 409", resp.StatusCode)
	}
}

// TestAuditCheckRefusesWhileAnApplyIsRunning: a client-triggered "check now"
// would race the apply's own router I/O. handleAuditCheck refuses before it
// ever calls Audit, as Manager.Audit itself does.
func TestAuditCheckRefusesWhileAnApplyIsRunning(t *testing.T) {
	rec := &fakeReconciler{state: reconcile.ApplyState{Running: true}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/audit/check", ""); resp.StatusCode != http.StatusConflict {
		t.Fatalf("check while applying = %d, want 409", resp.StatusCode)
	}
	if rec.auditRan {
		t.Error("must not read the router while an apply is running")
	}
}

// TestAuditCheckDuringAListSyncSaysTheListsAreBeingUpdated: a list sync holds
// the apply lock as well, and "a change is already being applied" is not true
// of it. Each holder gets its own 409 sentence, and neither reads the router.
func TestAuditCheckDuringAListSyncSaysTheListsAreBeingUpdated(t *testing.T) {
	for _, tc := range []struct {
		name, phase, want string
	}{
		{"a list sync", "lists", "Amberwall is updating the router's lists, try again in a minute"},
		{"a change", "op", "a change is already being applied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{state: reconcile.ApplyState{Running: true,
				Progress: reconcile.Progress{Phase: tc.phase, Index: 2, Total: 7}}}
			ts, c, _ := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/audit/check", "")
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d, want 409 (%v)", resp.StatusCode, body)
			}
			if got, _ := body["error"].(string); got != tc.want {
				t.Errorf("error = %q, want %q", got, tc.want)
			}
			if rec.auditRan {
				t.Error("must not read the router while the apply lock is held")
			}
		})
	}
}

func TestAuditFixErrorsMap(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{reconcile.ErrNoSuchAuditItem, http.StatusNotFound},
		{reconcile.ErrNothingToFix, http.StatusConflict},
		{reconcile.ErrApplyInProgress, http.StatusConflict},
		{reconcile.ErrNotManaged, http.StatusConflict},
		// Beyond the brief (Task 21 dispatch notes): ErrRestorePending and
		// ErrInvalidIntent already map through reconcileError's existing
		// cases (proved here specifically for the fix route, since
		// AuditFix's own callers can return either); the certificate-refusal
		// sentinel is new — RepinREST is nil in this fake-backed test, which
		// is exactly the state that error names.
		{reconcile.ErrRestorePending, http.StatusConflict},
		{fmt.Errorf("%w: schemaVersion is required", reconcile.ErrInvalidIntent), http.StatusBadRequest},
		{reconcile.ErrCertificateRepinUnavailable, http.StatusConflict},
	} {
		rec := &fakeReconciler{fixErr: tc.err}
		ts, c, _ := testServerWithReconciler(t, rec)
		setupAndLogin(t, c, ts.URL)
		if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/audit/fix/x", ""); resp.StatusCode != tc.want {
			t.Errorf("%v = %d, want %d", tc.err, resp.StatusCode, tc.want)
		}
	}
}

func TestAuditReportReachesTheStream(t *testing.T) {
	// Same shape as TestTakeoverProgressReachesTheStream: the audit event is
	// what makes the Maintain card update after a check somebody else ran.
	rec := &fakeReconciler{events: make(chan reconcile.Event, 4)}
	ts, c, _ := testServerWithReconciler(t, rec)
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
	rec.events <- reconcile.Event{Name: "audit",
		Data: reconcile.AuditReport{Pass: 15, Warn: 1, Fail: 1}}
	sc := bufio.NewScanner(resp.Body)
	deadline := time.Now().Add(5 * time.Second)
	for sc.Scan() && time.Now().Before(deadline) {
		if sc.Text() != "event: audit" {
			continue
		}
		sc.Scan()
		payload := sc.Text()
		if !strings.Contains(payload, `"fail":1`) {
			t.Fatalf("payload = %q", payload)
		}
		return
	}
	t.Fatal("no audit event reached the stream")
}
