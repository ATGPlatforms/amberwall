package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// fakeReconciler records what the handlers ask for and returns fixed answers,
// so these tests assert on the HTTP contract (bodies, statuses, audit rows) and
// never on a mock echoing a mock.
type fakeReconciler struct {
	adopted   reconcile.AdoptRequest
	adoptUser string
	adoptRes  reconcile.AdoptResult
	adoptErr  error

	rendered     string
	export       string
	revealed     bool
	versions     []store.Version
	version      store.Version
	versionOK    bool
	intentYAML   string
	intentErr    error // fix round 1, item 2: simulates ErrVersionNotFound etc.
	intentReveal bool  // ruling R57: what the last VersionIntent call asked for

	draft     reconcile.DraftInfo
	draftOK   bool
	putIntent string
	putErr    error // fix round 1, item 1: simulates ErrInvalidIntent
	deleted   bool

	preview    reconcile.Preview
	previewErr error
	applyHash  string
	applyUser  string
	applyForce bool
	applyErr   error
	state      reconcile.ApplyState
	events     chan reconcile.Event

	network  reconcile.NetworkView
	patch    reconcile.NetworkPatch
	patchErr error

	diffLines   []reconcile.Line
	diffErr     error
	diffID      int64
	diffAgainst int64

	rollbackDraft   reconcile.DraftInfo
	rollbackWarning string
	rollbackErr     error
	rollbackID      int64

	driftReport reconcile.DriftReport
	driftErr    error
	checkErr    error

	reassertUser  string
	reassertFlag  bool
	reassertDraft reconcile.DraftInfo
	reassertErr   error

	finishCalls int
	finishUser  string
	finishDraft reconcile.DraftInfo
	finishErr   error

	ignoreMenu, ignoreKey, ignoreFP, ignoreNote string
	ignoreID                                    int64
	ignoreErr                                   error

	unignoreID  int64
	unignoreErr error

	ssidShare    reconcile.SSIDShare
	ssidShareKey string
	ssidShareErr error

	auditReport reconcile.AuditReport
	auditRan    bool
	auditErr    error // fix round 1, minor 7: simulates a stored-report read failure
	fixResult   reconcile.AuditFixResult
	fixID       string
	fixErr      error

	protect      reconcile.ProtectView
	protectPatch reconcile.ProtectPatch
	protectErr   error
	logView      reconcile.LogView
	logEnabled   *bool
	logRetention *int
	logErr       error

	rules         reconcile.RulesView
	rulesErr      error
	rulesCounters map[string]reconcile.RuleCount
	rulesCalls    int
	rulesPatch    reconcile.RulesPatch
	addressed     int
	nextJoin      []string
	warning       string
	rulesPatchErr error

	pause    reconcile.PauseRequest
	pauseErr error

	cleared             bool // whether ClearPause was called AT ALL
	clearKind, clearKey string
	clearErr            error
	deviceIntents       map[string]intent.Device
	deviceIntentsErr    error

	vpnView    reconcile.VPNView
	vpnViewErr error

	vpnEnableInput reconcile.EnableVPNInput
	vpnEnableDraft reconcile.DraftInfo
	vpnEnableErr   error

	vpnDisableDraft reconcile.DraftInfo
	vpnDisableErr   error

	vpnCreatedUser     string
	vpnCreatedName     string
	vpnCreatedAllowLAN bool
	vpnCreated         reconcile.PeerCreated
	vpnCreateErr       error

	vpnRemovedUser string
	vpnRemovedKey  string
	vpnRemoveErr   error

	attention    []intent.Problem
	attentionErr error
}

func (f *fakeReconciler) Adopt(_ context.Context, user string, req reconcile.AdoptRequest) (reconcile.AdoptResult, error) {
	f.adopted, f.adoptUser = req, user
	return f.adoptRes, f.adoptErr
}
func (f *fakeReconciler) Rendered(context.Context) (string, error) { return f.rendered, nil }
func (f *fakeReconciler) Export(_ context.Context, reveal bool) (string, error) {
	f.revealed = reveal
	if reveal {
		return f.export, nil
	}
	return reconcile.MaskSecrets(f.export), nil
}
func (f *fakeReconciler) Versions(context.Context, int) ([]store.Version, error) {
	return f.versions, nil
}
func (f *fakeReconciler) Version(_ context.Context, _ int64) (store.Version, bool, error) {
	return f.version, f.versionOK, nil
}
func (f *fakeReconciler) VersionIntent(_ context.Context, _ int64, reveal bool) (string, error) {
	f.intentReveal = reveal
	return f.intentYAML, f.intentErr
}
func (f *fakeReconciler) Draft(context.Context) (reconcile.DraftInfo, bool, error) {
	return f.draft, f.draftOK, nil
}
func (f *fakeReconciler) PutDraft(_ context.Context, _, intentYAML string) (reconcile.DraftInfo, error) {
	if f.putErr != nil {
		return reconcile.DraftInfo{}, f.putErr
	}
	f.putIntent = intentYAML
	f.draft, f.draftOK = reconcile.DraftInfo{Source: "import", Intent: intentYAML}, true
	return f.draft, nil
}
func (f *fakeReconciler) DeleteDraft(context.Context) error {
	f.deleted = true
	f.draftOK = false
	return nil
}
func (f *fakeReconciler) Events() <-chan reconcile.Event {
	if f.events == nil {
		f.events = make(chan reconcile.Event)
	}
	return f.events
}
func (f *fakeReconciler) Preview(context.Context) (reconcile.Preview, error) {
	return f.preview, f.previewErr
}
func (f *fakeReconciler) StartApply(_ context.Context, user, liveHash string, force bool) error {
	f.applyUser, f.applyHash, f.applyForce = user, liveHash, force
	return f.applyErr
}
func (f *fakeReconciler) ApplyState() reconcile.ApplyState { return f.state }
func (f *fakeReconciler) Network(context.Context) (reconcile.NetworkView, error) {
	return f.network, nil
}
func (f *fakeReconciler) PatchNetwork(_ context.Context, _ string, p reconcile.NetworkPatch) (reconcile.DraftInfo, error) {
	f.patch = p
	if f.patchErr != nil {
		return reconcile.DraftInfo{}, f.patchErr
	}
	return reconcile.DraftInfo{Source: "network"}, nil
}
func (f *fakeReconciler) VPNView(context.Context) (reconcile.VPNView, error) {
	return f.vpnView, f.vpnViewErr
}
func (f *fakeReconciler) EnableVPN(_ context.Context, _ string, in reconcile.EnableVPNInput) (reconcile.DraftInfo, error) {
	f.vpnEnableInput = in
	return f.vpnEnableDraft, f.vpnEnableErr
}
func (f *fakeReconciler) DisableVPN(context.Context, string) (reconcile.DraftInfo, error) {
	return f.vpnDisableDraft, f.vpnDisableErr
}
func (f *fakeReconciler) AddPeer(_ context.Context, user, name string, allowLAN bool) (reconcile.PeerCreated, error) {
	f.vpnCreatedUser, f.vpnCreatedName, f.vpnCreatedAllowLAN = user, name, allowLAN
	return f.vpnCreated, f.vpnCreateErr
}
func (f *fakeReconciler) RemovePeer(_ context.Context, user, key string) error {
	f.vpnRemovedUser, f.vpnRemovedKey = user, key
	return f.vpnRemoveErr
}
func (f *fakeReconciler) VersionDiff(_ context.Context, id, against int64) ([]reconcile.Line, error) {
	f.diffID, f.diffAgainst = id, against
	return f.diffLines, f.diffErr
}
func (f *fakeReconciler) Rollback(_ context.Context, _ string, id int64) (reconcile.DraftInfo, reconcile.RollbackNotes, error) {
	f.rollbackID = id
	if f.rollbackErr != nil {
		return reconcile.DraftInfo{}, reconcile.RollbackNotes{}, f.rollbackErr
	}
	return f.rollbackDraft, reconcile.RollbackNotes{Warning: f.rollbackWarning}, nil
}
func (f *fakeReconciler) Drift(context.Context) (reconcile.DriftReport, error) {
	return f.driftReport, f.driftErr
}
func (f *fakeReconciler) CheckDrift(context.Context) (reconcile.DriftReport, error) {
	return f.driftReport, f.checkErr
}
func (f *fakeReconciler) Reassert(_ context.Context, user string, removeAdditions bool) (reconcile.DraftInfo, error) {
	f.reassertUser, f.reassertFlag = user, removeAdditions
	if f.reassertErr != nil {
		return reconcile.DraftInfo{}, f.reassertErr
	}
	return f.reassertDraft, nil
}
func (f *fakeReconciler) Finish(_ context.Context, user string) (reconcile.DraftInfo, error) {
	f.finishCalls++
	f.finishUser = user
	if f.finishErr != nil {
		return reconcile.DraftInfo{}, f.finishErr
	}
	return f.finishDraft, nil
}
func (f *fakeReconciler) IgnoreDrift(_ context.Context, menu, key, fingerprint, note string) (int64, error) {
	f.ignoreMenu, f.ignoreKey, f.ignoreFP, f.ignoreNote = menu, key, fingerprint, note
	if f.ignoreErr != nil {
		return 0, f.ignoreErr
	}
	return f.ignoreID, nil
}
func (f *fakeReconciler) UnignoreDrift(_ context.Context, id int64) error {
	f.unignoreID = id
	return f.unignoreErr
}

func (f *fakeReconciler) SSIDShare(_ context.Context, key string) (reconcile.SSIDShare, error) {
	f.ssidShareKey = key
	return f.ssidShare, f.ssidShareErr
}

// Audit and AuditReport are deliberately distinct fakes (fixed, but never
// errors of their own — no test here needs a fresh check or a stored read to
// fail): auditRan is the fact TestPostAuditCheckRunsItAndIsAudited and
// TestGetAuditReturnsTheStoredReportWithoutTouchingTheRouter both pivot on —
// the second must be false after a GET, because GET must never run a fresh
// check.
func (f *fakeReconciler) Audit(context.Context) (reconcile.AuditReport, error) {
	f.auditRan = true
	return f.auditReport, nil
}
func (f *fakeReconciler) AuditReport(context.Context) (reconcile.AuditReport, error) {
	if f.auditErr != nil {
		return reconcile.AuditReport{}, f.auditErr
	}
	return f.auditReport, nil
}
func (f *fakeReconciler) AuditFix(_ context.Context, _, id string) (reconcile.AuditFixResult, error) {
	f.fixID = id
	if f.fixErr != nil {
		return reconcile.AuditFixResult{}, f.fixErr
	}
	return f.fixResult, nil
}

func (f *fakeReconciler) Protect(context.Context) (reconcile.ProtectView, error) {
	return f.protect, f.protectErr
}

func (f *fakeReconciler) PatchProtect(_ context.Context, _ string, p reconcile.ProtectPatch) (reconcile.DraftInfo, error) {
	f.protectPatch = p
	if f.protectErr != nil {
		return reconcile.DraftInfo{}, f.protectErr
	}
	return reconcile.DraftInfo{Source: "protect"}, nil
}

func (f *fakeReconciler) SetQueryLog(_ context.Context, enabled *bool, retentionDays *int) (reconcile.LogView, error) {
	f.logEnabled, f.logRetention = enabled, retentionDays
	if f.logErr != nil {
		return reconcile.LogView{}, f.logErr
	}
	return f.logView, nil
}

func (f *fakeReconciler) Rules(_ context.Context, counters map[string]reconcile.RuleCount) (reconcile.RulesView, error) {
	f.rulesCalls++
	f.rulesCounters = counters
	return f.rules, f.rulesErr
}

func (f *fakeReconciler) PatchRules(_ context.Context, _ string, p reconcile.RulesPatch) (reconcile.DraftInfo, reconcile.PatchNotes, error) {
	f.rulesPatch = p
	if f.rulesPatchErr != nil {
		return reconcile.DraftInfo{}, reconcile.PatchNotes{}, f.rulesPatchErr
	}
	return reconcile.DraftInfo{Source: "rules"},
		reconcile.PatchNotes{Addressed: f.addressed, NextJoin: f.nextJoin, Warning: f.warning}, nil
}

func (f *fakeReconciler) SetPause(_ context.Context, _ string, req reconcile.PauseRequest) error {
	if f.pauseErr != nil {
		return f.pauseErr
	}
	f.pause = req
	return nil
}

func (f *fakeReconciler) ClearPause(_ context.Context, _, kind, key string) error {
	f.cleared = true
	if f.clearErr != nil {
		return f.clearErr
	}
	f.clearKind, f.clearKey = kind, key
	return nil
}

func (f *fakeReconciler) DeviceIntents(context.Context) (map[string]intent.Device, error) {
	return f.deviceIntents, f.deviceIntentsErr
}

func (f *fakeReconciler) Attention(context.Context) ([]intent.Problem, error) {
	return f.attention, f.attentionErr
}

func TestAdoptPassesTheDocumentThroughAndAudits(t *testing.T) {
	rec := &fakeReconciler{adoptRes: reconcile.AdoptResult{Managed: true, Version: 1}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	body := `{"intent":"schemaVersion: 1\nrouter:\n  profile: hap-ax3\n","hostIp":"192.168.88.10","certName":"aw-rest","sshKeyFile":"amberwall.pub"}`
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/router/adopt", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("adopt = %d %v", resp.StatusCode, out)
	}
	if out["managed"] != true || out["version"] != float64(1) {
		t.Errorf("body = %v", out)
	}
	// the handler must hand the manager the real parsed request, not a shape of its own
	if !strings.Contains(rec.adopted.Intent, "profile: hap-ax3") || rec.adopted.HostIP != "192.168.88.10" {
		t.Errorf("adopt request = %+v", rec.adopted)
	}
	if rec.adoptUser != "ajay" {
		t.Errorf("adopt user = %q", rec.adoptUser)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "router.adopt" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

func TestTheAdoptAuditNamesTheBoard(t *testing.T) {
	rec := &fakeReconciler{adoptRes: reconcile.AdoptResult{Managed: true, Version: 1, Board: strings.Repeat("B", 200)}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	body := `{"intent":"schemaVersion: 1\nrouter:\n  profile: hap-ax3\n","hostIp":"192.168.88.10","certName":"aw-rest","sshKeyFile":"amberwall.pub"}`
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/router/adopt", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("adopt = %d %v", resp.StatusCode, out)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "router.adopt" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
	row := entries[0].Detail
	if !strings.Contains(row, "board="+strings.Repeat("B", 64)) || strings.Contains(row, strings.Repeat("B", 65)) {
		t.Errorf("audit = %q, want the board clipped to auditClipLen", row)
	}
}

func TestAdoptWithoutCSRFIsRejected(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	req, err := http.NewRequest("POST", ts.URL+"/api/v1/router/adopt", strings.NewReader(`{"intent":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req) // no X-CSRF-Token
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("adopt without CSRF = %d, want 403", resp.StatusCode)
	}
}

func TestShowRouterOSAndExportRevealIsAudited(t *testing.T) {
	rec := &fakeReconciler{
		rendered: `/interface/wifi/security add name=aw-sec-home passphrase=••••••••`,
		export:   `/interface/wifi/security add name=aw-sec-home passphrase="hunter2"`,
	}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/router/rendered", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(out["script"].(string), "aw-sec-home") {
		t.Fatalf("rendered = %d %v", resp.StatusCode, out)
	}

	resp, out = doJSON(t, c, "GET", ts.URL+"/api/v1/router/export", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	if strings.Contains(out["export"].(string), "hunter2") || out["revealed"] != false {
		t.Fatalf("the default export must be masked: %v", out)
	}
	before, _ := st.Audit.List(context.Background(), 50)

	resp, out = doJSON(t, c, "GET", ts.URL+"/api/v1/router/export?reveal=1", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(out["export"].(string), "hunter2") || out["revealed"] != true {
		t.Fatalf("reveal = %d %v", resp.StatusCode, out)
	}
	after, _ := st.Audit.List(context.Background(), 50)
	if len(after) != len(before)+1 || after[0].Action != "router.export.reveal" {
		t.Fatalf("revealing must write exactly one audit row: %+v", after)
	}
}

func TestVersionsListDetailAndIntentExport(t *testing.T) {
	rec := &fakeReconciler{
		versions: []store.Version{{ID: 2, At: time.Now(), Source: "network", State: "applied",
			Guard: "safe-mode", Current: true, Summary: []string{"Change Wi-Fi network 'Home'"}}},
		version:    store.Version{ID: 2, Source: "network", State: "applied"},
		versionOK:  true,
		intentYAML: "schemaVersion: 1\nrouter:\n  profile: hap-ax3\n",
	}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, err := c.Get(ts.URL + "/api/v1/versions")
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(list) != 1 || list[0]["source"] != "network" || list[0]["current"] != true {
		t.Fatalf("versions = %v", list)
	}
	if _, ok := list[0]["intent"]; ok {
		t.Error("a version listing must never carry the intent document")
	}

	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/versions/2", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("version detail = %d", resp.StatusCode)
	}
	rec.versionOK = false
	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/versions/99", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing version = %d, want 404", resp.StatusCode)
	}

	resp, err = c.Get(ts.URL + "/api/v1/versions/2/intent")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/yaml") {
		t.Errorf("intent export content type = %q", ct)
	}
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "amberwall-intent-v2.yaml") {
		t.Errorf("content-disposition = %q", resp.Header.Get("Content-Disposition"))
	}
	if !strings.Contains(string(body), "profile: hap-ax3") {
		t.Errorf("intent export = %q", body)
	}
	entries, _ := st.Audit.List(context.Background(), 5)
	if len(entries) == 0 || entries[0].Action != "version.intent.export" {
		t.Fatalf("intent export must be audited: %+v", entries)
	}
}

// versionsList reads a /versions answer as a list. doJSON decodes an object,
// and this route answers an array — TestVersionsListDetailAndIntentExport
// decodes it by hand for the same reason.
func versionsList(t *testing.T, c *http.Client, url string) []map[string]any {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d", url, resp.StatusCode)
	}
	var list []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	return list
}

// TestVersionsListLeavesOutPausesAndResumesUnlessAsked is decision 1
// (2026-09-17). Every pause records a version and so does its resume, and a
// week of school-night pauses is fourteen rows burying the configuration
// changes a household came to read.
//
// Version 4 is a resume that is NOT current, which is what every resume
// becomes the moment one more change lands after it. The hidden set is
// "a pause OR a resume, unless current", so a fixture whose only resume is
// also the current one leaves that whole disjunct unpinned: dropping it would
// leave this list unchanged.
//
// The CURRENT version is never hidden, whatever its source. It is what the
// router is running, the history's "Current" mark belongs on it, and the
// Maintain screen answers "is this router managed?" from this list's length —
// a filter that could empty a managed router's history would put the adopt
// form back on screen.
func TestVersionsListLeavesOutPausesAndResumesUnlessAsked(t *testing.T) {
	at := time.Now()
	rec := &fakeReconciler{versions: []store.Version{
		{ID: 5, At: at, Source: "resume", State: "applied", Current: true,
			Summary: []string{"resumed kids-ipad"}},
		{ID: 4, At: at, Source: "resume", State: "applied",
			Summary: []string{"resumed kids-ipad"}},
		{ID: 3, At: at, Source: "pause", State: "applied",
			Summary: []string{"paused Kids iPad"}},
		{ID: 2, At: at, Source: "network", State: "applied",
			Summary: []string{"Change Wi-Fi network 'Home'"}},
		{ID: 1, At: at, Source: "adopt", State: "applied",
			Summary: []string{"Adopted the router as it is"}},
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	got := versionsList(t, c, ts.URL+"/api/v1/versions")
	ids := []any{}
	for _, v := range got {
		ids = append(ids, v["id"])
	}
	// 3 and 4 are gone; 5 stays because it is current.
	if len(got) != 3 || ids[0] != float64(5) || ids[1] != float64(2) || ids[2] != float64(1) {
		t.Fatalf("default list = %v, want the current resume plus the two real changes, "+
			"newest first", ids)
	}

	all := versionsList(t, c, ts.URL+"/api/v1/versions?overrides=include")
	if len(all) != 5 {
		t.Fatalf("?overrides=include = %d rows, want all 5: an override is still a real "+
			"version and must be selectable once shown", len(all))
	}

	// Anything that is not "include" is not include: a stale bookmark or a
	// typo hides them rather than silently showing everything.
	if other := versionsList(t, c, ts.URL+"/api/v1/versions?overrides=yes"); len(other) != 3 {
		t.Fatalf("?overrides=yes = %d rows, want the default 3", len(other))
	}
}

// TestVersionsListOfOverridesOnlyStillAnswersAList is the empty-after-filter
// edge: an array, never null, exactly as handleVersionsList already promises
// for a router with no history at all.
func TestVersionsListOfOverridesOnlyStillAnswersAList(t *testing.T) {
	rec := &fakeReconciler{versions: []store.Version{
		{ID: 2, At: time.Now(), Source: "pause", State: "failed"},
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, err := c.Get(ts.URL + "/api/v1/versions")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("body = %s, want []", body)
	}
}

// TestVersionIntentRevealIsOptInAndAudited is ruling R57's half of the door.
// The handler's job is the two things every other reveal in this API does:
// ask for the secrets only when the caller said so, and leave exactly one
// audit row saying it did.
func TestVersionIntentRevealIsOptInAndAudited(t *testing.T) {
	rec := &fakeReconciler{intentYAML: "schemaVersion: 1\n"}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, err := c.Get(ts.URL + "/api/v1/versions/2/intent")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if rec.intentReveal {
		t.Error("an export nobody asked to reveal must not ask the manager for the secrets")
	}
	entries, _ := st.Audit.List(context.Background(), 10)
	for _, e := range entries {
		if e.Action == "version.intent.reveal" {
			t.Errorf("a masked export must not be recorded as a reveal: %+v", e)
		}
	}

	resp, err = c.Get(ts.URL + "/api/v1/versions/2/intent?reveal=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !rec.intentReveal {
		t.Error("?reveal=1 must reach the manager")
	}
	entries, _ = st.Audit.List(context.Background(), 10)
	reveals := 0
	for _, e := range entries {
		if e.Action == "version.intent.reveal" {
			reveals++
			if strings.Contains(e.Detail, "passphrase") || strings.Contains(e.Detail, "key") {
				t.Errorf("an audit row must never carry the thing it revealed: %+v", e)
			}
		}
	}
	if reveals != 1 {
		t.Errorf("version.intent.reveal rows = %d, want exactly one", reveals)
	}
}

func TestDraftLifecycleOverHTTP(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/draft", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("empty draft = %d, want 404", resp.StatusCode)
	}
	resp, out := doJSON(t, c, "PUT", ts.URL+"/api/v1/draft", `{"intent":"schemaVersion: 1\n"}`)
	if resp.StatusCode != http.StatusOK || out["source"] != "import" {
		t.Fatalf("put draft = %d %v", resp.StatusCode, out)
	}
	if rec.putIntent != "schemaVersion: 1\n" {
		t.Errorf("the handler must pass the document through verbatim: %q", rec.putIntent)
	}
	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/draft", ""); resp.StatusCode != http.StatusOK {
		t.Fatal("draft should exist now")
	}
	if resp, _ := doJSON(t, c, "DELETE", ts.URL+"/api/v1/draft", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatal("delete draft")
	}
	if !rec.deleted {
		t.Error("delete did not reach the manager")
	}
	entries, _ := st.Audit.List(context.Background(), 10)
	actions := map[string]bool{}
	for _, e := range entries {
		actions[e.Action] = true
	}
	for _, want := range []string{"draft.put", "draft.delete"} {
		if !actions[want] {
			t.Errorf("missing audit row %q (have %v)", want, actions)
		}
	}
}

// TestAdoptWithInvalidIntentReturns400 is Task 7 fix round 1, item 1: an
// intent that fails to parse, or that parses but fails schema validation,
// once fell through reconcileError's default case (502) because the error it
// was given carried no sentinel. Both shapes must come back as 400 with the
// validation/parse problem text in the message, so the test hands
// reconcileError exactly those two shapes — a parse error and a refusal,
// each wrapping ErrInvalidIntent.
func TestAdoptWithInvalidIntentReturns400(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		wantSub string
	}{
		{"garbage YAML", fmt.Errorf("%w: intent: parse: yaml: line 3: did not find expected key",
			reconcile.ErrInvalidIntent), "did not find expected key"},
		{"schema-invalid intent", fmt.Errorf("%w: %w", reconcile.ErrInvalidIntent,
			&intent.Refusal{Problems: []intent.Problem{{Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-length",
				Message: "The Wi-Fi password for 'MyHome' must be 8 to 63 characters."}}}),
			"The Wi-Fi password for 'MyHome' must be 8 to 63 characters."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{adoptErr: tc.err}
			ts, c, _ := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/router/adopt",
				`{"intent":"whatever","hostIp":"192.168.88.10"}`)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("adopt with invalid intent = %d, want 400: %v", resp.StatusCode, out)
			}
			msg, _ := out["error"].(string)
			if !strings.Contains(msg, tc.wantSub) {
				t.Errorf("error message = %q, want it to contain %q", msg, tc.wantSub)
			}
		})
	}
}

// TestAdoptWhenAlreadyManagedIs409 is I4 (whole-branch review): the OpenAPI
// entry for POST /router/adopt describes no restriction against re-posting
// it, but the documented contract is that a router already managed by
// Amberwall must be changed through a pending change (PUT /draft), not a
// second adopt — reconcileError maps the sentinel to 409 like every other
// "the request depends on state it can't satisfy right now" case.
func TestAdoptWhenAlreadyManagedIs409(t *testing.T) {
	rec := &fakeReconciler{adoptErr: reconcile.ErrAlreadyManaged}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/router/adopt",
		`{"intent":"whatever","hostIp":"192.168.88.10"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("adopt when already managed = %d, want 409: %v", resp.StatusCode, out)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "already managed") || strings.Contains(msg, "reconcile:") {
		t.Errorf("error = %q, want a plain sentence naming the reason, no package prefix", msg)
	}
}

// TestDraftPutWithInvalidIntentReturns400 proves handleDraftPut now maps
// PutDraft's error through the same reconcileError path handleAdopt uses
// (rather than its own blanket "any PutDraft error is 400"), and that an
// invalid intent still comes back as 400 with the problem text.
func TestDraftPutWithInvalidIntentReturns400(t *testing.T) {
	rec := &fakeReconciler{putErr: fmt.Errorf("%w: schemaVersion is required", reconcile.ErrInvalidIntent)}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "PUT", ts.URL+"/api/v1/draft", `{"intent":"not: valid"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("draft put with invalid intent = %d, want 400: %v", resp.StatusCode, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "schemaVersion is required") {
		t.Errorf("error message = %q, want the problem text", msg)
	}
}

// TestVersionIntentUnknownReturns404WithoutAudit is Task 7 fix round 1, item
// 2: an unknown version id used to fall through reconcileError's default
// (502). It must come back 404, and — since nothing was actually exported —
// must not write a version.intent.export audit row.
func TestVersionIntentUnknownReturns404WithoutAudit(t *testing.T) {
	rec := &fakeReconciler{intentErr: fmt.Errorf("%w: version 99", reconcile.ErrVersionNotFound)}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	before, err := st.Audit.List(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/versions/99/intent", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown version intent = %d, want 404: %v", resp.StatusCode, out)
	}
	after, err := st.Audit.List(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("a failed intent export must not audit: before=%+v after=%+v", before, after)
	}
	for _, e := range after {
		if e.Action == "version.intent.export" {
			t.Errorf("unexpected version.intent.export audit row: %+v", e)
		}
	}
}

// TestReconcileRoutesRequireAuth is Task 7 fix round 1, item 3: every
// authenticated route must be behind the session middleware. M8
// (whole-branch review) derives the table straight from the server's own
// route registration — filtering s.routes on auth == true — rather than a
// hand-maintained list of paths, the same way TestOpenAPIRouteParity already
// keeps openapi.json honest against it. A future route registered with
// auth: true is automatically covered here; the old list could silently miss
// one (it stopped at the routes Task 7/17 happened to add, never the ones
// added since).
func TestReconcileRoutesRequireAuth(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{})
	srv := serverOf(t, ts)
	var cases []struct{ method, path string }
	for _, rt := range srv.routes {
		if !rt.auth {
			continue
		}
		// Every path parameter in this table is named {id} (versions,
		// drafts, drift ignores, notify channels, devices, groups, alarms,
		// users): a concrete value stands in for it so the request actually
		// reaches the auth middleware rather than 404ing on the pattern
		// itself.
		cases = append(cases, struct{ method, path string }{rt.method, strings.ReplaceAll(rt.pattern, "{id}", "1")})
	}
	if len(cases) == 0 {
		t.Fatal("no authenticated routes were found — the derivation is broken, not route coverage")
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.path, "")
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s %s unauthenticated = %d, want 401: %v", tc.method, tc.path, resp.StatusCode, out)
			}
		})
	}
}

// TestVersionDiffRoute is Task 18's diff route: it reads through to
// VersionDiff carrying both path and query parameters, the "lines" wrapper is
// never a null array (same convention as handleVersionsList's own nil-slice
// normalisation), an unknown version maps to 404 through the ordinary
// reconcileError path, and a malformed "against" gets its own, bespoke 400 —
// the one case this route does not hand to the manager at all.
func TestVersionDiffRoute(t *testing.T) {
	rec := &fakeReconciler{diffLines: []reconcile.Line{
		{Text: "Change Wi-Fi network 'Home': rename to 'MyHome'", Detail: "…", Kind: "set"},
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/versions/2/diff?against=1", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("diff = %d %v", resp.StatusCode, out)
	}
	if rec.diffID != 2 || rec.diffAgainst != 1 {
		t.Errorf("manager saw id=%d against=%d, want 2/1", rec.diffID, rec.diffAgainst)
	}
	lines, ok := out["lines"].([]any)
	if !ok || len(lines) != 1 {
		t.Fatalf("lines = %v", out["lines"])
	}

	resp, out = doJSON(t, c, "GET", ts.URL+"/api/v1/versions/2/diff?against=bogus", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad against = %d %v", resp.StatusCode, out)
	}
	if msg, _ := out["error"].(string); msg != "against must be a version number" {
		t.Errorf("error = %q", msg)
	}

	rec.diffLines, rec.diffErr = nil, fmt.Errorf("%w: version 99", reconcile.ErrVersionNotFound)
	resp, out = doJSON(t, c, "GET", ts.URL+"/api/v1/versions/99/diff", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown version diff = %d %v", resp.StatusCode, out)
	}

	rec.diffErr = nil
	resp, out = doJSON(t, c, "GET", ts.URL+"/api/v1/versions/2/diff", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty diff = %d %v", resp.StatusCode, out)
	}
	if lines, ok := out["lines"].([]any); !ok || len(lines) != 0 {
		t.Errorf("empty diff lines = %v, want []", out["lines"])
	}
}

// TestVersionRollbackRoute is Task 18's rollback route: a successful rollback
// is audited with the version id (same shape as Task 7's other audited
// routes), and a version that never applied comes back 409 with a plain
// message — never the raw "reconcile: " sentinel text (fix pattern the
// previous task's review already established for this handler family).
//
// The answer is the {draft, warning} envelope since the M4a sweep's Task 8: a
// rollback replays a whole historical document, and the sentence about the
// pause it can bring back has to reach the screen beside the draft it parks.
// `warning` rides beside `draft` the way rulesPatchResponse's does, and is
// ABSENT rather than empty when the manager has nothing to say.
func TestVersionRollbackRoute(t *testing.T) {
	rec := &fakeReconciler{
		rollbackDraft:   reconcile.DraftInfo{Source: "rollback:1", BaseVersion: 2},
		rollbackWarning: "Old TV is paused in that change, and the pause comes back with it.",
	}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/versions/1/rollback", "")
	draft, _ := out["draft"].(map[string]any)
	if resp.StatusCode != http.StatusOK || draft == nil || draft["source"] != "rollback:1" {
		t.Fatalf("rollback = %d %v", resp.StatusCode, out)
	}
	if out["warning"] != rec.rollbackWarning {
		t.Errorf("warning = %v, want the manager's own sentence %q", out["warning"], rec.rollbackWarning)
	}
	if rec.rollbackID != 1 {
		t.Errorf("manager saw id=%d, want 1", rec.rollbackID)
	}
	entries, err := st.Audit.List(context.Background(), 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "version.rollback" || entries[0].Detail != "version=1" {
		t.Fatalf("audit = %+v %v", entries, err)
	}

	// Nothing to warn about: the draft is still there, and the key is absent
	// rather than an empty string.
	rec.rollbackWarning = ""
	_, out = doJSON(t, c, "POST", ts.URL+"/api/v1/versions/1/rollback", "")
	if _, ok := out["warning"]; ok {
		t.Errorf("warning = %v on a rollback with nothing to say; the key must be absent", out["warning"])
	}
	if draft, _ := out["draft"].(map[string]any); draft == nil || draft["source"] != "rollback:1" {
		t.Errorf("the draft went with the warning: %v", out)
	}

	rec.rollbackErr = fmt.Errorf("%w: version 5", reconcile.ErrVersionNotApplied)
	resp, out = doJSON(t, c, "POST", ts.URL+"/api/v1/versions/5/rollback", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("never-applied rollback = %d %v", resp.StatusCode, out)
	}
	if msg, _ := out["error"].(string); strings.Contains(msg, "reconcile:") {
		t.Errorf("error message leaked a Go-ism: %q", msg)
	}
}
