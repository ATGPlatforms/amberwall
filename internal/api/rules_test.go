package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestRulesListPassesTheEngineCountersThroughAndAnswersTheView pins the join
// GET /rules exists for: the handler reads the router's own counters off the
// engine and hands them to the manager under the key the poller produced from
// the rendered comment — "rule:<key>", the comment with its aw: prefix cut
// (internal/collect/counters.go).
func TestRulesListPassesTheEngineCountersThroughAndAnswersTheView(t *testing.T) {
	rec := &fakeReconciler{rules: reconcile.RulesView{Pending: true,
		Rules: []reconcile.RuleView{{Key: "no-telnet", Name: "No telnet anywhere",
			Enabled: true, Action: "block", Target: "ports 23 over TCP",
			Scope: "every device", ScopeKind: "all"}}}}
	var eng *engine.Engine
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
		cfg.Router = &fakeRouterManager{}
		cfg.Reconcile = rec
		eng = cfg.Engine
	})
	if err := eng.Process(context.Background(), collect.Observation{
		Kind: collect.KindCounters, At: time.Unix(1_757_000_000, 0),
		Counters: []collect.RuleCounter{{Key: "rule:no-telnet", Packets: 412, Bytes: 40000}}}); err != nil {
		t.Fatal(err)
	}
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/rules", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := rec.rulesCounters["rule:no-telnet"].Packets; got != 412 {
		t.Fatalf("the manager was given %d packets under rule:no-telnet, want 412 "+
			"(the counter key is the rendered comment with its aw: prefix cut)", got)
	}
	if body["pending"] != true {
		t.Fatalf("pending = %v", body["pending"])
	}
	rules, _ := body["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("rules = %v", body["rules"])
	}
	first, _ := rules[0].(map[string]any)
	if first["target"] != "ports 23 over TCP" || first["scope"] != "every device" ||
		first["scopeKind"] != "all" {
		t.Fatalf("first rule = %v", first)
	}
	// Present and null, never absent and never zero: null is "never counted",
	// which is a different answer from a rule that has matched nothing.
	if v, ok := first["hits"]; !ok || v != nil {
		t.Fatalf("hits = %v (present=%v), want a present null", first["hits"], ok)
	}
	if v, ok := first["scopeId"]; !ok || v != nil {
		t.Fatalf("scopeId = %v (present=%v), want a present null for scope \"all\"", first["scopeId"], ok)
	}
}

// TestRulesListOfAHouseholdWithNoRulesIsAnEmptyList: the screen's empty state
// is a list of none, never a missing list.
func TestRulesListOfAHouseholdWithNoRulesIsAnEmptyList(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/rules", "")
	rules, ok := body["rules"].([]any)
	if !ok || len(rules) != 0 {
		t.Fatalf("rules = %#v, want []", body["rules"])
	}
}

// TestRulesCreateAuditsTheFieldsAndNeverTheValues is handleProtectPatch's
// contract applied here: the audit row names which fields were present on the
// wire and never what was in them — a target's value is a domain or an
// address somebody typed (spec §10).
func TestRulesCreateAuditsTheFieldsAndNeverTheValues(t *testing.T) {
	rec := &fakeReconciler{addressed: 4}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/rules",
		`{"name":"No TikTok for kids","action":"block",`+
			`"target":{"type":"domain","value":"tiktok.com","includeSubdomains":true},`+
			`"scope":{"type":"group","groupId":7}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.rulesPatch.Rule == nil || rec.rulesPatch.Rule.Key != "" ||
		rec.rulesPatch.Rule.Name == nil || *rec.rulesPatch.Rule.Name != "No TikTok for kids" ||
		rec.rulesPatch.Rule.Target == nil || rec.rulesPatch.Rule.Target.Value != "tiktok.com" ||
		rec.rulesPatch.Rule.Scope == nil || rec.rulesPatch.Rule.Scope.GroupID == nil ||
		*rec.rulesPatch.Rule.Scope.GroupID != 7 {
		t.Fatalf("patch = %+v", rec.rulesPatch.Rule)
	}
	draft, _ := body["draft"].(map[string]any)
	if draft["source"] != "rules" {
		t.Fatalf("draft = %v", body["draft"])
	}
	if body["addressed"].(float64) != 4 {
		t.Fatalf("addressed = %v, want the count the web's sentence is built from", body["addressed"])
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Action != "rules.patch" ||
		rows[0].Detail != "key=new fields=[action,name,scope,target] addressed=4" {
		t.Fatalf("audit = %+v", rows)
	}
	if strings.Contains(rows[0].Detail, "tiktok") {
		t.Fatalf("the audit row carried a value: %q", rows[0].Detail)
	}
}

// TestRulesCreateRefusesAKeyAndAFieldNobodyHasHeardOf: a key is minted from
// the name and never sent (master §5), and a typo in a field name gets a 400
// that names it rather than a silent drop read back as "nothing to change"
// (ruling R51's rule).
func TestRulesCreateRefusesAKeyAndAFieldNobodyHasHeardOf(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct{ name, body, contains string }{
		{"a key on a new rule", `{"key":"mine","name":"Mine"}`, "do not send a key"},
		{"a field nobody has heard of", `{"targets":{"type":"domain"}}`,
			`there is no field called "targets"`},
		{"body that is not JSON", `{`, "invalid JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/rules", tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if msg, _ := body["error"].(string); !strings.Contains(msg, tc.contains) {
				t.Fatalf("error = %q, want it to contain %q", msg, tc.contains)
			}
		})
	}
}

// TestRulesWritesRefuseTimesAndAScopeOnAWebsiteAllow is O5 of the
// launch-safety spec on the wire, through a real Manager: both rules routes
// refuse a website allow with times, or for some devices, in the strict
// tier's sentence and the refusal's own shape (spec §2.4): 400, the first
// problem's sentence as the error, and every problem's path and sentence
// beside it.
func TestRulesWritesRefuseTimesAndAScopeOnAWebsiteAllow(t *testing.T) {
	var m *reconcile.Manager
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
		m = reconcile.NewManager(reconcile.ManagerConfig{Store: cfg.Store})
		cfg.Reconcile = m
	})
	setupAndLogin(t, c, ts.URL)
	fixture, err := os.ReadFile("../intent/testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(context.Background(), "ajay", string(fixture)); err != nil {
		t.Fatal(err)
	}
	refused := func(path, sentence string) map[string]any {
		return map[string]any{"error": sentence, "problems": []any{map[string]any{"path": path, "message": sentence}}}
	}
	for _, tc := range []struct {
		name, method, path, body string
		want                     map[string]any
	}{
		{"a new website allow with times", "POST", "/api/v1/rules",
			`{"name":"Homework site","action":"allow","target":{"type":"domain","value":"homework.example"},` +
				`"scope":{"type":"all"},"schedule":{"days":["mon"],"from":"16:00","to":"18:00"}}`,
			refused("rules[homework-site].schedule", "A website allow applies at all times, so it can't have times.")},
		{"the block for the Kids group made an allow", "PATCH", "/api/v1/rules/no-tiktok-kids", `{"action":"allow"}`,
			refused("rules[no-tiktok-kids].scope", "A website allow applies to every device, so it can't be limited to some.")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.path, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%v)", resp.StatusCode, out)
			}
			if !reflect.DeepEqual(out, tc.want) {
				t.Errorf("body = %v\nwant %v", out, tc.want)
			}
		})
	}
}

// TestRulePatchTakesTheKeyFromTheAddress: the path is the identity, and a
// body naming a second rule would be two rules in one request with no honest
// error message for whichever half was wrong.
func TestRulePatchTakesTheKeyFromTheAddress(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/rules/no-telnet",
		`{"enabled":false,"schedule":null}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.rulesPatch.Rule == nil || rec.rulesPatch.Rule.Key != "no-telnet" ||
		rec.rulesPatch.Rule.Enabled == nil || *rec.rulesPatch.Rule.Enabled {
		t.Fatalf("patch = %+v", rec.rulesPatch.Rule)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	// schedule was sent as an explicit null. A null clears nothing — a clear is
	// an empty window (RuleTimePatch's comment) — but the row names the fields
	// the body carried, and a null is one of them.
	if rows[0].Action != "rules.patch" || rows[0].Detail != "key=no-telnet fields=[enabled,schedule]" {
		t.Fatalf("audit = %q", rows[0].Detail)
	}

	resp, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/rules/no-telnet", `{"key":"something-else"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "not the rule in the address") {
		t.Fatalf("error = %q", msg)
	}
}

// TestRuleDeleteSendsRemoveAndCarriesNoBody: a DELETE carries its subject in
// the address, and "remove" is what the patch shape calls this.
func TestRuleDeleteSendsRemoveAndCarriesNoBody(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "DELETE", ts.URL+"/api/v1/rules/no-telnet", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.rulesPatch.Rule == nil || rec.rulesPatch.Rule.Key != "no-telnet" ||
		!rec.rulesPatch.Rule.Remove {
		t.Fatalf("patch = %+v", rec.rulesPatch.Rule)
	}
	if draft, _ := body["draft"].(map[string]any); draft["source"] != "rules" {
		t.Fatalf("draft = %v", body["draft"])
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Action != "rules.patch" || rows[0].Detail != "key=no-telnet fields=[remove]" {
		t.Fatalf("audit = %q", rows[0].Detail)
	}
}

// TestRulesErrorsMapToStatuses is the whole sentinel table for these routes.
// ErrNoFreeAddress is the new one: a 400, not a 409 — the household asked for
// something this network has no room for — and the sentence names the network
// so the form can say which (spec §12).
func TestRulesErrorsMapToStatuses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		status   int
		contains string
	}{
		{"an invalid change", fmt.Errorf("%w: a rule needs a name", reconcile.ErrInvalidIntent),
			http.StatusBadRequest, "a rule needs a name"},
		{"nothing to change", reconcile.ErrNothingToChange,
			http.StatusBadRequest, "There's nothing new to save."},
		{"the router is not managed", reconcile.ErrNotManaged,
			http.StatusConflict, "not managed"},
		{"an apply is running", reconcile.ErrApplyInProgress,
			http.StatusConflict, "already being applied"},
		{"the lists are syncing", reconcile.ErrListsSyncing,
			http.StatusConflict, "try again in a minute"},
		{"a restore is pending", reconcile.ErrRestorePending, http.StatusConflict, ""},
		{"the address band is exhausted",
			fmt.Errorf("%w: the Home network has no address left between 192.168.88.2 and 192.168.88.99",
				reconcile.ErrNoFreeAddress),
			http.StatusBadRequest, "Home network"},
		{"the lease table could not be read", reconcile.ErrLeasesUnreadable,
			http.StatusBadGateway, "Amberwall could not read the router's address leases, " +
				"so it cannot tell which address this device already has. " +
				"Try again when the router answers."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, _ := testServerWithReconciler(t, &fakeReconciler{rulesPatchErr: tc.err})
			setupAndLogin(t, c, ts.URL)
			resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/rules", `{"name":"x"}`)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			msg, _ := body["error"].(string)
			if tc.contains != "" && !strings.Contains(msg, tc.contains) {
				t.Fatalf("error = %q, want it to contain %q", msg, tc.contains)
			}
			if strings.Contains(msg, "reconcile:") {
				t.Fatalf("a Go package prefix reached the browser: %q", msg)
			}
		})
	}
}

// TestRulesListErrorMapsToo: a GET goes through the same mapping, so an
// unadopted router is a 409 and not a 502.
func TestRulesListErrorMapsToo(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{rulesErr: reconcile.ErrNotManaged})
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/rules", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

// TestEveryRulesWriteRouteAnswersTheSameEnvelope is the one shape the web and
// Task 16 both read. The tests above assert what reached the manager and what
// the audit row says; none of them looks at what came back, so a route that
// answered a bare DraftInfo — the shape PATCH /protect and PATCH /network
// answer, and the one this response type exists to get away from — passed
// every one of them. The count is the half that is easiest to drop: it is
// only ever read by the sentence D10 asks the screen to show, so a body that
// still carries `draft` and no `addressed` reads as a perfectly good answer
// to every other assertion here.
func TestEveryRulesWriteRouteAnswersTheSameEnvelope(t *testing.T) {
	rec := &fakeReconciler{addressed: 3}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct{ name, method, path, body string }{
		{"create", "POST", "/api/v1/rules", `{"name":"No telnet"}`},
		{"edit", "PATCH", "/api/v1/rules/no-telnet", `{"enabled":false}`},
		{"delete", "DELETE", "/api/v1/rules/no-telnet", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := doJSON(t, c, tc.method, ts.URL+tc.path, tc.body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			draft, ok := body["draft"].(map[string]any)
			if !ok || draft["source"] != "rules" {
				t.Fatalf("draft = %#v, want the pending change under \"draft\"", body["draft"])
			}
			// The count the web's "and three other devices will be given
			// fixed addresses" is built from. A route that dropped it would
			// leave the screen saying nothing about the devices it is about
			// to renumber.
			if body["addressed"] != float64(3) {
				t.Fatalf("addressed = %#v, want 3", body["addressed"])
			}
		})
	}
}

// TestPauseDeadline is spec §9's "exactly one of minutes, untilTomorrow or
// open, and none or several is 400 with 'say how long for'" — the same rule,
// for the same reason, PatchProtect applies to its sections.
func TestPauseDeadline(t *testing.T) {
	now := time.Date(2026, 9, 16, 21, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		body    string
		wantErr bool
		want    *time.Time
	}{
		{"thirty minutes", `{"minutes":30}`, false, timeptr(now.Add(30 * time.Minute))},
		{"an hour", `{"minutes":60}`, false, timeptr(now.Add(time.Hour))},
		{"until I say", `{"open":true}`, false, nil},
		{"nothing at all", `{}`, true, nil},
		{"minutes sent as an explicit null", `{"minutes":null}`, true, nil},
		{"zero minutes, which says nothing", `{"minutes":0}`, true, nil},
		{"minutes that is not a number", `{"minutes":"thirty"}`, true, nil},
		{"two of them", `{"minutes":30,"open":true}`, true, nil},
		{"the other two", `{"untilTomorrow":true,"open":true}`, true, nil},
		{"a null beside a real one", `{"minutes":null,"open":true}`, false, nil},
		{"open sent as false, which is not a choice", `{"open":false}`, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b pauseBody
			if err := json.Unmarshal([]byte(tc.body), &b); err != nil {
				t.Fatal(err)
			}
			got, err := pauseDeadline(now, b)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("pauseDeadline = %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("deadline = %s, want none", got)
			case tc.want != nil && (got == nil || !got.Equal(*tc.want)):
				t.Fatalf("deadline = %v, want %s", got, *tc.want)
			}
		})
	}
}

// TestPauseDeadlineUntilTomorrowIsTheNextLocalSix pins spec §9's one time
// rule that is not PauseUntil's alone to state: the deadline is resolved at
// the moment the pause is taken, not at render time, so a pause taken at
// 05:30 ends half an hour later rather than a day and a half.
func TestPauseDeadlineUntilTomorrowIsTheNextLocalSix(t *testing.T) {
	var b pauseBody
	if err := json.Unmarshal([]byte(`{"untilTomorrow":true}`), &b); err != nil {
		t.Fatal(err)
	}
	early := time.Date(2026, 9, 16, 5, 30, 0, 0, time.Local)
	got, err := pauseDeadline(early, b)
	if err != nil || got == nil {
		t.Fatalf("pauseDeadline = %v %v", got, err)
	}
	if d := got.Sub(early); d <= 0 || d > time.Hour {
		t.Fatalf("a pause taken at 05:30 ends in %s, want the same morning's 06:00", d)
	}
}

func timeptr(t time.Time) *time.Time { return &t }

// TestDevicePauseAnswers202AndHandsTheManagerTheDeadline: a pause answers 202
// because the apply runs behind it and reports on the existing `apply` SSE
// event (spec §9). The store device itself goes to the manager, because
// promotion is by MAC and the manager is what mints the intent entry (D9).
func TestDevicePauseAnswers202AndHandsTheManagerTheDeadline(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:10", "kids-ipad", true)
	setupAndLogin(t, c, ts.URL)

	before := time.Now()
	resp, body := doJSON(t, c, "POST",
		fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, dev.ID), `{"minutes":30}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	if rec.pause.Kind != "device" || rec.pause.Device.ID != dev.ID ||
		rec.pause.Device.MAC != "AA:BB:CC:DD:EE:10" {
		t.Fatalf("pause = %+v", rec.pause)
	}
	if rec.pause.Until == nil {
		t.Fatal("a thirty-minute pause must carry a deadline")
	}
	if d := rec.pause.Until.Sub(before); d < 29*time.Minute || d > 31*time.Minute {
		t.Fatalf("deadline is %s away, want about thirty minutes", d)
	}
	if body["paused"] != true || body["until"] == nil {
		t.Fatalf("body = %v", body)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Action != "device.pause" ||
		!strings.HasPrefix(rows[0].Detail, fmt.Sprintf("id=%d until=20", dev.ID)) {
		t.Fatalf("audit = %+v", rows[0])
	}
}

func TestDevicePauseUntilISayRecordsNoDeadline(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:11", "old-tv", true)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST",
		fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, dev.ID), `{"open":true}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.pause.Until != nil {
		t.Fatalf("until = %s, want none for \"until I say\"", rec.pause.Until)
	}
	if body["until"] != nil {
		t.Fatalf("until = %v, want null", body["until"])
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Detail != fmt.Sprintf("id=%d until=open", dev.ID) {
		t.Fatalf("audit = %q: an open pause must be distinguishable from a row that "+
			"forgot to say", rows[0].Detail)
	}
}

// TestDevicePauseOnAMergedRowPausesTheDeviceItIsMergedInto is decision 7
// arriving at the pause route. A row merged into another is one of several
// ways the same physical device connects, and the manager works from the row
// it is handed: it promotes that row and its OWN aliases, so handing it the
// alias row promotes one MAC, pauses the network that MAC joined and leaves
// the device's real entry — and every other address it holds — untouched. The
// household then has a device that is paused on the Wi-Fi it is not using,
// and nothing on screen says so.
//
// The hop is the API's, which is why this is asserted here: the manager's own
// half — every address of the row it is given — is pinned by
// TestSetPausePausesEveryMergedAddress, so this test is what proves the route
// hands it the row that half is about.
func TestDevicePauseOnAMergedRowPausesTheDeviceItIsMergedInto(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	ctx := context.Background()
	device := seedDevice(t, st, "AA:BB:CC:DD:EE:01", "old-tv", true)
	alias := seedDevice(t, st, "AA:BB:CC:00:00:42", "", true)
	if err := st.Devices.Merge(ctx, alias.ID, device.ID); err != nil {
		t.Fatal(err)
	}
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "POST",
		fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, alias.ID), `{"open":true}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: the pause was refused", resp.StatusCode)
	}
	if rec.pause.Kind != "device" || rec.pause.Device.ID != device.ID ||
		rec.pause.Device.MAC != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("pause = %+v, want the device the row is merged into — pausing the "+
			"alias pauses one MAC, which is one network of it", rec.pause)
	}
	if rec.pause.Device.MergedInto != nil {
		t.Errorf("the manager was handed a row that is still an alias: %+v", rec.pause.Device)
	}
	// And the audit row still names the device the URL named: it records what
	// was asked for, while the version list says what happened.
	rows, _ := st.Audit.List(ctx, 10)
	if rows[0].Action != "device.pause" ||
		!strings.HasPrefix(rows[0].Detail, fmt.Sprintf("id=%d ", alias.ID)) {
		t.Fatalf("audit = %+v, want the id the request named", rows[0])
	}
}

func TestDevicePauseStatuses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		err      error
		unknown  bool
		status   int
		contains string
	}{
		{"nothing selected", `{}`, nil, false, http.StatusBadRequest, "say how long for"},
		{"two selected", `{"minutes":30,"untilTomorrow":true}`, nil, false,
			http.StatusBadRequest, "say how long for"},
		{"a device that is not there", `{"minutes":30}`, nil, true,
			http.StatusNotFound, "no such device"},
		{"an apply is already running", `{"minutes":30}`, reconcile.ErrApplyInProgress, false,
			http.StatusConflict, "already being applied"},
		{"the lists are syncing", `{"minutes":30}`, reconcile.ErrListsSyncing, false,
			http.StatusConflict, "try again in a minute"},
		{"the router is not managed", `{"minutes":30}`, reconcile.ErrNotManaged, false,
			http.StatusConflict, "not managed"},
		{"a restore is pending", `{"minutes":30}`, reconcile.ErrRestorePending, false,
			http.StatusConflict, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{pauseErr: tc.err}
			ts, c, st := testServerWithReconciler(t, rec)
			dev := seedDevice(t, st, "AA:BB:CC:DD:EE:12", "phone", true)
			setupAndLogin(t, c, ts.URL)
			id := dev.ID
			if tc.unknown {
				id = dev.ID + 9999
			}
			resp, body := doJSON(t, c, "POST",
				fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, id), tc.body)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			msg, _ := body["error"].(string)
			if tc.contains != "" && !strings.Contains(msg, tc.contains) {
				t.Fatalf("error = %q, want it to contain %q", msg, tc.contains)
			}
			if tc.status != http.StatusAccepted && tc.status != http.StatusConflict &&
				rec.pause.Kind != "" {
				t.Fatalf("the manager was called for a request that should never have "+
					"reached it: %+v", rec.pause)
			}
		})
	}
}

// TestAnInstantChangeThatWouldLockAmberwallOutIs409WithTheFindingsWords is
// launch-safety spec §5.3's O3 row: a pause, a resume, or a remote-access
// device added or removed, that the predictor refuses, answers 409 with the
// finding's words. The manager wraps the finding as StartApply does.
func TestAnInstantChangeThatWouldLockAmberwallOutIs409WithTheFindingsWords(t *testing.T) {
	const words = "the rule that lets Amberwall talk to the router is missing or no longer first, so the router would stop answering Amberwall"
	refused := fmt.Errorf("%w: %s", reconcile.ErrFatalFinding, words)
	for _, tc := range []struct {
		name, method, path, body string
		refuse                   func(*fakeReconciler)
	}{
		{"pause a device", "POST", "/api/v1/devices/%d/pause", `{"minutes":30}`,
			func(f *fakeReconciler) { f.pauseErr = refused }},
		{"resume a device", "DELETE", "/api/v1/devices/%d/pause", "",
			func(f *fakeReconciler) { f.clearErr = refused }},
		{"pause a rule", "POST", "/api/v1/rules/no-tiktok-kids/pause", `{"minutes":30}`,
			func(f *fakeReconciler) { f.pauseErr = refused }},
		{"resume a rule", "DELETE", "/api/v1/rules/no-tiktok-kids/pause", "",
			func(f *fakeReconciler) { f.clearErr = refused }},
		{"add a remote-access device", "POST", "/api/v1/vpn/peers", `{"name":"tablet","allowLan":true}`,
			func(f *fakeReconciler) { f.vpnCreateErr = refused }},
		{"remove a remote-access device", "DELETE", "/api/v1/vpn/peers/ajay-phone", "",
			func(f *fakeReconciler) { f.vpnRemoveErr = refused }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The device is in the document, so a resume reaches the manager.
			rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
				"AA:BB:CC:DD:EE:12": {Key: "phone", MAC: "AA:BB:CC:DD:EE:12", Name: "phone", Paused: true}}}
			tc.refuse(rec)
			ts, c, st := testServerWithReconciler(t, rec)
			dev := seedDevice(t, st, "AA:BB:CC:DD:EE:12", "phone", true)
			setupAndLogin(t, c, ts.URL)
			path := tc.path
			if strings.Contains(path, "%d") {
				path = fmt.Sprintf(path, dev.ID)
			}
			resp, body := doJSON(t, c, tc.method, ts.URL+path, tc.body)
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d %v, want 409", resp.StatusCode, body)
			}
			want := "this change would lock Amberwall out of the router: " + words
			if got, _ := body["error"].(string); got != want {
				t.Errorf("error = %q, want %q", got, want)
			}
		})
	}
}

// TestDeviceResumeResolvesTheIntentKey: a pause row is filed under the INTENT
// key, which only the document knows, so a resume has to go through it.
func TestDeviceResumeResolvesTheIntentKey(t *testing.T) {
	rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
		"AA:BB:CC:DD:EE:10": {Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:10", Name: "Kids iPad", Paused: true}}}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:10", "kids-ipad", true)
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, dev.ID), "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	if rec.clearKind != "device" || rec.clearKey != "kids-ipad" {
		t.Fatalf("ClearPause got %q %q, want the intent key", rec.clearKind, rec.clearKey)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Action != "device.resume" || rows[0].Detail != fmt.Sprintf("id=%d", dev.ID) {
		t.Fatalf("audit = %+v", rows[0])
	}
}

// TestDeviceResumeOnAMergedRowClearsTheDevicesPause is the mirror of the pause
// hop, and it is not optional once the pause has one: the row is filed under
// the DEVICE's intent key, so resolving the alias row would clear the alias's
// own entry, leave the device's entry paused and leave the deadline in place —
// a resume that answers 202 and does not resume. Both keys are in the map so a
// route that skipped the hop has one to find and the failure is a wrong key
// rather than an accidental no-op.
func TestDeviceResumeOnAMergedRowClearsTheDevicesPause(t *testing.T) {
	rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
		"AA:BB:CC:DD:EE:01": {Key: "old-tv", MAC: "AA:BB:CC:DD:EE:01", Paused: true},
		"AA:BB:CC:00:00:42": {Key: "dev-000042", MAC: "AA:BB:CC:00:00:42", Paused: true},
	}}
	ts, c, st := testServerWithReconciler(t, rec)
	ctx := context.Background()
	device := seedDevice(t, st, "AA:BB:CC:DD:EE:01", "old-tv", true)
	alias := seedDevice(t, st, "AA:BB:CC:00:00:42", "", true)
	if err := st.Devices.Merge(ctx, alias.ID, device.ID); err != nil {
		t.Fatal(err)
	}
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "DELETE",
		fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, alias.ID), "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	if rec.clearKind != "device" || rec.clearKey != "old-tv" {
		t.Fatalf("ClearPause got %q %q, want the device's own key — the deadline row is "+
			"filed under the device, so an alias's key finds no row to clear",
			rec.clearKind, rec.clearKey)
	}
}

// TestDeviceResumeOnADeviceTheDocumentNeverKnew: a device with no intent
// entry has never been paused, so there is nothing to resume and nothing to
// fail. The card settles on "not paused", which is already true.
func TestDeviceResumeOnADeviceTheDocumentNeverKnew(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:13", "guest-laptop", true)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, dev.ID), "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["paused"] != false {
		t.Fatalf("body = %v", body)
	}
	// The key alone cannot say this: an empty key is what a route that called
	// ClearPause with a name it never resolved would send too, and a row
	// filed under "" is not nothing. What the contract forbids is the call.
	if rec.cleared {
		t.Fatalf("ClearPause was called for a device with no intent entry: %q %q",
			rec.clearKind, rec.clearKey)
	}
}

func TestDeviceResumeOnAnUnknownDeviceIs404(t *testing.T) {
	ts, c, st := testServerWithReconciler(t, &fakeReconciler{})
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:14", "phone", true)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "DELETE",
		fmt.Sprintf("%s/api/v1/devices/%d/pause", ts.URL, dev.ID+9999), "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if msg, _ := body["error"].(string); msg != "no such device" {
		t.Fatalf("error = %q", msg)
	}
}

// TestRulePauseAndResume: D8 — a paused rule is a disabled rule, and the same
// four durations serve it (D13).
func TestRulePauseAndResume(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/rules/no-telnet/pause", `{"untilTomorrow":true}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}
	if rec.pause.Kind != "rule" || rec.pause.RuleKey != "no-telnet" || rec.pause.Until == nil {
		t.Fatalf("pause = %+v", rec.pause)
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	if rows[0].Action != "rule.pause" || !strings.HasPrefix(rows[0].Detail, "key=no-telnet until=20") {
		t.Fatalf("audit = %+v", rows[0])
	}

	resp, _ = doJSON(t, c, "DELETE", ts.URL+"/api/v1/rules/no-telnet/pause", "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec.clearKind != "rule" || rec.clearKey != "no-telnet" {
		t.Fatalf("ClearPause got %q %q", rec.clearKind, rec.clearKey)
	}
	rows, _ = st.Audit.List(context.Background(), 10)
	if rows[0].Action != "rule.resume" || rows[0].Detail != "key=no-telnet" {
		t.Fatalf("audit = %+v", rows[0])
	}
}

func TestRulePauseWithNothingSelectedIs400(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/rules/no-telnet/pause", `{}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "say how long for") {
		t.Fatalf("error = %q", msg)
	}
	if rec.pause.Kind != "" {
		t.Fatal("the manager was called for a pause with no duration")
	}
}

func TestRuleResumeErrorMaps(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{clearErr: reconcile.ErrApplyInProgress})
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "DELETE", ts.URL+"/api/v1/rules/no-telnet/pause", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

// TestDeviceScheduleParksADraft: a bedtime is configuration, so it parks a
// draft like every other configuration change (D3), and it goes through the
// same PatchRules call a rule does (spec §4.1). The address is the identity,
// so deviceId never comes off the wire.
func TestDeviceScheduleParksADraft(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:15", "kids-ipad", true)
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "PATCH",
		fmt.Sprintf("%s/api/v1/devices/%d/schedule", ts.URL, dev.ID),
		`{"enabled":true,"weekdays":"07:00-20:00","weekends":""}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	sp := rec.rulesPatch.Schedule
	if sp == nil || sp.DeviceID != dev.ID || sp.Enabled == nil || !*sp.Enabled ||
		sp.Weekdays == nil || *sp.Weekdays != "07:00-20:00" ||
		sp.Weekends == nil || *sp.Weekends != "" {
		t.Fatalf("schedule patch = %+v", sp)
	}
	if rec.rulesPatch.Rule != nil {
		t.Fatalf("a bedtime is not a rule section: %+v", rec.rulesPatch.Rule)
	}
	if draft, _ := body["draft"].(map[string]any); draft["source"] != "rules" {
		t.Fatalf("draft = %v", body["draft"])
	}
	rows, _ := st.Audit.List(context.Background(), 10)
	want := fmt.Sprintf("section=schedule deviceId=%d fields=[enabled,weekdays,weekends]", dev.ID)
	if rows[0].Action != "rules.patch" || rows[0].Detail != want {
		t.Fatalf("audit = %q, want %q", rows[0].Detail, want)
	}
}

func TestDeviceScheduleStatuses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		unknown  bool
		err      error
		status   int
		contains string
	}{
		{"a device that is not there", `{"enabled":true}`, true, nil,
			http.StatusNotFound, "no such device"},
		{"a field nobody has heard of", `{"weekdayz":"07:00-20:00"}`, false, nil,
			http.StatusBadRequest, `there is no field called "weekdayz"`},
		{"body that is not JSON", `{`, false, nil, http.StatusBadRequest, "invalid JSON"},
		{"nothing to change", `{}`, false, reconcile.ErrNothingToChange,
			http.StatusBadRequest, "There's nothing new to save."},
		{"an apply is running", `{"enabled":true}`, false, reconcile.ErrApplyInProgress,
			http.StatusConflict, "already being applied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, st := testServerWithReconciler(t, &fakeReconciler{rulesPatchErr: tc.err})
			dev := seedDevice(t, st, "AA:BB:CC:DD:EE:16", "kids-ipad", true)
			setupAndLogin(t, c, ts.URL)
			id := dev.ID
			if tc.unknown {
				id = dev.ID + 9999
			}
			resp, body := doJSON(t, c, "PATCH",
				fmt.Sprintf("%s/api/v1/devices/%d/schedule", ts.URL, id), tc.body)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if msg, _ := body["error"].(string); !strings.Contains(msg, tc.contains) {
				t.Fatalf("error = %q, want it to contain %q", msg, tc.contains)
			}
		})
	}
}

// TestRuleFieldsNeverNamesTheSubject is the audit line's own rule applied to
// the rule half of the body: a rule's key is carried by the route's address
// and is not an edit, so it never appears in fields=[...] — while a field sent
// as an explicit null still does, because the row names what the body carried.
// (A null is not a clear: RuleTimePatch's comment.)
//
// A rule body naming its own key never reaches this helper through the route
// either — handleRulePatch takes the path's key and refuses a different one —
// so nothing but this covers it.
func TestRuleFieldsNeverNamesTheSubject(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"a rule body", `{"key":"no-telnet","enabled":false}`, "enabled"},
		{"a field sent as an explicit null is still named on a rule",
			`{"schedule":null}`, "schedule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.body), &raw); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(ruleFields(raw, "key"), ","); got != tc.want {
				t.Fatalf("fields = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestScheduleDetailNamesTheDeviceOnceAndNeverInItsFields is the bedtime's
// half of the same rule, driven through the builder the route's audit row is
// actually composed from — so a call site that forgot to declare deviceId an
// identity fails here rather than only in a hand-built helper call.
//
// The body carries deviceId because the ROUTE refuses one (scheduleFieldNames
// answers 400: the address is the identity), which leaves this the only place
// the exclusion is reachable at all. A row reading
// fields=[deviceId,weekdays,...] says the device was edited, which is exactly
// what this line is not.
func TestScheduleDetailNamesTheDeviceOnceAndNeverInItsFields(t *testing.T) {
	var raw map[string]json.RawMessage
	body := `{"deviceId":7,"weekdays":"07:00-20:00","weekends":null}`
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatal(err)
	}
	want := "section=schedule deviceId=7 fields=[weekdays,weekends]"
	if got := scheduleDetail(raw, 7); got != want {
		t.Fatalf("detail = %q, want %q", got, want)
	}
}

// TestDeviceScheduleAnswersTheSameEnvelopeAsItsRuleRoutes: the Bedtime card
// reads the same two keys every other PatchRules-backed route answers, so a
// hand-written fifth response shape cannot creep in beside the shared one. A
// bedtime allocates no fixed addresses, so the count is a real zero and not a
// key that quietly stopped being written.
func TestDeviceScheduleAnswersTheSameEnvelopeAsItsRuleRoutes(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:17", "kids-ipad", true)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "PATCH",
		fmt.Sprintf("%s/api/v1/devices/%d/schedule", ts.URL, dev.ID), `{"weekdays":"07:00-20:00"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	draft, ok := body["draft"].(map[string]any)
	if !ok || draft["source"] != "rules" {
		t.Fatalf("draft = %#v, want the pending change under \"draft\"", body["draft"])
	}
	if body["addressed"] != float64(0) {
		t.Fatalf("addressed = %#v, want 0 for a bedtime, which fixed-addresses nothing",
			body["addressed"])
	}
}

// TestDeviceScheduleOnAMergedRowWritesTheDevicesBedtime is the same hop on the
// parked path: the Bedtime card's route turns the id in the URL into the store
// row the manager is asked about, so a bedtime set on one of a device's
// addresses is the device's own bedtime rather than one kid-control entry for
// the network that address joined.
func TestDeviceScheduleOnAMergedRowWritesTheDevicesBedtime(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	ctx := context.Background()
	device := seedDevice(t, st, "AA:BB:CC:DD:EE:01", "old-tv", true)
	alias := seedDevice(t, st, "AA:BB:CC:00:00:42", "", true)
	if err := st.Devices.Merge(ctx, alias.ID, device.ID); err != nil {
		t.Fatal(err)
	}
	setupAndLogin(t, c, ts.URL)

	resp, _ := doJSON(t, c, "PATCH",
		fmt.Sprintf("%s/api/v1/devices/%d/schedule", ts.URL, alias.ID), `{"weekdays":"06:30-19:30"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the envelope every rules route answers", resp.StatusCode)
	}
	if rec.rulesPatch.Schedule == nil || rec.rulesPatch.Schedule.DeviceID != device.ID {
		t.Fatalf("schedule patch = %+v, want the device the row is merged into — a "+
			"bedtime written to the alias covers the SSID that MAC joined and no other",
			rec.rulesPatch.Schedule)
	}
	if got := rec.rulesPatch.Schedule.Weekdays; got == nil || *got != "06:30-19:30" {
		t.Errorf("weekdays = %v, want the window the body carried", got)
	}
}

// TestPauseAndScheduleStoreFaultsAre500NotFakeNotFound is M3d's rule
// applied to the three routes this task adds: each
// reads the device row first, and each keeps Devices.Get's (found, err) pair
// apart — a store that cannot answer is a 500, never a household being told
// their device does not exist. Same seam as
// TestDevicePatchStoreFaultIs500NotFakeNotFound: cfg.Auth keeps its own
// working store, only cfg.Store is swapped for the closed one.
func TestPauseAndScheduleStoreFaultsAre500NotFakeNotFound(t *testing.T) {
	for _, tc := range []struct{ name, method, suffix, body string }{
		{"pause", "POST", "/pause", `{"minutes":30}`},
		{"resume", "DELETE", "/pause", ""},
		{"schedule", "PATCH", "/schedule", `{"enabled":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dataStore, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			dev, _, err := dataStore.Devices.UpsertSeen(ctx,
				store.SeenDevice{MAC: "AA:BB:CC:00:00:02", At: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			if err := dataStore.Close(); err != nil {
				t.Fatal(err)
			}
			ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.Store = dataStore })
			setupAndLogin(t, c, ts.URL)
			resp, body := doJSON(t, c, tc.method,
				fmt.Sprintf("%s/api/v1/devices/%d%s", ts.URL, dev.ID, tc.suffix), tc.body)
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("%s against a closed store = %d %v, want 500 (a store fault is "+
					"not a device that is not there)", tc.name, resp.StatusCode, body)
			}
		})
	}
}

// TestRulesPatchCarriesTheBlocklistWarningBesideTheCount is decision 6's wire
// half. `addressed` keeps its place and its name — nothing already reading it
// may break — and `warning` sits beside it, absent entirely when there is
// none. The audit row says a warning was given and never the name it was
// about, spec §10's rule for every value a household typed.
func TestRulesPatchCarriesTheBlocklistWarningBesideTheCount(t *testing.T) {
	const warned = "tiktok.com is already blocked for every device by HaGeZi Light. " +
		"This rule makes it reachable again for every device it does not cover."
	rec := &fakeReconciler{addressed: 2, warning: warned}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/rules",
		`{"name":"No TikTok for the teens","action":"block",`+
			`"target":{"type":"domain","value":"tiktok.com"},`+
			`"scope":{"type":"group","groupId":7}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200: decision 6 warns, it does not refuse", resp.StatusCode)
	}
	if body["addressed"] != float64(2) {
		t.Fatalf("addressed = %v, want 2 in its own place under its own name", body["addressed"])
	}
	if body["warning"] != warned {
		t.Fatalf("warning = %v, want the manager's own sentence", body["warning"])
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || !strings.Contains(rows[0].Detail, "warned=blocklist") {
		t.Fatalf("audit = %+v, want the row to say a warning was given", rows)
	}
	if strings.Contains(rows[0].Detail, "tiktok") {
		t.Fatalf("the audit row carried a value: %q", rows[0].Detail)
	}

	// And a save with nothing to warn about carries no key at all, so a client
	// reading `warning` never has to tell "" apart from "absent".
	rec.warning = ""
	_, quiet := doJSON(t, c, "POST", ts.URL+"/api/v1/rules", `{"name":"No telnet"}`)
	if _, present := quiet["warning"]; present {
		t.Fatalf("warning = %v on a save with nothing to say, want the key absent", quiet["warning"])
	}
}

// TestRulesPatchCarriesTheJoinNoteBesideTheCount is D2's other half on the
// wire (2026-09-19 bench round). A device the router holds no usable lease for
// is given a band address, and a rule scoped to it reaches it only when it
// next joins the network — so the save names it. The key is absent entirely
// when there is nobody to name, exactly as `warning` is, so a client never has
// to tell an empty list apart from a missing one.
func TestRulesPatchCarriesTheJoinNoteBesideTheCount(t *testing.T) {
	rec := &fakeReconciler{addressed: 2, nextJoin: []string{"Tim's console"}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/rules", `{"name":"No telnet"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	got, ok := body["nextJoin"].([]any)
	if !ok || len(got) != 1 || got[0] != "Tim's console" {
		t.Fatalf("nextJoin = %v, want the names of the devices that are not on their address yet", body["nextJoin"])
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || strings.Contains(rows[0].Detail, "console") {
		t.Fatalf("audit = %+v, want the row to name no device: a device's name is the household's own (spec §10)", rows)
	}

	rec.nextJoin = nil
	_, quiet := doJSON(t, c, "POST", ts.URL+"/api/v1/rules", `{"name":"No telnet"}`)
	if _, present := quiet["nextJoin"]; present {
		t.Fatalf("nextJoin = %v on a save that gave nobody a band address, want the key absent", quiet["nextJoin"])
	}
}
