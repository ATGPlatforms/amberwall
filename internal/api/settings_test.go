package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestRetentionReadsTheDefaultsAndPatchesOneField(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/settings/retention", "")
	want := map[string]float64{"lookupsDays": 7, "lookupRollupsDays": 90, "usageMinutesDays": 30,
		"usageHoursDays": 365, "usageDaysDays": 0, "destinationsDays": 90}
	for k, v := range want {
		if body[k] != v {
			t.Fatalf("%s = %v, want %v (the spec §8 defaults)", k, body[k], v)
		}
	}
	resp, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/retention", `{"usageHoursDays": 400}`)
	if resp.StatusCode != http.StatusOK || body["usageHoursDays"] != float64(400) || body["lookupsDays"] != float64(7) {
		t.Fatalf("after the patch: %d %v", resp.StatusCode, body)
	}
	if got := st.Settings.DaysOr(ctx, store.SettingUsageHoursRetentionDays, 365); got != 400 {
		t.Fatalf("stored = %d", got)
	}
	// The patch is audited, naming the field and the value.
	entries, err := st.Audit.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "settings.retention" && strings.Contains(e.Detail, "usageHoursDays=400") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit row for the patch in %+v", entries)
	}
	// The lookup key is the one the Protect card's field writes (spec §9).
	if _, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/retention", `{"lookupsDays": 14}`); body["lookupsDays"] != float64(14) {
		t.Fatalf("lookupsDays after the patch = %v", body["lookupsDays"])
	}
	if raw, _, _ := st.Settings.Get(ctx, store.SettingDNSQueryLogRetentionDays); raw != "14" {
		t.Fatalf("dns.query_log_retention_days = %q", raw)
	}
	// Zero is "for ever" for the daily table alone.
	if resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/retention", `{"usageDaysDays": 0}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("usageDaysDays 0 = %d, want 200", resp.StatusCode)
	}
}

func TestRetentionRefusesBadValuesWithoutWritingAnything(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	cases := []struct {
		body string
		want string
	}{
		{`{"lookupsDays": 400}`, "lookupsDays"},         // P5: the lookup log keeps M3a's year
		{`{"usageMinutesDays": 0}`, "usageMinutesDays"}, // only the daily table takes zero
		{`{"destinationsDays": 4000}`, "destinationsDays"},
		{`{"usageHoursDays": -1}`, "usageHoursDays"},
		{`{"usageHoursDays": 400, "lookupsDays": 400}`, "lookupsDays"}, // one bad field refuses the whole patch
		{`{"somethingElse": 3}`, "somethingElse"},
		{`{}`, "There's nothing new to save."},
		{`{"usageDaysDays": null}`, "usageDaysDays"}, // null is not a number, and never "for ever"
		{`{"usageHoursDays": "soon"}`, "usageHoursDays"},
	}
	for _, tc := range cases {
		resp, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/retention", tc.body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d, want 400", tc.body, resp.StatusCode)
		}
		if msg, _ := body["error"].(string); !strings.Contains(msg, tc.want) {
			t.Fatalf("%s: error = %q, want it to name %q", tc.body, msg, tc.want)
		}
	}
	// The good half of the mixed patch did not land.
	if got := st.Settings.DaysOr(ctx, store.SettingUsageHoursRetentionDays, 365); got != 365 {
		t.Fatalf("a refused patch wrote usageHoursDays = %d", got)
	}
}

// TestRetentionViewMapsEachFieldByName guards retentionView's read against
// the fragility positional indexing carries (m3c.md:364-365). It cannot
// reorder retentionFields itself — that slice is package state shared with
// every other test, and there is no seam to swap it per test — so instead
// it seeds six distinct values, one per underlying setting key (two of the
// six defaults coincide at 90, exactly the case a same-valued positional
// bug could hide behind), and reads them back by name through the route.
func TestRetentionViewMapsEachFieldByName(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	seed := map[string]int{
		store.SettingDNSQueryLogRetentionDays:       11,
		store.SettingDNSRollupRetentionDays:         22,
		store.SettingUsageMinutesRetentionDays:      33,
		store.SettingUsageHoursRetentionDays:        44,
		store.SettingUsageDaysRetentionDays:         55,
		store.SettingUsageDestinationsRetentionDays: 66,
	}
	for key, v := range seed {
		if err := st.Settings.Set(ctx, key, strconv.Itoa(v)); err != nil {
			t.Fatal(err)
		}
	}
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/settings/retention", "")
	want := map[string]float64{
		"lookupsDays": 11, "lookupRollupsDays": 22, "usageMinutesDays": 33,
		"usageHoursDays": 44, "usageDaysDays": 55, "destinationsDays": 66,
	}
	for field, v := range want {
		if body[field] != v {
			t.Fatalf("%s = %v, want %v (its own setting key's value, not another field's)", field, body[field], v)
		}
	}
}

// Task 11 (M4b spec §9): the update check's one switch. The default is off —
// nothing contacts MikroTik until a household turns it on — so GET answers
// false on a fresh store, the patch writes "1" or "", and a body without the
// one field refuses the whole patch.
func TestUpdatesSettingReadsAndPatches(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/settings/updates", "")
	if body["checkDaily"] != false {
		t.Fatalf("default GET = %v, want checkDaily false: the check is off by default", body["checkDaily"])
	}
	if resp, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/updates", `{"checkDaily": true}`); resp.StatusCode != http.StatusOK || body["checkDaily"] != true {
		t.Fatalf("patch on = %d %v, want 200 with checkDaily true", resp.StatusCode, body)
	}
	if raw, _, _ := st.Settings.Get(ctx, store.SettingUpdateCheckDaily); raw != "1" {
		t.Fatalf("stored = %q, want 1", raw)
	}
	if resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/updates", `{"checkDaily": false}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("patch off = %d, want 200", resp.StatusCode)
	}
	if raw, _, _ := st.Settings.Get(ctx, store.SettingUpdateCheckDaily); raw != "" {
		t.Fatalf("stored = %q, want empty (absent means off)", raw)
	}
	if resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/settings/updates", `{}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty patch = %d, want 400", resp.StatusCode)
	}
}
