package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestAlarmsListAckAndEvents(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	a1, _, err := st.Alarms.Raise(ctx, store.NewAlarm{Type: "new_device", DedupeKey: "AA:BB:CC:DD:EE:61",
		At: time.Now(), Payload: map[string]string{"mac": "AA:BB:CC:DD:EE:61"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Alarms.Raise(ctx, store.NewAlarm{Type: "wan_down", DedupeKey: "wan", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Events.Append(ctx, "presence", map[string]string{"state": "online"}); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(ts.URL + "/api/v1/alarms?state=new")
	if err != nil {
		t.Fatal(err)
	}
	var alarms []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&alarms); err != nil || len(alarms) != 2 {
		t.Fatalf("alarms = %v %v", alarms, err)
	}
	_ = resp.Body.Close()
	resp2, err := c.Get(ts.URL + "/api/v1/alarms?type=wan_down")
	if err != nil {
		t.Fatal(err)
	}
	var wans []map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&wans); err != nil || len(wans) != 1 || wans[0]["type"] != "wan_down" {
		t.Fatalf("wan filter = %v %v", wans, err)
	}
	_ = resp2.Body.Close()
	r3, body := doJSON(t, c, "POST", fmt.Sprintf("%s/api/v1/alarms/%d/ack", ts.URL, a1.ID), "")
	if r3.StatusCode != http.StatusOK || body["state"] != "acknowledged" {
		t.Fatalf("ack = %d %v", r3.StatusCode, body)
	}
	if r4, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/alarms/99999/ack", ""); r4.StatusCode != http.StatusNotFound {
		t.Fatalf("missing ack = %d", r4.StatusCode)
	}
	resp5, err := c.Get(ts.URL + "/api/v1/events?limit=10")
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	if err := json.NewDecoder(resp5.Body).Decode(&events); err != nil || len(events) == 0 {
		t.Fatalf("events = %v %v", events, err)
	}
	_ = resp5.Body.Close()
	entries, err := st.Audit.List(ctx, 5)
	if err != nil || len(entries) == 0 || entries[0].Action != "alarm.ack" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

// TestAlarmAckStoreFaultIs500NotFakeNotFound is the fix (P19): the old
// strings.Contains(err.Error(), "not found") heuristic is fragile by
// construction, even though a closed store's own error text ("sql: database
// is closed") happens not to contain "not found" today — the sentinel
// replaces the heuristic on principle, not because this exact scenario was
// ever misclassified. Same seam TestRouterInfoStillAnswersWhenTheHealthBlockCannotBeRead
// uses in internal/api/health_test.go: cfg.Auth keeps testServerWithConfig's
// own working store, only cfg.Store is swapped for the closed one.
func TestAlarmAckStoreFaultIs500NotFakeNotFound(t *testing.T) {
	dataStore, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a, raised, err := dataStore.Alarms.Raise(ctx, store.NewAlarm{Type: "wan_down", DedupeKey: "wan", At: time.Now()})
	if err != nil || !raised {
		t.Fatalf("seed raise = %+v %v %v", a, raised, err)
	}
	if err := dataStore.Close(); err != nil {
		t.Fatal(err)
	}
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.Store = dataStore })
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", fmt.Sprintf("%s/api/v1/alarms/%d/ack", ts.URL, a.ID), "")
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("ack against a closed store = %d %v, want 500", resp.StatusCode, body)
	}
}
