package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func seedDevice(t *testing.T, st *store.Store, mac, hostname string, online bool) store.Device {
	t.Helper()
	ctx := context.Background()
	d, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: mac, Hostname: hostname, At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.SetOnline(ctx, d.ID, online); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDevicesListAndDetail(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	d1 := seedDevice(t, st, "AA:BB:CC:DD:EE:41", "laptop", true)
	seedDevice(t, st, "AA:BB:CC:DD:EE:42", "tv", false)
	if err := st.Devices.RecordIP(ctx, d1.ID, "192.168.88.50", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.UpsertWifi(ctx, d1.ID, store.WifiState{SSID: "MyHome", Iface: "wifi1", Signal: -52,
		TxRate: "780.0Mbps", RxRate: "866.7Mbps", SeenAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Presence.Record(ctx, d1.ID, "online", time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(ts.URL + "/api/v1/devices?online=true")
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(list) != 1 || list[0]["hostname"] != "laptop" {
		t.Fatalf("online list = %v", list)
	}
	resp, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, d1.ID), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail = %d", resp.StatusCode)
	}
	dev := body["device"].(map[string]any)
	if dev["mac"] != "AA:BB:CC:DD:EE:41" {
		t.Fatalf("detail.device = %v", dev)
	}
	if ips := body["ips"].([]any); len(ips) != 1 {
		t.Fatalf("detail.ips = %v", ips)
	}
	if wifi := body["wifi"].(map[string]any); wifi["ssid"] != "MyHome" {
		t.Fatalf("detail.wifi = %v", wifi)
	}
	if pres := body["presence"].([]any); len(pres) != 1 {
		t.Fatalf("detail.presence = %v", pres)
	}
	if resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/devices/99999", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing device = %d", resp.StatusCode)
	}
}

func TestDevicePatchMergeAndAudit(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	a := seedDevice(t, st, "AA:BB:CC:DD:EE:43", "laptop", true)
	b := seedDevice(t, st, "D2:00:00:00:00:44", "", true)
	g, err := st.Groups.Create(ctx, "Kids", "kid")
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, a.ID)
	resp, body := doJSON(t, c, "PATCH", url,
		fmt.Sprintf(`{"name":"Ajay's laptop","groupId":%d,"notifyPresence":true,"notes":"work","presenceOnlineS":30}`, g.ID))
	if resp.StatusCode != http.StatusOK || body["name"] != "Ajay's laptop" || body["notifyPresence"] != true {
		t.Fatalf("patch = %d %v", resp.StatusCode, body)
	}
	if body["presenceOnlineS"] != float64(30) {
		t.Fatalf("presenceOnlineS = %v", body["presenceOnlineS"])
	}
	// Explicit null clears the group.
	resp, body = doJSON(t, c, "PATCH", url, `{"groupId":null}`)
	if resp.StatusCode != http.StatusOK || body["groupId"] != nil {
		t.Fatalf("clear group = %d %v", resp.StatusCode, body)
	}
	// Merge b into a, then unmerge.
	resp, _ = doJSON(t, c, "POST", fmt.Sprintf("%s/api/v1/devices/%d/merge", ts.URL, b.ID),
		fmt.Sprintf(`{"into":%d}`, a.ID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("merge = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "POST", fmt.Sprintf("%s/api/v1/devices/%d/merge", ts.URL, b.ID),
		fmt.Sprintf(`{"into":%d}`, b.ID))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad merge = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/devices/%d/merge", ts.URL, b.ID), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unmerge = %d", resp.StatusCode)
	}
	// Mutations were audit-logged with the acting user.
	entries, err := st.Audit.List(ctx, 10)
	if err != nil || len(entries) < 4 {
		t.Fatalf("audit = %+v %v", entries, err)
	}
	if entries[0].User != "ajay" || entries[0].From == "" {
		t.Fatalf("audit entry = %+v", entries[0])
	}
}

// TestDeviceMergeRefusalIsAPlainSentence: handleDeviceMerge forwarded Merge's
// Error() verbatim, so the "store: " prefix — there so the error reads like a
// normal Go error value when logged or wrapped — arrived in the browser. This
// one is not theoretical: the refusal an ordinary person reaches by merging a
// device that already holds an alias is the most reachable of the three, and
// what they saw began "store: ". The body must read as a plain sentence,
// never a Go package name.
func TestDeviceMergeRefusalIsAPlainSentence(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)

	family := seedDevice(t, st, "AA:BB:CC:00:00:11", "family", true)
	laptop := seedDevice(t, st, "AA:BB:CC:00:00:12", "laptop", true)
	guest := seedDevice(t, st, "AA:BB:CC:00:00:13", "guest", true)
	merge := func(t *testing.T, id, into int64) (int, string) {
		t.Helper()
		resp, out := doJSON(t, c, "POST", fmt.Sprintf("%s/api/v1/devices/%d/merge", ts.URL, id),
			fmt.Sprintf(`{"into":%d}`, into))
		msg, _ := out["error"].(string)
		return resp.StatusCode, msg
	}

	// The household's own first merge, so the refusal below is the one they
	// can actually reach: merging the laptop again once it holds an alias.
	if code, msg := merge(t, guest.ID, laptop.ID); code != http.StatusOK {
		t.Fatalf("the first merge = %d %s", code, msg)
	}

	cases := []struct {
		name     string
		id, into int64
		want     string
	}{
		{"into itself", laptop.ID, laptop.ID, "cannot merge a device into itself"},
		{"unknown target", laptop.ID, 99999, "merge: no such device"},
		{"already has aliases", laptop.ID, family.ID,
			"that device has aliases of its own — unmerge them first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, msg := merge(t, tc.id, tc.into)
			if code != http.StatusBadRequest {
				t.Fatalf("merge = %d %q, want 400", code, msg)
			}
			if strings.Contains(msg, "store:") {
				t.Fatalf("error = %q, want the sentence without its Go package prefix", msg)
			}
			if msg != tc.want {
				t.Fatalf("error = %q, want %q intact", msg, tc.want)
			}
		})
	}
}

func TestGroupsAPI(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/groups", `{"name":"IoT","icon":"iot"}`)
	if resp.StatusCode != http.StatusCreated || body["name"] != "IoT" {
		t.Fatalf("create = %d %v", resp.StatusCode, body)
	}
	id := int64(body["id"].(float64))
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/groups", `{"name":""}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty name = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "PATCH", fmt.Sprintf("%s/api/v1/groups/%d", ts.URL, id), `{"name":"Gadgets","icon":"iot"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update = %d", resp.StatusCode)
	}
	r2, err := c.Get(ts.URL + "/api/v1/groups")
	if err != nil {
		t.Fatal(err)
	}
	var groups []map[string]any
	if err := json.NewDecoder(r2.Body).Decode(&groups); err != nil || len(groups) != 1 || groups[0]["name"] != "Gadgets" {
		t.Fatalf("list = %v %v", groups, err)
	}
	_ = r2.Body.Close()
	resp, _ = doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/groups/%d", ts.URL, id), "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete = %d", resp.StatusCode)
	}
}

// TestDevicePatchValidatesAllFieldsBeforeWriting is a review fix (Task 4,
// fix round 1, F1): a PATCH mixing one valid field with one malformed field
// must not partially apply — the whole request is parsed and validated
// before any store write, so a later validation failure never leaves an
// earlier field's write (and its audit entry) in place.
func TestDevicePatchValidatesAllFieldsBeforeWriting(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	d := seedDevice(t, st, "AA:BB:CC:DD:EE:45", "original-host", true)
	before, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, d.ID)
	resp, _ := doJSON(t, c, "PATCH", url, `{"name":"renamed","groupId":"bad"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	got, _, err := st.Devices.Get(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != d.Name || got.Name == "renamed" {
		t.Fatalf("name = %q, want unchanged %q (partial mutation on validation failure)", got.Name, d.Name)
	}
	after, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("audit entries written on a rejected patch: before=%d after=%d", len(before), len(after))
	}
}

// TestParseDevicePatchValidatesPresenceWindowRange is I6 (whole-branch
// review): presenceOnlineS/presenceOfflineS previously accepted any int64,
// including 0 (which makes the online staleness gate e.now().Sub(at) > 0
// almost always true, so the device can never flip online again) and values
// that overflow time.Duration when multiplied by time.Second. Explicit null
// (clearing an override back to the engine default) must keep working
// without a range check.
func TestParseDevicePatchValidatesPresenceWindowRange(t *testing.T) {
	tests := []struct {
		name    string
		patch   devicePatch
		wantErr string // "" = no error
	}{
		{"online at floor (10) is valid", devicePatch{PresenceOnlineS: json.RawMessage("10")}, ""},
		{"online at ceiling (86400) is valid", devicePatch{PresenceOnlineS: json.RawMessage("86400")}, ""},
		{"online below floor (9) is rejected", devicePatch{PresenceOnlineS: json.RawMessage("9")}, "invalid presenceOnlineS"},
		{"online zero is rejected", devicePatch{PresenceOnlineS: json.RawMessage("0")}, "invalid presenceOnlineS"},
		{"online negative is rejected", devicePatch{PresenceOnlineS: json.RawMessage("-5")}, "invalid presenceOnlineS"},
		{"online above ceiling (86401) is rejected", devicePatch{PresenceOnlineS: json.RawMessage("86401")}, "invalid presenceOnlineS"},
		{"online huge value that would overflow time.Duration is rejected", devicePatch{PresenceOnlineS: json.RawMessage("9223372036854775807")}, "invalid presenceOnlineS"},
		{"online explicit null still clears, no range check", devicePatch{PresenceOnlineS: json.RawMessage("null")}, ""},
		{"online absent is untouched", devicePatch{}, ""},
		{"offline at floor (10) is valid", devicePatch{PresenceOfflineS: json.RawMessage("10")}, ""},
		{"offline at ceiling (86400) is valid", devicePatch{PresenceOfflineS: json.RawMessage("86400")}, ""},
		{"offline below floor (9) is rejected", devicePatch{PresenceOfflineS: json.RawMessage("9")}, "invalid presenceOfflineS"},
		{"offline above ceiling (86401) is rejected", devicePatch{PresenceOfflineS: json.RawMessage("86401")}, "invalid presenceOfflineS"},
		{"offline explicit null still clears, no range check", devicePatch{PresenceOfflineS: json.RawMessage("null")}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseDevicePatch(tt.patch, "Old TV")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// TestDevicePatchRejectsOutOfRangePresenceWindows is I6's HTTP-level
// counterpart: the 400 must actually reach the caller through the handler,
// and a valid value (or an explicit null) must still apply.
func TestDevicePatchRejectsOutOfRangePresenceWindows(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	d := seedDevice(t, st, "AA:BB:CC:DD:EE:46", "laptop", true)
	url := fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, d.ID)
	resp, body := doJSON(t, c, "PATCH", url, `{"presenceOnlineS":0}`)
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid presenceOnlineS" {
		t.Fatalf("presenceOnlineS=0 = %d %v, want 400 invalid presenceOnlineS", resp.StatusCode, body)
	}
	resp, body = doJSON(t, c, "PATCH", url, `{"presenceOfflineS":9223372036854775807}`)
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid presenceOfflineS" {
		t.Fatalf("presenceOfflineS huge = %d %v, want 400 invalid presenceOfflineS", resp.StatusCode, body)
	}
	// A valid value still applies.
	resp, body = doJSON(t, c, "PATCH", url, `{"presenceOnlineS":120}`)
	if resp.StatusCode != http.StatusOK || body["presenceOnlineS"] != float64(120) {
		t.Fatalf("valid presenceOnlineS = %d %v", resp.StatusCode, body)
	}
	// Explicit null still clears — no range check applies to clearing.
	resp, body = doJSON(t, c, "PATCH", url, `{"presenceOnlineS":null}`)
	if resp.StatusCode != http.StatusOK || body["presenceOnlineS"] != nil {
		t.Fatalf("clear presenceOnlineS = %d %v", resp.StatusCode, body)
	}
}

// TestDeviceUnmergeUnknownID is a review fix (Task 4, fix round 1, F2):
// unmerge on a device id that does not exist must 404, not fabricate a 200
// with a zero-value device, and must not write an audit entry.
func TestDeviceUnmergeUnknownID(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	before, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := doJSON(t, c, "DELETE", ts.URL+"/api/v1/devices/99999/merge", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unmerge unknown id = %d, want 404", resp.StatusCode)
	}
	after, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("audit entries written for an unknown unmerge: before=%d after=%d", len(before), len(after))
	}
}

// TestGroupUpdateUnknownID is a review fix (Task 4, fix round 1, F2): PATCH
// on a group id that does not exist must 404, not fabricate a 200, and must
// not write an audit entry.
func TestGroupUpdateUnknownID(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	before, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/groups/99999", `{"name":"Ghost","icon":"x"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("group update unknown id = %d, want 404", resp.StatusCode)
	}
	after, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("audit entries written for an unknown group update: before=%d after=%d", len(before), len(after))
	}
}

// TestDeviceUnmergePublishesSSE is a review fix (Task 4, fix round 1, F3):
// unmerge must mirror merge and publish a "devices" SSE event for the
// device's post-unmerge state.
func TestDeviceUnmergePublishesSSE(t *testing.T) {
	ts, c, st, srv := newTestServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	a := seedDevice(t, st, "AA:BB:CC:DD:EE:46", "laptop", true)
	b := seedDevice(t, st, "D2:00:00:00:00:47", "", true)
	if err := st.Devices.Merge(ctx, b.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	ch, cancel := srv.hub.subscribe()
	defer cancel()
	resp, _ := doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/devices/%d/merge", ts.URL, b.ID), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unmerge = %d", resp.StatusCode)
	}
	select {
	case m := <-ch:
		if m.name != "devices" {
			t.Fatalf("event name = %q, want %q", m.name, "devices")
		}
		var ev map[string]any
		if err := json.Unmarshal(m.data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev["id"] != float64(b.ID) || ev["kind"] != "updated" {
			t.Fatalf("devices SSE event = %v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no devices SSE event published after unmerge")
	}
}

func TestDeviceDetailCarriesItsThreatCounts(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: now})
	if err != nil {
		t.Fatal(err)
	}
	quiet, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:02", At: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ThreatHits.InsertBatch(ctx, []store.ThreatHit{
		{At: now.Add(-time.Hour), DeviceID: &dev.ID, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", Feed: "feodo"},
		{At: now.Add(-30 * time.Minute), DeviceID: &dev.ID, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "198.51.100.7", Feed: "feodo"},
		{At: now.Add(-10 * time.Minute), DeviceID: &dev.ID, Kind: "bypass", Direction: "out",
			Src: "192.168.88.20", Dst: "1.1.1.1", Feed: "dot"},
		// Outside the window: retention keeps it, the summary does not count it.
		{At: now.Add(-48 * time.Hour), DeviceID: &dev.ID, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", Feed: "feodo"},
	}); err != nil {
		t.Fatal(err)
	}
	_, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	threats, _ := body["threats"].(map[string]any)
	if threats["blockedLastDay"].(float64) != 2 || threats["bypassLastDay"].(float64) != 1 {
		t.Fatalf("threats = %v", threats)
	}
	if at, _ := threats["lastAt"].(string); at == "" || strings.HasPrefix(at, "0001-01-01") {
		t.Fatalf("lastAt = %q with three hits in the window", at)
	}
	// A device with nothing blocked reports zeroes and Go's zero time, which
	// is what "Nothing has been blocked for this device." is built from.
	_, body = doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, quiet.ID), "")
	threats, _ = body["threats"].(map[string]any)
	if threats["blockedLastDay"].(float64) != 0 {
		t.Fatalf("a quiet device = %v", threats)
	}
	if at, _ := threats["lastAt"].(string); !strings.HasPrefix(at, "0001-01-01") {
		t.Fatalf("a quiet device's lastAt = %q, want the zero time", at)
	}
}

// TestDevicePatchUnknownIDIs404 pins the existence check's absent-row
// branch. Devices.Get against a healthy store returns ok=false with no
// error for an id that was never created, so this passes already today —
// it belongs beside the fault test below so both branches the split
// introduces are on record.
func TestDevicePatchUnknownIDIs404(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "PATCH", ts.URL+"/api/v1/devices/99999", `{"name":"Ghost"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("patch unknown id = %d %v, want 404", resp.StatusCode, body)
	}
}

// TestDevicePatchStoreFaultIs500NotFakeNotFound is the fix (P19, m1.md:310-312):
// handleDevicePatch mapped Devices.Get's error return and its !found return
// to the same 404, so a genuine store fault read as "no such device". Same
// seam as the alarm ack fault test: cfg.Auth keeps its own working store,
// only cfg.Store is swapped for the closed one.
func TestDevicePatchStoreFaultIs500NotFakeNotFound(t *testing.T) {
	dataStore, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dev, _, err := dataStore.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := dataStore.Close(); err != nil {
		t.Fatal(err)
	}
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) { cfg.Store = dataStore })
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "PATCH", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), `{"name":"x"}`)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("patch against a closed store = %d %v, want 500 (not the 404 a store fault used to get mapped to)", resp.StatusCode, body)
	}
}

// TestDeviceDetailCarriesTheIntentFields is spec §9: GET /devices/{id} gains
// managed, reservedIp, paused, pausedUntil and schedule, all read from the
// WORKING document so a bedtime parked a moment ago is on the card that
// parked it.
func TestDeviceDetailCarriesTheIntentFields(t *testing.T) {
	ctx := context.Background()
	until := time.Date(2026, 9, 17, 6, 0, 0, 0, time.UTC)
	rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
		"AA:BB:CC:DD:EE:20": {Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:20", Name: "Kids iPad",
			ReservedIP: "192.168.88.50", Paused: true,
			Schedule: &intent.Schedule{Enabled: true,
				Allow: map[string][]string{"mon-fri": {"07:00-20:00"}}}}}}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:20", "kids-ipad", true)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "kids-ipad",
		Until: &until, At: time.Unix(1_757_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	setupAndLogin(t, c, ts.URL)

	_, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	d, _ := body["device"].(map[string]any)
	if d["managed"] != true || d["reservedIp"] != "192.168.88.50" || d["paused"] != true {
		t.Fatalf("device = %v", d)
	}
	if d["pausedUntil"] != until.Format(time.RFC3339) {
		t.Fatalf("pausedUntil = %v, want %s", d["pausedUntil"], until.Format(time.RFC3339))
	}
	sched, _ := d["schedule"].(map[string]any)
	if sched == nil || sched["enabled"] != true {
		t.Fatalf("schedule = %v", d["schedule"])
	}
}

// TestDeviceDetailOfADeviceTheDocumentSaysIsRunning: the document is the
// authority on whether a device is paused at all — it is what the router
// renders from — and the pauses table only ever says until when (D6). A
// deadline row left behind for a device the document says is running, which is
// what a resume looks like between its row's delete and its apply, must not
// put a resume time on a device that is not paused.
func TestDeviceDetailOfADeviceTheDocumentSaysIsRunning(t *testing.T) {
	ctx := context.Background()
	until := time.Date(2026, 9, 17, 6, 0, 0, 0, time.UTC)
	rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
		"AA:BB:CC:DD:EE:25": {Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:25", Paused: false}}}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:25", "kids-ipad", true)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "kids-ipad",
		Until: &until, At: time.Unix(1_757_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	setupAndLogin(t, c, ts.URL)
	_, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	d, _ := body["device"].(map[string]any)
	if d["paused"] != false {
		t.Fatalf("paused = %v, want false", d["paused"])
	}
	if _, ok := d["pausedUntil"]; ok {
		t.Fatalf("pausedUntil = %v on a device the document says is running", d["pausedUntil"])
	}
}

// TestDeviceDetailOfADeviceTheDocumentNeverKnew: an unadopted router has no
// intent at all, which is not an error and not a broken page.
func TestDeviceDetailOfADeviceTheDocumentNeverKnew(t *testing.T) {
	rec := &fakeReconciler{deviceIntentsErr: reconcile.ErrNotManaged}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:21", "guest-laptop", true)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: an unadopted router must not break the device page", resp.StatusCode)
	}
	d, _ := body["device"].(map[string]any)
	if d["paused"] != false {
		t.Fatalf("paused = %v, want false", d["paused"])
	}
	if _, ok := d["schedule"]; ok {
		t.Fatalf("schedule must be absent, not an empty object: %v", d)
	}
}

// TestDeviceListGainsPausedAndNothingElse is spec §9's exact wording: the list
// gains `paused` so it can mark a paused device without a request each, and
// gains nothing else — a list of three hundred rows has no business carrying
// three hundred schedules, and a `"managed": false` on every row of a list
// that resolved only the one field would be a small lie repeated three
// hundred times.
func TestDeviceListGainsPausedAndNothingElse(t *testing.T) {
	rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
		"AA:BB:CC:DD:EE:22": {Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:22", Paused: true,
			ReservedIP: "192.168.88.50",
			Schedule:   &intent.Schedule{Enabled: true}}}}
	ts, c, st := testServerWithReconciler(t, rec)
	seedDevice(t, st, "AA:BB:CC:DD:EE:22", "kids-ipad", true)
	seedDevice(t, st, "AA:BB:CC:DD:EE:23", "old-tv", true)
	setupAndLogin(t, c, ts.URL)

	resp, err := c.Get(ts.URL + "/api/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rows []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	byMAC := map[string]map[string]any{}
	for _, row := range rows {
		byMAC[row["mac"].(string)] = row
	}
	if byMAC["AA:BB:CC:DD:EE:22"]["paused"] != true {
		t.Fatalf("the paused device is not marked: %v", byMAC["AA:BB:CC:DD:EE:22"])
	}
	if byMAC["AA:BB:CC:DD:EE:23"]["paused"] != false {
		t.Fatalf("the other device is marked paused: %v", byMAC["AA:BB:CC:DD:EE:23"])
	}
	for _, key := range []string{"managed", "reservedIp", "pausedUntil", "schedule"} {
		if _, ok := byMAC["AA:BB:CC:DD:EE:22"][key]; ok {
			t.Fatalf("the list row carries %q, which only the detail page resolves: %v",
				key, byMAC["AA:BB:CC:DD:EE:22"])
		}
	}
}

// TestDevicePatchAnswerKeepsThePauseFields: PATCH /devices/{id} answers a
// whole device row and the screen replaces its copy with it, so an answer
// that understated a paused device would flip the pause badge off on a rename.
func TestDevicePatchAnswerKeepsThePauseFields(t *testing.T) {
	rec := &fakeReconciler{deviceIntents: map[string]intent.Device{
		"AA:BB:CC:DD:EE:24": {Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:24", Paused: true}}}
	ts, c, st := testServerWithReconciler(t, rec)
	dev := seedDevice(t, st, "AA:BB:CC:DD:EE:24", "kids-ipad", true)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "PATCH",
		fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), `{"name":"The iPad"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["name"] != "The iPad" || body["paused"] != true || body["managed"] != true {
		t.Fatalf("device = %v", body)
	}
}
