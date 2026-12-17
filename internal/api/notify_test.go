package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// testServerWithRealSender is testServer/newTestServer's setup, but wired
// with the production shoutrrr Sender instead of the always-succeeds
// nullSender -- needed for I2/I7 tests that must observe a genuine
// transport failure (closed port, hung server) and confirm what survives
// into the error text.
func testServerWithRealSender(t *testing.T) (*httptest.Server, *http.Client, *store.Store, *Server) {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	srv := New(Config{Store: st, Auth: auth.New(st), Engine: eng, Notify: notify.NewRouter(notify.NewShoutrrrSender()),
		Router: &fakeRouterManager{info: RouterInfo{Configured: true, Host: "192.0.2.1",
			Collectors: []collect.PollerStatus{{Name: "interfaces", State: "running"}}}},
		InsecureHTTP: true})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	registerServer(t, ts, srv)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return ts, &http.Client{Jar: jar}, st, srv
}

// I2 (whole-branch review): a failing send must not hand the channel's
// secret URL back to the caller, whether via the test-send endpoint's error
// body or the notify_error event dispatchAlarm persists to the (plaintext)
// event timeline.
func TestChannelTestAndDispatchNeverLeakURLOnError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil { // now guaranteed refused
		t.Fatal(err)
	}
	token := "SECRETTOKEN123"
	chURL := "generic+http://" + addr + "/hook?token=" + token + "&template=json"

	ts, c, st, srv := testServerWithRealSender(t)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		fmt.Sprintf(`{"name":"phone","url":%q}`, chURL))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d", resp.StatusCode)
	}
	id := int64(body["id"].(float64))

	// handleChannelTest: the 502 body must not leak the token or the host.
	resp, body = doJSON(t, c, "POST", fmt.Sprintf("%s/api/v1/notify/channels/%d/test", ts.URL, id), "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("test send = %d, want 502 (closed port)", resp.StatusCode)
	}
	errMsg, _ := body["error"].(string)
	if errMsg == "" {
		t.Fatal("want a non-empty error body")
	}
	if strings.Contains(errMsg, token) || strings.Contains(errMsg, addr) {
		t.Fatalf("502 body leaked the channel URL: %q", errMsg)
	}

	// dispatchAlarm: the event persisted to the (plaintext, backed-up,
	// GET-/events-readable) timeline must not leak either, downgrading a
	// secret the store otherwise keeps encrypted via SetSecret.
	srv.dispatchAlarm(context.Background(), store.Alarm{Type: "wan_down", Payload: []byte(`{"interface":"ether1"}`)})
	events, err := st.Events.List(context.Background(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Type != "notify_error" {
			continue
		}
		found = true
		if strings.Contains(string(ev.Payload), token) || strings.Contains(string(ev.Payload), addr) {
			t.Fatalf("stored notify_error event leaked the channel URL: %s", ev.Payload)
		}
	}
	if !found {
		t.Fatal("want a notify_error event appended")
	}
}

func TestChannelPatchDeleteAndTestSend(t *testing.T) {
	ts, c, st := testServer(t) // testServer wires a nullSender that always succeeds
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	// I3: routing must be validated at create time too, not just PATCH —
	// otherwise {"routing":{"new_device":"loud"}} is stored verbatim and
	// silently mutes that alarm type for the channel forever.
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		`{"name":"bad","url":"ntfy://ntfy.sh/aw-bad","routing":{"new_device":"sometimes"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("create with invalid routing mode = %d, want 400", resp.StatusCode)
	}
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		`{"name":"bad","url":"ntfy://ntfy.sh/aw-bad","routing":{"invalid_alarm_type":"notify"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("create with invalid routing key = %d, want 400", resp.StatusCode)
	}
	beforeAudit, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		`{"name":"phone","url":"ntfy://ntfy.sh/aw-test"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d", resp.StatusCode)
	}
	// F1: URL must never appear in response
	if _, hasURL := body["url"]; hasURL {
		t.Fatalf("create response leaked url field")
	}
	// I3: create is audit-logged, like every sibling mutation (update,
	// delete, test, device.*, group.*, ...) — the two rejected creates above
	// must not have written anything.
	afterAudit, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterAudit) != len(beforeAudit)+1 {
		t.Fatalf("audit entries after create = %d, want %d+1", len(afterAudit), len(beforeAudit))
	}
	if afterAudit[0].Action != "notify.channel.create" {
		t.Fatalf("audit action = %q, want notify.channel.create", afterAudit[0].Action)
	}
	id := int64(body["id"].(float64))
	url := fmt.Sprintf("%s/api/v1/notify/channels/%d", ts.URL, id)
	resp, body = doJSON(t, c, "PATCH", url, `{"routing":{"device_online":"notify","new_device":"mute"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch = %d %v", resp.StatusCode, body)
	}
	// F1: URL must never appear in PATCH response
	if _, hasURL := body["url"]; hasURL {
		t.Fatalf("patch response leaked url field")
	}
	routing := body["routing"].(map[string]any)
	if routing["new_device"] != "mute" || routing["device_online"] != "notify" {
		t.Fatalf("routing = %v", routing)
	}
	if resp, _ = doJSON(t, c, "PATCH", url, `{"routing":{"new_device":"sometimes"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad mode = %d", resp.StatusCode)
	}
	// F2: Invalid routing key should return 400
	if resp, _ = doJSON(t, c, "PATCH", url, `{"routing":{"invalid_alarm_type":"notify"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad routing key = %d", resp.StatusCode)
	}
	if resp, _ = doJSON(t, c, "POST", url+"/test", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("test send = %d", resp.StatusCode)
	}
	if resp, _ = doJSON(t, c, "DELETE", url, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete = %d", resp.StatusCode)
	}
	if resp, _ = doJSON(t, c, "POST", url+"/test", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("test on deleted = %d", resp.StatusCode)
	}
}

func TestChannelResponsesNeverLeakURL(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	// Create a channel
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/notify/channels",
		`{"name":"slack","url":"https://hooks.slack.com/secret-token"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d", resp.StatusCode)
	}
	// Check the URL is not in the response
	if _, hasURL := body["url"]; hasURL {
		t.Fatalf("create leaked url field: %v", body)
	}
	// Check the URL string is not in the response JSON at all
	resp2, err := c.Get(ts.URL + "/api/v1/notify/channels")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var respBody string
	buf := make([]byte, 4096)
	n, _ := resp2.Body.Read(buf)
	respBody = string(buf[:n])
	if strings.Contains(respBody, "hooks.slack.com") || strings.Contains(respBody, "secret-token") {
		t.Fatalf("list response leaked URL string: %s", respBody)
	}
}
