package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

// These tests drive the VPN's five routes (M4b spec §10) through the same
// fakeReconciler harness every other reconcile endpoint uses. The view, the
// on/off toggle and the peers are what the VPN screen reads and writes; the
// peer-creation route is the one place in this API a private key crosses the
// wire, so its tests pin the once-only answer and its no-store header, not
// just the status code.

func TestGetVPNAnswersTheView(t *testing.T) {
	hs := time.Now()
	rec := &fakeReconciler{vpnView: reconcile.VPNView{
		Enabled:         true,
		EndpointMode:    "mikrotik-cloud",
		EndpointHost:    "home.example.com",
		ListenPort:      13231,
		Subnet:          "10.8.0.0/24",
		NATKind:         "private",
		CarrierNATKnown: true,
		WANAddress:      "10.73.31.114",
		Peers: []reconcile.PeerView{{
			Key: "aw-peer-phone", Name: "phone", Address: "10.8.0.2", AllowLAN: true,
			LastHandshake: &hs, RX: 12, TX: 34, StatusAge: 30, CreatedAt: &hs,
		}},
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/vpn", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// The shape the screen reads, field by field: the view is the VPN
	// screen's whole read model, so a renamed or missing field is a blank
	// card in the browser, not an error anywhere.
	if body["enabled"] != true || body["endpointMode"] != "mikrotik-cloud" ||
		body["endpointHost"] != "home.example.com" ||
		body["listenPort"].(float64) != 13231 || body["subnet"] != "10.8.0.0/24" {
		t.Fatalf("view head = %v", body)
	}
	// An unknown WAN address must never render as the reassuring answer, so
	// the verdict travels with its known flag (VPNView's contract), and the
	// private message names the address (launch-safety spec O6). natKind is
	// carrierNat's place, and the old name is gone.
	if body["natKind"] != "private" || body["carrierNatKnown"] != true || body["wanAddress"] != "10.73.31.114" {
		t.Fatalf("NAT verdict = %v/%v/%v", body["natKind"], body["carrierNatKnown"], body["wanAddress"])
	}
	if _, ok := body["carrierNat"]; ok {
		t.Fatalf("the view still carries carrierNat: %v", body)
	}
	peers, _ := body["peers"].([]any)
	if len(peers) != 1 {
		t.Fatalf("peers = %v", body["peers"])
	}
	first, _ := peers[0].(map[string]any)
	if first["key"] != "aw-peer-phone" || first["name"] != "phone" ||
		first["address"] != "10.8.0.2" || first["allowLan"] != true ||
		first["rx"].(float64) != 12 || first["tx"].(float64) != 34 ||
		first["statusAge"].(float64) != 30 {
		t.Fatalf("first peer = %v", first)
	}
	if _, ok := first["lastHandshake"]; !ok {
		t.Fatalf("lastHandshake is missing from the row: %v", first)
	}
	// The screen's ten-minute wait hangs on this name (finding 37): renamed,
	// every new device would read "Never connected" with nothing failing.
	if s, ok := first["createdAt"].(string); !ok || s == "" {
		t.Fatalf("createdAt is missing from the row: %v", first)
	}
}

func TestPostVPNPeersAnswers201WithTheConfigOnce(t *testing.T) {
	rec := &fakeReconciler{vpnCreated: reconcile.PeerCreated{
		Key:  "aw-peer-phone",
		Name: "phone",
		Config: "[Interface]\nPrivateKey = shown-once-and-never-stored\n" +
			"Address = 10.8.0.2/24\n",
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/vpn/peers",
		`{"name":"phone","allowLan":true}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// The one-time answer, verbatim: this body is the household's only copy
	// of the peer's private key (spec decision 2), so every field of it is
	// the contract.
	if body["key"] != "aw-peer-phone" || body["name"] != "phone" {
		t.Fatalf("created = %v", body)
	}
	if body["config"] != rec.vpnCreated.Config {
		t.Fatalf("config = %v", body["config"])
	}
	// What the screen sent reaches the manager as it came: the name, the
	// LAN choice and the caller for the audit trail.
	if rec.vpnCreatedName != "phone" || rec.vpnCreatedAllowLAN != true || rec.vpnCreatedUser != "ajay" {
		t.Fatalf("reached the manager as name=%q allowLAN=%v user=%q",
			rec.vpnCreatedName, rec.vpnCreatedAllowLAN, rec.vpnCreatedUser)
	}
}

// TestPostVPNPeersSetsCacheControlNoStore pins the spec's one header
// requirement (M4b spec §10): the peer-creation response carries the only
// private key this API ever emits, and a cache — the browser's, or anything
// between Amberwall and it — must never keep a copy of a secret that is
// never stored anywhere else and can never be shown again.
func TestPostVPNPeersSetsCacheControlNoStore(t *testing.T) {
	rec := &fakeReconciler{vpnCreated: reconcile.PeerCreated{
		Key: "aw-peer-phone", Name: "phone", Config: "[Interface]\nPrivateKey = once\n",
	}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/vpn/peers",
		`{"name":"phone","allowLan":false}`)
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

// TestPostVPNPeersMapsEachRefusal pins the three refusals a household can
// read on the add-a-device route, verbatim: each names the one thing to do
// about it, and none of them leaks a Go sentinel or RouterOS vocabulary
// (master §10).
func TestPostVPNPeersMapsEachRefusal(t *testing.T) {
	refusals := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "vpn off",
			err:  reconcile.ErrVPNNotEnabled,
			want: "Switch remote access on before adding a device.",
		},
		{
			name: "no endpoint yet",
			err:  reconcile.ErrNoEndpointYet,
			want: "The router has not been given its internet name yet. Try again in a minute.",
		},
		{
			name: "subnet full",
			err:  reconcile.ErrVPNSubnetFull,
			want: "Every address in the remote-access range is in use. Remove a device first.",
		},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{vpnCreateErr: tc.err}
			ts, c, _ := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/vpn/peers",
				`{"name":"phone","allowLan":false}`)
			if resp.StatusCode != http.StatusConflict {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if body["error"] != tc.want {
				t.Fatalf("error = %q, want %q", body["error"], tc.want)
			}
		})
	}
}

func TestDeleteVPNPeerAnswers204(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "DELETE", ts.URL+"/api/v1/vpn/peers/aw-peer-phone", "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// The path segment is the peer's key, and it has to arrive at the
	// manager intact: it is what the router's WireGuard rows are matched on.
	if rec.vpnRemovedKey != "aw-peer-phone" {
		t.Fatalf("removed key = %q", rec.vpnRemovedKey)
	}
}

// The on/off toggle parks a draft like every other configuration change, so
// both routes answer the pending-change summary (spec §10) and hand the
// screen's input to the manager as it came.

func TestPostVPNEnableParksADraft(t *testing.T) {
	rec := &fakeReconciler{vpnEnableDraft: reconcile.DraftInfo{Source: "vpn", BaseVersion: 7}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/vpn/enable",
		`{"endpointMode":"manual","endpointHost":"ddns.example.org"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["source"] != "vpn" || body["baseVersion"].(float64) != 7 {
		t.Fatalf("draft summary = %v", body)
	}
	in := rec.vpnEnableInput
	if in.EndpointMode != "manual" || in.EndpointHost != "ddns.example.org" {
		t.Fatalf("reached the manager as %+v", in)
	}
}

func TestPostVPNDisableParksADraft(t *testing.T) {
	rec := &fakeReconciler{vpnDisableDraft: reconcile.DraftInfo{Source: "vpn", BaseVersion: 9}}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/vpn/disable", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if body["source"] != "vpn" || body["baseVersion"].(float64) != 9 {
		t.Fatalf("draft summary = %v", body)
	}
}
