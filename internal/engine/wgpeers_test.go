package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
)

// TestEngineWGPeersUpsertsPeerStatus: a KindWGPeers observation lands in
// vpn_peer_status, one row per peer, keyed by public key with the peer's
// intent key stripped from its aw:vpn:peer: comment (M4b spec §8).
func TestEngineWGPeersUpsertsPeerStatus(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	obs := collect.Observation{Kind: collect.KindWGPeers, At: at,
		WGPeers: []collect.WGPeer{
			{Comment: "aw:vpn:peer:phone", PublicKey: "AAA=",
				LastHandshake: at.Add(-90 * time.Second), RX: 100, TX: 200,
				EndpointAddress: "203.0.113.9", EndpointPort: "51820"},
			{Comment: "aw:vpn:peer:laptop", PublicKey: "BBB=",
				EndpointAddress: "198.51.100.4"},
		}}
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}

	rows, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want two", rows)
	}
	phone, ok := rows["AAA="]
	if !ok {
		t.Fatalf("no row for the phone's public key: %+v", rows)
	}
	if phone.PeerKey != "phone" {
		t.Fatalf("phone PeerKey = %q, want the comment's key with the aw:vpn:peer: prefix stripped", phone.PeerKey)
	}
	if !phone.LastHandshake.Equal(at.Add(-90 * time.Second)) {
		t.Fatalf("phone LastHandshake = %v, want the observation's own instant %v", phone.LastHandshake, at.Add(-90*time.Second))
	}
	// The router reports the endpoint address bare and the port as its own
	// property; the column carries the joined form when a port is present.
	if phone.EndpointAddress != "203.0.113.9:51820" {
		t.Fatalf("phone EndpointAddress = %q, want the joined 203.0.113.9:51820", phone.EndpointAddress)
	}
	if phone.RX != 100 || phone.TX != 200 {
		t.Fatalf("phone = %+v", phone)
	}
	laptop, ok := rows["BBB="]
	if !ok {
		t.Fatalf("no row for the laptop's public key: %+v", rows)
	}
	if laptop.PeerKey != "laptop" || !laptop.LastHandshake.IsZero() {
		t.Fatalf("laptop = %+v, want peer key laptop and a zero (never) handshake", laptop)
	}
	// No port reported: the bare address stands alone, not "address:".
	if laptop.EndpointAddress != "198.51.100.4" {
		t.Fatalf("laptop EndpointAddress = %q, want the bare address with no port appended", laptop.EndpointAddress)
	}
}
