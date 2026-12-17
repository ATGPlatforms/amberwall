package collect

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// wgPeerRows is the peers table the row-level tests poll, in the shapes
// RouterOS actually reports: the endpoint address is a BARE IP and the port
// is a property of its own (the same
// finding /ip/firewall/connection needed), the phone handshook 90 s before
// the poll, the laptop has an endpoint but has never handshook and so has no
// port yet, the tablet's handshake text is unreadable junk, and the fourth
// row carries a non-Amberwall comment — it shares the aw: prefix but is not
// a peer, which is not Amberwall's to report.
func wgPeerRows() []routeros.Object {
	return []routeros.Object{
		{"comment": "aw:vpn:peer:phone", "public-key": "AAA=", "last-handshake": "1m30s",
			"rx": "100", "tx": "200",
			"current-endpoint-address": "203.0.113.9", "current-endpoint-port": "51820"},
		{"comment": "aw:vpn:peer:laptop", "public-key": "BBB=", "last-handshake": "never",
			"rx": "0", "tx": "0",
			"current-endpoint-address": "198.51.100.4"},
		{"comment": "aw:vpn:peer:tablet", "public-key": "DDD=", "last-handshake": "garbage",
			"rx": "0", "tx": "0"},
		{"comment": "aw:threat:something", "public-key": "CCC=", "last-handshake": "5s",
			"rx": "1", "tx": "1",
			"current-endpoint-address": "198.51.100.4", "current-endpoint-port": "2000"},
	}
}

func pollWGPeers(t *testing.T) Observation {
	t.Helper()
	f := routeros.NewFake()
	f.Tables["interface/wireguard/peers"] = wgPeerRows()
	obs, err := NewWGPeerPoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

// TestWGPeerPollComputesTheHandshakeInstantFromItsAge is the point of the
// poller (M4b spec §8's warning box): RouterOS's last-handshake says how
// long AGO the handshake happened, not when. The handshake instant is
// therefore poll time minus the age. Reading the field as a timestamp — the
// D16 defect in a new place — makes every peer read permanently fresh or
// permanently dead, so this test pins the subtraction exactly. It also pins
// the endpoint as the router reports it: the address bare, the port its own
// property.
func TestWGPeerPollComputesTheHandshakeInstantFromItsAge(t *testing.T) {
	p := NewWGPeerPoller()
	if p.Name() != "wgpeers" || p.Interval() != 30*time.Second {
		t.Fatalf("poller = %q every %s, want wgpeers every 30s", p.Name(), p.Interval())
	}
	obs := pollWGPeers(t)
	if obs.Kind != KindWGPeers || len(obs.WGPeers) != 3 {
		t.Fatalf("kind = %q with %d peers, want KindWGPeers with 3", obs.Kind, len(obs.WGPeers))
	}
	T := obs.At
	phone := obs.WGPeers[0]
	if phone.Comment != "aw:vpn:peer:phone" {
		t.Fatalf("first peer's comment = %q, want the phone's", phone.Comment)
	}
	want := T.Add(-90 * time.Second)
	if !phone.LastHandshake.Equal(want) {
		t.Fatalf("LastHandshake = %v, want the instant 90s before the poll (%v) — not the poll time itself and not \"1m30s\" read as a timestamp", phone.LastHandshake, want)
	}
	if phone.PublicKey != "AAA=" || phone.RX != 100 || phone.TX != 200 {
		t.Fatalf("phone = %+v", phone)
	}
	if phone.EndpointAddress != "203.0.113.9" || phone.EndpointPort != "51820" {
		t.Fatalf("phone endpoint = %q port %q, want the bare address 203.0.113.9 and port 51820 in its own property — \"current-endpoint-address\" carries no port", phone.EndpointAddress, phone.EndpointPort)
	}
}

// TestWGPeerPollTreatsNeverAndJunkAsZero: "never" is a ParseUptime error,
// and so is unreadable junk; both must leave the handshake at the zero time
// — the store's "handshake never happened" — rather than some computed
// instant.
func TestWGPeerPollTreatsNeverAndJunkAsZero(t *testing.T) {
	obs := pollWGPeers(t)
	handshakes := map[string]time.Time{}
	for _, p := range obs.WGPeers {
		handshakes[p.Comment] = p.LastHandshake
	}
	for comment, why := range map[string]string{
		"aw:vpn:peer:laptop": `"never"`,
		"aw:vpn:peer:tablet": "unreadable junk",
	} {
		hs, ok := handshakes[comment]
		if !ok {
			t.Fatalf("%s peer missing from %+v", comment, obs.WGPeers)
		}
		if !hs.IsZero() {
			t.Fatalf("%s LastHandshake = %v, want zero for %s", comment, hs, why)
		}
	}
}

// TestWGPeerPollSkipsRowsWithoutAnAmberwallComment: identity is the
// aw:vpn:peer:<key> comment, per the project's identity rule — never name,
// never .id. The foreign row deliberately shares the bare aw: prefix: a
// weaker check like `comment != ""` or HasPrefix(comment, "aw:") must fail
// here, not just an empty-comment check.
func TestWGPeerPollSkipsRowsWithoutAnAmberwallComment(t *testing.T) {
	obs := pollWGPeers(t)
	if len(obs.WGPeers) != 3 {
		t.Fatalf("peers = %+v, want exactly the three aw:vpn:peer: rows", obs.WGPeers)
	}
	for _, p := range obs.WGPeers {
		if !strings.HasPrefix(p.Comment, "aw:vpn:peer:") || p.PublicKey == "CCC=" {
			t.Fatalf("a foreign row leaked through: %+v", p)
		}
	}
}

// TestWGPeerPollOnAnAbsentMenuIsNotAnError: a device with no WireGuard
// (or none yet configured) 404s the menu, and that is the menuAbsent
// convention — an empty result, not a poll error.
func TestWGPeerPollOnAnAbsentMenuIsNotAnError(t *testing.T) {
	f := routeros.NewFake() // no interface/wireguard/peers table seeded → 404
	obs, err := NewWGPeerPoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatalf("an absent peers menu must not be an error: %v", err)
	}
	if len(obs.WGPeers) != 0 {
		t.Fatalf("peers = %+v, want none", obs.WGPeers)
	}
}

// TestWGPeerPollPropList pins the print to exactly the seven properties the
// router reports (M4b spec §8 as corrected in fix round 1): the endpoint
// address is bare and its port is a property of its own.
func TestWGPeerPollPropList(t *testing.T) {
	want := []string{"comment", "public-key", "last-handshake", "rx", "tx",
		"current-endpoint-address", "current-endpoint-port"}
	if !reflect.DeepEqual(wgPeerProps, want) {
		t.Fatalf("proplist = %v, want exactly %v", wgPeerProps, want)
	}
}
