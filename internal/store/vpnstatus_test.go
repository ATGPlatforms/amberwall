package store

import (
	"context"
	"testing"
	"time"
)

// The poller rewrites the whole table from what the router just said, so the
// repo is only as good as its three primitives: a round-tripping upsert, a
// handshake that never moves backwards, and a sweep that clears what the
// router no longer reports. Status only — who the peers are lives in the
// intent document, never here.

func TestVPNStatusUpsertAndList(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	handshake := at.Add(-2 * time.Minute)

	if err := st.VPNStatus.Upsert(ctx, PeerStatus{
		PublicKey:       "pk-alice",
		PeerKey:         "alice-laptop",
		LastHandshake:   handshake,
		RX:              1234,
		TX:              5678,
		EndpointAddress: "203.0.113.7:51820",
		UpdatedAt:       at,
	}); err != nil {
		t.Fatal(err)
	}
	// A peer the router knows but that has never handshaked: last_handshake
	// stores as 0 and must read back as a zero time, the "never" the struct
	// comment promises — not 1970, which every reader would read as dead.
	if err := st.VPNStatus.Upsert(ctx, PeerStatus{
		PublicKey: "pk-bob",
		PeerKey:   "bob-phone",
		UpdatedAt: at,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("List = %d rows, want 2", len(got))
	}
	alice := got["pk-alice"]
	if alice.PublicKey != "pk-alice" || alice.PeerKey != "alice-laptop" ||
		!alice.LastHandshake.Equal(handshake) || alice.RX != 1234 || alice.TX != 5678 ||
		alice.EndpointAddress != "203.0.113.7:51820" || !alice.UpdatedAt.Equal(at) {
		t.Fatalf("alice's status came back as %+v", alice)
	}
	if !got["pk-bob"].LastHandshake.IsZero() {
		t.Fatalf("a never-handshaked peer read back as %v", got["pk-bob"].LastHandshake)
	}
}

func TestVPNStatusUpsertStoresZeroForNever(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_800_000_000, 0).UTC()

	if err := st.VPNStatus.Upsert(ctx, PeerStatus{PublicKey: "pk", PeerKey: "k", UpdatedAt: at}); err != nil {
		t.Fatal(err)
	}

	// The stored column, not the round trip: List rebuilds a zero time from
	// whatever it reads, so only the raw value can tell the schema's 0 from
	// the first second of the year 1 that a bare .Unix() on a zero time
	// produces — indistinguishable through List, nonsense to everything else
	// (a raw sqlite3 shell, a WHERE last_handshake = 0, an export tool).
	var hs int64
	if err := st.db.QueryRowContext(ctx,
		`SELECT last_handshake FROM vpn_peer_status WHERE public_key = ?`, "pk").Scan(&hs); err != nil {
		t.Fatal(err)
	}
	if hs != 0 {
		t.Fatalf("a never-handshaked peer stored last_handshake = %d (%s), want 0",
			hs, time.Unix(hs, 0).UTC())
	}
}

func TestVPNStatusLastHandshakeNeverMovesBackwards(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	later := at.Add(60 * time.Second)

	if err := st.VPNStatus.Upsert(ctx, PeerStatus{PublicKey: "pk", PeerKey: "k", LastHandshake: later, UpdatedAt: later}); err != nil {
		t.Fatal(err)
	}
	// A poll can be older than the row already stored — a retry, or two
	// router views racing. last_seen's rule applies unchanged: a handshake
	// that has happened cannot un-happen, so the column keeps the later of
	// the two instead of letting a slow poll wind it back.
	if err := st.VPNStatus.Upsert(ctx, PeerStatus{PublicKey: "pk", PeerKey: "k", LastHandshake: at, UpdatedAt: at}); err != nil {
		t.Fatal(err)
	}

	got, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got["pk"].LastHandshake.Equal(later) {
		t.Fatalf("the older poll moved the handshake back to %v, want %v", got["pk"].LastHandshake, later)
	}
}

func TestVPNStatusUpsertUpdatesTrafficEvenWhenTheHandshakeIsOlder(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	later := at.Add(60 * time.Second)

	if err := st.VPNStatus.Upsert(ctx, PeerStatus{
		PublicKey: "pk", PeerKey: "k",
		LastHandshake: later, RX: 900, TX: 1800,
		EndpointAddress: "203.0.113.7:51820", UpdatedAt: later,
	}); err != nil {
		t.Fatal(err)
	}
	// The backwards guard protects the handshake only. rx/tx and the
	// endpoint are plain observations of right now, not facts about the
	// past, so an out-of-order poll must still overwrite them — and these
	// counters go down, so a MAX() copied from the handshake onto these
	// columns keeps the first poll's numbers and fails this test.
	if err := st.VPNStatus.Upsert(ctx, PeerStatus{
		PublicKey: "pk", PeerKey: "k",
		LastHandshake: at, RX: 100, TX: 200,
		EndpointAddress: "198.51.100.9:51820", UpdatedAt: at,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	row := got["pk"]
	if !row.LastHandshake.Equal(later) {
		t.Fatalf("the handshake moved back to %v, want %v", row.LastHandshake, later)
	}
	if row.RX != 100 || row.TX != 200 || row.EndpointAddress != "198.51.100.9:51820" {
		t.Fatalf("the newer traffic did not land: %+v", row)
	}
}

func TestVPNStatusDeleteMissingRemovesOnlyAbsentKeys(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	for _, pk := range []string{"pk-alice", "pk-bob"} {
		if err := st.VPNStatus.Upsert(ctx, PeerStatus{PublicKey: pk, PeerKey: "k", UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.VPNStatus.DeleteMissing(ctx, []string{"pk-alice"}); err != nil {
		t.Fatal(err)
	}

	got, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["pk-alice"].PublicKey != "pk-alice" {
		t.Fatalf("after DeleteMissing = %v, want only pk-alice", got)
	}
}

func TestVPNStatusDeleteMissingWithEmptyKeepRemovesEverything(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	for _, pk := range []string{"pk-alice", "pk-bob"} {
		if err := st.VPNStatus.Upsert(ctx, PeerStatus{PublicKey: pk, PeerKey: "k", UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}

	// The router reports no peers at all — the VPN is off, or every peer was
	// removed. An empty keep must clear the table, not fail on a malformed
	// "IN ()" or silently match nothing.
	if err := st.VPNStatus.DeleteMissing(ctx, nil); err != nil {
		t.Fatal(err)
	}

	got, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("an empty keep left %d rows behind", len(got))
	}
}
