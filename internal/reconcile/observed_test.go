package reconcile

import (
	"context"
	"testing"
	"time"
)

// TestObservedOfCarriesTheDeviceAndItsAliases is the whole reason this type
// exists: a mutation closure is func(*intent.Document) error — no context, no
// store — and is run a second time against the pending draft, in
// finishApply's flip, so everything it needs from the store is resolved here,
// before it is built, and captured by value (promote.go's allocateIfScoped
// comment states the rule; hostIP and storeGroupOf already follow it).
//
// The alias's own address is in the map as well as the subject's, because
// spike S10 found both MACs stay permanently valid, one per SSID — so the two
// rows are on two different networks at the same time and each needs its
// reservation taken from its own one.
func TestObservedOfCarriesTheDeviceAndItsAliases(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	laptop := storeDevice(t, st, "AA:BB:CC:00:00:11", "Tim's laptop", nil)
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:12", "", nil)
	if err := st.Devices.RecordIP(ctx, laptop.ID, "192.168.88.30", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.30", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, laptop.ID); err != nil {
		t.Fatal(err)
	}
	obs, aliases, err := m.ObservedOf(ctx, laptop)
	if err != nil {
		t.Fatal(err)
	}
	if got := obs["AA:BB:CC:00:00:11"]; got != "192.168.88.30" {
		t.Errorf("the subject's own address = %q, want 192.168.88.30", got)
	}
	if got := obs["AA:BB:CC:00:00:12"]; got != "192.168.20.30" {
		t.Errorf("the alias's address = %q, want 192.168.20.30 — S10: one MAC per SSID, both valid", got)
	}
	if len(aliases) != 1 || aliases[0].ID != onGuest.ID {
		t.Fatalf("aliases = %+v, want the one row merged into the subject", aliases)
	}
	// A device nothing has ever seen on an address is simply absent from the
	// map, which is what AllocateAddress reads as "the main network".
	unseen := storeDevice(t, st, "AA:BB:CC:00:00:13", "New tablet", nil)
	obs2, aliases2, err := m.ObservedOf(ctx, unseen)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs2) != 0 || len(aliases2) != 0 {
		t.Fatalf("ObservedOf for an unseen, unmerged device = %v %v, want both empty", obs2, aliases2)
	}
}
