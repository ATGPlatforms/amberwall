package store

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestUpsertSeenNeverMovesLastSeenBackwards (D16, rule 2): a sighting time can
// be older than the one already recorded — a lease carries the router's own
// last-seen, which on the bench read 38m26s for a device that was present — and
// last_seen is the clock Tick's offline sweep measures from. A plain SET would
// wind a present device back by up to half a lease and the sweep would flap it
// offline, so the write takes the later of the two, and the returned Device
// reports the value the row now holds rather than the one that lost.
func TestUpsertSeenNeverMovesLastSeenBackwards(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()

	d, created, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:61", At: t0})
	if err != nil || !created {
		t.Fatalf("created = %v, %v", created, err)
	}
	// An older sighting must not move last_seen back, in the row or in the
	// value handed back to the caller that is about to reason from it.
	d, created, err = s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:61", At: t0.Add(-time.Hour)})
	if err != nil || created {
		t.Fatalf("created = %v, %v", created, err)
	}
	if !d.LastSeen.Equal(t0) {
		t.Fatalf("returned LastSeen = %v; want %v", d.LastSeen, t0)
	}
	got, _, err := s.Devices.Get(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastSeen.Equal(t0) {
		t.Fatalf("stored last_seen = %v; want %v", got.LastSeen, t0)
	}
	// A newer one must move it.
	later := t0.Add(time.Minute)
	d, _, err = s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:61", At: later})
	if err != nil {
		t.Fatal(err)
	}
	if !d.LastSeen.Equal(later) {
		t.Fatalf("returned LastSeen = %v; want %v", d.LastSeen, later)
	}
	got, _, err = s.Devices.Get(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastSeen.Equal(later) {
		t.Fatalf("stored last_seen = %v; want %v", got.LastSeen, later)
	}
}

// TestUpsertSeenReturnsTheHostnameItWrote: the returned Device is what the
// caller acts on — presence.go puts its Hostname into the device_online alarm
// payload and the devices SSE event — so it must carry the hostname this call
// wrote, not the one the row held before. The UPDATE lands either way; a later
// read is what makes the difference invisible until now.
func TestUpsertSeenReturnsTheHostnameItWrote(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	d, created, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:62", Hostname: "old", At: t0})
	if err != nil || !created || d.Hostname != "old" {
		t.Fatalf("created = %+v, %v, %v", d, created, err)
	}
	got, created, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:62", Hostname: "new", At: t0.Add(time.Minute)})
	if err != nil || created {
		t.Fatalf("created = %v, %v", created, err)
	}
	if got.Hostname != "new" {
		t.Fatalf("returned Hostname = %q; want %q (the one this call wrote)", got.Hostname, "new")
	}
	stored, _, err := s.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:62")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Hostname != "new" {
		t.Fatalf("stored hostname = %q; want %q", stored.Hostname, "new")
	}
}

func TestDeviceMergeAttribution(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	a, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:0A", Hostname: "laptop", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "D2:00:00:00:00:0B", Randomized: true, At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.Merge(ctx, b.ID, b.ID); err == nil {
		t.Fatal("self-merge must fail")
	}
	if err := s.Devices.Merge(ctx, b.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	// Chains are refused both ways.
	c, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "D2:00:00:00:00:0C", Randomized: true, At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.Merge(ctx, c.ID, b.ID); err == nil {
		t.Fatal("merging into an alias must fail")
	}
	if err := s.Devices.Merge(ctx, b.ID, c.ID); err == nil {
		t.Fatal("merging an alias again must fail")
	}
	// Observations for B's MAC land on A.
	got, created, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "D2:00:00:00:00:0B", At: t0.Add(time.Minute)})
	if err != nil || created || got.ID != a.ID {
		t.Fatalf("merged upsert = %+v created=%v err=%v", got, created, err)
	}
	// The alias is hidden from default lists but the pair survives unmerge.
	list, err := s.Devices.List(ctx, DeviceFilter{})
	if err != nil || len(list) != 2 { // a and c
		t.Fatalf("List = %d devices, want 2 (%v)", len(list), err)
	}
	if err := s.Devices.Unmerge(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	got2, _, _ := s.Devices.Get(ctx, b.ID)
	if got2.MergedInto != nil {
		t.Fatalf("unmerge failed: %+v", got2)
	}
}

// TestMergeRefusesADeviceThatAlreadyHasAliases: the guard refused a row that
// is already an alias, and a target that is already an alias, but not a row
// that is already a TARGET. Two ordinary merges therefore built
// A2 -> A -> S, which Aliases(S) — one level, merged_into = S — cannot see,
// so a pause on S would cover two of the device's three addresses and leave
// the third rejoining with the internet on.
func TestMergeRefusesADeviceThatAlreadyHasAliases(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()

	family, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:00:00:01", Hostname: "family", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	laptop, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:00:00:02", Hostname: "laptop", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	guest, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:00:00:03", Hostname: "guest", At: t0})
	if err != nil {
		t.Fatal(err)
	}

	// One level: the guest-network row becomes an alias of the laptop. This
	// is the ordinary case and must keep working.
	if err := s.Devices.Merge(ctx, guest.ID, laptop.ID); err != nil {
		t.Fatalf("the first merge must be allowed: %v", err)
	}

	// The laptop now has an alias of its own. Making IT an alias would build
	// a two-level chain that Aliases() cannot see, so it must be refused.
	err = s.Devices.Merge(ctx, laptop.ID, family.ID)
	if err == nil {
		t.Fatal("merging a device that already has aliases must be refused")
	}
	if !strings.Contains(err.Error(), "aliases of its own") {
		t.Fatalf("the refusal must say why: %v", err)
	}

	// And nothing moved.
	got, _, err := s.Devices.Get(ctx, laptop.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MergedInto != nil {
		t.Fatalf("the refused merge still moved the row: mergedInto = %v", got.MergedInto)
	}
	// The one-level chain the household really made is untouched.
	aliases, err := s.Devices.Aliases(ctx, laptop.ID)
	if err != nil || len(aliases) != 1 || aliases[0].ID != guest.ID {
		t.Fatalf("the existing alias was disturbed: %v (%v)", aliases, err)
	}
}

func TestDeviceIPHistory(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	d1, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:21", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	d2, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:22", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.RecordIP(ctx, d1.ID, "192.168.88.50", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.RecordIP(ctx, d1.ID, "192.168.88.50", t0.Add(time.Minute)); err != nil {
		t.Fatal(err) // same IP again: still one open range
	}
	ips, err := s.Devices.IPs(ctx, d1.ID)
	if err != nil || len(ips) != 1 || ips[0].ValidTo != nil {
		t.Fatalf("ips = %+v %v", ips, err)
	}
	// d1 re-leases to a new address: old range closes, new one opens.
	if err := s.Devices.RecordIP(ctx, d1.ID, "192.168.88.60", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	ips, _ = s.Devices.IPs(ctx, d1.ID)
	if len(ips) != 2 || ips[0].ValidTo == nil || ips[1].ValidTo != nil || ips[1].IP != "192.168.88.60" {
		t.Fatalf("ips after move = %+v", ips)
	}
	// The old address goes to d2: d1 keeps no claim on it (spike S4: our
	// mapping is the source of truth, RouterOS's own tracking can be stale).
	if err := s.Devices.RecordIP(ctx, d2.ID, "192.168.88.50", t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	ips2, _ := s.Devices.IPs(ctx, d2.ID)
	if len(ips2) != 1 || ips2[0].ValidTo != nil {
		t.Fatalf("d2 ips = %+v", ips2)
	}
}

func TestWifiStatePresenceRouterMetricsAudit(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	d, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:31", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	w := WifiState{SSID: "MyHome", Iface: "wifi1", Signal: -52, TxRate: "780.0Mbps", RxRate: "866.7Mbps", SeenAt: t0}
	if err := s.Devices.UpsertWifi(ctx, d.ID, w); err != nil {
		t.Fatal(err)
	}
	w.Signal = -48
	if err := s.Devices.UpsertWifi(ctx, d.ID, w); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Devices.Wifi(ctx, d.ID)
	if err != nil || !ok || got.Signal != -48 || got.SSID != "MyHome" {
		t.Fatalf("Wifi = %+v %v %v", got, ok, err)
	}
	if err := s.Presence.Record(ctx, d.ID, "online", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Presence.Record(ctx, d.ID, "offline", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	hist, err := s.Presence.History(ctx, d.ID, 10)
	if err != nil || len(hist) != 2 || hist[0].State != "offline" {
		t.Fatalf("History = %+v %v (newest first)", hist, err)
	}
	temp := 38
	if err := s.Metrics.InsertRouter(ctx, RouterMetric{TS: t0, CPULoad: 7, MemFree: 700_000_000, MemTotal: 1_073_741_824, Temperature: &temp}); err != nil {
		t.Fatal(err)
	}
	m, ok, err := s.Metrics.LatestRouter(ctx)
	if err != nil || !ok || m.CPULoad != 7 || m.Temperature == nil || *m.Temperature != 38 {
		t.Fatalf("LatestRouter = %+v %v %v", m, ok, err)
	}
	if err := s.Metrics.Prune(ctx, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Metrics.LatestRouter(ctx); ok {
		t.Fatal("Prune must drop old router metrics")
	}
	if err := s.Audit.Append(ctx, "ajay", "device.rename", "id=1 name=TV", "192.168.88.10"); err != nil {
		t.Fatal(err)
	}
	entries, err := s.Audit.List(ctx, 10)
	if err != nil || len(entries) != 1 || entries[0].Action != "device.rename" {
		t.Fatalf("audit = %+v %v", entries, err)
	}
}

func TestOwnerOfIPAtRespectsTheValidityWindow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	t0 := time.Date(2026, 9, 7, 9, 0, 0, 0, time.UTC)
	for _, mac := range []string{"AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"} {
		if _, _, err := st.Devices.UpsertSeen(ctx, SeenDevice{MAC: mac, At: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Devices.RecordIP(ctx, 1, "192.168.88.20", t0); err != nil {
		t.Fatal(err)
	}
	// The lease moves to the other device an hour later, which closes the
	// first claim and opens a second.
	if err := st.Devices.RecordIP(ctx, 2, "192.168.88.20", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// An hour after that, device 2 moves to a different address, which closes
	// its .20 claim and opens nothing in its place. That leaves .20 with two
	// closed ranges and no open one — the only fixture that can tell the
	// valid_to half of the rule from a query that ignores it, because without
	// "valid_to IS NULL OR valid_to >= ?" the newest closed range still
	// answers for every later moment.
	if err := st.Devices.RecordIP(ctx, 2, "192.168.88.21", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		at     time.Time
		want   int64
		wantOK bool
		why    string
	}{
		{t0.Add(-time.Minute), 0, false, "before anybody claimed it"},
		{t0.Add(30 * time.Minute), 1, true, "inside the first claim"},
		{t0.Add(90 * time.Minute), 2, true, "inside the second"},
		{t0.Add(time.Hour), 2, true, "on the boundary the newest claim wins"},
		{t0.Add(3 * time.Hour), 0, false, "after the last claim closed"},
	}
	for _, c := range cases {
		id, ok, err := st.Devices.OwnerOfIPAt(ctx, "192.168.88.20", c.at)
		if err != nil {
			t.Fatal(err)
		}
		if id != c.want || ok != c.wantOK {
			t.Errorf("%s: OwnerOfIPAt = %d %v, want %d %v", c.why, id, ok, c.want, c.wantOK)
		}
	}
	// An address nobody ever had is not an error: the log keeps it bare.
	if _, ok, err := st.Devices.OwnerOfIPAt(ctx, "192.168.88.99", t0); ok || err != nil {
		t.Errorf("an unknown address = %v %v", ok, err)
	}
}

// TestDeviceSearchEscapesWildcards pins m1.md:292-294: % and _ in a search
// must match themselves, not act as SQL LIKE wildcards.
func TestDeviceSearchEscapesWildcards(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	literal, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:00:00:51", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.Rename(ctx, literal.ID, "100%_done"); err != nil {
		t.Fatal(err)
	}
	other, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:00:00:52", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.Rename(ctx, other.ID, "100xydone"); err != nil {
		t.Fatal(err)
	}
	// "%_" is a literal two-character search once escaped: it must find the
	// device whose name contains it and skip the device that would only
	// match it as a pattern (% = any run of characters, _ = any one).
	got, err := s.Devices.List(ctx, DeviceFilter{Query: "%_"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != literal.ID {
		t.Fatalf("List(Query=%%_) = %+v, want only %q", got, "100%_done")
	}
}

// TestRecordIPIsAtomic pins P20: RecordIP's three statements run in one
// transaction, so a failure partway through leaves no partial update. The
// seam is real: device_ips.device_id REFERENCES devices(id) and store.Open
// turns on foreign_keys, so recording an IP for a device id that was never
// created makes the INSERT (the third statement) violate that constraint —
// but only after the second statement has already closed d1's claim on the
// address, since d1's id differs from the nonexistent one. Without a
// transaction that close survives the failed call; with one, it does not.
func TestRecordIPIsAtomic(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	d1, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:00:00:41", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.RecordIP(ctx, d1.ID, "192.168.88.50", t0); err != nil {
		t.Fatal(err)
	}
	const ghost = int64(999999) // never created: the INSERT's FK must reject it
	if err := s.Devices.RecordIP(ctx, ghost, "192.168.88.50", t0.Add(time.Minute)); err == nil {
		t.Fatal("RecordIP for a nonexistent device must fail its FK-constrained insert")
	}
	ips, err := s.Devices.IPs(ctx, d1.ID)
	if err != nil || len(ips) != 1 || ips[0].ValidTo != nil {
		t.Fatalf("a failed RecordIP must not leak its close of another device's claim: ips = %+v, err = %v", ips, err)
	}
}

// TestCurrentIPIsTheOpenRow pins the one fact nothing else in the store can
// answer: which network a device is really on. device_ips keeps a device's
// whole history and closes each range as the address moves, so only the open
// row — valid_to IS NULL — is the address it holds NOW. A closed row is where
// it used to be, and allocating a fixed address from one of those is how a
// laptop that moved to the guest network gets a main-network reservation.
func TestCurrentIPIsTheOpenRow(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	d, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:31", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok, err := s.Devices.CurrentIP(ctx, d.ID); err != nil || ok || ip != "" {
		t.Fatalf("a device nothing has seen on an address = %q %v %v, want \"\" false nil", ip, ok, err)
	}
	if err := s.Devices.RecordIP(ctx, d.ID, "192.168.88.30", t0); err != nil {
		t.Fatal(err)
	}
	if ip, ok, err := s.Devices.CurrentIP(ctx, d.ID); err != nil || !ok || ip != "192.168.88.30" {
		t.Fatalf("CurrentIP = %q %v %v, want 192.168.88.30 true nil", ip, ok, err)
	}
	// It joins the guest SSID: RecordIP closes the old range and opens a new
	// one, and the answer has to move with it.
	if err := s.Devices.RecordIP(ctx, d.ID, "192.168.20.30", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ip, ok, err := s.Devices.CurrentIP(ctx, d.ID); err != nil || !ok || ip != "192.168.20.30" {
		t.Fatalf("CurrentIP after a move = %q %v %v, want 192.168.20.30 true nil", ip, ok, err)
	}
	// The address changes hands: RecordIP closes this device's claim from the
	// other side, and it now holds none at all.
	other, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:32", At: t0})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.RecordIP(ctx, other.ID, "192.168.20.30", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ip, ok, err := s.Devices.CurrentIP(ctx, d.ID); err != nil || ok || ip != "" {
		t.Fatalf("CurrentIP after the address changed hands = %q %v %v, want \"\" false nil", ip, ok, err)
	}
}

// TestAliasesAreTheRowsMergedIntoThisOne is decision 7's premise in the store:
// merging says two rows are ONE physical device, and it does not replace one
// hardware address with another — both rows keep theirs, and spike S10
// confirmed on the bench that a laptop holds several permanently valid MACs at
// once, one per SSID it has joined. So the aliases of a device are things the
// configuration has to be able to enumerate, not history to be forgotten.
func TestAliasesAreTheRowsMergedIntoThisOne(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	mk := func(mac string) Device {
		t.Helper()
		d, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: mac, At: t0})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	laptop, onGuest := mk("AA:BB:CC:DD:EE:41"), mk("AA:BB:CC:DD:EE:42")
	console, itsAlias := mk("AA:BB:CC:DD:EE:43"), mk("AA:BB:CC:DD:EE:44")
	if err := s.Devices.Merge(ctx, onGuest.ID, laptop.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.Merge(ctx, itsAlias.ID, console.ID); err != nil {
		t.Fatal(err)
	}
	als, err := s.Devices.Aliases(ctx, laptop.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(als) != 1 {
		t.Fatalf("Aliases = %+v, want exactly the one row merged into this device", als)
	}
	if als[0].ID != onGuest.ID || als[0].MAC != "AA:BB:CC:DD:EE:42" {
		t.Errorf("the alias = %+v, want %s keeping its own hardware address", als[0], onGuest.MAC)
	}
	// A device is never its own alias, and one with none gets an empty answer
	// rather than an error: most devices are not merged.
	if als2, err := s.Devices.Aliases(ctx, onGuest.ID); err != nil || len(als2) != 0 {
		t.Fatalf("Aliases of an alias = %+v %v, want none (chains are refused)", als2, err)
	}
	if als3, err := s.Devices.Aliases(ctx, itsAlias.ID); err != nil || len(als3) != 0 {
		t.Fatalf("Aliases of an unmerged-into device = %+v %v, want none", als3, err)
	}
}

// TestMergeConcurrentIsAtomic is the tripwire for the whole-branch review's
// finding. Merge reads both rows, checks that neither is already an alias,
// counts the aliases of its own subject, and only then writes — four round
// trips on r.db. store.Open sets SetMaxOpenConns(1), so each statement is
// serialised, but the connection returns to the pool BETWEEN them, which is
// exactly when the other goroutine gets in. Two merges that each pass their
// checks against the pre-write world then both write, and the loser's write
// builds the chain the checks exist to refuse.
//
// Two things this test does NOT claim. The count is calibrated to THIS bug's
// race window, which spans nearly the whole function — four round trips — so
// a pass certifies that window and nothing wider; a narrower regression can
// need more attempts than the two hundred here, and a clean run is not a
// licence to read "no race". And -race is structurally blind to this one: it
// is a logical time-of-check to time-of-use race built from correctly
// synchronised database calls, not a Go memory race, so the detector has
// nothing to see.
//
// The assertion is an invariant, not a timing: whatever the interleaving,
// the table must never hold a device that is both an alias and a target.
func TestMergeConcurrentIsAtomic(t *testing.T) {
	ctx := context.Background()
	const iterations = 200
	for i := range iterations {
		st := testStore(t)
		mk := func(mac string) Device {
			t.Helper()
			d, _, err := st.Devices.UpsertSeen(ctx, SeenDevice{MAC: mac, At: time.Unix(1_757_000_000, 0)})
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		a2, a, s := mk("AA:BB:CC:00:00:01"), mk("AA:BB:CC:00:00:02"), mk("AA:BB:CC:00:00:03")

		// The two merges that build a chain when they interleave: A2 becomes
		// an alias of A, and at the same moment A becomes an alias of S.
		var wg sync.WaitGroup
		var errA2, errA error
		wg.Add(2)
		go func() { defer wg.Done(); errA2 = st.Devices.Merge(ctx, a2.ID, a.ID) }()
		go func() { defer wg.Done(); errA = st.Devices.Merge(ctx, a.ID, s.ID) }()
		wg.Wait()

		// At most one may succeed. Which one is genuinely a race and is not
		// asserted; that both cannot is the whole point.
		if errA2 == nil && errA == nil {
			t.Fatalf("iteration %d: both merges succeeded, which is the chain Merge refuses", i)
		}

		// And the invariant, stated in the data rather than in the return
		// values: nothing may be an alias AND a target at once.
		var chained int
		if err := st.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM devices a
JOIN devices b ON a.merged_into = b.id
WHERE b.merged_into IS NOT NULL`).Scan(&chained); err != nil {
			t.Fatal(err)
		}
		if chained > 0 {
			t.Fatalf("iteration %d: %d row(s) point at a device that is itself an alias", i, chained)
		}
		_ = st.Close()
	}
}
