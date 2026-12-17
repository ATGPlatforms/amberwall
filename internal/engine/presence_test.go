package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// leaseObs is one bound lease the router reports the device as having just
// spoken DHCP on: LastSeenOK with a zero LastSeen, which is what every test
// written before D16 means by "a lease sighting at obs.At".
func leaseObs(at time.Time, mac, host string) collect.Observation {
	return collect.Observation{Kind: collect.KindLeases, At: at, Leases: []collect.Lease{
		{MAC: mac, Address: "192.168.88.50", ActiveAddress: "192.168.88.50", Hostname: host,
			Status: "bound", Server: "defconf", Dynamic: true, LastSeenOK: true}}}
}

// leaseObsLastSeen is leaseObs for a lease carrying the router's own
// last-seen: the engine counts it as a sighting at obs.At − lastSeen (D16).
func leaseObsLastSeen(at time.Time, mac, host string, lastSeen time.Duration) collect.Observation {
	o := leaseObs(at, mac, host)
	o.Leases[0].LastSeen = lastSeen
	return o
}

func TestPresenceOnlineOfflineCycle(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now().Add(-time.Hour)
	// Disclosed test deviation (Task 6 review, fix round 1): the engine's
	// online transition now gates on staleness against an injectable clock
	// (default real time.Now) instead of trusting any observation as "now".
	// Pin it at t0: every Process below observes a timestamp at or after t0,
	// so nothing here reads as stale and every assertion is unchanged from
	// the brief.
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObs(t0, "AA:BB:CC:DD:EE:51", "laptop")); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:51")
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v", d, err)
	}
	hist, err := st.Presence.History(ctx, d.ID, 10)
	if err != nil || len(hist) != 1 || hist[0].State != "online" {
		t.Fatalf("history = %+v %v", hist, err)
	}
	ips, err := st.Devices.IPs(ctx, d.ID)
	if err != nil || len(ips) != 1 || ips[0].IP != "192.168.88.50" {
		t.Fatalf("ips = %+v %v (lease must feed IP history)", ips, err)
	}
	// 6 minutes unseen (default offline window 5 min) → offline.
	if err := e.Tick(ctx, t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("device must be offline after 6 min unseen")
	}
	hist, _ = st.Presence.History(ctx, d.ID, 10)
	if len(hist) != 2 || hist[0].State != "offline" {
		t.Fatalf("history = %+v", hist)
	}
	// Presence alarms are opt-in: nothing so far.
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "device_offline"}); len(alarms) != 0 {
		t.Fatalf("opt-out device raised presence alarms: %+v", alarms)
	}
	// Opt in, come back online → device_online alarm.
	if err := st.Devices.SetNotifyPresence(ctx, d.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, leaseObs(t0.Add(7*time.Minute), "AA:BB:CC:DD:EE:51", "laptop")); err != nil {
		t.Fatal(err)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "device_online"}); len(alarms) != 1 {
		t.Fatalf("device_online alarms = %+v", alarms)
	}
	// Per-device override: offline after 60 s instead of 5 min.
	sixty := 60
	if err := st.Devices.SetPresenceWindows(ctx, d.ID, nil, &sixty); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, t0.Add(7*time.Minute+90*time.Second)); err != nil {
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("override window (60 s) must apply")
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "device_offline"}); len(alarms) != 1 {
		t.Fatalf("device_offline alarms = %+v", alarms)
	}
}

// TestPresencePairedAlarmsAcknowledgeCounterpart (I1, whole-branch review):
// raising one half of the device_online/device_offline pair must close the
// still-open other half, or a second departure is silently swallowed by the
// store's same-state dedupe (the first device_offline is still "new").
// offline → online → offline must raise all three alarms, with the two
// "middle" ones (chronologically: the first device_offline, then the
// device_online) acknowledged by the raise that followed them — only the
// final, most recent alarm is left "new".
func TestPresencePairedAlarmsAcknowledgeCounterpart(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now().Add(-time.Hour)
	e.now = func() time.Time { return t0 }
	mac := "AA:BB:CC:DD:EE:80"
	if err := e.Process(ctx, leaseObs(t0, mac, "phone")); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, mac)
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v", d, err)
	}
	if err := st.Devices.SetNotifyPresence(ctx, d.ID, true); err != nil {
		t.Fatal(err)
	}
	// Departure 1: unseen past the offline window → device_offline #1 (new).
	if err := e.Tick(ctx, t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Arrival: sighted again → device_online #1, which must ack the still-open
	// device_offline #1.
	arrivalAt := t0.Add(7 * time.Minute)
	e.now = func() time.Time { return arrivalAt }
	if err := e.Process(ctx, leaseObs(arrivalAt, mac, "phone")); err != nil {
		t.Fatal(err)
	}
	// Departure 2: unseen again → device_offline #2. Before the fix, this
	// raise is suppressed because device_offline #1 is still "new".
	if err := e.Tick(ctx, arrivalAt.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}

	offline, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "device_offline"})
	if err != nil || len(offline) != 2 {
		t.Fatalf("device_offline alarms = %+v %v, want 2 (second departure must not be swallowed by the first's dedupe)", offline, err)
	}
	// List orders newest first.
	if offline[0].State != "new" {
		t.Fatalf("second (latest) device_offline must still be new, got %+v", offline[0])
	}
	if offline[1].State != "acknowledged" {
		t.Fatalf("first device_offline must be acknowledged once the device came back online, got %+v", offline[1])
	}
	online, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "device_online"})
	if err != nil || len(online) != 1 {
		t.Fatalf("device_online alarms = %+v %v, want 1", online, err)
	}
	if online[0].State != "acknowledged" {
		t.Fatalf("device_online must be acknowledged once the device left again, got %+v", online[0])
	}
}

func TestARPAndWifiFeedIdentity(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now()
	arp := collect.Observation{Kind: collect.KindARP, At: t0, ARP: []collect.ARPEntry{
		{Address: "192.168.88.60", MAC: "F0:18:98:00:00:01", Interface: "bridge", Complete: true},
		{Address: "192.168.88.61", MAC: "", Interface: "bridge", Complete: false}, // ignored
	}}
	if err := e.Process(ctx, arp); err != nil {
		t.Fatal(err)
	}
	d, ok, err := st.Devices.GetByMAC(ctx, "F0:18:98:00:00:01")
	if err != nil || !ok || !d.Online || d.Vendor != "Apple, Inc." {
		t.Fatalf("arp device = %+v %v %v", d, ok, err)
	}
	if ips, _ := st.Devices.IPs(ctx, d.ID); len(ips) != 1 || ips[0].IP != "192.168.88.60" {
		t.Fatalf("arp ip history = %+v", ips)
	}
	wifi := collect.Observation{Kind: collect.KindWifi, At: t0, Wifi: []collect.WifiReg{
		{MAC: "F0:18:98:00:00:01", Interface: "wifi1", SSID: "MyHome", Signal: -48,
			TxRate: "780.0Mbps", RxRate: "866.7Mbps"}}}
	if err := e.Process(ctx, wifi); err != nil {
		t.Fatal(err)
	}
	w, ok, err := st.Devices.Wifi(ctx, d.ID)
	if err != nil || !ok || w.SSID != "MyHome" || w.Signal != -48 {
		t.Fatalf("wifi state = %+v %v %v", w, ok, err)
	}
}

// TestPresenceOnlineGateSuppressesStaleSighting (Task 6 review, fix round 1):
// a sighting whose observation time is already older than the online window,
// relative to the engine's injected clock, must not flip the device online,
// record a presence transition, or raise the opt-in device_online alarm.
func TestPresenceOnlineGateSuppressesStaleSighting(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now().Add(-time.Hour)
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObs(t0, "AA:BB:CC:DD:EE:60", "laptop")); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:60")
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v", d, err)
	}
	if err := st.Devices.SetNotifyPresence(ctx, d.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, t0.Add(6*time.Minute)); err != nil { // → offline
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("device must be offline before the staleness scenario")
	}
	// Advance the clock, then process a sighting whose own timestamp is
	// already 2 minutes behind it — well past the default 60 s online
	// window.
	now := t0.Add(10 * time.Minute)
	e.now = func() time.Time { return now }
	staleAt := now.Add(-2 * time.Minute)
	if err := e.Process(ctx, leaseObs(staleAt, "AA:BB:CC:DD:EE:60", "laptop")); err != nil {
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("a stale sighting must not flip the device online")
	}
	hist, err := st.Presence.History(ctx, d.ID, 10)
	if err != nil || len(hist) != 2 { // online (created), offline (Tick) — no third entry
		t.Fatalf("history = %+v %v (stale sighting must not record a transition)", hist, err)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "device_online"}); len(alarms) != 0 {
		t.Fatalf("stale sighting raised device_online: %+v", alarms)
	}
}

// TestPresenceOnlineWindowPerDeviceOverride (Task 6 review, fix round 1): a
// custom PresenceOnlineS is honored by the staleness gate — a sighting
// older than the override is rejected, one within it is accepted.
func TestPresenceOnlineWindowPerDeviceOverride(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now().Add(-time.Hour)
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObs(t0, "AA:BB:CC:DD:EE:70", "phone")); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:70")
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v", d, err)
	}
	five := 5
	if err := st.Devices.SetPresenceWindows(ctx, d.ID, &five, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, t0.Add(6*time.Minute)); err != nil { // → offline
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("device must be offline before the override scenario")
	}
	now := t0.Add(10 * time.Minute)
	e.now = func() time.Time { return now }
	// 10 s-stale: outside the 5 s override → must not flip online.
	if err := e.Process(ctx, leaseObs(now.Add(-10*time.Second), "AA:BB:CC:DD:EE:70", "phone")); err != nil {
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("10 s-stale sighting must not flip the device online under a 5 s override")
	}
	// 3 s-stale: inside the 5 s override → must flip online.
	if err := e.Process(ctx, leaseObs(now.Add(-3*time.Second), "AA:BB:CC:DD:EE:70", "phone")); err != nil {
		t.Fatal(err)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if !d.Online {
		t.Fatal("3 s-stale sighting must flip the device online under a 5 s override")
	}
}

// TestPresenceLeaseSightingAgeIsItsOwnLastSeen (D16, rule 1, finding 28): a
// bound lease is not a fresh sighting by itself — RouterOS keeps a dynamic
// lease bound until it expires, one day on the main network — so the engine
// dates the sighting at obs.At − last-seen and markSeen's existing staleness
// gate does the rest. The device below last spoke DHCP 20 minutes ago
// (outside the 60 s online window), so the poll must leave it offline.
func TestPresenceLeaseSightingAgeIsItsOwnLastSeen(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	// The device exists and is offline: its only sighting so far is an hour old.
	quiet, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:DD:EE:90", At: t0.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, leaseObsLastSeen(t0, "AA:BB:CC:DD:EE:90", "phone", 20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.Get(ctx, quiet.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Online {
		t.Fatal("a lease whose own last-seen is 20 min old must not flip the device online")
	}
}

// TestPresenceLeaseLastSeenIsTheSightingTime (D16): the same rule seen from the
// other side — a lease whose last-seen is inside the online window is a fresh
// sighting, and last_seen records when the device was last heard from
// (obs.At − last-seen), not when the poll read the row.
func TestPresenceLeaseLastSeenIsTheSightingTime(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObsLastSeen(t0, "AA:BB:CC:DD:EE:91", "phone", 30*time.Second)); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:91")
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v (a lease last seen 30 s ago is a sighting)", d, err)
	}
	if want := t0.Add(-30 * time.Second); !d.LastSeen.Equal(want) {
		t.Fatalf("last_seen = %v; want %v", d.LastSeen, want)
	}
}

// TestPresenceLeasePollDoesNotRewindAPresentDevice (D16, rule 2, bench
// evidence): at 11:53 on 2026-09-19 the bench Mac's bound lease read
// last-seen 38m26s while its ARP entry was complete. RouterOS's last-seen is
// the time since the device last spoke DHCP, not since it was last present,
// so without the MAX rule in UpsertSeen every lease poll would wind a present
// device's last_seen back by up to half a lease and the 5-minute sweep would
// flap it offline.
func TestPresenceLeasePollDoesNotRewindAPresentDevice(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindARP, At: t0,
		ARP: []collect.ARPEntry{{MAC: "AA:BB:CC:DD:EE:92", Address: "192.168.88.50", Complete: true}}}); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:92")
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v (a complete ARP entry must bring it online)", d, err)
	}
	// The lease poll answers 15 s later, and the router's own last-seen for a
	// present-but-quiet device is hours — 3 h here.
	e.now = func() time.Time { return t0.Add(15 * time.Second) }
	if err := e.Process(ctx, leaseObsLastSeen(t0.Add(15*time.Second), "AA:BB:CC:DD:EE:92", "phone", 3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, t0.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	d, _, err = st.Devices.Get(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Online {
		t.Fatal("a lease poll with an old last-seen must not flap a present device offline")
	}
	if !d.LastSeen.Equal(t0) {
		t.Fatalf("last_seen = %v; want %v (the ARP sighting, not wound back)", d.LastSeen, t0)
	}
}

// TestPresenceLeaseWithoutLastSeenIsNotASighting (D16, rule 1): a lease whose
// last-seen is "never" (an unused reservation) or unreadable carries no
// evidence that the device is there at all, so it must neither count as a
// sighting nor create a device.
func TestPresenceLeaseWithoutLastSeenIsNotASighting(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	obs := leaseObs(t0, "AA:BB:CC:DD:EE:93", "phone")
	obs.Leases[0].LastSeenOK = false // the poller's answer for "never", "" and junk
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	devs, err := st.Devices.List(ctx, store.DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 0 {
		t.Fatalf("devices = %+v; a lease with no readable last-seen is not a sighting", devs)
	}
}

// TestPresenceNonBoundLeaseIsNotASighting (D16, rule 1, the other term): a
// lease the router is not serving from — "waiting" — is not a sighting even
// when its own last-seen is readable and recent. Only a bound row speaks for
// the device's presence, and the gate is an OR, so each term has its own test
// that a mutation of that term alone turns red.
func TestPresenceNonBoundLeaseIsNotASighting(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	obs := leaseObsLastSeen(t0, "AA:BB:CC:DD:EE:96", "phone", 30*time.Second)
	obs.Leases[0].Status = "waiting"
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	devs, err := st.Devices.List(ctx, store.DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 0 {
		t.Fatalf("devices = %+v; a waiting lease is not a sighting", devs)
	}
}

// TestPresenceLeaseRecordsThePollTimeAsTheAddressStart (D16, rule 3): the
// address a lease claims starts when Amberwall read it, not when the device
// last spoke DHCP. An old valid_from would close other devices' open ranges
// before they began, and OwnerOfIPAt would then attribute traffic wrongly.
func TestPresenceLeaseRecordsThePollTimeAsTheAddressStart(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObsLastSeen(t0, "AA:BB:CC:DD:EE:94", "phone", 30*time.Second)); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:94")
	if err != nil {
		t.Fatal(err)
	}
	ips, err := st.Devices.IPs(ctx, d.ID)
	if err != nil || len(ips) != 1 {
		t.Fatalf("ips = %+v %v", ips, err)
	}
	if ips[0].IP != "192.168.88.50" || !ips[0].ValidFrom.Equal(t0) {
		t.Fatalf("ip range = %+v; want 192.168.88.50 from the poll time %v", ips[0], t0)
	}
}

// TestPresenceLeaseNewDeviceAlarmKeepsThePollTime (D16): the new_device alarm
// says when Amberwall learnt of the device — the poll — not when the device
// last spoke DHCP, so that its At matches the row it describes rather than
// hours before the row existed. Its own pinning test because the two consumers
// of the second time are separate lines of code and a mutation can move
// either one alone.
func TestPresenceLeaseNewDeviceAlarmKeepsThePollTime(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObsLastSeen(t0, "AA:BB:CC:DD:EE:95", "phone", 3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "new_device"})
	if err != nil || len(alarms) != 1 {
		t.Fatalf("alarms = %+v %v", alarms, err)
	}
	if !alarms[0].At.Equal(t0) {
		t.Fatalf("new_device alarm At = %v; want the poll time %v", alarms[0].At, t0)
	}
}

// TestTickCallsResumeDueWithTheTicksOwnNow pins D7: the tick owns resume, and
// it hands the job the same instant every other time-based check in the tick
// is reasoning from — not time.Now() read again inside the hook, which would
// drift from the tick's clock in every test that freezes it.
func TestTickCallsResumeDueWithTheTicksOwnNow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	calls := 0
	var got time.Time
	e := New(st, Config{ResumeDue: func(_ context.Context, now time.Time) error {
		calls++
		got = now
		return nil
	}})
	at := time.Unix(1_757_000_000, 0).UTC()
	if err := e.Tick(ctx, at); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("%d calls to the resume job, want one per tick", calls)
	}
	if !got.Equal(at) {
		t.Fatalf("the resume job was given %s, want the tick's own %s", got, at)
	}
	if err := e.Tick(ctx, at.Add(15*time.Second)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("%d calls after two ticks, want one each", calls)
	}
}

// TestTickWithNoResumeHookIsANoOp: nil is every engine that has no manager
// behind it, which is most of this package's own tests and a daemon built
// before the reconcile manager exists.
func TestTickWithNoResumeHookIsANoOp(t *testing.T) {
	e, _ := testEngine(t)
	if err := e.Tick(context.Background(), time.Unix(1_757_000_000, 0).UTC()); err != nil {
		t.Fatalf("Tick with no resume job = %v, want nil", err)
	}
}

// TestTickResumeErrorDoesNotStopTheRestOfTheTick pins spec §12's row for a
// failed resume: the row stays, the next pass retries, the failure is logged
// — and the presence work below it still runs. A returned error here would
// mean one unreachable router stops every device in the house from ever being
// marked offline.
func TestTickResumeErrorDoesNotStopTheRestOfTheTick(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	calls := 0
	e := New(st, Config{ResumeDue: func(context.Context, time.Time) error {
		calls++
		return errors.New("the router would not answer")
	}})
	t0 := time.Unix(1_757_000_000, 0).UTC()
	e.now = func() time.Time { return t0 }
	if err := e.Process(ctx, leaseObs(t0, "AA:BB:CC:DD:EE:52", "tablet")); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:DD:EE:52")
	if err != nil || !d.Online {
		t.Fatalf("device = %+v %v", d, err)
	}
	// 6 minutes unseen, past the default 5-minute offline window.
	if err := e.Tick(ctx, t0.Add(6*time.Minute)); err != nil {
		t.Fatalf("Tick = %v, want nil: a resume that failed is logged here and "+
			"retried on the next pass (spec §12), never returned", err)
	}
	if calls != 1 {
		t.Fatalf("%d calls, want one", calls)
	}
	d, _, _ = st.Devices.Get(ctx, d.ID)
	if d.Online {
		t.Fatal("the offline sweep did not run after the resume job failed")
	}
	// And the next pass tries again rather than giving up on the hook.
	if err := e.Tick(ctx, t0.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("%d calls, want the next pass to retry", calls)
	}
}

// TestTickDoesNotDescribeAFailedSweepAsAFailedResume: the hook is the whole
// sweep, not one resume. reconcile's ResumeDue prunes pause rows whose subject
// has gone and then resumes what is due, returning the FIRST failure of either
// — and during a prune failure no resume is attempted at all. The manager logs
// each half accurately itself, so the engine, which cannot tell them apart,
// must not put what comes back under a sentence naming one of them.
func TestTickDoesNotDescribeAFailedSweepAsAFailedResume(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	logs := captureLogs(t)
	e := New(st, Config{ResumeDue: func(context.Context, time.Time) error {
		// The prune's own failure, as reconcile logs and returns it: nothing
		// here attempted a resume, so nothing here may be described as one.
		return errors.New("clearing the pause on device ghost-tablet: the store is closed")
	}})
	if err := e.Tick(ctx, time.Unix(1_757_000_000, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	// The record carrying the error, not the whole buffer: the engine logs
	// other work in this same tick and the assertion is about this line.
	line := ""
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "the store is closed") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the failed sweep was not logged at all: %q", logs.String())
	}
	if strings.Contains(strings.ToLower(line), "resum") {
		t.Errorf("the engine described an error it cannot classify as a failed resume, "+
			"which is what a prune failure never was: %q", line)
	}
}

// TestTickCallsResumeDueOutsideTheEnginesLock pins the standing rule this
// package's outgoing hooks live by, the one counters.go's noteReboot states
// and engine.go's Config restates: a hook that leaves the engine is called
// with no engine lock held. It is a property of the boundary rather than of
// any one call chain — the packages the engine calls into are free to call
// back in under their own locks, so a hook that took e.mu across such a call
// would make a lock-order pair out of two packages that otherwise share
// nothing (P7). A reader who traces today's call graph and finds no inversion
// has proved nothing about this test: it is here so that the first inversion
// to appear is a red test rather than a hung daemon. TryLock observes "no lock
// held" without blocking, so a failure is a test failure and not a hung
// suite.
func TestTickCallsResumeDueOutsideTheEnginesLock(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	var (
		eng    *Engine
		called bool
		held   bool
	)
	eng = New(st, Config{ResumeDue: func(context.Context, time.Time) error {
		called = true
		if eng.mu.TryLock() {
			eng.mu.Unlock()
			return nil
		}
		held = true
		return nil
	}})
	if err := eng.Tick(ctx, time.Unix(1_757_000_000, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("the resume job was never called")
	}
	if held {
		t.Fatal("the resume job was called with the engine's lock held: " +
			"the manager it reaches would invert the lock order and deadlock")
	}
}
