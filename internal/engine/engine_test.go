package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// testStore opens a throwaway store for a test. Task 19's syslog tests build
// their Engine with non-default Config (e.g. SyslogKeep), so they call this
// directly instead of testEngine, which always uses Config{}.
func testStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testEngine(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	st := testStore(t)
	return New(st, Config{}), st
}

// RouterBoard starts empty, SetRouterBoard records the board a connect read
// before its pollers start, and the next resource poll replaces it with the
// board the router itself reported.
func TestTheEngineKeepsTheBoardAndThePollReplacesIt(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	if got := e.RouterBoard(); got != "" {
		t.Fatalf("RouterBoard = %q, want none before anything read the router", got)
	}
	e.SetRouterBoard("hAP ax^3")
	if got := e.RouterBoard(); got != "hAP ax^3" {
		t.Fatalf("RouterBoard = %q after the connect's SetRouterBoard, want hAP ax^3", got)
	}
	// The poll carries a different board than the connect read: it replaces.
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindResource, At: time.Now(),
		Resource: &collect.ResourceStats{UptimeSeconds: 1000, CPULoad: 7, FreeMemory: 704_045_056,
			TotalMemory: 1_073_741_824, Version: "7.24.1 (stable)", BoardName: "Chateau"}}); err != nil {
		t.Fatal(err)
	}
	if got := e.RouterBoard(); got != "Chateau" {
		t.Fatalf("after a poll naming Chateau, RouterBoard = %q, want the poll's board", got)
	}
}

func ifaceObs(at time.Time, rx, tx uint64, running bool) collect.Observation {
	return collect.Observation{
		Kind: collect.KindInterfaces, At: at,
		Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: rx, TxBytes: tx, Running: running}},
		WAN:        &collect.WANState{Interface: "ether1", Running: running, HasAddress: true, FromDHCPClient: true},
	}
}

func drainEvents(e *Engine) map[string]int {
	seen := map[string]int{}
	for {
		select {
		case ev := <-e.Events():
			seen[ev.Name]++
		default:
			return seen
		}
	}
}

func TestEngineInterfacesStatusAndRates(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now()
	if err := e.Process(ctx, ifaceObs(t0, 1_000_000, 2_000_000, true)); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, ifaceObs(t0.Add(time.Second), 1_005_000, 2_001_000, true)); err != nil {
		t.Fatal(err)
	}
	s := e.Status()
	if s.WAN.State != "up" || s.WAN.Interface != "ether1" || s.WAN.RxBps != 5000 || s.WAN.TxBps != 1000 {
		t.Fatalf("Status.WAN = %+v", s.WAN)
	}
	if !s.Reachable {
		t.Fatal("engine must report reachable after a fresh poll")
	}
	pts, err := st.Metrics.IfaceSeries(ctx, "ether1", t0)
	if err != nil || len(pts) != 1 || pts[0].RxBps != 5000 {
		t.Fatalf("series = %+v %v (first sample has no delta and is skipped)", pts, err)
	}
	if ev := drainEvents(e); ev["status"] == 0 {
		t.Fatalf("want status events, got %v", ev)
	}
}

// TestEngineRetainsTheWANAddress (M4b task 8b): the DHCP-client poller
// already reads the WAN address every few seconds and the engine threw it
// away; WANAddress retains the last one for the VPN screen's carrier-NAT
// verdict. An addressless WAN observation (a DHCP client that currently has
// no lease) is real evidence, so it leaves nothing behind — but a
// synthesized address must never appear either.
func TestEngineRetainsTheWANAddress(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	t0 := time.Now()
	obs := ifaceObs(t0, 1_000_000, 2_000_000, true)
	obs.WAN.Address = "203.0.113.4/24"
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	if got := e.WANAddress(); got != "203.0.113.4/24" {
		t.Fatalf("WANAddress() = %q, want 203.0.113.4/24", got)
	}

	e2, _ := testEngine(t)
	if err := e2.Process(ctx, ifaceObs(t0, 1, 1, true)); err != nil {
		t.Fatal(err)
	}
	if got := e2.WANAddress(); got != "" {
		t.Fatalf("WANAddress() = %q after an addressless observation, want \"\"", got)
	}
}

// wanObs is an interfaces poll whose WAN is ether1's DHCP client holding
// addr, or holding none when addr is "": the poller's two readings of it.
func wanObs(at time.Time, addr string) collect.Observation {
	obs := ifaceObs(at, 1_000_000, 2_000_000, true)
	obs.WAN.Address, obs.WAN.HasAddress = addr, addr != ""
	return obs
}

// wanStep is one poll: at t0+at the WAN reports addr, and WANAddress then
// answers want.
type wanStep struct {
	at         time.Duration
	addr, want string
}

func runWANSteps(t *testing.T, e *Engine, t0 time.Time, steps []wanStep) {
	t.Helper()
	for _, s := range steps {
		if err := e.Process(context.Background(), wanObs(t0.Add(s.at), s.addr)); err != nil {
			t.Fatal(err)
		}
		if got := e.WANAddress(); got != s.want {
			t.Fatalf("at +%v, with %q reported: WANAddress() = %q, want %q", s.at, s.addr, got, s.want)
		}
	}
}

// TestEngineClearsTheWANAddressWhenTheRouterReportsNone: an addressless WAN
// observation is real evidence the address is gone. Once it has lasted
// WANDownAfter (M5c spec §5.2, A5), the retained value goes with it, so the
// carrier-NAT verdict falls back to the document instead of vouching for an
// address the router no longer holds.
//
// The hold is WANDownAfter itself, not a second setting. This engine is
// given 90 s, a value no other default shares, and the address goes on the
// poll 90 s after it was first reported gone: the same poll wan_down is
// raised on, because a lost lease is how both begin.
func TestEngineClearsTheWANAddressWhenTheRouterReportsNone(t *testing.T) {
	ctx := context.Background()
	e := New(testStore(t), Config{WANDownAfter: 90 * time.Second})
	t0 := time.Now()
	if err := e.Process(ctx, wanObs(t0, "203.0.113.4/24")); err != nil {
		t.Fatal(err)
	}
	// What the poller sends when the client's lease is gone: HasAddress false,
	// Address empty — evidence, not the silence of a missing WAN row.
	gone := t0.Add(time.Second)
	for _, step := range []struct {
		after     time.Duration
		want, wan string
	}{
		{0, "203.0.113.4/24", "up"},
		{89 * time.Second, "203.0.113.4/24", "up"},
		{90 * time.Second, "", "down"},
	} {
		if err := e.Process(ctx, wanObs(gone.Add(step.after), "")); err != nil {
			t.Fatal(err)
		}
		if got := e.WANAddress(); got != step.want {
			t.Fatalf("%v after the address went: WANAddress() = %q, want %q", step.after, got, step.want)
		}
		if got := e.Status().WAN.State; got != step.wan {
			t.Fatalf("%v after the address went: the WAN is %q, want %q", step.after, got, step.wan)
		}
	}
}

// TestEngineHoldsTheWANAddressThroughAFlap is M5c spec §5.2's A5: a lease
// that lapses for a moment is not news. An address that disappears is held
// for WANDownAfter, the hold wan_down already has, before WANAddress reports
// it gone, so the carrier-NAT verdict does not flap with a DHCP renewal. A
// hold ends when the address comes back, and the next gap is held afresh.
func TestEngineHoldsTheWANAddressThroughAFlap(t *testing.T) {
	e, _ := testEngine(t) // WANDownAfter: the default 30 s
	runWANSteps(t, e, time.Now(), []wanStep{
		{0, "203.0.113.4/24", "203.0.113.4/24"},
		{10 * time.Second, "", "203.0.113.4/24"},               // gone for a moment: held
		{20 * time.Second, "203.0.113.4/24", "203.0.113.4/24"}, // and back
		{45 * time.Second, "", "203.0.113.4/24"},               // gone again, 35 s after it first went: a fresh hold
		{74 * time.Second, "", "203.0.113.4/24"},               // 29 s into that hold
	})
}

// TestEngineTimesTheWANAddressHoldFromItsOwnDisappearance: the hold is timed
// from the first poll that reports no address, not from when the WAN went
// bad. Here the link drops at +5s while the lease is still reported, and the
// address goes at +25s. wan_down is raised on the +40s poll, but by then the
// address has been gone for only 15 s and is still held. It goes at +55s,
// 30 s after it went.
func TestEngineTimesTheWANAddressHoldFromItsOwnDisappearance(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t) // WANDownAfter: the default 30 s
	t0 := time.Now()
	for _, step := range []struct {
		at        time.Duration
		running   bool
		addr      string
		want, wan string
	}{
		{0, true, "203.0.113.4/24", "203.0.113.4/24", "up"},
		{5 * time.Second, false, "203.0.113.4/24", "203.0.113.4/24", "up"}, // the link drops; the lease is still reported
		{25 * time.Second, false, "", "203.0.113.4/24", "up"},              // the address goes: its hold starts here
		{40 * time.Second, false, "", "203.0.113.4/24", "down"},            // wan_down, bad since +5s, but 15 s into the hold
		{55 * time.Second, false, "", "", "down"},                          // 30 s after the address went
	} {
		obs := wanObs(t0.Add(step.at), step.addr)
		obs.Interfaces[0].Running, obs.WAN.Running = step.running, step.running
		if err := e.Process(ctx, obs); err != nil {
			t.Fatal(err)
		}
		if got := e.WANAddress(); got != step.want {
			t.Fatalf("at +%v: WANAddress() = %q, want %q", step.at, got, step.want)
		}
		if got := e.Status().WAN.State; got != step.wan {
			t.Fatalf("at +%v: the WAN is %q, want %q", step.at, got, step.wan)
		}
	}
}

// TestEngineReportsANewWANAddressAtOnce: only the disappearance is held (M5c
// spec §5.2, A5). A new address is news, the ISP renumbering the WAN, and is
// reported on the poll that brings it, even one that arrives while an old
// address is being held.
func TestEngineReportsANewWANAddressAtOnce(t *testing.T) {
	e, _ := testEngine(t)
	runWANSteps(t, e, time.Now(), []wanStep{
		{0, "203.0.113.4/24", "203.0.113.4/24"},
		{5 * time.Second, "198.51.100.7/24", "198.51.100.7/24"}, // renumbered: at once
		{10 * time.Second, "", "198.51.100.7/24"},               // gone: held
		{15 * time.Second, "100.64.0.9/10", "100.64.0.9/10"},    // a new one during the hold: at once
	})
}

// TestEngineKeepsTheWANAddressOnSilence: an observation that says nothing
// about the WAN at all (obs.WAN == nil — a static or PPPoE WAN has no
// DHCP-client row to report) is not evidence the address is gone. Forgetting
// on silence would make the carrier-NAT verdict flap between "behind carrier
// NAT" and "unknown" as polls come and go.
func TestEngineKeepsTheWANAddressOnSilence(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	t0 := time.Now()
	obs := ifaceObs(t0, 1_000_000, 2_000_000, true)
	obs.WAN.Address = "203.0.113.4/24"
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	silent := collect.Observation{Kind: collect.KindInterfaces, At: t0.Add(time.Second),
		Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: 1_000_500, TxBytes: 2_000_500, Running: true}}}
	if err := e.Process(ctx, silent); err != nil {
		t.Fatal(err)
	}
	if got := e.WANAddress(); got != "203.0.113.4/24" {
		t.Fatalf("WANAddress() = %q after a WAN-less observation, want 203.0.113.4/24 — silence is not evidence", got)
	}
}

// cloudObs is the /ip/cloud poll's observation: a non-nil Cloud with the
// name the router reported, empty when it reported none.
func cloudObs(at time.Time, name string) collect.Observation {
	return collect.Observation{Kind: collect.KindCloud, At: at, Cloud: &collect.CloudState{DNSName: name}}
}

// TestEngineRetainsTheCloudName (M4b spec §7): the /ip/cloud poller reads
// the router's MikroTik DDNS name every 60 s, and the engine keeps the last
// one — it is the endpoint a cloud-mode VPN's card and peer configs are
// built from, and the router may hand it out long after the apply.
func TestEngineRetainsTheCloudName(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	if err := e.Process(ctx, cloudObs(time.Now(), "abc123.sn.mynetname.net")); err != nil {
		t.Fatal(err)
	}
	if got := e.CloudName(); got != "abc123.sn.mynetname.net" {
		t.Fatalf("CloudName() = %q, want abc123.sn.mynetname.net", got)
	}
}

// TestEngineClearsTheCloudNameWhenTheRouterReportsNone: a cloud read that
// answers with an empty name is real evidence — DDNS is off, or the router
// has lost its name — and the retained value goes with it, so a peer config
// is never built on a name the router no longer holds.
func TestEngineClearsTheCloudNameWhenTheRouterReportsNone(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	t0 := time.Now()
	if err := e.Process(ctx, cloudObs(t0, "abc123.sn.mynetname.net")); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, cloudObs(t0.Add(time.Second), "")); err != nil {
		t.Fatal(err)
	}
	if got := e.CloudName(); got != "" {
		t.Fatalf("CloudName() = %q after an empty cloud read, want \"\" — an empty answer is evidence, not silence", got)
	}
}

// TestEngineKeepsTheCloudNameOnSilence: an observation that says nothing
// about the cloud at all (obs.Cloud == nil — a device without the /ip/cloud
// menu 404s it, and the poller answers with no cloud data) is not evidence
// the name is gone. Forgetting on silence would flap every cloud-mode
// endpoint between a working name and "try again in a minute" as polls come
// and go.
func TestEngineKeepsTheCloudNameOnSilence(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	t0 := time.Now()
	if err := e.Process(ctx, cloudObs(t0, "abc123.sn.mynetname.net")); err != nil {
		t.Fatal(err)
	}
	silent := collect.Observation{Kind: collect.KindCloud, At: t0.Add(time.Second)}
	if err := e.Process(ctx, silent); err != nil {
		t.Fatal(err)
	}
	if got := e.CloudName(); got != "abc123.sn.mynetname.net" {
		t.Fatalf("CloudName() = %q after a cloud-less observation, want abc123.sn.mynetname.net — silence is not evidence", got)
	}
}

func TestEngineLeaseCreatesDeviceAndNewDeviceAlarm(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	obs := collect.Observation{
		Kind: collect.KindLeases, At: time.Unix(1_756_000_000, 0),
		Leases: []collect.Lease{
			{MAC: "aa:bb:cc:dd:ee:01", Address: "192.168.88.253", ActiveAddress: "192.168.88.253",
				Hostname: "ajay-laptop", Status: "bound", Server: "defconf", Dynamic: true, LastSeenOK: true},
			{MAC: "aa:bb:cc:dd:ee:02", Status: "waiting"}, // not bound → ignored
		},
	}
	// Disclosed test deviation (Task 6 review, fix round 1): obs.At is a
	// fixed historical timestamp, and the engine's presence gate now checks
	// staleness against an injectable clock (default real time.Now) instead
	// of trusting any observation as "now" — pin it to obs.At so this
	// pre-existing test's assertions are unaffected.
	e.now = func() time.Time { return obs.At }
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	devs, err := st.Devices.List(ctx, store.DeviceFilter{})
	if err != nil || len(devs) != 1 {
		t.Fatalf("devices = %+v %v", devs, err)
	}
	if devs[0].MAC != "AA:BB:CC:DD:EE:01" || devs[0].Hostname != "ajay-laptop" || !devs[0].Online {
		t.Fatalf("device = %+v", devs[0])
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "new_device"})
	if err != nil || len(alarms) != 1 {
		t.Fatalf("alarms = %+v %v", alarms, err)
	}
	ev := drainEvents(e)
	if ev["devices"] != 1 || ev["alarms"] != 1 {
		t.Fatalf("events = %v", ev)
	}
	// Same lease again: no second device, no second alarm.
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	if _, total, _ := st.Devices.Counts(ctx); total != 1 {
		t.Fatalf("total = %d", total)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "new_device"}); len(alarms) != 1 {
		t.Fatalf("alarm count = %d", len(alarms))
	}
}

// TestWANDownUpDownSecondDownNotSuppressed (I1, whole-branch review): the
// wan_down/wan_up pair shares dedupe key "wan", so a second outage must not
// be swallowed by the first wan_down still sitting "new" in the store —
// raising wan_up on recovery must ack it. Also asserts the second wan_down
// is genuinely raised: broadcast over SSE (emit) and appended to the
// durable event timeline (Events.Append), not just written to the alarms
// table.
func TestWANDownUpDownSecondDownNotSuppressed(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now()

	// Healthy baseline: transitioning from "unknown" must not raise wan_up.
	if err := e.Process(ctx, ifaceObs(t0, 1_000, 1_000, true)); err != nil {
		t.Fatal(err)
	}

	// First outage: two bad observations spanning >= WANDownAfter (30s default).
	if err := e.Process(ctx, ifaceObs(t0.Add(1*time.Second), 1_000, 1_000, false)); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, ifaceObs(t0.Add(35*time.Second), 1_000, 1_000, false)); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.WAN.State != "down" {
		t.Fatalf("WAN state = %s, want down", s.WAN.State)
	}

	// Recovery: raises wan_up, which must close (ack) the open wan_down.
	if err := e.Process(ctx, ifaceObs(t0.Add(40*time.Second), 2_000, 2_000, true)); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.WAN.State != "up" {
		t.Fatalf("WAN state = %s, want up", s.WAN.State)
	}

	// Second outage: before the fix, this raise is suppressed because the
	// first wan_down is still "new".
	if err := e.Process(ctx, ifaceObs(t0.Add(41*time.Second), 2_000, 2_000, false)); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, ifaceObs(t0.Add(75*time.Second), 2_000, 2_000, false)); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.WAN.State != "down" {
		t.Fatalf("WAN state = %s, want down again", s.WAN.State)
	}

	down, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_down"})
	if err != nil || len(down) != 2 {
		t.Fatalf("wan_down alarms = %+v %v, want 2 (second outage must not be swallowed by the first's dedupe)", down, err)
	}
	if down[0].State != "new" { // List is newest first.
		t.Fatalf("second wan_down must be new, got %+v", down[0])
	}
	if down[1].State != "acknowledged" {
		t.Fatalf("first wan_down must be acknowledged once WAN recovered, got %+v", down[1])
	}
	up, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_up"})
	if err != nil || len(up) != 1 || up[0].State != "acknowledged" {
		t.Fatalf("wan_up alarm = %+v %v, want exactly one, acknowledged once the second outage began", up, err)
	}

	ev := drainEvents(e)
	if ev["alarms"] != 3 { // wan_down, wan_up, wan_down
		t.Fatalf("alarms SSE events = %d, want 3 (each raise must be broadcast)", ev["alarms"])
	}
	events, err := st.Events.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	wanDownPublished := 0
	for _, pub := range events {
		if pub.Type == "alarm" && strings.Contains(string(pub.Payload), `"type":"wan_down"`) {
			wanDownPublished++
		}
	}
	if wanDownPublished != 2 {
		t.Fatalf("wan_down events published to the timeline = %d, want 2", wanDownPublished)
	}
}

// TestTheEngineWatchesNothingWithoutAName: no WANName and no DHCP client —
// no WAN watch at all, rather than a guess at ether1 (spec D2 ⚑). The watch
// is the observation's to name, never a default: the name reaches the engine
// only on the observation, from the runner — which the version that becomes
// current updates live, so a router with settings is never left unwatched.
// This is the connected-but-never-applied shape, and the answer is silence:
// no wan_up, no wan_down.
func TestTheEngineWatchesNothingWithoutAName(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now()
	// ether1 is up, flaps down past WANDownAfter (the default 30 s), and
	// comes back: under the old ether1 guess this raises wan_down and then
	// wan_up. Nothing names the WAN — no WANName on the observation and no
	// DHCP-client row (obs.WAN is nil) — so none of it is WAN news.
	for _, s := range []struct {
		at      time.Duration
		running bool
	}{
		{0, true},
		{1 * time.Second, false},
		{31 * time.Second, false},
		{62 * time.Second, true},
	} {
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindInterfaces, At: t0.Add(s.at),
			Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: 1_000_000, TxBytes: 2_000_000, Running: s.running}}}); err != nil {
			t.Fatal(err)
		}
	}
	down, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_down"})
	if err != nil {
		t.Fatal(err)
	}
	up, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_up"})
	if err != nil {
		t.Fatal(err)
	}
	if len(down) != 0 || len(up) != 0 {
		t.Fatalf("wan_down = %+v, wan_up = %+v, want neither: nothing names the WAN, so there is nothing to watch (D2)", down, up)
	}
}

// TestTheEngineWatchesThePortTheSettingsNamed: a PPPoE WAN named ether5 —
// by the observation's WANName, which the take-over wrote from the document
// — is watched; its link is the WAN's, and its counters feed the rates.
func TestTheEngineWatchesThePortTheSettingsNamed(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	t0 := time.Now()
	// A PPPoE WAN has no DHCP-client row: obs.WAN stays nil and the name
	// comes from the observation's WANName alone. ether1 carries traffic
	// too, so the rates prove which port the engine watched.
	for _, s := range []struct {
		at                         time.Duration
		wanRx, wanTx, lanRx, lanTx uint64
		running                    bool
	}{
		{0, 10_000_000, 20_000_000, 1_000_000, 2_000_000, true},
		{time.Second, 10_005_000, 20_001_000, 1_009_000, 2_009_000, true},
	} {
		obs := collect.Observation{Kind: collect.KindInterfaces, At: t0.Add(s.at), WANName: "ether5",
			Interfaces: []collect.InterfaceStats{
				{Name: "ether5", RxBytes: s.wanRx, TxBytes: s.wanTx, Running: s.running},
				{Name: "ether1", RxBytes: s.lanRx, TxBytes: s.lanTx, Running: true},
			}}
		if err := e.Process(ctx, obs); err != nil {
			t.Fatal(err)
		}
	}
	s := e.Status()
	if s.WAN.Interface != "ether5" || s.WAN.State != "up" {
		t.Fatalf("Status.WAN = %+v, want the settings' port ether5, up", s.WAN)
	}
	if s.WAN.RxBps != 5000 || s.WAN.TxBps != 1000 {
		t.Fatalf("Status.WAN rates = %d/%d Bps, want ether5's 5000/1000, not ether1's 8000/7000", s.WAN.RxBps, s.WAN.TxBps)
	}
}

// TestTheEngineWatchesWhatTheDHCPClientNames
func TestTheEngineWatchesWhatTheDHCPClientNames(t *testing.T) {
	ctx := context.Background()
	e, _ := testEngine(t)
	t0 := time.Now()
	obs := collect.Observation{Kind: collect.KindInterfaces, At: t0, WANName: "ether9",
		Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: 1_000, TxBytes: 2_000, Running: true}},
		WAN:        &collect.WANState{Interface: "ether1", Running: true, HasAddress: true, FromDHCPClient: true}}
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.WAN.Interface != "ether1" || s.WAN.State != "up" {
		t.Fatalf("Status.WAN = %+v, want the DHCP client's ether1, up", s.WAN)
	}
}

// TestTheNamedWANPortGoingDownRaisesWanDown pins the other half of the
// bad-guard's first term: a named port whose link is down is a bad WAN, and
// once it has lasted WANDownAfter the wan_down names that port.
func TestTheNamedWANPortGoingDownRaisesWanDown(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now()
	for _, s := range []struct {
		at      time.Duration
		running bool
	}{
		{0, true},
		{1 * time.Second, false},
		{31 * time.Second, false},
	} {
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindInterfaces, At: t0.Add(s.at), WANName: "ether5",
			Interfaces: []collect.InterfaceStats{{Name: "ether5", RxBytes: 1_000_000, TxBytes: 2_000_000, Running: s.running}}}); err != nil {
			t.Fatal(err)
		}
	}
	down, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_down"})
	if err != nil {
		t.Fatal(err)
	}
	if len(down) != 1 || down[0].State != "new" {
		t.Fatalf("wan_down alarms = %+v, want one, new: the settings' port ether5 was down past WANDownAfter", down)
	}
	if !strings.Contains(string(down[0].Payload), `"interface":"ether5"`) {
		t.Fatalf("wan_down payload = %s, want interface ether5", down[0].Payload)
	}
	if s := e.Status().WAN; s.Interface != "ether5" || s.State != "down" {
		t.Fatalf("Status.WAN = %+v, want the settings' port ether5, down", s)
	}
}

// TestLosingTheWatchedWANIsNoRecovery pins D2's other direction: an outage
// raised from a DHCP client's evidence, whose subject then disappears (the
// client row goes and nothing names the WAN), is not a recovery — no wan_up,
// no ack of the real wan_down, and Status.WAN keeps the outage's own reading.
func TestLosingTheWatchedWANIsNoRecovery(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Now()
	// The client on ether1 is bound but addressless: real evidence of a bad
	// WAN. After WANDownAfter it is a wan_down naming ether1.
	for _, at := range []time.Duration{0, 31 * time.Second} {
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindInterfaces, At: t0.Add(at),
			Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: 1_000_000, TxBytes: 2_000_000, Running: true}},
			WAN:        &collect.WANState{Interface: "ether1", Running: true, FromDHCPClient: true}}); err != nil {
			t.Fatal(err)
		}
	}
	// Then the client row disappears and nothing names the WAN: silence, not
	// a recovery.
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindInterfaces, At: t0.Add(32 * time.Second),
		Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: 1_100_000, TxBytes: 2_100_000, Running: true}}}); err != nil {
		t.Fatal(err)
	}
	up, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_up"})
	if err != nil {
		t.Fatal(err)
	}
	if len(up) != 0 {
		t.Fatalf("wan_up alarms = %+v, want none: an unnamed WAN is silence, not a recovery (D2)", up)
	}
	down, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_down"})
	if err != nil {
		t.Fatal(err)
	}
	if len(down) != 1 || down[0].State != "new" {
		t.Fatalf("wan_down alarms = %+v, want the one outage, still new (a phantom recovery would have acknowledged it)", down)
	}
	if s := e.Status().WAN; s.State != "down" || s.Interface != "ether1" {
		t.Fatalf("Status.WAN = %+v, want the outage's own ether1 down, not up with no interface", s)
	}
}

func TestEnginePollErrorBecomesEvent(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	obs := collect.Observation{Kind: collect.KindPollError, At: time.Now(),
		PollError: &collect.PollError{Source: "leases", Message: "boom"}}
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	evs, err := st.Events.List(ctx, 10, 0)
	if err != nil || len(evs) != 1 || evs[0].Type != "poll_error" {
		t.Fatalf("events = %+v %v", evs, err)
	}
}

// TestEngineDispatchesConntrackAndTheWANCounters pins the three seams
// cmd/amberwalld relies on: a conntrack observation reaches the usage unit
// and is flushed, an interface observation hands the WAN interface's own
// counters to it, and the tick lands what the interface polls accumulated.
func TestEngineDispatchesConntrackAndTheWANCounters(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	// A minute start in the present, so that at+10s is still inside the
	// minute and the engine still counts the poll as recent.
	at := time.Now().UTC().Truncate(time.Minute)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	u := NewUsage(UsageConfig{Store: st, Attr: e.Attribution(), Now: func() time.Time { return at }, Local: time.UTC})
	e.SetUsage(u)
	for _, o := range []collect.Observation{
		ctObs(at, pollGap, tcp("192.168.88.20", 1, "203.0.113.9", 443, 0, 0)),
		ctObs(at.Add(pollGap), pollGap, tcp("192.168.88.20", 1, "203.0.113.9", 443, 100, 200)),
	} {
		if err := e.Process(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := st.Usage.MinuteTotals(ctx, dev.ID, at, at.Add(time.Minute)); got != (store.Totals{Up: 100, Down: 200}) {
		t.Fatalf("the minute after two conntrack polls = %+v, want 100/200 flushed", got)
	}
	// A conntrack poll is a successful poll: the router is reachable. The
	// reachability window is 30 s of wall clock, so the poll that proves it
	// happens now rather than at the minute start above, which is already
	// most of a minute old when this line runs.
	if err := e.Process(ctx, ctObs(time.Now().UTC(), pollGap)); err != nil {
		t.Fatal(err)
	}
	if !e.Status().Reachable {
		t.Fatal("a conntrack poll did not count as a poll")
	}
	// The WAN interface's counters reach the unit through the interface poll.
	if err := e.Process(ctx, ifaceObs(at, 1000, 500, true)); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, ifaceObs(at.Add(5*time.Second), 4000, 1500, true)); err != nil {
		t.Fatal(err)
	}
	if today := u.Today(at.Add(5 * time.Second)); today.RouterDown != 3000 || today.RouterUp != 1000 {
		t.Fatalf("today's router figure after two interface polls = %+v, want down 3000 up 1000", today)
	}
	// The tick lands the WAN minute the interface polls accumulated.
	if err := e.Tick(ctx, at.Add(6*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Usage.WANTotals(ctx, at, at.Add(time.Minute)); got != (store.Totals{Up: 1000, Down: 3000}) {
		t.Fatalf("the WAN minute after the tick = %+v, want up 1000 down 3000", got)
	}
	// An engine with no usage unit ignores the kind and still notes the poll.
	bare, _ := testEngine(t)
	if err := bare.Process(ctx, ctObs(at, pollGap)); err != nil {
		t.Fatalf("a bare engine failed a conntrack poll: %v", err)
	}
}

// TestDroppedRecentlyIsMeasuredAgainstAnHourlySnapshot pins P12: a drop is
// "recent" until two hourly refreshes have passed it, so the Dashboard's
// sentence reads as "in the last hour or two" without a time series.
func TestDroppedRecentlyIsMeasuredAgainstAnHourlySnapshot(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	u := NewUsage(UsageConfig{Store: st, Attr: e.Attribution(), Now: func() time.Time { return at }, Local: time.UTC})
	e.SetUsage(u)
	prev := usageCap
	usageCap = 1
	t.Cleanup(func() { usageCap = prev })
	// Nobody's traffic to two far ends in two hours: over a cap of one, the
	// oldest hour's keys are dropped and counted.
	for _, o := range []collect.Observation{
		ctObs(at, pollGap, tcp("192.168.88.1", 1, "203.0.113.9", 443, 0, 0), tcp("192.168.88.1", 2, "198.51.100.7", 443, 0, 0)),
		ctObs(at.Add(pollGap), pollGap, tcp("192.168.88.1", 1, "203.0.113.9", 443, 10, 10), tcp("192.168.88.1", 2, "198.51.100.7", 443, 10, 10)),
	} {
		if err := e.Process(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if u.Stats().Dropped == 0 {
		t.Fatal("the cap dropped nothing; the test needs a drop")
	}
	if e.DroppedRecently() == 0 {
		t.Fatal("a drop before any tick is not recent")
	}
	if err := e.Tick(ctx, at); err != nil { // the first refresh
		t.Fatal(err)
	}
	if e.DroppedRecently() == 0 {
		t.Fatal("a drop is not recent after one refresh")
	}
	if err := e.Tick(ctx, at.Add(30*time.Minute)); err != nil { // inside the hour: no refresh
		t.Fatal(err)
	}
	if err := e.Tick(ctx, at.Add(time.Hour)); err != nil { // the second refresh
		t.Fatal(err)
	}
	if e.DroppedRecently() != 0 {
		t.Fatal("a drop is still recent after two refreshes")
	}
}
