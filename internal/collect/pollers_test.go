package collect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// seedFromFixture loads a recorded REST body into the fake at path.
func seedFromFixture(t *testing.T, f *routeros.Fake, path, file string) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var rows []routeros.Object
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	f.Tables[path] = rows
}

func TestInterfacePoller(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	seedFromFixture(t, f, "ip/dhcp-client", "dhcp-client.json")
	obs, err := NewInterfacePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindInterfaces || len(obs.Interfaces) != 4 {
		t.Fatalf("obs = %+v", obs)
	}
	e1 := obs.Interfaces[0]
	if e1.Name != "ether1" || e1.RxBytes != 812345678 || !e1.Running || e1.LinkDowns != 1 {
		t.Fatalf("ether1 = %+v", e1)
	}
	if obs.WAN == nil || obs.WAN.Interface != "ether1" || !obs.WAN.HasAddress || !obs.WAN.Running || !obs.WAN.FromDHCPClient {
		t.Fatalf("WAN = %+v", obs.WAN)
	}
}

// TestInterfacePollerPrefersTheBoundDHCPClient is the M1 carry-forward
// (Task 28): the poller already asks for "status" in the proplist but used
// to take dhcp[0] regardless of it. dhcp[0] here is a stopped client on a
// second interface (a management link, or a stale entry on a removed one);
// taking it unconditionally would read ether2 as the WAN and report
// wan_down while the real WAN (ether1, the bound client) is up.
func TestInterfacePollerPrefersTheBoundDHCPClient(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = []routeros.Object{
		{".id": "*1", "interface": "ether2", "status": "stopped", "address": ""},
		{".id": "*2", "interface": "ether1", "status": "bound", "address": "203.0.113.7/24"},
	}
	obs, err := NewInterfacePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.WAN == nil || obs.WAN.Interface != "ether1" || !obs.WAN.HasAddress || !obs.WAN.Running {
		t.Fatalf("WAN = %+v, want the bound client (ether1), not dhcp[0] (ether2)", obs.WAN)
	}
}

// TestInterfacePollerCarriesTheWANAddress: the DHCP-client row's address is
// already read for HasAddress, so carrying it into WANState.Address costs no
// extra router call (Task 5). A WAN that is static or PPPoE has no row at
// all and stays empty — the document address covers that in Task 8.
func TestInterfacePollerCarriesTheWANAddress(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")

	t.Run("bound row carries its address", func(t *testing.T) {
		f.Tables["ip/dhcp-client"] = []routeros.Object{
			{".id": "*1", "interface": "ether1", "status": "bound", "address": "203.0.113.4/24"},
		}
		obs, err := NewInterfacePoller().Poll(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		if obs.WAN == nil || obs.WAN.Address != "203.0.113.4/24" || !obs.WAN.HasAddress {
			t.Fatalf("WAN = %+v, want Address 203.0.113.4/24 with HasAddress", obs.WAN)
		}
	})

	t.Run("empty address stays empty", func(t *testing.T) {
		f.Tables["ip/dhcp-client"] = []routeros.Object{
			{".id": "*1", "interface": "ether1", "status": "bound", "address": ""},
		}
		obs, err := NewInterfacePoller().Poll(context.Background(), f)
		if err != nil {
			t.Fatal(err)
		}
		if obs.WAN == nil || obs.WAN.Address != "" || obs.WAN.HasAddress {
			t.Fatalf("WAN = %+v, want empty Address and HasAddress=false", obs.WAN)
		}
	})
}

func TestInterfacePollerWithoutDHCPClient(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	obs, err := NewInterfacePoller().Poll(context.Background(), f) // no ip/dhcp-client menu seeded → 404
	if err != nil {
		t.Fatal(err)
	}
	if obs.WAN != nil {
		t.Fatalf("WAN should be nil without a DHCP client, got %+v", obs.WAN)
	}
}

func TestLeasePoller(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "ip/dhcp-server/lease", "lease.json")
	obs, err := NewLeasePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindLeases || len(obs.Leases) != 2 {
		t.Fatalf("obs = %+v", obs)
	}
	l := obs.Leases[0]
	if l.MAC != "AA:BB:CC:DD:EE:01" || l.ActiveAddress != "192.168.88.253" || l.Hostname != "ajay-laptop" ||
		l.Status != "bound" || !l.Dynamic || l.Server != "defconf" {
		t.Fatalf("lease = %+v", l)
	}
}

// TestLeasePollerParsesLastSeen (D16, finding 28): a lease's own last-seen is
// how long ago the device last spoke DHCP, and the engine counts the lease as
// a sighting only at obs.At − last-seen. RouterOS reports it as a duration
// ("58s", "31m33s", "1d2h") or as "never" for a lease that was never used, and
// the poller must carry the value with an explicit "did it parse" flag: a
// dropped field cannot be told apart from "seen just now", which is the very
// reading that made a departed phone look online for a day.
func TestLeasePollerParsesLastSeen(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
		ok   bool
	}{
		{"58s", 58 * time.Second, true},
		{"31m33s", 31*time.Minute + 33*time.Second, true},
		{"1d2h", 26 * time.Hour, true},
		{"never", 0, false},
		{"", 0, false},
		{"junk", 0, false},
	}
	for _, c := range cases {
		f := routeros.NewFake()
		f.Tables["ip/dhcp-server/lease"] = []routeros.Object{
			{"mac-address": "AA:BB:CC:DD:EE:01", "address": "192.168.88.50",
				"active-address": "192.168.88.50", "host-name": "phone", "status": "bound",
				"last-seen": c.raw, "dynamic": "true", "server": "defconf"},
		}
		obs, err := NewLeasePoller().Poll(context.Background(), f)
		if err != nil {
			t.Fatalf("last-seen %q: %v", c.raw, err)
		}
		if len(obs.Leases) != 1 {
			t.Fatalf("last-seen %q: leases = %+v", c.raw, obs.Leases)
		}
		l := obs.Leases[0]
		if l.LastSeen != c.want || l.LastSeenOK != c.ok {
			t.Errorf("last-seen %q: LastSeen = %v, LastSeenOK = %v; want %v, %v",
				c.raw, l.LastSeen, l.LastSeenOK, c.want, c.ok)
		}
	}
}

func TestResourcePoller(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "system/resource", "resource.json")
	seedFromFixture(t, f, "system/health", "health.json")
	obs, err := NewResourcePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	r := obs.Resource
	if obs.Kind != KindResource || r == nil {
		t.Fatalf("obs = %+v", obs)
	}
	if r.UptimeSeconds != 41*60+20 || r.CPULoad != 7 || r.FreeMemory != 704045056 ||
		r.TotalMemory != 1073741824 || r.Version != "7.24.1 (stable)" || r.BoardName != "hAP ax^3" {
		t.Fatalf("resource = %+v", r)
	}
	if r.Temperature == nil || *r.Temperature != 38 {
		t.Fatalf("temperature = %v", r.Temperature)
	}
}

func TestResourcePollerWithoutHealthMenu(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "system/resource", "resource.json") // no system/health (CHR)
	obs, err := NewResourcePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Resource.Temperature != nil {
		t.Fatalf("temperature = %v, want nil without a health menu", obs.Resource.Temperature)
	}
}

func TestARPPoller(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "ip/arp", "arp.json")
	obs, err := NewARPPoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindARP || len(obs.ARP) != 2 {
		t.Fatalf("obs = %+v", obs)
	}
	if a := obs.ARP[0]; a.Address != "192.168.88.253" || a.MAC != "AA:BB:CC:DD:EE:01" || !a.Complete {
		t.Fatalf("arp[0] = %+v", a)
	}
	if obs.ARP[1].Complete {
		t.Fatalf("arp[1] must be incomplete: %+v", obs.ARP[1])
	}
}

func TestWifiPollerParsesAndSelfDisables(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/wifi"] = []routeros.Object{{".id": "*1", "name": "wifi1"}}
	seedFromFixture(t, f, "interface/wifi/registration-table", "registration.json")
	obs, err := NewWifiPoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindWifi || len(obs.Wifi) != 1 {
		t.Fatalf("obs = %+v", obs)
	}
	w := obs.Wifi[0]
	if w.MAC != "AA:BB:CC:DD:EE:01" || w.SSID != "MyHome" || w.Interface != "wifi1" ||
		w.Signal != -52 || w.TxRate != "780.0Mbps" || w.RxRate != "866.7Mbps" {
		t.Fatalf("wifi = %+v", w)
	}
	// Menu absent (older RouterOS with no wifi package at all) → permanent
	// self-disable, not an error loop.
	bare := routeros.NewFake()
	_, err = NewWifiPoller().Poll(context.Background(), bare)
	if !errors.Is(err, ErrDisable) {
		t.Fatalf("want ErrDisable, got %v", err)
	}
	var dr *disableErr
	if !errors.As(err, &dr) || dr.reason != "menu absent on this device" {
		t.Fatalf("want the menu-absent reason, got %v (%+v)", err, dr)
	}
}

// TestWifiPollerSelfDisablesWhenNoInterfaces: CHR integration finding (Task
// 17) — RouterOS 7.24.1's combined package no longer 404s /interface/wifi on
// hardware without a radio (CHR, RB5009); the menu exists and both
// /interface/wifi and /interface/wifi/registration-table answer 200 with
// zero rows. A menu-absent-only check (the pre-existing behaviour, still
// covered by the "bare" case above for genuinely old RouterOS) never fires
// here, so the poller polled forever in the "running" state against a live
// CHR instead of disabling — confirmed live against CHR 7.24.1 before this
// fix. Zero wifi interfaces (as opposed to zero registered clients, which is
// normal on an idle real AP and must NOT disable the poller) is the correct
// disable signal.
func TestWifiPollerSelfDisablesWhenNoInterfaces(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/wifi"] = []routeros.Object{}
	f.Tables["interface/wifi/registration-table"] = []routeros.Object{}
	_, err := NewWifiPoller().Poll(context.Background(), f)
	if !errors.Is(err, ErrDisable) {
		t.Fatalf("want ErrDisable for a present-but-empty wifi menu, got %v", err)
	}
	var dr *disableErr
	if !errors.As(err, &dr) || dr.reason != "no wireless interfaces on this device" {
		t.Fatalf("want the no-interfaces reason, got %v (%+v)", err, dr)
	}
}

// TestWifiPollerStaysEnabledWithNoClients is the load-bearing counterpart to
// TestWifiPollerSelfDisablesWhenNoInterfaces above: /interface/wifi lists a
// real interface (wifi1 — present regardless of client count or even radio
// disabled state) but the registration-table is empty. That is the everyday
// state of a real, working Wi-Fi router (the hAP ax3) whenever no client
// currently happens to be associated — the CHR can never exercise this path
// itself, since it has no radio at all and so never has a non-empty
// /interface/wifi to pair with an empty registration-table (see the test
// above). A future refactor that conflated "zero interfaces" with "zero
// registration-table rows" would silently disable Wi-Fi monitoring on every
// real router the instant its last client disconnected, with this whole
// suite still green — this test exists to catch exactly that.
func TestWifiPollerStaysEnabledWithNoClients(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/wifi"] = []routeros.Object{{".id": "*1", "name": "wifi1"}}
	f.Tables["interface/wifi/registration-table"] = []routeros.Object{}
	obs, err := NewWifiPoller().Poll(context.Background(), f)
	if errors.Is(err, ErrDisable) {
		t.Fatal("must not disable when interfaces exist but no client is currently associated")
	}
	if err != nil {
		t.Fatalf("want a normal poll (err=nil), got %v", err)
	}
	if obs.Kind != KindWifi || len(obs.Wifi) != 0 {
		t.Fatalf("want an empty wifi observation, got %+v", obs)
	}
}

func TestARPPollerIgnoresWANSideNeighbours(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["ip/arp"] = []routeros.Object{
		{".id": "*1", "address": "192.168.88.20", "mac-address": "AA:BB:CC:00:00:01", "interface": "bridge", "complete": "true"},
		{".id": "*2", "address": "10.73.31.1", "mac-address": "AA:BB:CC:00:00:99", "interface": "ether1", "complete": "true"},
		{".id": "*3", "address": "192.168.20.5", "mac-address": "AA:BB:CC:00:00:02", "interface": "vlan-guest", "complete": "true"},
	}
	f.Tables["interface/list/member"] = []routeros.Object{
		{".id": "*a", "interface": "ether1", "list": "WAN"},
		{".id": "*b", "interface": "bridge", "list": "LAN"},
	}
	obs, err := NewARPPoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.ARP) != 2 {
		t.Fatalf("arp = %+v, want the two LAN-side rows", obs.ARP)
	}
	for _, e := range obs.ARP {
		if e.Interface == "ether1" {
			t.Errorf("a WAN-side neighbour reached the inventory: %+v", e)
		}
	}
}

func TestARPPollerFallsBackToTheConfiguredWANInterface(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["ip/arp"] = []routeros.Object{
		{".id": "*1", "address": "192.168.88.20", "mac-address": "AA:BB:CC:00:00:01", "interface": "bridge", "complete": "true"},
		{".id": "*2", "address": "10.73.31.1", "mac-address": "AA:BB:CC:00:00:99", "interface": "ether1", "complete": "true"},
	}
	// No interface lists at all: an unmanaged router, before any apply.
	f.Tables["interface/list/member"] = []routeros.Object{}
	p := NewARPPoller()
	if setter, ok := p.(interface{ SetWANInterface(string) }); ok {
		setter.SetWANInterface("ether1")
	} else {
		t.Fatal("the ARP poller must accept a configured WAN interface")
	}
	obs, err := p.Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.ARP) != 1 || obs.ARP[0].Interface != "bridge" {
		t.Fatalf("arp = %+v", obs.ARP)
	}
}

// errClient wraps a Fake and forces one path to fail with a fixed error,
// regardless of what (if anything) is seeded there — used to prove a
// poller's transient-error branch actually propagates the error instead of
// it being mistaken for ErrDisable, which a plain unseeded-path 404 on the
// Fake can't distinguish (that always looks like "menu absent").
type errClient struct {
	*routeros.Fake
	errPath string
	err     error
}

func (c *errClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == c.errPath {
		return nil, c.err
	}
	return c.Fake.Print(ctx, path, opts)
}

// TestWifiPollerPropagatesTransientErrors: a genuine transient failure on
// /interface/wifi (a 500, a dropped connection — anything that isn't the
// router saying the menu doesn't exist) must reach the Runner as a normal
// error so it backs off and retries, never as ErrDisable — ErrDisable would
// retire the poller for good over what might be a one-off blip.
func TestWifiPollerPropagatesTransientErrors(t *testing.T) {
	c := &errClient{Fake: routeros.NewFake(), errPath: "interface/wifi",
		err: &routeros.Error{Status: 500, Message: "Internal Server Error", Detail: "boom"}}
	_, err := NewWifiPoller().Poll(context.Background(), c)
	if errors.Is(err, ErrDisable) {
		t.Fatal("a transient error must not be mistaken for ErrDisable")
	}
	if err == nil {
		t.Fatal("want the transient error to be returned, got nil")
	}
}

func TestRunnerDisablesWifiPoller(t *testing.T) {
	f := routeros.NewFake() // wired-only device: no registration-table menu
	out := make(chan Observation, 16)
	r := NewRunner(f, out, RunnerOptions{Intervals: map[string]time.Duration{"wifi": 10 * time.Millisecond}}, NewWifiPoller())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	waitFor(t, 2*time.Second, func() bool {
		sts := r.Status()
		return len(sts) == 1 && sts[0].State == "disabled"
	})
}

// TestResourcePollerMalformedTemperatureIsAbsent is a characterization test
// (Task 5 review, fix round 1): a garbage temperature reading (an auxiliary
// sensor value) must not fail the resource poll that carries CPU/memory —
// the poller specifies it as absent (Temperature == nil), not an error. Core
// counters are unaffected by that leniency and must still fail strictly on
// their own malformed values (same pattern as TestParseCounterIsStrict).
func TestResourcePollerMalformedTemperatureIsAbsent(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "system/resource", "resource.json")
	f.Tables["system/health"] = []routeros.Object{{".id": "*1", "name": "temperature", "value": "warm", "type": "C"}}
	obs, err := NewResourcePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	r := obs.Resource
	if r.Temperature != nil {
		t.Fatalf("temperature = %v, want nil for a malformed sensor value", *r.Temperature)
	}
	if r.UptimeSeconds != 41*60+20 || r.CPULoad != 7 || r.FreeMemory != 704045056 || r.TotalMemory != 1073741824 {
		t.Fatalf("core fields must still decode correctly despite the malformed temperature: %+v", r)
	}

	// The leniency is specific to temperature: a malformed core field must
	// still fail the poll.
	bad := routeros.NewFake()
	bad.Tables["system/resource"] = []routeros.Object{{"uptime": "41m20s", "cpu-load": "warm",
		"free-memory": "704045056", "total-memory": "1073741824", "version": "7.24.1 (stable)", "board-name": "hAP ax^3"}}
	if _, err := NewResourcePoller().Poll(context.Background(), bad); err == nil {
		t.Fatal("malformed cpu-load must still fail the poll — only temperature is lenient")
	}
}

// twoBoundClients is a router with a second DHCP client listed ahead of the
// WAN's own: a management link on ether2, bound, then the WAN's, on ether1,
// bound too.
func twoBoundClients() []routeros.Object {
	return []routeros.Object{
		{".id": "*1", "interface": "ether2", "status": "bound", "address": "192.168.50.10/24"},
		{".id": "*2", "interface": "ether1", "status": "bound", "address": "203.0.113.7/24"},
	}
}

// wanPoller is the interface poller with the WAN interface named, the way
// the Runner names it.
func wanPoller(t *testing.T, wan string) Poller {
	t.Helper()
	p := NewInterfacePoller()
	setter, ok := p.(interface{ SetWANInterface(string) })
	if !ok {
		t.Fatal("the interface poller must accept the configured WAN interface, as the ARP poller does")
	}
	setter.SetWANInterface(wan)
	return p
}

// TestInterfacePollerReadsTheWANsOwnDHCPClient is M5c spec §5.2's A6: with
// router.wan_interface set, the WAN address comes from that interface's own
// DHCP client, not from the first bound row RouterOS lists. Here that row is
// a management link on ether2.
func TestInterfacePollerReadsTheWANsOwnDHCPClient(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = twoBoundClients()
	obs, err := wanPoller(t, "ether1").Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.WAN == nil || obs.WAN.Interface != "ether1" || obs.WAN.Address != "203.0.113.7/24" ||
		!obs.WAN.HasAddress || !obs.WAN.Running || !obs.WAN.FromDHCPClient {
		t.Fatalf("WAN = %+v, want ether1's own client (203.0.113.7/24), not the first bound row (ether2)", obs.WAN)
	}
}

// TestInterfacePollerReadsTheWANsClientWithoutALease: the WAN's own client
// speaks for the WAN even with no lease. That is how a lost lease, and so
// "internet down", is seen at all, and a bound client elsewhere must not
// stand in for it.
func TestInterfacePollerReadsTheWANsClientWithoutALease(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = []routeros.Object{
		{".id": "*1", "interface": "ether2", "status": "bound", "address": "192.168.50.10/24"},
		{".id": "*2", "interface": "ether1", "status": "searching...", "address": ""},
	}
	obs, err := wanPoller(t, "ether1").Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.WAN == nil || obs.WAN.Interface != "ether1" || obs.WAN.HasAddress || obs.WAN.Address != "" || !obs.WAN.FromDHCPClient {
		t.Fatalf("WAN = %+v, want ether1's own client, without an address", obs.WAN)
	}
}

// TestInterfacePollerTakesNoEvidenceFromAnotherInterfacesClient is M5c spec
// §5.2's ⚑4: the WAN interface has no DHCP client, because its WAN is static
// or PPPoE, and a bound client on another interface says nothing about the
// WAN. The observation carries no WAN, exactly as when there is no client at
// all, and never an addressless one, which could raise a false "internet
// down". The interfaces are still reported.
func TestInterfacePollerTakesNoEvidenceFromAnotherInterfacesClient(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = []routeros.Object{
		{".id": "*1", "interface": "ether2", "status": "bound", "address": "192.168.50.10/24"},
	}
	obs, err := wanPoller(t, "ether1").Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.WAN != nil {
		t.Fatalf("WAN = %+v, want none: a client on ether2 is no evidence about the WAN on ether1", obs.WAN)
	}
	if len(obs.Interfaces) != 4 {
		t.Fatalf("interfaces = %+v, want the fixture's 4", obs.Interfaces)
	}
}

// TestInterfacePollerWithNoWANInterfaceKeepsTodaysChoice: a router that is
// connected but has never been applied to has no router.wan_interface, and
// the Runner names nothing. Nothing then says which interface is the WAN,
// so the poller keeps M1's choice, the first bound client, right or wrong:
// here the management link. The empty name is not an interface to match.
func TestInterfacePollerWithNoWANInterfaceKeepsTodaysChoice(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = twoBoundClients()
	obs, err := NewInterfacePoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.WAN == nil || obs.WAN.Interface != "ether2" || obs.WAN.Address != "192.168.50.10/24" {
		t.Fatalf("WAN = %+v, want the first bound client (ether2), as before M5c", obs.WAN)
	}
}

// TestRunnerHandsTheWANInterfaceToTheInterfacePoller: launch passes
// router.wan_interface as RunnerOptions.WANInterface, and the Runner hands it
// to every poller that takes one, the interface poller included (M5c spec
// §5.2) — and the poller puts the name on the observation (WANName, D2), so
// the engine knows which port the settings chose.
func TestRunnerHandsTheWANInterfaceToTheInterfacePoller(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = twoBoundClients()
	out := make(chan Observation, 16)
	r := NewRunner(f, out, RunnerOptions{Intervals: fastIntervals(), WANInterface: "ether1"}, NewInterfacePoller())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	select {
	case o := <-out:
		if o.Kind != KindInterfaces || o.WAN == nil || o.WAN.Interface != "ether1" {
			t.Fatalf("observation %s with WAN %+v, want an interfaces poll reading ether1's own client", o.Kind, o.WAN)
		}
		if o.WANName != "ether1" {
			t.Fatalf("observation WANName = %q, want ether1: the poller must carry the Runner's name for the engine (D2)", o.WANName)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no observation arrived")
	}
}

// TestRunnerNamesTheWANOnALiveRunner: a name that arrives after the runner
// started — a version became current while the Connect-started runner was
// already polling — reaches the pollers exactly as
// RunnerOptions.WANInterface does at construction: the interface poller
// carries it on the observation (WANName, D2) and reads that interface's own
// DHCP client, and an empty name changes nothing.
func TestRunnerNamesTheWANOnALiveRunner(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	f.Tables["ip/dhcp-client"] = twoBoundClients()
	out := make(chan Observation, 16)
	r := NewRunner(f, out, RunnerOptions{Intervals: fastIntervals()}, NewInterfacePoller())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	select {
	case o := <-out:
		if o.WANName != "" {
			t.Fatalf("WANName = %q before any name arrived, want empty", o.WANName)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no observation arrived")
	}
	r.SetWANInterface("ether1")
	select {
	case o := <-out:
		if o.WANName != "ether1" {
			t.Fatalf("observation WANName = %q, want ether1: the live runner must learn the name", o.WANName)
		}
		if o.WAN == nil || o.WAN.Interface != "ether1" {
			t.Fatalf("observation WAN = %+v, want ether1's own client now that the poller names it", o.WAN)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no observation arrived")
	}
	r.SetWANInterface("")
	select {
	case o := <-out:
		if o.WANName != "ether1" {
			t.Fatalf("observation WANName = %q after an empty name, want ether1 kept", o.WANName)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no observation arrived")
	}
}
