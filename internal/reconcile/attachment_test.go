package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Where the Amberwall computer is attached, as the review reads it (M5c spec
// §4.4): the device holding Amberwall's own address now, its Wi-Fi row when
// it was seen within the last 60 s, and its port from one read of the
// router's bridge host table, made only when the change adds or removes a
// network port. What cannot be read is unknown, and an unknown attachment
// never blocks: the review goes on, with every warning about the other
// devices.

// computerMAC is the Amberwall computer's MAC in these tests.
const computerMAC = "AA:BB:CC:00:00:10"

// holdHostIP records that device id has held Amberwall's own address,
// 192.168.88.10 (adoptRequest's), since an hour before the manager's clock.
func holdHostIP(t *testing.T, m *Manager, st *store.Store, id int64) {
	t.Helper()
	if err := st.Devices.RecordIP(context.Background(), id, "192.168.88.10", m.cfg.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// computerOnWifi records the Amberwall computer, holding Amberwall's own
// address and seen on Wi-Fi on the router's interface iface at seenAt.
func computerOnWifi(t *testing.T, m *Manager, st *store.Store, iface string, seenAt time.Time) store.Device {
	t.Helper()
	d := seeOnWifi(t, st, computerMAC, "Amberwall computer", iface, seenAt)
	holdHostIP(t, m, st, d.ID)
	return d
}

// parkChange parks the fixture with change made to it as the draft.
func parkChange(t *testing.T, m *Manager, change func(*intent.Document)) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	change(doc)
	parkDoc(t, m, doc)
}

// bridgeHosts puts the router's bridge host table on f: each row a MAC and
// the interface the router sees it behind, as the router reports them.
func bridgeHosts(f *routeros.Fake, rows ...[2]string) {
	f.Tables["interface/bridge/host"] = []routeros.Object{}
	for i, r := range rows {
		f.Tables["interface/bridge/host"] = append(f.Tables["interface/bridge/host"], routeros.Object{
			".id": fmt.Sprintf("*%X", i+1), "mac-address": r[0], "on-interface": r[1], "bridge": "bridge", "dynamic": "true"})
	}
}

// bridgeHostReads is how many times f has read the bridge host table since
// its call log held before calls.
func bridgeHostReads(f *routeros.Fake, before int) int {
	n := 0
	for _, c := range f.Calls[before:] {
		if c == "print interface/bridge/host" {
			n++
		}
	}
	return n
}

// bridgeHostReadFails answers the bridge host table's print with err, and
// every other call as the router would.
type bridgeHostReadFails struct {
	routeros.Client
	err error
}

func (c bridgeHostReadFails) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "interface/bridge/host" {
		return nil, c.err
	}
	return c.Client.Print(ctx, path, opts)
}

// TestTheReviewRefusesToCutTheAmberwallComputersWifi: the device holding
// Amberwall's own address was seen on Wi-Fi on wifi1, the 5 GHz radio, which
// carries 'MyHome'. A change that switches that radio off is refused in the
// review, and the apply refuses it too. Seen exactly 60 s ago still counts,
// and an address held by a MAC merged into the computer is the computer's.
func TestTheReviewRefusesToCutTheAmberwallComputersWifi(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, m *Manager, st *store.Store)
	}{
		{"seen 5 s ago", func(t *testing.T, m *Manager, st *store.Store) {
			computerOnWifi(t, m, st, "wifi1", m.cfg.Now().Add(-5*time.Second))
		}},
		{"seen 60 s ago", func(t *testing.T, m *Manager, st *store.Store) {
			computerOnWifi(t, m, st, "wifi1", m.cfg.Now().Add(-60*time.Second))
		}},
		{"its address held by a MAC merged into it", func(t *testing.T, m *Manager, st *store.Store) {
			computer := seeOnWifi(t, st, computerMAC, "Amberwall computer", "wifi1", m.cfg.Now().Add(-5*time.Second))
			cable := storeDevice(t, st, "AA:BB:CC:00:00:11", "Amberwall computer's cable", nil)
			holdHostIP(t, m, st, cable.ID)
			if err := st.Devices.Merge(context.Background(), cable.ID, computer.ID); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			c.setup(t, m, st)
			parkChange(t, m, func(d *intent.Document) { switchRadioOff(d, "5g") })
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			want := hostOffAir("MyHome", "5 GHz")
			if diff := cmp.Diff([]string{want}, ruleFindings(p.Findings, "host-wifi")); diff != "" {
				t.Errorf("host-wifi (-want +got):\n%s", diff)
			}
			if err := m.StartApply(ctx, "ajay", "", false); !errors.Is(err, ErrFatalFinding) || !strings.Contains(err.Error(), strings.TrimPrefix(want, "fatal: ")) {
				t.Errorf("StartApply = %v, want ErrFatalFinding with host-wifi's sentence", err)
			}
		})
	}
}

// TestTheReviewRefusesToCutTheAmberwallComputersPort: the device holding
// Amberwall's own address is behind ether4 in the router's bridge host table,
// matched by MAC in whatever case the router writes it, and also when the MAC
// the router sees is one merged into that device. A change that takes ether4
// off its network is refused in the review, and the apply refuses it too.
// A Wi-Fi row that cannot be read leaves only the Wi-Fi unknown.
func TestTheReviewRefusesToCutTheAmberwallComputersPort(t *testing.T) {
	const want = "this change is refused: the Amberwall computer is plugged into the network port ether4, which would no longer be on any network, so Amberwall would lose its connection to the router. Plug it into another port on 'Home' first."
	cases := []struct {
		name  string
		setup func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake)
	}{
		{"its MAC", func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) {
			holdHostIP(t, m, st, storeDevice(t, st, computerMAC, "Amberwall computer", nil).ID)
			bridgeHosts(f, [2]string{computerMAC, "ether4"})
		}},
		{"its MAC written in lower case", func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) {
			holdHostIP(t, m, st, storeDevice(t, st, computerMAC, "Amberwall computer", nil).ID)
			bridgeHosts(f, [2]string{strings.ToLower(computerMAC), "ether4"})
		}},
		{"a MAC merged into it", func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) {
			computer := storeDevice(t, st, computerMAC, "Amberwall computer", nil)
			holdHostIP(t, m, st, computer.ID)
			cable := storeDevice(t, st, "AA:BB:CC:00:00:11", "Amberwall computer's cable", nil)
			if err := st.Devices.Merge(context.Background(), cable.ID, computer.ID); err != nil {
				t.Fatal(err)
			}
			bridgeHosts(f, [2]string{"AA:BB:CC:00:00:11", "ether4"})
		}},
		{"its Wi-Fi row cannot be read", func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) {
			computerOnWifi(t, m, st, "wifi1", m.cfg.Now().Add(-5*time.Second))
			if err := st.DropWifiStateForTest(context.Background()); err != nil {
				t.Fatal(err)
			}
			bridgeHosts(f, [2]string{computerMAC, "ether4"})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := managedManager(t)
			c.setup(t, m, st, f)
			parkChange(t, m, func(d *intent.Document) { dropPort(d, 0, "ether4") })
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]string{"fatal: " + want}, ruleFindings(p.Findings, "host-port")); diff != "" {
				t.Errorf("host-port (-want +got):\n%s", diff)
			}
			if err := m.StartApply(ctx, "ajay", "", false); !errors.Is(err, ErrFatalFinding) || !strings.Contains(err.Error(), want) {
				t.Errorf("StartApply = %v, want ErrFatalFinding with host-port's sentence", err)
			}
		})
	}
}

// TestTheReviewDoesNotBlockOnAnAttachmentItCannotRead: one row per source of
// "unknown" (M5c spec §4.3, §4.4). Each change would be refused if the
// Amberwall computer were known to be where the row puts it, and each row
// takes away one fact: a device holding Amberwall's own address now (it moved
// to another address half an hour ago), a Wi-Fi row seen within 60 s (61 s
// ago), a Wi-Fi row that can be read, an address in Amberwall's own setting,
// a bridge host table that can be read, and the computer in that table. The
// review goes on, with the warning about the other devices, and a read that
// failed is logged.
func TestTheReviewDoesNotBlockOnAnAttachmentItCannotRead(t *testing.T) {
	ctx := context.Background()
	radioOff := func(d *intent.Document) { switchRadioOff(d, "5g") }
	portOff := func(d *intent.Document) { dropPort(d, 0, "ether4") }
	cases := []struct {
		name   string
		setup  func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake)
		change func(*intent.Document)
		warns  string // the warning about the other devices that still shows
		logged bool
	}{
		{name: "its address moved on", change: radioOff, warns: "radio-off",
			setup: func(t *testing.T, m *Manager, st *store.Store, _ *routeros.Fake) {
				d := seeOnWifi(t, st, computerMAC, "Amberwall computer", "wifi1", m.cfg.Now().Add(-5*time.Second))
				if err := st.Devices.RecordIP(ctx, d.ID, "192.168.88.10", m.cfg.Now().Add(-90*time.Minute)); err != nil {
					t.Fatal(err)
				}
				if err := st.Devices.RecordIP(ctx, d.ID, "192.168.88.11", m.cfg.Now().Add(-30*time.Minute)); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "seen on Wi-Fi 61 s ago", change: radioOff, warns: "radio-off",
			setup: func(t *testing.T, m *Manager, st *store.Store, _ *routeros.Fake) {
				computerOnWifi(t, m, st, "wifi1", m.cfg.Now().Add(-61*time.Second))
			}},
		{name: "its Wi-Fi row cannot be read", change: radioOff, warns: "radio-off", logged: true,
			setup: func(t *testing.T, m *Manager, st *store.Store, _ *routeros.Fake) {
				computerOnWifi(t, m, st, "wifi1", m.cfg.Now().Add(-5*time.Second))
				if err := st.DropWifiStateForTest(ctx); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "Amberwall's own address is not an address", change: radioOff, warns: "radio-off",
			setup: func(t *testing.T, m *Manager, st *store.Store, _ *routeros.Fake) {
				// The store holds what it is given: a lookup of the setting as
				// written would find this device.
				d := seeOnWifi(t, st, computerMAC, "Amberwall computer", "wifi1", m.cfg.Now().Add(-5*time.Second))
				if err := st.Devices.RecordIP(ctx, d.ID, "not-an-address", m.cfg.Now().Add(-time.Hour)); err != nil {
					t.Fatal(err)
				}
				if err := st.Settings.Set(ctx, SettingHostIP, "not-an-address"); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "the bridge host table cannot be read", change: portOff, warns: "port-removed", logged: true,
			setup: func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) {
				holdHostIP(t, m, st, storeDevice(t, st, computerMAC, "Amberwall computer", nil).ID)
				bridgeHosts(f, [2]string{computerMAC, "ether4"})
				m.cfg.Client = func() (routeros.Client, error) {
					return bridgeHostReadFails{Client: f, err: &routeros.Error{Status: 500, Message: "Internal Server Error"}}, nil
				}
			}},
		{name: "the computer is not in the bridge host table", change: portOff, warns: "port-removed",
			setup: func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) {
				holdHostIP(t, m, st, storeDevice(t, st, computerMAC, "Amberwall computer", nil).ID)
				storeDevice(t, st, "AA:BB:CC:00:00:21", "Printer", nil)
				bridgeHosts(f, [2]string{"AA:BB:CC:00:00:21", "ether4"})
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			c.setup(t, m, st, f)
			parkChange(t, m, c.change)
			buf := captureSlog(t)
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatalf("an attachment that cannot be read must not fail the review: %v", err)
			}
			for _, rule := range []string{"host-wifi", "host-port"} {
				if got := ruleFindings(p.Findings, rule); got != nil {
					t.Errorf("%s = %q, want none", rule, got)
				}
			}
			if findRule(p.Findings, c.warns) == nil {
				t.Errorf("%s = <nil>, want the warning about the other devices (all: %+v)", c.warns, p.Findings)
			}
			log := buf.String()
			if got := strings.Contains(log, "where the Amberwall computer is attached could not be read"); got != c.logged {
				t.Errorf("logged a failed read = %v, want %v: %q", got, c.logged, log)
			}
		})
	}
}

// TestTheReviewReadsTheBridgeHostTableOnlyForANetworkPortChange: the router's
// bridge host table is read once, and only when the change adds or removes a
// network port (M5c spec §4.4): not for a change that leaves the ports
// alone, and exactly once for a port taken off, and for a port moved, which
// removes it from one network and adds it to another.
func TestTheReviewReadsTheBridgeHostTableOnlyForANetworkPortChange(t *testing.T) {
	cases := []struct {
		name   string
		change func(*intent.Document)
		want   int
	}{
		{"no port touched", func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "12h" }, 0},
		{"a port taken off", func(d *intent.Document) { dropPort(d, 0, "ether4") }, 1},
		{"a port moved", func(d *intent.Document) { movePort(d, 0, 1, "ether4") }, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, _, f := managedManager(t)
			bridgeHosts(f)
			parkChange(t, m, c.change)
			before := len(f.Calls)
			if _, err := m.Preview(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := bridgeHostReads(f, before); got != c.want {
				t.Errorf("the bridge host table was read %d times, want %d", got, c.want)
			}
		})
	}
}

// TestTheReviewNamesTheDevicesBehindThePortsItTakesOff: port-removed names
// the devices the router's bridge host table puts behind the port, matched by
// MAC (M5c spec §4.5): each by the name the Devices screen shows (its name,
// else its hostname, else its MAC), a MAC merged into a device as that
// device, each device once, and neither a MAC Amberwall has never seen nor a
// device behind another port.
func TestTheReviewNamesTheDevicesBehindThePortsItTakesOff(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	seen := func(mac, hostname string) store.Device {
		d, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: mac, Hostname: hostname, At: m.cfg.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	printer := storeDevice(t, st, "AA:BB:CC:00:00:21", "Printer", nil)
	nas := seen("AA:BB:CC:00:00:22", "nas-box")
	bare := seen("AA:BB:CC:00:00:23", "")
	laptop := storeDevice(t, st, "AA:BB:CC:00:00:24", "Ajay's laptop", nil)
	dock := storeDevice(t, st, "AA:BB:CC:00:00:25", "Laptop dock", nil)
	if err := st.Devices.Merge(ctx, dock.ID, laptop.ID); err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:00:00:26", "Television", nil)
	bridgeHosts(f,
		[2]string{"AA:BB:CC:00:00:21", "ether4"},
		[2]string{"AA:BB:CC:00:00:22", "ether4"},
		[2]string{"AA:BB:CC:00:00:23", "ether4"},
		[2]string{"AA:BB:CC:00:00:25", "ether4"}, // the dock, merged into the laptop
		[2]string{"AA:BB:CC:00:00:24", "ether4"}, // the laptop itself
		[2]string{"AA:BB:CC:00:00:99", "ether4"}, // never seen by Amberwall
		[2]string{"AA:BB:CC:00:00:26", "ether5"}, // behind another port
	)
	parkChange(t, m, func(d *intent.Document) { dropPort(d, 0, "ether4") })
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]FindingDevice{{
		{ID: bare.ID, Name: "AA:BB:CC:00:00:23"},
		{ID: laptop.ID, Name: "Ajay's laptop"},
		{ID: printer.ID, Name: "Printer"},
		{ID: nas.ID, Name: "nas-box"},
	}}
	if diff := cmp.Diff(want, ruleDevices(p.Findings, "port-removed")); diff != "" {
		t.Errorf("port-removed's devices (-want +got):\n%s", diff)
	}
}

// TestPlansNetworkPorts: the bridge host table is read only for a plan that
// adds or removes a network port (M5c spec §4.4). A port's settings changing
// (a network's VLAN re-tags its ports) is neither, and nor is a plan that
// leaves the ports alone, even one that removes something else.
func TestPlansNetworkPorts(t *testing.T) {
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		kind           OpKind // the plan does this to ref
		ref            string
		want           bool
	}{
		{name: "a port added",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) { d.Networks[1].Ports = append(d.Networks[1].Ports, "ether5") },
			kind:   OpAdd, ref: "aw:net:guest:port:ether5", want: true},
		{name: "a port taken off",
			change: func(d *intent.Document) { dropPort(d, 0, "ether4") },
			kind:   OpRemove, ref: "aw:net:main:port:ether4", want: true},
		{name: "a network's VLAN re-tags its port",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) { d.Networks[1].VLAN = 25 },
			kind:   OpSet, ref: "aw:net:guest:port:ether5"},
		{name: "no port touched",
			change: func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "12h" },
			kind:   OpSet, ref: "aw:net:main:dhcp"},
		{name: "a Wi-Fi network taken off a band",
			change: func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"2g"} },
			kind:   OpRemove, ref: "aw:wifi:cfg:guest:5g"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan does not %s %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			if got := plansNetworkPorts(in.Plan); got != c.want {
				t.Errorf("plansNetworkPorts = %v, want %v: %+v", got, c.want, in.Plan.Ops)
			}
		})
	}
}

// TestTheReviewKnowsTheWifiInterfaceAComputerIsOnThatAmberwallDidntMake: a
// computer seen on a Wi-Fi interface wifiPlace can't place, such as an extra
// network someone added, has no band or network, but its interface is known,
// so host-wifi can refuse that interface's removal.
func TestTheReviewKnowsTheWifiInterfaceAComputerIsOnThatAmberwallDidntMake(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	computerOnWifi(t, m, st, "aw-lab-h1", m.cfg.Now().Add(-5*time.Second))
	host, _, err := m.attachments(ctx, f, Live{}, Plan{}, "192.168.88.10")
	if err != nil {
		t.Fatal(err)
	}
	if want := (HostAttachment{Iface: "aw-lab-h1"}); host != want {
		t.Errorf("attachments = %+v, want %+v", host, want)
	}
}
