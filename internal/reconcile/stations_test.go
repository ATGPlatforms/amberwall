package reconcile

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestWifiPlaceReadsTheRoutersOwnRow: a device on a radio is on its band's
// first network, the one the radio's row on the router carries; a device on
// a virtual interface is on that interface's own network. A radio carrying no
// network, an interface the router has no row for, one Amberwall does not own
// (even under a name like its own marker), and one whose marker names no band
// place nobody (M5c spec §4.4, §4.5).
func TestWifiPlaceReadsTheRoutersOwnRow(t *testing.T) {
	type place struct {
		Band, Key string
		OK        bool
	}
	nobody := place{}
	homeOn5gOnly := func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} }
	allOn2g := func(d *intent.Document) {
		for i := range d.Wifi.SSIDs {
			d.Wifi.SSIDs[i].Bands = []string{"2g"}
		}
	}
	// handMade adds an interface named name on the 5 GHz radio, made on the
	// router by hand: the reader's identity for it is ref.
	handMade := func(ref Ref, name string) func(*Live) {
		return func(live *Live) {
			for i := range live.Menus {
				if live.Menus[i].Menu.Script == "/interface/wifi" {
					live.Menus[i].Rows = append(live.Menus[i].Rows, Row{Ref: ref,
						Props: map[string]string{"name": name, "master-interface": "wifi1", "configuration": "lab", "disabled": "no"}})
				}
			}
		}
	}
	cases := []struct {
		name   string
		doc    func(*intent.Document) // what the router was last given; nil for the fixture
		router func(*Live)            // what was made on the router by hand
		iface  string
		want   place
	}{
		{"the 2.4 GHz radio", nil, nil, "wifi2", place{"2g", "home", true}},
		{"the 5 GHz radio", nil, nil, "wifi1", place{"5g", "home", true}},
		{"a network's own interface on 2.4 GHz", nil, nil, "wifi2-guest", place{"2g", "guest", true}},
		{"a network's own interface on 5 GHz", nil, nil, "wifi1-guest", place{"5g", "guest", true}},
		{"a radio whose first network is the other one", homeOn5gOnly, nil, "wifi2", place{"2g", "guest", true}},
		{"the other radio, the same router", homeOn5gOnly, nil, "wifi1", place{"5g", "home", true}},
		{"a radio carrying no network", allOn2g, nil, "wifi1", nobody},
		{"an interface the router does not have", nil, nil, "wifi3", nobody},
		{"an interface made on the router by hand", nil, handMade(Ref{Kind: RefName, Value: "wifi1-lab"}, "wifi1-lab"), "wifi1-lab", nobody},
		{"one made by hand under a name like Amberwall's marker", nil,
			handMade(Ref{Kind: RefName, Value: "wifi:if:lab:5g"}, "wifi:if:lab:5g"), "wifi:if:lab:5g", nobody},
		{"one whose marker, typed by hand, names no band", nil, handMade(Ref{Kind: RefAW, Value: "wifi:if:lab"}, "wifi1-lab"), "wifi1-lab", nobody},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			if c.doc != nil {
				c.doc(doc)
			}
			live := liveOf(t, mustRender(t, doc))
			if c.router != nil {
				c.router(&live)
			}
			band, key, ok := wifiPlace(live, c.iface)
			if got := (place{band, key, ok}); got != c.want {
				t.Errorf("wifiPlace(%q) = %+v, want %+v", c.iface, got, c.want)
			}
		})
	}
}

// seeOnWifi records a device named name, seen on Wi-Fi on the router's
// interface iface at seenAt.
func seeOnWifi(t *testing.T, st *store.Store, mac, name, iface string, seenAt time.Time) store.Device {
	t.Helper()
	d := storeDevice(t, st, mac, name, nil)
	if err := st.Devices.UpsertWifi(context.Background(), d.ID, store.WifiState{SSID: "MyHome", Iface: iface, Signal: -50, SeenAt: seenAt}); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestStationsSeenLeavesOutADeviceItCannotPlace: a device on an interface
// wifiPlace places nowhere is left out of Stations, so no warning names it,
// not even no-ssids, which names everyone placed (M5c spec §4.4).
func TestStationsSeenLeavesOutADeviceItCannotPlace(t *testing.T) {
	m, st, _ := managedManager(t)
	now := m.cfg.Now()
	visitor := seeOnWifi(t, st, "AA:BB:CC:00:00:85", "Visitor's phone", "wifi1-guest", now.Add(-5*time.Second))
	seeOnWifi(t, st, "AA:BB:CC:00:00:86", "Lab tablet", "wifi3", now.Add(-5*time.Second))
	got, err := m.stationsSeen(context.Background(), liveOf(t, mustRender(t, loadDoc(t, "hap-ax3-home.yaml"))))
	if err != nil {
		t.Fatal(err)
	}
	want := []Station{{ID: visitor.ID, Name: "Visitor's phone", Band: "5g", SSID: "guest"}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("stationsSeen (-want +got):\n%s", diff)
	}
}

// parkRadioOff parks a change that switches the 2.4 GHz radio off, which
// draws radio-off for that band.
func parkRadioOff(t *testing.T, m *Manager) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	switchRadioOff(doc, "2g")
	parkDoc(t, m, doc)
}

// TestTheReviewNamesTheDevicesSeenOnWifiLately: the review reads the devices
// seen on Wi-Fi in the last 60 s, places each on its band and network from
// the router's own rows, and gives them to the predictor (M5c spec §4.4,
// §4.5). A device seen exactly 60 s ago is named; one seen 61 s ago may have
// left, and is not; nor is one on the other band.
func TestTheReviewNamesTheDevicesSeenOnWifiLately(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	now := m.cfg.Now()
	speaker := seeOnWifi(t, st, "AA:BB:CC:00:00:81", "Kitchen speaker", "wifi2", now.Add(-60*time.Second))
	doorbell := seeOnWifi(t, st, "AA:BB:CC:00:00:82", "Doorbell", "wifi2-guest", now.Add(-5*time.Second))
	seeOnWifi(t, st, "AA:BB:CC:00:00:83", "Old laptop", "wifi2", now.Add(-61*time.Second))
	seeOnWifi(t, st, "AA:BB:CC:00:00:84", "Laptop", "wifi1", now.Add(-5*time.Second))
	parkRadioOff(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]FindingDevice{{{ID: doorbell.ID, Name: "Doorbell"}, {ID: speaker.ID, Name: "Kitchen speaker"}}}
	if diff := cmp.Diff(want, ruleDevices(p.Findings, "radio-off")); diff != "" {
		t.Errorf("radio-off's devices (-want +got):\n%s", diff)
	}
}

// TestTheReviewGoesOnWhenTheDevicesOnWifiCannotBeRead: a failed read is
// logged and names nobody, and the review still shows its warnings: a read
// that fails is "unknown", never a failed review (M5c spec §4.4).
func TestTheReviewGoesOnWhenTheDevicesOnWifiCannotBeRead(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	seeOnWifi(t, st, "AA:BB:CC:00:00:81", "Kitchen speaker", "wifi2", m.cfg.Now().Add(-5*time.Second))
	parkRadioOff(t, m)
	if err := st.DropWifiStateForTest(ctx); err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatalf("a failed read must not fail the review: %v", err)
	}
	if diff := cmp.Diff([][]FindingDevice{nil}, ruleDevices(p.Findings, "radio-off")); diff != "" {
		t.Errorf("radio-off's devices (-want +got):\n%s", diff)
	}
	if log := buf.String(); !strings.Contains(log, "level=WARN") || !strings.Contains(log, "the devices on Wi-Fi could not be read") {
		t.Errorf("log = %q, want a warning that the devices on Wi-Fi could not be read", log)
	}
}
