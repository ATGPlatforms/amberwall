package reconcile

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// Naming devices (M5c spec §4.5). The manager places each device seen on
// Wi-Fi lately on a band and a network (PredictInput.Stations), and each
// device the router sees behind a port on that port (PredictInput.Wired).
// Each warning about Wi-Fi names the devices where its change lands,
// vpn-reconnect names the devices set up for remote access, each port warning
// names the devices behind its port, and every other rule names nobody. The
// names travel beside the sentence, never inside it.

// seenOnWifi is one device on each band of each of the fixture's Wi-Fi
// networks, in the order of their IDs. Their names run the other way, so a
// list left in the order it came in shows.
var seenOnWifi = []Station{
	{ID: 1, Name: "Visitor's phone", Band: "5g", SSID: "guest"},
	{ID: 2, Name: "Laptop", Band: "5g", SSID: "home"},
	{ID: 3, Name: "Kitchen speaker", Band: "2g", SSID: "home"},
	{ID: 4, Name: "Doorbell", Band: "2g", SSID: "guest"},
}

// behindEveryPort is one device behind each of the fixture's network ports.
var behindEveryPort = []WiredDevice{
	{ID: 5, Name: "Printer", Port: "ether2"},
	{ID: 6, Name: "NAS", Port: "ether3"},
	{ID: 7, Name: "Television", Port: "ether4"},
	{ID: 8, Name: "Games console", Port: "ether5"},
}

// The devices of seenOnWifi as a finding names them, and the fixture's one
// device set up for remote access, which has no ID.
var (
	onGuest5g  = FindingDevice{ID: 1, Name: "Visitor's phone"}
	onHome5g   = FindingDevice{ID: 2, Name: "Laptop"}
	onHome2g   = FindingDevice{ID: 3, Name: "Kitchen speaker"}
	onGuest2g  = FindingDevice{ID: 4, Name: "Doorbell"}
	remoteAjay = FindingDevice{Name: "Ajay's phone"}
)

// ruleDevices is the devices each of f's findings for rule names, one list
// per finding, in the order Predict raised them.
func ruleDevices(f []Finding, rule string) [][]FindingDevice {
	var out [][]FindingDevice
	for _, x := range f {
		if x.Rule == rule {
			out = append(out, x.Devices)
		}
	}
	return out
}

// TestPredictNamesTheDevicesEachWarningIsAbout: one row per naming rule and
// trigger (M5c spec §4.2's Names column, and wifi-off). radio-off names the
// devices on its band, on every network; no-ssids names every device on
// Wi-Fi; band-dropped names the devices on that network and band, not those
// on another network's interface on the same band nor on the network's other
// band, and every band's for a network removed; wifi-off names the devices
// on that network, on every band; wifi-reconnect names the devices on that
// network, on every band, under each of its triggers; vpn-reconnect names
// the devices set up for remote access, by name. Each list is sorted by
// name, then ID. The sentences are the same with names as without: the
// names are beside them, never in them.
func TestPredictNamesTheDevicesEachWarningIsAbout(t *testing.T) {
	cases := []struct {
		name   string
		change func(*intent.Document)
		rule   string
		want   [][]FindingDevice
	}{
		{"a radio switched off", func(d *intent.Document) { switchRadioOff(d, "2g") },
			"radio-off", [][]FindingDevice{{onGuest2g, onHome2g}}},
		{"the other radio switched off", func(d *intent.Document) { switchRadioOff(d, "5g") },
			"radio-off", [][]FindingDevice{{onHome5g, onGuest5g}}},
		{"all Wi-Fi switched off", func(d *intent.Document) {
			switchRadioOff(d, "2g")
			switchRadioOff(d, "5g")
		}, "no-ssids", [][]FindingDevice{{onGuest2g, onHome2g, onHome5g, onGuest5g}}},
		{"a network leaves the band whose radio carries it", func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} },
			"band-dropped", [][]FindingDevice{{onHome2g}}},
		{"a network leaves a band where it has an interface of its own", func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"2g"} },
			"band-dropped", [][]FindingDevice{{onGuest5g}}},
		{"a network removed", func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] },
			"band-dropped", [][]FindingDevice{{onGuest2g, onGuest5g}}},
		{"a network switched off", func(d *intent.Document) { switchWifiOff(d, 1) },
			"wifi-off", [][]FindingDevice{{onGuest2g, onGuest5g}}},
		{"a network renamed", func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" },
			"wifi-reconnect", [][]FindingDevice{{onHome2g, onHome5g}}},
		{"a new password", func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "a brand new passphrase" },
			"wifi-reconnect", [][]FindingDevice{{onHome2g, onHome5g}}},
		{"WPA2 no longer accepted", func(d *intent.Document) { d.Wifi.SSIDs[0].Security = "wpa3" },
			"wifi-reconnect", [][]FindingDevice{{onHome2g, onHome5g}}},
		{"WPA3 offered beside WPA2", func(d *intent.Document) { d.Wifi.SSIDs[1].Security = "wpa2-wpa3" },
			"wifi-reconnect", [][]FindingDevice{{onGuest2g, onGuest5g}}},
		{"WPA3 no longer offered", func(d *intent.Document) { d.Wifi.SSIDs[0].Security = "wpa2" },
			"wifi-reconnect", [][]FindingDevice{{onHome2g, onHome5g}}},
		{"moved onto another network", func(d *intent.Document) { d.Wifi.SSIDs[0].Network = "guest" },
			"wifi-reconnect", [][]FindingDevice{{onHome2g, onHome5g}}},
		{"remote access's port", func(d *intent.Document) { d.VPN.WireGuard.ListenPort = 13232 },
			"vpn-reconnect", [][]FindingDevice{{remoteAjay}}},
		{"remote access's addresses", moveRemoteAccess,
			"vpn-reconnect", [][]FindingDevice{{remoteAjay}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputFor(t, c.change)
			in.Stations = seenOnWifi
			f := Predict(in)
			if diff := cmp.Diff(c.want, ruleDevices(f, c.rule)); diff != "" {
				t.Errorf("%s's devices (-want +got):\n%s", c.rule, diff)
			}
			in.Stations = nil
			if diff := cmp.Diff(ruleFindings(Predict(in), c.rule), ruleFindings(f, c.rule)); diff != "" {
				t.Errorf("%s's sentences with names (-without +with):\n%s", c.rule, diff)
			}
		})
	}
}

// TestPredictNamesNobodyItDoesNotKnow: a warning names only devices seen
// where its change lands. With none seen, or none there, it names nobody,
// and the review is sent no "devices" at all (M5c spec §4.5: "With nothing
// known, no names are shown"). When all Wi-Fi goes off, the names follow
// no-ssids, and radio-off, which gives way to it, names nobody anywhere.
func TestPredictNamesNobodyItDoesNotKnow(t *testing.T) {
	cases := []struct {
		name     string
		change   func(*intent.Document)
		stations []Station
		rule     string
		want     [][]FindingDevice
	}{
		{"no device seen", func(d *intent.Document) { switchRadioOff(d, "2g") }, nil,
			"radio-off", [][]FindingDevice{nil}},
		{"devices seen only on the other band", func(d *intent.Document) { switchRadioOff(d, "2g") },
			[]Station{seenOnWifi[0], seenOnWifi[1]}, "radio-off", [][]FindingDevice{nil}},
		{"devices seen only on another network", func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" },
			[]Station{seenOnWifi[0], seenOnWifi[3]}, "wifi-reconnect", [][]FindingDevice{nil}},
		{"all Wi-Fi switched off", func(d *intent.Document) {
			switchRadioOff(d, "2g")
			switchRadioOff(d, "5g")
		}, seenOnWifi, "radio-off", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputFor(t, c.change)
			in.Stations = c.stations
			if diff := cmp.Diff(c.want, ruleDevices(Predict(in), c.rule)); diff != "" {
				t.Errorf("%s's devices (-want +got):\n%s", c.rule, diff)
			}
		})
	}
}

// TestPredictGivesEachFindingItsOwnList: one change can draw several findings
// about the same devices, one per trigger (Ruling PW-17 Q3), or one per
// network. Each finding names every device it is about: the review shows each
// sentence with its own names, and no finding's list is merged into
// another's.
func TestPredictGivesEachFindingItsOwnList(t *testing.T) {
	cases := []struct {
		name   string
		change func(*intent.Document)
		rule   string
		want   [][]FindingDevice
	}{
		{"a network renamed, with a new password", func(d *intent.Document) {
			d.Wifi.SSIDs[0].Name = "MyHome2"
			d.Wifi.SSIDs[0].Passphrase = "a brand new passphrase"
		}, "wifi-reconnect", [][]FindingDevice{{onHome2g, onHome5g}, {onHome2g, onHome5g}}},
		{"remote access's port and addresses", func(d *intent.Document) {
			d.VPN.WireGuard.ListenPort = 13232
			moveRemoteAccess(d)
		}, "vpn-reconnect", [][]FindingDevice{{remoteAjay}, {remoteAjay}}},
		{"every network leaves a band", func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Bands = []string{"5g"}
			}
		}, "band-dropped", [][]FindingDevice{{onHome2g}, {onGuest2g}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputFor(t, c.change)
			in.Stations = seenOnWifi
			if diff := cmp.Diff(c.want, ruleDevices(Predict(in), c.rule)); diff != "" {
				t.Errorf("%s's devices (-want +got):\n%s", c.rule, diff)
			}
		})
	}
}

// TestPredictListsDevicesByNameThenID: a finding's devices come in the order
// the review lists them, by name and then by ID, whatever order they were
// seen in.
func TestPredictListsDevicesByNameThenID(t *testing.T) {
	in := predictInputFor(t, func(d *intent.Document) { switchRadioOff(d, "2g") })
	in.Stations = []Station{
		{ID: 7, Name: "Tablet", Band: "2g", SSID: "home"},
		{ID: 9, Name: "Kitchen speaker", Band: "2g", SSID: "guest"},
		{ID: 5, Name: "Kitchen speaker", Band: "2g", SSID: "home"},
		{ID: 2, Name: "Alarm panel", Band: "2g", SSID: "home"},
	}
	want := [][]FindingDevice{{{ID: 2, Name: "Alarm panel"}, {ID: 5, Name: "Kitchen speaker"},
		{ID: 9, Name: "Kitchen speaker"}, {ID: 7, Name: "Tablet"}}}
	if diff := cmp.Diff(want, ruleDevices(Predict(in), "radio-off")); diff != "" {
		t.Errorf("radio-off's devices (-want +got):\n%s", diff)
	}
}

// TestPredictNamesTheDevicesSetUpForRemoteAccessThatStay: vpn-reconnect names
// each device Amberwall set up for remote access on the router that stays set
// up after the change, by its name, or by its key when it has none, so no
// entry is blank. A device set up in the same change is not on the router
// yet, and one removed in it is going anyway: neither is named. Nor is one
// set up on the router by hand, even under a name like Amberwall's marker.
func TestPredictNamesTheDevicesSetUpForRemoteAccessThatStay(t *testing.T) {
	newPort := func(d *intent.Document) { d.VPN.WireGuard.ListenPort = 13232 }
	addLaptop := func(d *intent.Document) {
		d.VPN.WireGuard.Peers = append(d.VPN.WireGuard.Peers, viewPeer("laptop", "Laptop", 3, "10.44.0.3/32", true))
	}
	// handMade sets up a device for remote access on the router by hand, named
	// name: it carries no comment, so the reader knows it by its name.
	handMade := func(name string) func(*PredictInput) {
		return func(in *PredictInput) {
			for i := range in.Live.Menus {
				if in.Live.Menus[i].Menu.Script == "/interface/wireguard/peers" {
					in.Live.Menus[i].Rows = append(in.Live.Menus[i].Rows, Row{Ref: Ref{Kind: RefName, Value: name},
						ID: "*hand", Props: map[string]string{"name": name, "allowed-address": "10.44.0.9/32"}})
				}
			}
		}
	}
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		router         func(*PredictInput) // what was set up on the router by hand
		want           [][]FindingDevice
	}{
		{"two devices", addLaptop, newPort, nil, [][]FindingDevice{{remoteAjay, {Name: "Laptop"}}}},
		{"a device set up in the same change", nil, func(d *intent.Document) {
			addLaptop(d)
			newPort(d)
		}, nil, [][]FindingDevice{{remoteAjay}}},
		{"a device removed in the same change", addLaptop, func(d *intent.Document) {
			d.VPN.WireGuard.Peers = d.VPN.WireGuard.Peers[1:]
			newPort(d)
		}, nil, [][]FindingDevice{{{Name: "Laptop"}}}},
		{"a device with no name", nil, func(d *intent.Document) {
			d.VPN.WireGuard.Peers[0].Name = ""
			newPort(d)
		}, nil, [][]FindingDevice{{{Name: "ajay-phone"}}}},
		{"a device set up on the router by hand, under a name like Amberwall's marker", nil, newPort,
			handMade("vpn:peer:ajay-phone"), [][]FindingDevice{{remoteAjay}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if c.router != nil {
				c.router(&in)
			}
			in.Stations = seenOnWifi
			if diff := cmp.Diff(c.want, ruleDevices(Predict(in), "vpn-reconnect")); diff != "" {
				t.Errorf("vpn-reconnect's devices (-want +got):\n%s", diff)
			}
		})
	}
}

// TestPredictNamesNobodyUnderTheOtherRules: only the warnings with a Names
// entry in M5c spec §4.2's table, and wifi-off, name anyone. Every other
// finding a change draws names nobody, Blocked or not, even with a device
// seen on every band of every network and a device behind every port.
func TestPredictNamesNobodyUnderTheOtherRules(t *testing.T) {
	naming := map[string]bool{"radio-off": true, "no-ssids": true, "band-dropped": true, "wifi-off": true, "wifi-reconnect": true,
		"vpn-reconnect": true, "port-removed": true, "port-moved": true}
	no := false
	cases := []struct {
		name   string
		change func(*intent.Document)
		rule   string // a rule the change draws, so the row is never empty
	}{
		{"a network renumbered", renumberGuests, "network-renumber"},
		{"a network's range", func(d *intent.Document) { d.Networks[1].DHCP.RangeStart = "192.168.20.120" }, "dhcp-range"},
		{"a network's gateway", func(d *intent.Document) { d.Networks[1].Gateway = "192.168.20.2" }, "gateway-change"},
		{"a port taken off its network", func(d *intent.Document) { dropPort(d, 0, "ether4") }, "port-removed"},
		{"a port moved", func(d *intent.Document) { movePort(d, 0, 1, "ether4") }, "port-moved"},
		{"a band's first network switched off", func(d *intent.Document) { d.Wifi.SSIDs[0].Enabled = &no }, "ssid-master-off"},
		{"WinBox switched off", func(d *intent.Document) { d.Security.Services["winbox"] = "off" }, "winbox-off"},
		{"remote access on a network's addresses", func(d *intent.Document) {
			d.VPN.WireGuard.Subnet = "192.168.20.0/24"
			d.VPN.WireGuard.Peers[0].Address = "192.168.20.2/32"
		}, "vpn-overlap"},
		{"SSH switched off", func(d *intent.Document) { d.Security.Services["ssh"] = "off" }, "management-services"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputFor(t, c.change)
			in.Stations = seenOnWifi
			in.Wired = behindEveryPort
			f := Predict(in)
			if findRule(f, c.rule) == nil {
				t.Fatalf("the change drew no %s (all: %+v)", c.rule, f)
			}
			for _, x := range f {
				if !naming[x.Rule] && x.Devices != nil {
					t.Errorf("%s names %+v, want nobody", x.Rule, x.Devices)
				}
			}
		})
	}
}

// TestFindingDevicesMarshal pins what the review is sent (M5c spec §4.5): a
// finding's devices under "devices", each with its "id" and "name". A device
// set up for remote access has no ID, and "id" is left out; with nobody
// named, "devices" is left out.
func TestFindingDevicesMarshal(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want string
	}{
		{"nobody named", Finding{Level: "risky", Rule: "radio-off", Message: "m"},
			`{"level":"risky","rule":"radio-off","message":"m"}`},
		{"an empty list", Finding{Level: "risky", Rule: "radio-off", Message: "m", Devices: []FindingDevice{}},
			`{"level":"risky","rule":"radio-off","message":"m"}`},
		{"a device, and one set up for remote access", Finding{Level: "risky", Rule: "vpn-reconnect", Message: "m",
			Devices: []FindingDevice{{ID: 7, Name: "Kitchen speaker"}, {Name: "Ajay's phone"}}},
			`{"level":"risky","rule":"vpn-reconnect","message":"m","devices":[{"id":7,"name":"Kitchen speaker"},{"name":"Ajay's phone"}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := json.Marshal(c.f)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != c.want {
				t.Errorf("json = %s, want %s", got, c.want)
			}
		})
	}
}
