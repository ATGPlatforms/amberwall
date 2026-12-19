package reconcile

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// The rules that refuse a change because it would cut the Amberwall
// computer's own link to the router (M5c spec §4.3): host-wifi, when it is on
// Wi-Fi and the change takes that Wi-Fi off the air or disconnects it, and
// host-port, when it is plugged into a network port the change takes off its
// network. PredictInput.Host says where it is attached. The manager reads it,
// and leaves empty what it could not read (§4.4). Each rule blocks whether the
// apply is guarded or not, and each is tested applied again, to a router that
// already has the change: what is already done is not this change's to
// refuse.

// switchWifiOff switches off the Wi-Fi network at index i in d.
func switchWifiOff(d *intent.Document, i int) {
	off := false
	d.Wifi.SSIDs[i].Enabled = &off
}

// The fixture's Wi-Fi networks, each on one band, as PredictInput.Host holds
// them. 'MyHome' (home) is each band's first network, carried by the radio
// itself; 'MyHome-Guest' (guest) has an interface of its own on each band.
var (
	hostOnHome5  = HostAttachment{Band: "5g", SSID: "home"}
	hostOnGuest5 = HostAttachment{Band: "5g", SSID: "guest"}
	hostOnGuest2 = HostAttachment{Band: "2g", SSID: "guest"}
)

// hostOffAir and hostDisconnected are host-wifi's two sentences, for the
// network the Amberwall computer is on, and its band.
func hostOffAir(name, band string) string {
	return "fatal: this change is refused: the Amberwall computer is connected over the Wi-Fi network '" + name + "' on " + band +
		", which the change would take off the air, so Amberwall would lose its connection to the router. Plug the Amberwall computer in with a cable first."
}

func hostDisconnected(name string) string {
	return "fatal: this change is refused: the Amberwall computer is connected over the Wi-Fi network '" + name +
		"', and the change would disconnect it, so Amberwall would lose its connection to the router. Plug the Amberwall computer in with a cable first."
}

// TestPredictRefusesToCutTheAmberwallComputersWifi: one row per trigger of
// host-wifi (M5c spec §4.3), and a row for each way a trigger reaches the
// router. Its radio or its band: the radio switched off, alone or with every
// radio, or its network taken off its band. Its network removed or switched
// off: a network with an interface of its own switches that interface off,
// and switching off a band's first network switches off the radio, which
// takes every network on the band with it. Then its name, its password, its
// security (narrowed or widened) and the network moving onto another network,
// each of which disconnects every device on it. The sentence names the
// network as the router broadcast it before the change, and a change that
// does both is refused once, as taking the network off the air.
func TestPredictRefusesToCutTheAmberwallComputersWifi(t *testing.T) {
	cases := []struct {
		name   string
		host   HostAttachment
		change func(*intent.Document)
		want   string
	}{
		{"its radio switched off", hostOnHome5,
			func(d *intent.Document) { switchRadioOff(d, "5g") }, hostOffAir("MyHome", "5 GHz")},
		{"every radio switched off", hostOnHome5,
			func(d *intent.Document) {
				switchRadioOff(d, "2g")
				switchRadioOff(d, "5g")
			}, hostOffAir("MyHome", "5 GHz")},
		{"its network taken off its band", hostOnHome5,
			func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"2g"} }, hostOffAir("MyHome", "5 GHz")},
		{"its network removed", hostOnGuest5,
			func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] }, hostOffAir("MyHome-Guest", "5 GHz")},
		{"its network removed, the computer's own interface named", HostAttachment{Band: "5g", SSID: "guest", Iface: "wifi1-guest"},
			func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] }, hostOffAir("MyHome-Guest", "5 GHz")},
		{"its network switched off", hostOnGuest5,
			func(d *intent.Document) { switchWifiOff(d, 1) }, hostOffAir("MyHome-Guest", "5 GHz")},
		{"its network, its band's first, switched off", hostOnHome5,
			func(d *intent.Document) { switchWifiOff(d, 0) }, hostOffAir("MyHome", "5 GHz")},
		{"its band's first network switched off", hostOnGuest2,
			func(d *intent.Document) { switchWifiOff(d, 0) }, hostOffAir("MyHome-Guest", "2.4 GHz")},
		{"its network renamed", hostOnHome5,
			func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" }, hostDisconnected("MyHome")},
		{"its password changed", hostOnHome5,
			func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "a brand new passphrase" }, hostDisconnected("MyHome")},
		{"its security narrowed", hostOnHome5,
			func(d *intent.Document) { d.Wifi.SSIDs[0].Security = "wpa3" }, hostDisconnected("MyHome")},
		{"its security widened", hostOnGuest5,
			func(d *intent.Document) { d.Wifi.SSIDs[1].Security = "wpa2-wpa3" }, hostDisconnected("MyHome-Guest")},
		{"its network moved onto another network", hostOnHome5,
			func(d *intent.Document) { d.Wifi.SSIDs[0].Network = "guest" }, hostDisconnected("MyHome")},
		{"its radio switched off as its network is renamed", hostOnHome5,
			func(d *intent.Document) {
				switchRadioOff(d, "5g")
				d.Wifi.SSIDs[0].Name = "MyHome2"
			}, hostOffAir("MyHome", "5 GHz")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			in.Host = c.host
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff([]string{c.want}, ruleFindings(Predict(in), "host-wifi")); diff != "" {
					t.Errorf("Strict=%v: host-wifi (-want +got):\n%s", strict, diff)
				}
			}
			again := predictInputBetween(t, c.change, nil)
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			again.Host = c.host
			if got := ruleFindings(Predict(again), "host-wifi"); got != nil {
				t.Errorf("applied again: host-wifi = %q, want none", got)
			}
		})
	}
}

// TestPredictNeverRefusesAChangeToAnotherWifiNetworkOrBand is M5c's Review
// Focus 4: the Amberwall computer is on 'MyHome' on 5 GHz, and the change is
// to the other Wi-Fi network, or to the other band, one row for each of
// host-wifi's triggers that can land there. Nothing blocks, and the warning
// about the other devices each change draws still shows, as "Check this".
func TestPredictNeverRefusesAChangeToAnotherWifiNetworkOrBand(t *testing.T) {
	cases := []struct {
		name   string
		change func(*intent.Document)
		kind   OpKind // the plan does this to ref, so the row reaches the router
		ref    string
		warns  string // the warning about the other devices that still shows
	}{
		{"the other radio switched off", func(d *intent.Document) { switchRadioOff(d, "2g") },
			OpSet, "aw:wifi:radio:2g", "radio-off"},
		{"its network taken off the other band", func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} },
			OpRemove, "aw:wifi:cfg:home:2g", "band-dropped"},
		{"the other network taken off its band", func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"2g"} },
			OpRemove, "aw:wifi:cfg:guest:5g", "band-dropped"},
		{"the other network removed", func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] },
			OpRemove, "aw:wifi:cfg:guest:5g", "band-dropped"},
		{"the other network switched off", func(d *intent.Document) { switchWifiOff(d, 1) },
			OpSet, "aw:wifi:if:guest:5g", "wifi-off"},
		{"the other network renamed", func(d *intent.Document) { d.Wifi.SSIDs[1].Name = "Guests2" },
			OpSet, "aw:wifi:cfg:guest:5g", "wifi-reconnect"},
		{"the other network's password changed", func(d *intent.Document) { d.Wifi.SSIDs[1].Passphrase = "a brand new passphrase" },
			OpSet, "aw:wifi:sec:guest", "wifi-reconnect"},
		{"the other network's security narrowed", func(d *intent.Document) { d.Wifi.SSIDs[1].Security = "wpa3" },
			OpSet, "aw:wifi:sec:guest", "wifi-reconnect"},
		{"the other network's security widened", func(d *intent.Document) { d.Wifi.SSIDs[1].Security = "wpa2-wpa3" },
			OpSet, "aw:wifi:sec:guest", "wifi-reconnect"},
		{"the other network moved onto another network", func(d *intent.Document) { d.Wifi.SSIDs[1].Network = "main" },
			OpSet, "aw:wifi:dp:guest", "wifi-reconnect"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			if !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan does not %s %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			in.Host = hostOnHome5
			f := Predict(in)
			if findRule(f, c.warns) == nil {
				t.Fatalf("%s does not warn, so this row no longer tests a change the review warns about (all: %+v)", c.warns, f)
			}
			if got := ruleFindings(f, "host-wifi"); got != nil {
				t.Errorf("host-wifi = %q, want none", got)
			}
			if HasFatal(f) {
				t.Errorf("a finding blocks, want \"Check this\" at most: %+v", f)
			}
		})
	}
}

// hostRadio is host-radio's sentence, for the band the Amberwall computer is
// on.
func hostRadio(band string) string {
	return "risky: the computer running Amberwall is connected through the " + band + " radio, which this change alters; it may drop off " + band +
		" for a moment, and if it is back within a few seconds, Amberwall still finishes the change when the router has already made it; if it stays off longer, the change may not finish"
}

// TestPredictWarnsOfARadioChangeOnTheAmberwallComputersBand: host-radio's
// terms. The Amberwall computer is on Wi-Fi, and the plan changes its band's
// channel row (the width, the channel, or the band the radio uses) or its
// network's configuration on that band (the country or the power). The
// computer may drop off for a moment, so the change warns and never blocks,
// guarded or not. The other band's radio and a computer on a cable say
// nothing, and neither does a change host-wifi refuses, which speaks for it.
func TestPredictWarnsOfARadioChangeOnTheAmberwallComputersBand(t *testing.T) {
	width5 := editRadio("5g", func(r *intent.Radio) { r.ChannelWidth = "20/40mhz" })
	cases := []struct {
		name   string
		host   HostAttachment
		change func(*intent.Document)
		ref    string   // the plan sets this row, so the change reaches the router
		want   []string // host-radio's findings
		blocks bool     // host-wifi refuses the change
	}{
		{name: "its radio's width", host: hostOnHome5, change: width5,
			ref: "aw:wifi:ch:5g", want: []string{hostRadio("5 GHz")}},
		{name: "its radio's channel", host: hostOnHome5,
			change: editRadio("5g", func(r *intent.Radio) { r.Channel = "5180" }),
			ref:    "aw:wifi:ch:5g", want: []string{hostRadio("5 GHz")}},
		{name: "the band its radio uses", host: hostOnHome5,
			change: func(d *intent.Document) {
				d.Router.Hardware.Radios["5g"] = intent.HardwareRadio{Interface: "wifi1", Band: "5ghz-ac"}
			},
			ref: "aw:wifi:ch:5g", want: []string{hostRadio("5 GHz")}},
		{name: "its radio's country", host: hostOnGuest2,
			change: func(d *intent.Document) {
				editRadio("2g", func(r *intent.Radio) { r.Country = "Germany" })(d)
				editRadio("5g", func(r *intent.Radio) { r.Country = "Germany" })(d)
			},
			ref: "aw:wifi:cfg:guest:2g", want: []string{hostRadio("2.4 GHz")}},
		{name: "its radio's power", host: hostOnGuest5,
			change: editRadio("5g", func(r *intent.Radio) { r.TxPower = "17" }),
			ref:    "aw:wifi:cfg:guest:5g", want: []string{hostRadio("5 GHz")}},
		{name: "the other radio's width", host: hostOnHome5,
			change: editRadio("2g", func(r *intent.Radio) { r.ChannelWidth = "20mhz" }),
			ref:    "aw:wifi:ch:2g"},
		{name: "the other radio's power", host: hostOnGuest2,
			change: editRadio("5g", func(r *intent.Radio) { r.TxPower = "17" }),
			ref:    "aw:wifi:cfg:guest:5g"},
		{name: "its radio's width, the computer on a cable", host: HostAttachment{Port: "ether4"}, change: width5,
			ref: "aw:wifi:ch:5g"},
		{name: "its radio switched off as its width changes", host: hostOnHome5,
			change: func(d *intent.Document) {
				switchRadioOff(d, "5g")
				width5(d)
			},
			ref: "aw:wifi:ch:5g", blocks: true},
		{name: "its network renamed as its radio's width changes", host: hostOnHome5,
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[0].Name = "MyHome2"
				width5(d)
			},
			ref: "aw:wifi:ch:5g", blocks: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			if !planHas(in.Plan, OpSet, c.ref) {
				t.Fatalf("the plan does not set %s: %+v", c.ref, in.Plan.Ops)
			}
			in.Host = c.host
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff(c.want, ruleFindings(f, "host-radio")); diff != "" {
					t.Errorf("Strict=%v: host-radio (-want +got):\n%s", strict, diff)
				}
				if got := findRule(f, "host-wifi") != nil; got != c.blocks {
					t.Errorf("Strict=%v: host-wifi refuses = %v, want %v (all: %+v)", strict, got, c.blocks, f)
				}
			}
			again := predictInputBetween(t, c.change, nil)
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			again.Host = c.host
			if got := ruleFindings(Predict(again), "host-radio"); got != nil {
				t.Errorf("applied again: host-radio = %q, want none", got)
			}
		})
	}
}

// TestPredictWarnsWhenAnApplyClearsTheChannelOfTheAmberwallComputersRadio:
// an apply that clears a radio's own channel settings (P6) moves that radio
// to its profile's channel, so it warns as a channel change does. A document
// edit cannot produce this operation, so the input comes from a live radio
// with settings of its own. The other radio's clear and a computer on a
// cable say nothing, and the clear never refuses.
func TestPredictWarnsWhenAnApplyClearsTheChannelOfTheAmberwallComputersRadio(t *testing.T) {
	cases := []struct {
		name string
		key  string
		vals map[string]string
		host HostAttachment
		want []string
	}{
		{name: "its radio's own frequency", key: "wifi:radio:5g",
			vals: map[string]string{
				"channel.band":      bench5GHzBand,
				"channel.frequency": "5865",
				"channel.width":     bench5GHzWidth,
			},
			host: hostOnHome5, want: []string{hostRadio("5 GHz")}},
		{name: "its radio's own width", key: "wifi:radio:2g",
			vals: map[string]string{
				"channel.band":  bench2GHzBand,
				"channel.width": "20mhz",
			},
			host: hostOnGuest2, want: []string{hostRadio("2.4 GHz")}},
		{name: "the other radio's own frequency", key: "wifi:radio:5g",
			vals: map[string]string{
				"channel.band":      bench5GHzBand,
				"channel.frequency": "5865",
				"channel.width":     bench5GHzWidth,
			},
			host: hostOnGuest2},
		{name: "its radio's own frequency, the computer on a cable", key: "wifi:radio:5g",
			vals: map[string]string{
				"channel.band":      bench5GHzBand,
				"channel.frequency": "5865",
				"channel.width":     bench5GHzWidth,
			},
			host: HostAttachment{Port: "ether4"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, nil)
			withInherited(t, &in.Live, c.key, c.vals)
			in.Plan = Diff(in.Live, in.Desired, Options{Previous: in.Desired})
			ref := "aw:" + c.key
			if !planHas(in.Plan, OpSet, ref) {
				t.Fatalf("the plan does not set %s: %+v", ref, in.Plan.Ops)
			}
			in.Host = c.host
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff(c.want, ruleFindings(f, "host-radio")); diff != "" {
					t.Errorf("Strict=%v: host-radio (-want +got):\n%s", strict, diff)
				}
				if got := findRule(f, "host-wifi"); got != nil {
					t.Errorf("Strict=%v: host-wifi = %+v, want none", strict, got)
				}
			}
		})
	}
}

// reversePortOps returns in with the plan's network port operations in the
// opposite order, every other operation where it was. The plan runs a moved
// port's removal before its addition (Task 40a's freeHeldValuesFirst), and
// other removals after the additions; host-port reads either order.
func reversePortOps(in PredictInput) PredictInput {
	ops := slices.Clone(in.Plan.Ops)
	var at []int
	for i, op := range ops {
		if op.Menu == "/interface/bridge/port" {
			at = append(at, i)
		}
	}
	for i, j := 0, len(at)-1; i < j; i, j = i+1, j-1 {
		ops[at[i]], ops[at[j]] = ops[at[j]], ops[at[i]]
	}
	in.Plan.Ops = ops
	return in
}

// firstPortOp is the kind of the plan's first network port operation.
func firstPortOp(in PredictInput) OpKind {
	for _, op := range in.Plan.Ops {
		if op.Menu == "/interface/bridge/port" {
			return op.Kind
		}
	}
	return ""
}

// TestPredictRefusesToCutTheAmberwallComputersPort: host-port's two terms
// (M5c spec §4.3). The Amberwall computer's port taken off its network, and
// its port moved to another network. The way out names the network the
// computer is on. A change that adds a port and removes one is read in both
// orders: another port added elsewhere is not the computer's port moving, and
// the computer's port moving is a move whichever operation comes first.
func TestPredictRefusesToCutTheAmberwallComputersPort(t *testing.T) {
	const (
		removed = "fatal: this change is refused: the Amberwall computer is plugged into the network port ether4, which would no longer be on any network, so Amberwall would lose its connection to the router. Plug it into another port on 'Home' first."
		moved   = "fatal: this change is refused: the Amberwall computer is plugged into the network port ether4, which would move to 'Guests', so Amberwall would lose its connection to the router. Plug it into another port on 'Home' first."
	)
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		want           string
		orders         bool // the plan adds a port too, so it is read in both orders
	}{
		{name: "its port taken off its network",
			change: func(d *intent.Document) { dropPort(d, 0, "ether4") }, want: removed},
		{name: "its port taken off while another port is added elsewhere",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				d.Networks[1].Ports = append(d.Networks[1].Ports, "ether5")
			},
			want: removed, orders: true},
		{name: "its port moved to another network",
			change: func(d *intent.Document) { movePort(d, 0, 1, "ether4") }, want: moved, orders: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			in.Host = HostAttachment{Port: "ether4"}
			plans := map[string]PredictInput{"as planned": in}
			if c.orders {
				reversed := reversePortOps(in)
				if firstPortOp(reversed) == firstPortOp(in) {
					t.Fatalf("reversed, the plan's first network port operation is still a %s: %+v", firstPortOp(in), in.Plan.Ops)
				}
				plans["reversed"] = reversed
			}
			for order, in := range plans {
				for _, strict := range []bool{false, true} {
					in.Strict = strict
					if diff := cmp.Diff([]string{c.want}, ruleFindings(Predict(in), "host-port")); diff != "" {
						t.Errorf("%s, Strict=%v: host-port (-want +got):\n%s", order, strict, diff)
					}
				}
			}
			done := func(d *intent.Document) {
				if c.before != nil {
					c.before(d)
				}
				c.change(d)
			}
			again := predictInputBetween(t, done, nil)
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			again.Host = HostAttachment{Port: "ether4"}
			if got := ruleFindings(Predict(again), "host-port"); got != nil {
				t.Errorf("applied again: host-port = %q, want none", got)
			}
		})
	}
}

// TestPredictHostPortNeedsTheAmberwallComputersOwnPort: another port taken
// off its network is not the Amberwall computer's, and the port warning about
// the devices behind it still shows. A computer outside every network after
// the change is host-network's to refuse, which it does; host-port has no
// network to send it to, and says nothing.
func TestPredictHostPortNeedsTheAmberwallComputersOwnPort(t *testing.T) {
	cases := []struct {
		name   string
		hostIP string
		port   string
		also   string // the rule that does speak
	}{
		{name: "another port", hostIP: "192.168.88.10", port: "ether5", also: "port-removed"},
		{name: "outside every network", hostIP: "10.73.31.204", port: "ether4", also: "host-network"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, func(d *intent.Document) { dropPort(d, 0, "ether4") })
			in.HostIP = c.hostIP
			in.Host = HostAttachment{Port: c.port}
			f := Predict(in)
			if got := ruleFindings(f, "host-port"); got != nil {
				t.Errorf("host-port = %q, want none (all: %+v)", got, f)
			}
			if findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// TestPredictNamesTheDevicesBehindAPort: port-removed and port-moved name the
// devices the router sees behind the port now (PredictInput.Wired, M5c spec
// §4.5): only those behind that port, by name then ID, each finding its own
// list. With nobody known behind a port, nobody is named.
func TestPredictNamesTheDevicesBehindAPort(t *testing.T) {
	wired := []WiredDevice{
		{ID: 7, Name: "Printer", Port: "ether4"},
		{ID: 8, Name: "Television", Port: "ether5"},
		{ID: 9, Name: "NAS", Port: "ether4"},
		{ID: 10, Name: "Games console", Port: "ether3"},
	}
	in := predictInputBetween(t, nil, func(d *intent.Document) {
		dropPort(d, 0, "ether4")
		movePort(d, 0, 1, "ether5")
	})
	in.Wired = wired
	f := Predict(in)
	if diff := cmp.Diff([][]FindingDevice{{{ID: 9, Name: "NAS"}, {ID: 7, Name: "Printer"}}}, ruleDevices(f, "port-removed")); diff != "" {
		t.Errorf("port-removed's devices (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([][]FindingDevice{{{ID: 8, Name: "Television"}}}, ruleDevices(f, "port-moved")); diff != "" {
		t.Errorf("port-moved's devices (-want +got):\n%s", diff)
	}
	in.Wired = nil
	f = Predict(in)
	if diff := cmp.Diff([][]FindingDevice{nil}, ruleDevices(f, "port-removed")); diff != "" {
		t.Errorf("nobody known: port-removed's devices (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([][]FindingDevice{nil}, ruleDevices(f, "port-moved")); diff != "" {
		t.Errorf("nobody known: port-moved's devices (-want +got):\n%s", diff)
	}
}

// hostAddedWifiRemoved is host-wifi's sentence for the extra Wi-Fi network
// someone added on wifi2, aw-lab-h1, that the Amberwall computer is on.
const hostAddedWifiRemoved = "fatal: this change is refused: the Amberwall computer is connected over the extra Wi-Fi network 'aw-lab-h1' someone added on radio wifi2, which the change would remove, so Amberwall would lose its connection to the router. Plug the Amberwall computer in with a cable first, or choose Ignore this on that network under the router's changes."

// TestPredictRefusesToRemoveTheAddedWifiTheAmberwallComputerIsOn: putting the
// router back with "Also remove anything that was added" ticked removes an
// extra Wi-Fi network someone added on a radio Amberwall sets up. When the
// Amberwall computer was seen on that network, host-wifi refuses, guarded or
// not. A computer seen elsewhere or on a cable, the box not ticked, and the
// network ignored refuse nothing.
func TestPredictRefusesToRemoveTheAddedWifiTheAmberwallComputerIsOn(t *testing.T) {
	cases := []struct {
		name    string
		host    HostAttachment
		ticked  bool
		ignored bool
		want    []string
	}{
		{name: "the computer on it", host: HostAttachment{Iface: "aw-lab-h1"}, ticked: true, want: []string{hostAddedWifiRemoved}},
		{name: "the computer on Amberwall's network", host: HostAttachment{Band: "5g", SSID: "home", Iface: "wifi1"}, ticked: true},
		{name: "the computer on a cable", host: HostAttachment{Port: "ether4"}, ticked: true},
		{name: "the box not ticked", host: HostAttachment{Iface: "aw-lab-h1"}},
		{name: "the network ignored", host: HostAttachment{Iface: "aw-lab-h1"}, ticked: true, ignored: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, nil)
			addHandMade(t, &in, "/interface/wifi", routeros.Object{".id": "*F", "disabled": "false", "master-interface": "wifi2", "name": "aw-lab-h1"})
			opts := Options{Previous: in.Desired, RemoveUntagged: c.ticked}
			if c.ignored {
				opts.Ignores = []Ignore{{Menu: "/interface/wifi", Fingerprint: untaggedFingerprint(t, in, "/interface/wifi")}}
			}
			in.Plan = Diff(in.Live, in.Desired, opts)
			if removes := len(opsOf(in.Plan, OpRemove)) == 1; removes != (c.ticked && !c.ignored) {
				t.Fatalf("the plan = %+v, want it to remove the network exactly when ticked and not ignored", in.Plan.Ops)
			}
			in.Host = c.host
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff(c.want, ruleFindings(Predict(in), "host-wifi")); diff != "" {
					t.Errorf("Strict=%v: host-wifi (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictRefusesOnlyTheRemovalOfTheWifiNetworkTheAmberwallComputerIsOn: a
// Wi-Fi configuration someone added under the name of the extra network the
// Amberwall computer is on, which that network doesn't use, can go while the
// network itself stays: only the network's own removal is refused.
func TestPredictRefusesOnlyTheRemovalOfTheWifiNetworkTheAmberwallComputerIsOn(t *testing.T) {
	in := predictInputBetween(t, nil, nil)
	addHandMade(t, &in, "/interface/wifi", routeros.Object{".id": "*F", "disabled": "false", "master-interface": "wifi2", "name": "aw-lab-h1"})
	addHandMade(t, &in, "/interface/wifi/configuration", routeros.Object{".id": "*E", "name": "aw-lab-h1", "ssid": "Bench"})
	opts := Options{Previous: in.Desired, RemoveUntagged: true, Ignores: []Ignore{{Menu: "/interface/wifi", Fingerprint: untaggedFingerprint(t, in, "/interface/wifi")}}}
	in.Plan = Diff(in.Live, in.Desired, opts)
	if removes := opsOf(in.Plan, OpRemove); len(removes) != 1 || removes[0].Menu != "/interface/wifi/configuration" {
		t.Fatalf("the plan removes %+v, want the configuration alone", removes)
	}
	in.Host = HostAttachment{Iface: "aw-lab-h1"}
	for _, strict := range []bool{false, true} {
		in.Strict = strict
		if got := ruleFindings(Predict(in), "host-wifi"); len(got) != 0 {
			t.Errorf("Strict=%v: host-wifi = %q, want nothing: the network itself stays", strict, got)
		}
	}
}
