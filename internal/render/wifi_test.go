package render

import (
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestWifiSection pins M5b spec §5.2's order: the channels, then every
// network's security, datapath and configurations, then one row per physical
// radio carrying its first network's configuration, and last the virtual
// interfaces, each naming the radio it hangs off.
func TestWifiSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.wifi()
	assertLines(t, b, []string{
		"/interface/wifi/channel add name=aw-ch-2g band=2ghz-ax disabled=no width=20/40mhz comment=aw:wifi:ch:2g",
		"/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no frequency=5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700 width=20/40/80mhz comment=aw:wifi:ch:5g",
		`/interface/wifi/security add name=aw-sec-home authentication-types=wpa2-psk,wpa3-psk disabled=no ft=yes ft-over-ds=yes passphrase="correct horse battery" wps=disable comment=aw:wifi:sec:home`,
		`/interface/wifi/security add name=aw-sec-guest authentication-types=wpa2-psk disabled=no ft=yes ft-over-ds=yes passphrase="welcome-2026" wps=disable comment=aw:wifi:sec:guest`,
		"/interface/wifi/datapath add name=aw-dp-home bridge=bridge client-isolation=no disabled=no comment=aw:wifi:dp:home",
		"/interface/wifi/datapath add name=aw-dp-guest bridge=bridge client-isolation=yes disabled=no vlan-id=20 comment=aw:wifi:dp:guest",
		`/interface/wifi/configuration add name=aw-cfg-home-2g channel=aw-ch-2g country="United Kingdom" datapath=aw-dp-home disabled=no hide-ssid=no mode=ap security=aw-sec-home ssid=MyHome comment=aw:wifi:cfg:home:2g`,
		`/interface/wifi/configuration add name=aw-cfg-home-5g channel=aw-ch-5g country="United Kingdom" datapath=aw-dp-home disabled=no hide-ssid=no mode=ap security=aw-sec-home ssid=MyHome comment=aw:wifi:cfg:home:5g`,
		`/interface/wifi/configuration add name=aw-cfg-guest-2g channel=aw-ch-2g country="United Kingdom" datapath=aw-dp-guest disabled=no hide-ssid=no mode=ap security=aw-sec-guest ssid=MyHome-Guest comment=aw:wifi:cfg:guest:2g`,
		`/interface/wifi/configuration add name=aw-cfg-guest-5g channel=aw-ch-5g country="United Kingdom" datapath=aw-dp-guest disabled=no hide-ssid=no mode=ap security=aw-sec-guest ssid=MyHome-Guest comment=aw:wifi:cfg:guest:5g`,
		"/interface/wifi set wifi2 configuration=aw-cfg-home-2g disabled=no comment=aw:wifi:radio:2g",
		"/interface/wifi set wifi1 configuration=aw-cfg-home-5g disabled=no comment=aw:wifi:radio:5g",
		"/interface/wifi add name=wifi2-guest configuration=aw-cfg-guest-2g disabled=no master-interface=wifi2 comment=aw:wifi:if:guest:2g",
		"/interface/wifi add name=wifi1-guest configuration=aw-cfg-guest-5g disabled=no master-interface=wifi1 comment=aw:wifi:if:guest:5g",
	})
}

func TestWifiOptions(t *testing.T) {
	b := fixtureBuilder(t)
	r := b.doc.Wifi.Radios["5g"]
	r.Channel, r.TxPower = "5180", "17"
	b.doc.Wifi.Radios["5g"] = r
	b.doc.Wifi.SSIDs[0].Hidden = true
	b.doc.Wifi.SSIDs[0].Security = "wpa3"
	b.wifi()
	mustContain(t, b.set.Lines(),
		"/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no frequency=5180 width=20/40/80mhz comment=aw:wifi:ch:5g",
		`/interface/wifi/configuration add name=aw-cfg-home-5g channel=aw-ch-5g country="United Kingdom" datapath=aw-dp-home disabled=no hide-ssid=yes mode=ap security=aw-sec-home ssid=MyHome tx-power=17 comment=aw:wifi:cfg:home:5g`,
		`/interface/wifi/security add name=aw-sec-home authentication-types=wpa3-psk disabled=no ft=yes ft-over-ds=yes passphrase="correct horse battery" wps=disable comment=aw:wifi:sec:home`,
	)
}

// renderedProps is the properties of the row b rendered under key, as the
// renderer stated them. Line leaves NotSet out, so a test of a clear reads the
// object itself.
func renderedProps(t *testing.T, b *builder, key string) map[string]string {
	t.Helper()
	for _, o := range b.set.Objects {
		if o.Key == key {
			return o.Props
		}
	}
	t.Fatalf("nothing rendered under %s", key)
	return nil
}

// editRadio is an edit to the document's radio on band.
func editRadio(band string, edit func(r *intent.Radio)) func(d *intent.Document) {
	return func(d *intent.Document) {
		r := d.Wifi.Radios[band]
		edit(&r)
		d.Wifi.Radios[band] = r
	}
}

// TestWifiSettingsAreStatedInEveryState pins M5b spec §4.5, a case for each
// state of each setting: a network shown or hidden, power and channel
// automatic or fixed, and a network on main or on a VLAN. A setting written
// in one state only is one the next change cannot clear, so the router kept a
// network hidden, a channel or power fixed, and a network moved onto main on
// its VLAN (spec §1, cases 4, 6, 7 and 9).
func TestWifiSettingsAreStatedInEveryState(t *testing.T) {
	const ukAuto5g = "5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700"
	unchanged := func(*intent.Document) {}
	for _, tc := range []struct {
		name            string
		edit            func(d *intent.Document)
		key, prop, want string
	}{
		{"a network shown", unchanged, "wifi:cfg:home:2g", "hide-ssid", "no"},
		{"a network hidden", func(d *intent.Document) { d.Wifi.SSIDs[0].Hidden = true }, "wifi:cfg:home:2g", "hide-ssid", "yes"},
		{"power automatic", unchanged, "wifi:cfg:home:5g", "tx-power", NotSet},
		{"power left empty is automatic too", editRadio("5g", func(r *intent.Radio) { r.TxPower = "" }), "wifi:cfg:home:5g", "tx-power", NotSet},
		{"power fixed", editRadio("5g", func(r *intent.Radio) { r.TxPower = "17" }), "wifi:cfg:home:5g", "tx-power", "17"},
		{"2.4 GHz on auto", unchanged, "wifi:ch:2g", "frequency", NotSet},
		{"2.4 GHz with no channel set is auto too", editRadio("2g", func(r *intent.Radio) { r.Channel = "" }), "wifi:ch:2g", "frequency", NotSet},
		{"2.4 GHz on a fixed channel", editRadio("2g", func(r *intent.Radio) { r.Channel = "2437" }), "wifi:ch:2g", "frequency", "2437"},
		{"5 GHz on auto outside the UK", editRadio("5g", func(r *intent.Radio) { r.Country = "Germany" }), "wifi:ch:5g", "frequency", NotSet},
		{"5 GHz on auto in the UK", unchanged, "wifi:ch:5g", "frequency", ukAuto5g},
		{"5 GHz on a fixed channel", editRadio("5g", func(r *intent.Radio) { r.Channel = "5180" }), "wifi:ch:5g", "frequency", "5180"},
		{"a network on the main network", unchanged, "wifi:dp:home", "vlan-id", NotSet},
		{"a network on a VLAN", unchanged, "wifi:dp:guest", "vlan-id", "20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			tc.edit(b.doc)
			b.wifi()
			if got, ok := renderedProps(t, b, tc.key)[tc.prop]; !ok || got != tc.want {
				t.Errorf("%s: %s = %q (stated %v), want %q", tc.key, tc.prop, got, ok, tc.want)
			}
		})
	}
}

// TestWifiAutoChannelSkipsTheLowPowerBand pins D18: a 5 GHz radio left on
// auto must never be offered the country's low-power band. On the bench ax3
// RouterOS's own pick landed there and ran at 8 dBm, against 24 dBm at
// 5680 MHz (finding 30). One case per term of the rule: the band, the
// country table, the empty-or-auto channel, and an explicit channel, which
// is the household's own choice and stands.
func TestWifiAutoChannelSkipsTheLowPowerBand(t *testing.T) {
	const ukAuto5g = "/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no frequency=5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700 width=20/40/80mhz comment=aw:wifi:ch:5g"
	for _, tc := range []struct {
		name, band, channel, country, want string
	}{
		{"UK, auto", "5g", "auto", "United Kingdom", ukAuto5g},
		{"UK, no channel set is auto too", "5g", "", "United Kingdom", ukAuto5g},
		{"UK, an explicit channel stands", "5g", "5745", "United Kingdom",
			"/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no frequency=5745 width=20/40/80mhz comment=aw:wifi:ch:5g"},
		{"a country with no low-power entry is untouched", "5g", "auto", "Germany",
			"/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no width=20/40/80mhz comment=aw:wifi:ch:5g"},
		{"2.4 GHz is untouched", "2g", "auto", "United Kingdom",
			"/interface/wifi/channel add name=aw-ch-2g band=2ghz-ax disabled=no width=20/40mhz comment=aw:wifi:ch:2g"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			r := b.doc.Wifi.Radios[tc.band]
			r.Channel, r.Country = tc.channel, tc.country
			b.doc.Wifi.Radios[tc.band] = r
			b.wifi()
			mustContain(t, b.set.Lines(), tc.want)
		})
	}
}

// TestOverlapsLowPowerEachBoundDecides drives the predicate directly with
// ranges no country table has, so that each term of its AND decides at least
// one case. The UK entry alone cannot do that: every centre in base5GHz is
// below its 5725, so c-10 < r[1] is true for all of them and never decides
// anything — dropping it changed no rendered line (found in review). The two
// touching cases pin the strictness of each comparison, which is what keeps
// 5700 (5690–5710) clear of the UK's 5725 while 5720 (5710–5730) is not.
func TestOverlapsLowPowerEachBoundDecides(t *testing.T) {
	for _, tc := range []struct {
		name   string
		centre int
		ranges [][2]int
		want   bool
	}{
		// The upper bound decides: the channel reaches past lo (5210 > 0),
		// but it sits above the range, its bottom (5190) below hi (5000).
		{"a channel above the range", 5200, [][2]int{{0, 5000}}, false},
		// The lower bound decides: the channel is below the range, its top
		// (5210) and the range's bottom (5300).
		{"a channel below the range", 5200, [][2]int{{5300, 6000}}, false},
		// Touching is not overlapping, at either edge.
		{"a range ending where the channel begins", 5200, [][2]int{{0, 5190}}, false},
		{"a range beginning where the channel ends", 5200, [][2]int{{5210, 6000}}, false},
		// The UK case itself: 5720's channel reaches into 5725.
		{"a channel reaching into the range", 5720, [][2]int{{5725, 5850}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := overlapsLowPower(tc.centre, tc.ranges); got != tc.want {
				t.Errorf("overlapsLowPower(%d, %v) = %v, want %v", tc.centre, tc.ranges, got, tc.want)
			}
		})
	}
}

// TestWifiDisabledRadioAndNoRadios pins M5b spec §5.2 and §5.3 for a radio
// switched off: its own row states disabled=yes and keeps its first network's
// configuration, and everything else on the band stays as it was, the
// channel, every configuration and the virtual interfaces, so switching it
// back on is one change. A part without radios renders nothing.
func TestWifiDisabledRadioAndNoRadios(t *testing.T) {
	b := fixtureBuilder(t)
	r := b.doc.Wifi.Radios["2g"]
	r.Enabled = false
	b.doc.Wifi.Radios["2g"] = r
	b.wifi()
	mustContain(t, b.set.Lines(),
		"/interface/wifi set wifi2 configuration=aw-cfg-home-2g disabled=yes comment=aw:wifi:radio:2g",
		"/interface/wifi/channel add name=aw-ch-2g band=2ghz-ax disabled=no width=20/40mhz comment=aw:wifi:ch:2g",
		`/interface/wifi/configuration add name=aw-cfg-home-2g channel=aw-ch-2g country="United Kingdom" datapath=aw-dp-home disabled=no hide-ssid=no mode=ap security=aw-sec-home ssid=MyHome comment=aw:wifi:cfg:home:2g`,
		`/interface/wifi/configuration add name=aw-cfg-guest-2g channel=aw-ch-2g country="United Kingdom" datapath=aw-dp-guest disabled=no hide-ssid=no mode=ap security=aw-sec-guest ssid=MyHome-Guest comment=aw:wifi:cfg:guest:2g`,
		"/interface/wifi add name=wifi2-guest configuration=aw-cfg-guest-2g disabled=no master-interface=wifi2 comment=aw:wifi:if:guest:2g",
		"/interface/wifi set wifi1 configuration=aw-cfg-home-5g disabled=no comment=aw:wifi:radio:5g",
	)

	b = fixtureBuilder(t)
	b.doc.Router.Hardware.Radios = nil
	b.wifi()
	if len(b.set.Objects) != 0 {
		t.Errorf("a part with no radios must render no wifi objects, got %d", len(b.set.Objects))
	}
}

// TestWifiRadioRowSaysWhetherTheRadioIsOff pins M5b spec §5.3 and §5.4, a case
// for each term of the rule: a radio is off when it is switched off, when no
// network carries its band, or when its first network is switched off, and
// on otherwise. It carries its first network's configuration whatever that
// network's state or its own, and the idle configuration only when no network
// carries its band, which is also the only time the idle one is rendered.
func TestWifiRadioRowSaysWhetherTheRadioIsOff(t *testing.T) {
	no := false
	for _, tc := range []struct {
		name                    string
		edit                    func(d *intent.Document)
		configuration, disabled string
		idle                    bool
	}{
		{"everything on", func(*intent.Document) {}, "aw-cfg-home-2g", "no", false},
		{"the radio switched off", editRadio("2g", func(r *intent.Radio) { r.Enabled = false }), "aw-cfg-home-2g", "yes", false},
		{"its first network switched off", func(d *intent.Document) { d.Wifi.SSIDs[0].Enabled = &no }, "aw-cfg-home-2g", "yes", false},
		{"no network carries its band", func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Bands = []string{"5g"}
			}
		}, "aw-idle-2g", "yes", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			tc.edit(b.doc)
			b.wifi()
			got := renderedProps(t, b, "wifi:radio:2g")
			if got["configuration"] != tc.configuration || got["disabled"] != tc.disabled {
				t.Errorf("the 2.4 GHz radio states configuration=%s disabled=%s, want configuration=%s disabled=%s",
					got["configuration"], got["disabled"], tc.configuration, tc.disabled)
			}
			idle := false
			for _, o := range b.set.Objects {
				idle = idle || o.Key == "wifi:idle:2g"
			}
			if idle != tc.idle {
				t.Errorf("the 2.4 GHz idle configuration rendered: %v, want %v", idle, tc.idle)
			}
		})
	}
}

// TestWifiWithNoNetworksStillStatesEachRadio pins M5b spec §5.1 and §5.4: with
// no Wi-Fi networks at all the renderer still states each radio, off and
// pointed at its idle configuration, so a radio is always claimed and never
// planned for removal.
func TestWifiWithNoNetworksStillStatesEachRadio(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.Wifi.SSIDs = nil
	b.wifi()
	assertLines(t, b, []string{
		"/interface/wifi/channel add name=aw-ch-2g band=2ghz-ax disabled=no width=20/40mhz comment=aw:wifi:ch:2g",
		"/interface/wifi/channel add name=aw-ch-5g band=5ghz-ax disabled=no frequency=5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700 width=20/40/80mhz comment=aw:wifi:ch:5g",
		"/interface/wifi/configuration add name=aw-idle-2g disabled=no mode=ap ssid=aw-idle-2g comment=aw:wifi:idle:2g",
		"/interface/wifi/configuration add name=aw-idle-5g disabled=no mode=ap ssid=aw-idle-5g comment=aw:wifi:idle:5g",
		"/interface/wifi set wifi2 configuration=aw-idle-2g disabled=yes comment=aw:wifi:radio:2g",
		"/interface/wifi set wifi1 configuration=aw-idle-5g disabled=yes comment=aw:wifi:radio:5g",
	})
}

// TestWifiStatesOnlyTheRadiosThePartHas is synthetic: no fixture's part has
// one radio today. A band the part has no radio for gets no radio row and no
// idle configuration, so the renderer never states a radio it cannot name.
func TestWifiStatesOnlyTheRadiosThePartHas(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.Router.Hardware.Radios = map[string]intent.HardwareRadio{"5g": {Interface: "wifi1", Band: "5ghz-ax"}}
	delete(b.doc.Wifi.Radios, "2g") // the document's radios come from the router's own
	for i := range b.doc.Wifi.SSIDs {
		b.doc.Wifi.SSIDs[i].Bands = []string{"5g"}
	}
	b.wifi()
	for _, o := range b.set.Objects {
		if o.Key == "wifi:radio:2g" || o.Key == "wifi:idle:2g" || (o.Op == "set" && o.Target == "") {
			t.Errorf("rendered %s %s for a radio the part does not have", o.Menu, o.Key)
		}
	}
	if renderedProps(t, b, "wifi:radio:5g")["configuration"] != "aw-cfg-home-5g" {
		t.Errorf("the 5 GHz radio is not stated as usual: %v", b.set.Lines())
	}
}

// TestWifiTheFirstNetworkInDocumentOrderHoldsEachRadio pins M5b spec §5.3 and
// §5.5 on a reorder: listing the guest network first hands it both radios,
// and the home network moves onto virtual interfaces of its own.
func TestWifiTheFirstNetworkInDocumentOrderHoldsEachRadio(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.Wifi.SSIDs[0], b.doc.Wifi.SSIDs[1] = b.doc.Wifi.SSIDs[1], b.doc.Wifi.SSIDs[0]
	b.wifi()
	lines := b.set.Lines()
	mustContain(t, lines,
		"/interface/wifi set wifi2 configuration=aw-cfg-guest-2g disabled=no comment=aw:wifi:radio:2g",
		"/interface/wifi set wifi1 configuration=aw-cfg-guest-5g disabled=no comment=aw:wifi:radio:5g",
		"/interface/wifi add name=wifi2-home configuration=aw-cfg-home-2g disabled=no master-interface=wifi2 comment=aw:wifi:if:home:2g",
		"/interface/wifi add name=wifi1-home configuration=aw-cfg-home-5g disabled=no master-interface=wifi1 comment=aw:wifi:if:home:5g",
	)
	for _, l := range lines {
		if strings.Contains(l, "comment=aw:wifi:if:guest:") {
			t.Errorf("the network that holds the radios has a virtual interface too: %s", l)
		}
	}
}

// TestDisabledMasterSSIDStaysMasterAndDisablesThePhysicalRadio pins the
// stability ruling (Task 16 fix round 1, kept by M5b spec §5.3): the first
// network in document order holds each radio whatever its own state. Moving
// the radio to the next network on a switch would turn one change into three,
// the radio's configuration, that network's virtual interface going and the
// switched-off network gaining one, and every device on both networks would
// reconnect. So "home", first in this fixture, switched off leaves the radio
// carrying its configuration and off, and "guest" keeps its own virtual
// interface, on.
func TestDisabledMasterSSIDStaysMasterAndDisablesThePhysicalRadio(t *testing.T) {
	b := fixtureBuilder(t)
	no := false
	b.doc.Wifi.SSIDs[0].Enabled = &no // "home" — first in document order
	b.wifi()
	var masterLine, virtualLine string
	for _, l := range b.set.Lines() {
		if strings.HasPrefix(l, "/interface/wifi set wifi1 ") {
			masterLine = l
		}
		if strings.Contains(l, "master-interface=wifi1") {
			virtualLine = l
		}
	}
	if masterLine == "" {
		t.Fatalf("no master binding rendered: %v", b.set.Lines())
	}
	if !strings.Contains(masterLine, "aw-cfg-home-5g") {
		t.Errorf("the master binding must stay with 'home' even switched off: %q", masterLine)
	}
	if !strings.Contains(masterLine, "disabled=yes") {
		t.Errorf("a disabled master SSID must render disabled=yes on the physical interface itself: %q", masterLine)
	}
	if virtualLine == "" {
		t.Fatalf("no virtual interface rendered for guest: %v", b.set.Lines())
	}
	if !strings.Contains(virtualLine, "aw-cfg-guest-5g") || !strings.Contains(virtualLine, "disabled=no") {
		t.Errorf("guest keeps its own virtual interface, itself still enabled: %q", virtualLine)
	}
}

// TestDisabledNonMasterSSIDOnlyDisablesItsOwnVirtualInterface is the flip
// side of the case above: "guest" never holds the master slot, so switching
// it off must be exactly the safe, local change it always was — its own
// virtual interface renders disabled=yes, and the master binding is
// untouched.
func TestDisabledNonMasterSSIDOnlyDisablesItsOwnVirtualInterface(t *testing.T) {
	b := fixtureBuilder(t)
	no := false
	b.doc.Wifi.SSIDs[1].Enabled = &no // "guest" — never the master
	b.wifi()
	var masterLine, virtualLine string
	for _, l := range b.set.Lines() {
		if strings.HasPrefix(l, "/interface/wifi set wifi1 ") {
			masterLine = l
		}
		if strings.Contains(l, "master-interface=wifi1") {
			virtualLine = l
		}
	}
	if !strings.Contains(masterLine, "aw-cfg-home-5g") || !strings.Contains(masterLine, "disabled=no") {
		t.Errorf("home keeps the master binding, itself still enabled: %q", masterLine)
	}
	if !strings.Contains(virtualLine, "aw-cfg-guest-5g") || !strings.Contains(virtualLine, "disabled=yes") {
		t.Errorf("the switched-off guest SSID must render disabled=yes on its own virtual interface: %q", virtualLine)
	}
}

// TestMasterSSIDsIsStableRegardlessOfEnabled pins the exported MasterSSIDs
// contract directly: switching off the network that holds a band's first
// slot, or the band's radio itself, never changes which network that is. A
// radio that is off still names its configuration (M5b spec §5.3).
func TestMasterSSIDsIsStableRegardlessOfEnabled(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	before := MasterSSIDs(doc)
	if before["2g"] != "home" || before["5g"] != "home" {
		t.Fatalf("master picks = %+v, want home on both bands (first in document order)", before)
	}
	no := false
	doc.Wifi.SSIDs[0].Enabled = &no
	after := MasterSSIDs(doc)
	if after["2g"] != "home" || after["5g"] != "home" {
		t.Errorf("master picks must not move when the current master is merely disabled: %+v", after)
	}
	r := doc.Wifi.Radios["2g"]
	r.Enabled = false
	doc.Wifi.Radios["2g"] = r
	if got := MasterSSIDs(doc)["2g"]; got != "home" {
		t.Errorf("a radio switched off keeps its first network: MasterSSIDs()[\"2g\"] = %q, want home", got)
	}
}
