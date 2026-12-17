package reconcile

import (
	"context"
	"fmt"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
)

// Wi-Fi settings are stated both ways (M5b spec §4.5). Each test starts from
// hap-ax3-home on a router that applied it, applies the household's edits the
// way the engine does, and reads the router back.

// editRadio is an edit to the document's radio on band.
func editRadio(band string, edit func(r *intent.Radio)) func(d *intent.Document) {
	return func(d *intent.Document) {
		r := d.Wifi.Radios[band]
		edit(&r)
		d.Wifi.Radios[band] = r
	}
}

// wifiStep is one saved edit and what it must do: the plan's command lines
// and review lines, and the router's row afterwards.
type wifiStep struct {
	edit  func(d *intent.Document)
	lines []string
	texts []string
	rows  []rowAfter
}

// runWifiSteps applies each step in turn to a router that applied doc.
func runWifiSteps(t *testing.T, doc *intent.Document, steps []wifiStep) {
	t.Helper()
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	for i, step := range steps {
		next := intenttest.Clone(t, doc)
		step.edit(next)
		var plan Plan
		set, plan = applyDocument(t, f, next, set)
		doc = next
		what := fmt.Sprintf("step %d", i+1)
		checkEdit(t, what, plan, doc, step.lines, step.texts)
		checkRows(t, f, step.rows)
	}
}

// TestShowingAHiddenNetworkAgainShowsIt is case 4: a network shown again
// writes hide-ssid=no, where leaving it out left the network hidden.
func TestShowingAHiddenNetworkAgainShowsIt(t *testing.T) {
	hidden := func(on bool) func(d *intent.Document) {
		return func(d *intent.Document) { d.Wifi.SSIDs[0].Hidden = on }
	}
	runWifiSteps(t, loadDoc(t, "hap-ax3-home.yaml"), []wifiStep{
		{hidden(true), []string{
			"/interface/wifi/configuration set aw:wifi:cfg:home:2g hide-ssid=yes",
			"/interface/wifi/configuration set aw:wifi:cfg:home:5g hide-ssid=yes",
		}, []string{
			"Change Wi-Fi network 'MyHome' on 2.4 GHz: the network is now hidden",
			"Change Wi-Fi network 'MyHome' on 5 GHz: the network is now hidden",
		}, []rowAfter{
			{path: "interface/wifi/configuration", comment: "aw:wifi:cfg:home:2g", has: map[string]string{"hide-ssid": "yes"}},
			{path: "interface/wifi/configuration", comment: "aw:wifi:cfg:home:5g", has: map[string]string{"hide-ssid": "yes"}},
		}},
		{hidden(false), []string{
			"/interface/wifi/configuration set aw:wifi:cfg:home:2g hide-ssid=no",
			"/interface/wifi/configuration set aw:wifi:cfg:home:5g hide-ssid=no",
		}, []string{
			"Change Wi-Fi network 'MyHome' on 2.4 GHz: the network is visible again",
			"Change Wi-Fi network 'MyHome' on 5 GHz: the network is visible again",
		}, []rowAfter{
			{path: "interface/wifi/configuration", comment: "aw:wifi:cfg:home:2g", has: map[string]string{"hide-ssid": "no"}},
			{path: "interface/wifi/configuration", comment: "aw:wifi:cfg:home:5g", has: map[string]string{"hide-ssid": "no"}},
		}},
	})
}

// TestAChannelBackOnAutoLetsTheRadioPick is case 6: a channel set back to
// automatic takes the fixed channel off the radio, where leaving frequency
// out left it fixed. That is every 2.4 GHz radio, and a 5 GHz radio in a
// country with no low-power band; in the UK, auto writes its channel list.
func TestAChannelBackOnAutoLetsTheRadioPick(t *testing.T) {
	for _, tc := range []struct {
		name, band, country, fixed string
		radio, channel             string
	}{
		{"2.4 GHz", "2g", "United Kingdom", "2437", "the 2.4 GHz radio", "channel 6"},
		{"5 GHz outside the UK", "5g", "Germany", "5180", "the 5 GHz radio", "channel 36"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			editRadio(tc.band, func(r *intent.Radio) { r.Country = tc.country })(doc)
			key := "wifi:ch:" + tc.band
			runWifiSteps(t, doc, []wifiStep{
				{editRadio(tc.band, func(r *intent.Radio) { r.Channel = tc.fixed }),
					[]string{"/interface/wifi/channel set aw:" + key + " frequency=" + tc.fixed},
					[]string{"Change " + tc.radio + ": now on " + tc.channel},
					[]rowAfter{{path: "interface/wifi/channel", comment: "aw:" + key, has: map[string]string{"frequency": tc.fixed}}}},
				{editRadio(tc.band, func(r *intent.Radio) { r.Channel = "auto" }),
					[]string{"/interface/wifi/channel set aw:" + key + " !frequency"},
					[]string{"Change " + tc.radio + ": now on any channel the router picks (auto)"},
					[]rowAfter{{path: "interface/wifi/channel", comment: "aw:" + key, lacks: []string{"frequency"}}}},
			})
		})
	}
}

// TestPowerBackOnAutomaticTakesTheFixedPowerOff is case 7: power set back to
// automatic clears tx-power on every network the radio carries, where leaving
// it out left the fixed power.
func TestPowerBackOnAutomaticTakesTheFixedPowerOff(t *testing.T) {
	power := func(v string) func(d *intent.Document) {
		return editRadio("5g", func(r *intent.Radio) { r.TxPower = v })
	}
	rows := func(has map[string]string, lacks []string) []rowAfter {
		return []rowAfter{
			{path: "interface/wifi/configuration", comment: "aw:wifi:cfg:home:5g", has: has, lacks: lacks},
			{path: "interface/wifi/configuration", comment: "aw:wifi:cfg:guest:5g", has: has, lacks: lacks},
		}
	}
	runWifiSteps(t, loadDoc(t, "hap-ax3-home.yaml"), []wifiStep{
		{power("17"), []string{
			"/interface/wifi/configuration set aw:wifi:cfg:home:5g tx-power=17",
			"/interface/wifi/configuration set aw:wifi:cfg:guest:5g tx-power=17",
		}, []string{
			"Change Wi-Fi network 'MyHome' on 5 GHz: transmit power is now 17 dBm",
			"Change Wi-Fi network 'MyHome-Guest' on 5 GHz: transmit power is now 17 dBm",
		}, rows(map[string]string{"tx-power": "17"}, nil)},
		{power("auto"), []string{
			"/interface/wifi/configuration set aw:wifi:cfg:home:5g !tx-power",
			"/interface/wifi/configuration set aw:wifi:cfg:guest:5g !tx-power",
		}, []string{
			"Change Wi-Fi network 'MyHome' on 5 GHz: transmit power is now as strong as the country allows",
			"Change Wi-Fi network 'MyHome-Guest' on 5 GHz: transmit power is now as strong as the country allows",
		}, rows(nil, []string{"tx-power"})},
	})
}

// TestANetworkMovedOntoMainLeavesItsVLAN is case 9: a Wi-Fi network moved
// onto the main network (the API allows it) takes its old VLAN off the
// datapath, where leaving vlan-id out left it tagging the old VLAN.
func TestANetworkMovedOntoMainLeavesItsVLAN(t *testing.T) {
	network := func(key string) func(d *intent.Document) {
		return func(d *intent.Document) { d.Wifi.SSIDs[1].Network = key }
	}
	runWifiSteps(t, loadDoc(t, "hap-ax3-home.yaml"), []wifiStep{
		{network("main"),
			[]string{"/interface/wifi/datapath set aw:wifi:dp:guest !vlan-id"},
			[]string{"Change Wi-Fi network placement 'MyHome-Guest': devices on it now join 'Home'"},
			[]rowAfter{{path: "interface/wifi/datapath", comment: "aw:wifi:dp:guest", lacks: []string{"vlan-id"}}}},
		{network("guest"),
			[]string{"/interface/wifi/datapath set aw:wifi:dp:guest vlan-id=20"},
			[]string{"Change Wi-Fi network placement 'MyHome-Guest': devices on it now join 'Guests'"},
			[]rowAfter{{path: "interface/wifi/datapath", comment: "aw:wifi:dp:guest", has: map[string]string{"vlan-id": "20"}}}},
	})
}

// TestHandEditsToWifiSettingsAreDrift: once a stored version states the off
// value or NotSet, a hand edit to the setting is drift, and the next apply
// puts it back (M5b spec §3.5). A row that left the setting out saw neither.
func TestHandEditsToWifiSettingsAreDrift(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, path, comment string
		prop, hand          string
		op, drift           string
	}{
		{"a network hidden by hand", "interface/wifi/configuration", "aw:wifi:cfg:home:2g", "hide-ssid", "true",
			"/interface/wifi/configuration set aw:wifi:cfg:home:2g hide-ssid=no",
			"changed /interface/wifi/configuration|wifi:cfg:home:2g: live map[hide-ssid:yes], want map[hide-ssid:no]"},
		{"power fixed by hand", "interface/wifi/configuration", "aw:wifi:cfg:home:2g", "tx-power", "20",
			"/interface/wifi/configuration set aw:wifi:cfg:home:2g !tx-power",
			"changed /interface/wifi/configuration|wifi:cfg:home:2g: live map[tx-power:20], want map[tx-power:]"},
		{"a channel fixed by hand", "interface/wifi/channel", "aw:wifi:ch:2g", "frequency", "2412",
			"/interface/wifi/channel set aw:wifi:ch:2g !frequency",
			"changed /interface/wifi/channel|wifi:ch:2g: live map[frequency:2412], want map[frequency:]"},
		{"a VLAN set by hand on the main network", "interface/wifi/datapath", "aw:wifi:dp:home", "vlan-id", "30",
			"/interface/wifi/datapath set aw:wifi:dp:home !vlan-id",
			"changed /interface/wifi/datapath|wifi:dp:home: live map[vlan-id:30], want map[vlan-id:]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			set := mustRender(t, doc)
			f := routerAfter(t, doc, set)
			routerRow(f, tc.path, tc.comment)[tc.prop] = tc.hand
			live, err := ReadLive(ctx, f, render.Managed())
			if err != nil {
				t.Fatal(err)
			}
			plan := Diff(live, set, Options{Previous: set})
			if got := opLines(plan); len(got) != 1 || got[0] != tc.op {
				t.Errorf("ops %q, want [%s]", got, tc.op)
			}
			var drift []string
			for _, d := range plan.Drift {
				drift = append(drift, fmt.Sprintf("%s %s: live %v, want %v", d.Kind, d.Ident(), d.Live, d.Want))
			}
			if len(drift) != 1 || drift[0] != tc.drift {
				t.Errorf("drift %q, want [%s]", drift, tc.drift)
			}
		})
	}
}
