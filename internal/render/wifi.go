package render

import (
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

var bandOrder = []string{"2g", "5g"}

// base5GHz is every 20 MHz channel centre a 5 GHz radio may be offered, in
// MHz: channels 36–64, 100–144 and 149–165.
var base5GHz = []int{5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320,
	5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700, 5720,
	5745, 5765, 5785, 5805, 5825}

// lowPower5GHz is each country's low-power 5 GHz band, as RouterOS's own
// country names spell it (D18). A radio left to choose its channel there
// runs at a fraction of the power: 8 dBm at 5745 MHz on the bench ax3,
// against 24 dBm at 5680 MHz (finding 30). Only the UK is known; a country
// that is not here renders exactly as it always has.
var lowPower5GHz = map[string][][2]int{
	"United Kingdom": {{5725, 5850}},
}

// auto5GHz is the frequency list for a 5 GHz radio left on auto in country:
// every centre in base5GHz whose own 20 MHz channel, [c-10, c+10], clears
// every one of the country's low-power ranges. Empty when the country has no
// entry, which leaves the profile exactly as it rendered before D18.
func auto5GHz(country string) string {
	ranges, ok := lowPower5GHz[country]
	if !ok {
		return ""
	}
	centres := make([]string, 0, len(base5GHz))
	for _, c := range base5GHz {
		if overlapsLowPower(c, ranges) {
			continue
		}
		centres = append(centres, strconv.Itoa(c))
	}
	return strings.Join(centres, ",")
}

// overlapsLowPower reports whether the 20 MHz channel centred on c overlaps
// any of ranges. The channel reaches into a range when c-10 < hi && c+10 > lo:
// touching is not overlapping, so 5700 (5690–5710) clears the UK's 5725 while
// 5720 (5710–5730) does not, and every centre from 5745 up sits inside it.
func overlapsLowPower(c int, ranges [][2]int) bool {
	for _, r := range ranges {
		if c-10 < r[1] && c+10 > r[0] {
			return true
		}
	}
	return false
}

func authTypes(security string) string {
	switch security {
	case "wpa2":
		return "wpa2-psk"
	case "wpa3":
		return "wpa3-psk"
	default:
		return "wpa2-psk,wpa3-psk"
	}
}

func hasBand(s *intent.SSID, band string) bool {
	for _, b := range s.Bands {
		if b == band {
			return true
		}
	}
	return false
}

// MasterSSIDs picks, per band, the network whose configuration the band's
// physical radio carries: the first SSID in document order that carries the
// band, whether that network is on or off and whether the radio is (M5b spec
// §5.3). A band no network carries has no entry.
//
// The pick is deliberately STABLE (Task 16 fix round 1, controller ruling):
// it moves when the SSID list's shape changes (a network added, removed,
// reordered, or given or denied the band), never on a switch. Moving it on a
// switch would turn one change into three: the radio would take the next
// network's configuration, that network's virtual interface would go, and the
// switched-off network would gain one, so every device on both networks would
// reconnect.
//
// The price of stability: switching off the network that holds a band's
// first slot switches off the radio itself, taking every other network on
// that band off the air too. internal/reconcile/predict.go's
// "ssid-master-off" finding warns about exactly that.
//
// Exported for internal/reconcile's predictor, which needs to know which
// network holds each band's first slot to raise that warning.
func MasterSSIDs(doc *intent.Document) map[string]string {
	out := map[string]string{}
	for band, s := range firstSSIDs(doc) {
		out[band] = s.Key
	}
	return out
}

// firstSSIDs is MasterSSIDs's pick, as the networks themselves.
func firstSSIDs(doc *intent.Document) map[string]*intent.SSID {
	out := map[string]*intent.SSID{}
	for _, band := range bandOrder {
		for i := range doc.Wifi.SSIDs {
			if hasBand(&doc.Wifi.SSIDs[i], band) {
				out[band] = &doc.Wifi.SSIDs[i]
				break
			}
		}
	}
	return out
}

// wifi renders the channel, security, datapath and configuration profiles,
// then one row per physical radio, then a virtual interface for every network
// that is not first on its band (M5b spec §5.2). The radio rows come after
// the configurations they name and before any virtual interface: the take-over
// script creates everything in order, and the differ matches desired rows in
// render order, so each radio row claims its physical radio by name before a
// virtual row can claim it by an older tag (§5.6). A part without radios
// renders nothing. The radio names and bands come from the document's
// hardware part (Any MikroTik spec D1): a band the part lacks renders nothing.
func (b *builder) wifi() {
	radios := b.doc.Router.Hardware.Radios
	if len(radios) == 0 {
		return
	}
	for _, band := range bandOrder {
		r, ok := b.doc.Wifi.Radios[band]
		hr, has := radios[band]
		if !ok || !has {
			continue
		}
		// frequency is stated in every state (M5b spec §4.5): a fixed
		// channel, the country's list on 5 GHz auto, or NotSet, which takes
		// a channel fixed before off the radio so it picks its own again.
		props := map[string]string{"name": "aw-ch-" + band, "band": hr.Band, "width": r.ChannelWidth, "frequency": NotSet}
		if r.Channel != "" && r.Channel != "auto" {
			props["frequency"] = r.Channel
		} else if band == "5g" {
			// Left to choose, the radio must not be offered the country's
			// low-power band: RouterOS's own pick landed there at 8 dBm on the
			// bench ax3, against 24 dBm elsewhere (finding 30).
			if freqs := auto5GHz(r.Country); freqs != "" {
				props["frequency"] = freqs
			}
		}
		b.add("/interface/wifi/channel", "wifi:ch:"+band, props)
	}
	for i := range b.doc.Wifi.SSIDs {
		s := &b.doc.Wifi.SSIDs[i]
		b.add("/interface/wifi/security", "wifi:sec:"+s.Key, map[string]string{
			"name": "aw-sec-" + s.Key, "authentication-types": authTypes(s.Security), "passphrase": s.Passphrase,
			"ft": "yes", "ft-over-ds": "yes", "wps": "disable",
		})
	}
	for i := range b.doc.Wifi.SSIDs {
		s := &b.doc.Wifi.SSIDs[i]
		// vlan-id is the network's VLAN, or NotSet on the main network, which
		// takes a network moved onto main off its old VLAN (M5b spec §4.5).
		dp := map[string]string{"name": "aw-dp-" + s.Key, "bridge": "bridge", "client-isolation": yesno(s.ClientIsolation), "vlan-id": NotSet}
		if n := b.doc.Network(s.Network); n != nil && n.Kind != "main" {
			dp["vlan-id"] = strconv.Itoa(n.VLAN)
		}
		b.add("/interface/wifi/datapath", "wifi:dp:"+s.Key, dp)
	}
	for i := range b.doc.Wifi.SSIDs {
		s := &b.doc.Wifi.SSIDs[i]
		for _, band := range bandOrder {
			if _, ok := radios[band]; !ok || !hasBand(s, band) {
				continue
			}
			// A network's configuration is rendered whatever the radio's state
			// (M5b spec §5.2), so switching the radio back on is one change.
			// hide-ssid and tx-power are stated both ways (§4.5): a network
			// shown again writes hide-ssid=no, and power back on automatic
			// writes NotSet, which takes the fixed power off.
			r := b.doc.Wifi.Radios[band]
			cfg := map[string]string{
				"name": WifiConfigName(s.Key, band), "mode": "ap", "ssid": s.Name, "country": r.Country,
				"channel": "aw-ch-" + band, "security": "aw-sec-" + s.Key, "datapath": "aw-dp-" + s.Key,
				"hide-ssid": yesno(s.Hidden), "tx-power": NotSet,
			}
			if r.TxPower != "" && r.TxPower != "auto" {
				cfg["tx-power"] = r.TxPower
			}
			b.add("/interface/wifi/configuration", "wifi:cfg:"+s.Key+":"+band, cfg)
		}
	}
	firsts := firstSSIDs(b.doc)
	for _, band := range bandOrder {
		if _, ok := radios[band]; !ok {
			continue
		}
		// A band nobody uses points its radio at a configuration of its own
		// (M5b spec §5.4), rendered only while the band is unused.
		if _, used := firsts[band]; !used {
			b.add("/interface/wifi/configuration", "wifi:idle:"+band, map[string]string{
				"name": IdleConfigName(band), "mode": "ap", "ssid": IdleConfigName(band),
			})
		}
	}
	for _, band := range bandOrder {
		hr, ok := radios[band]
		if !ok {
			continue
		}
		// The radio carries its first network's configuration, or the idle
		// one, and is off when the radio is switched off, when no network
		// carries its band, or when its first network is switched off (M5b
		// spec §5.3).
		props := map[string]string{"configuration": IdleConfigName(band), "disabled": "yes"}
		if first := firsts[band]; first != nil {
			props["configuration"] = WifiConfigName(first.Key, band)
			props["disabled"] = yesno(!b.doc.Wifi.Radios[band].Enabled || !first.IsEnabled())
		}
		b.setp("/interface/wifi", hr.Interface, "wifi:radio:"+band, props)
	}
	for i := range b.doc.Wifi.SSIDs {
		s := &b.doc.Wifi.SSIDs[i]
		for _, band := range bandOrder {
			hr, ok := radios[band]
			if !ok || !hasBand(s, band) || firsts[band] == s {
				continue
			}
			// A virtual interface stays whatever the radio's state: switching
			// the radio off is its own row's change alone (M5b spec §5.3).
			b.add("/interface/wifi", "wifi:if:"+s.Key+":"+band, map[string]string{
				"name": hr.Interface + "-" + s.Key, "master-interface": hr.Interface, "configuration": WifiConfigName(s.Key, band),
				"disabled": yesno(!s.IsEnabled()),
			})
		}
	}
}

// WifiConfigName is the configuration a network carries on band. Exported for
// internal/reconcile's describer, which names the network a radio now carries.
func WifiConfigName(ssidKey, band string) string { return "aw-cfg-" + ssidKey + "-" + band }

// IdleConfigName is the configuration a radio carries while no network uses its
// band (M5b spec §5.4).
func IdleConfigName(band string) string { return "aw-idle-" + band }
