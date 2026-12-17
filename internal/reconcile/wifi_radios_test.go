package reconcile

import (
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

// wifiMenu is the menu of the physical radios and the virtual interfaces.
const wifiMenu = "/interface/wifi"

// wifiOpLines is the plan's lines on the Wi-Fi interface menu, in plan order.
func wifiOpLines(p Plan) []string {
	var out []string
	for _, o := range p.Ops {
		if o.Menu == wifiMenu {
			out = append(out, o.Line())
		}
	}
	return out
}

// A band's first network changing plans a radio's set and a virtual
// interface's removal (M5b spec §5.5). The removal runs first, so the radio
// never carries a configuration a virtual interface still carries.
func TestAFirstNetworkChangingFreesItsConfigurationFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(d *intent.Document)
		want []string
	}{
		{"the first network deleted", func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[1:] }, []string{
			"/interface/wifi remove aw:wifi:if:guest:2g",
			"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
			"/interface/wifi remove aw:wifi:if:guest:5g",
			"/interface/wifi set aw:wifi:radio:5g configuration=aw-cfg-guest-5g",
		}},
		{"the first network dropping a band", func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} }, []string{
			"/interface/wifi remove aw:wifi:if:guest:2g",
			"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
		}},
		{"the networks reordered", func(d *intent.Document) {
			d.Wifi.SSIDs[0], d.Wifi.SSIDs[1] = d.Wifi.SSIDs[1], d.Wifi.SSIDs[0]
		}, []string{
			"/interface/wifi remove aw:wifi:if:guest:2g",
			"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
			"/interface/wifi remove aw:wifi:if:guest:5g",
			"/interface/wifi set aw:wifi:radio:5g configuration=aw-cfg-guest-5g",
			"/interface/wifi add aw:wifi:if:home:2g comment=aw:wifi:if:home:2g configuration=aw-cfg-home-2g disabled=no master-interface=wifi2 name=wifi2-home",
			"/interface/wifi add aw:wifi:if:home:5g comment=aw:wifi:if:home:5g configuration=aw-cfg-home-5g disabled=no master-interface=wifi1 name=wifi1-home",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := renderFixture(t, "hap-ax3-home.yaml")
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tc.edit(doc)
			p := Diff(liveOf(t, prev), mustRender(t, doc), Options{Previous: prev})
			if diff := cmp.Diff(tc.want, wifiOpLines(p)); diff != "" {
				t.Errorf("the Wi-Fi operations (-want +got):\n%s", diff)
			}
		})
	}
}

// A removal whose configuration nothing takes over stays where the differ put
// it, with the other removes, after every set. The home network is renamed
// too, so the plan has two sets a removal could wrongly run ahead of.
func TestAWifiRemovalNothingWaitsForStaysLast(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs = doc.Wifi.SSIDs[:1] // the guest network, which holds no radio, deleted
	doc.Wifi.SSIDs[0].Name = "MyHome-2"
	p := Diff(liveOf(t, prev), mustRender(t, doc), Options{Previous: prev})
	want := []string{
		"/interface/wifi/configuration set aw:wifi:cfg:home:2g ssid=MyHome-2",
		"/interface/wifi/configuration set aw:wifi:cfg:home:5g ssid=MyHome-2",
		"/interface/wifi remove aw:wifi:if:guest:2g",
		"/interface/wifi remove aw:wifi:if:guest:5g",
		"/interface/wifi/configuration remove aw:wifi:cfg:guest:2g",
		"/interface/wifi/configuration remove aw:wifi:cfg:guest:5g",
		"/interface/wifi/datapath remove aw:wifi:dp:guest",
		"/interface/wifi/security remove aw:wifi:sec:guest",
	}
	if diff := cmp.Diff(want, opLines(p)); diff != "" {
		t.Errorf("the plan (-want +got):\n%s", diff)
	}
}

// freeConfigurationsFirst only reorders a plan: it moves the removal of a row
// that carries the configuration handed over, and never emits an op twice.
// Both plans are crafted, each for the reason its comment gives.
func TestFreeingAConfigurationOnlyReorders(t *testing.T) {
	set := Op{Kind: OpSet, Menu: wifiMenu, Ref: "aw:wifi:radio:2g", ID: "*1", Props: map[string]string{"configuration": "aw-cfg-guest-2g"}}
	remove := Op{Kind: OpRemove, Menu: wifiMenu, Ref: "aw:wifi:if:guest:2g", ID: "*3"}
	for _, tc := range []struct {
		name string
		ops  []Op
		want []string
	}{
		// RouterOS numbers each menu's rows on its own, so a removal on
		// another menu can share the removed Wi-Fi row's .id. The fixtures'
		// projections do not happen to collide; a real router's numbering can.
		{"another menu's removal with the same .id", []Op{set, remove,
			{Kind: OpRemove, Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:home:2g", ID: "*3"}}, []string{
			"/interface/wifi remove aw:wifi:if:guest:2g",
			"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
			"/interface/wifi/configuration remove aw:wifi:cfg:home:2g",
		}},
		// A render gives each configuration to one row, so no plan hands one
		// over twice; if one did, the removal would still run once.
		{"one configuration handed over twice", []Op{set,
			{Kind: OpAdd, Menu: wifiMenu, Ref: "aw:wifi:if:home:2g", Props: map[string]string{"configuration": "aw-cfg-guest-2g"}}, remove}, []string{
			"/interface/wifi remove aw:wifi:if:guest:2g",
			"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
			"/interface/wifi add aw:wifi:if:home:2g configuration=aw-cfg-guest-2g",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			carried := map[menuRow]string{{wifiMenu, "*3"}: "aw-cfg-guest-2g", {"/interface/wifi/configuration", "*3"}: ""}
			for _, o := range freeConfigurationsFirst(tc.ops, carried) {
				got = append(got, o.Line())
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("the operations (-want +got):\n%s", diff)
			}
		})
	}
}

// An older Amberwall tagged each radio after a network, or after its band
// when it was off. The first apply re-tags it: the radio row finds it by
// name, whatever the old tag (M5b spec §5.6).
// It also sets the new time servers, as every first apply after an older
// Amberwall does (ntpUpgrade).
func TestTheRadioRowClaimsItsRadioWhateverTheOldTag(t *testing.T) {
	const fx = "hap-ax3-home"
	t.Run("the old tag names a network that becomes a virtual interface", func(t *testing.T) {
		doc := preM5bIntent(t, fx, "base")
		doc.Wifi.SSIDs[0], doc.Wifi.SSIDs[1] = doc.Wifi.SSIDs[1], doc.Wifi.SSIDs[0]
		p := Diff(readLive(t, preM5bRouter(t, fx, "base")), mustRender(t, doc), Options{Previous: preM5bSet(t, fx, "base")})
		want := []string{
			"/interface/wifi remove aw:wifi:if:guest:2g",
			"/interface/wifi set aw:wifi:radio:2g comment=aw:wifi:radio:2g configuration=aw-cfg-guest-2g",
			"/interface/wifi remove aw:wifi:if:guest:5g",
			"/interface/wifi set aw:wifi:radio:5g comment=aw:wifi:radio:5g configuration=aw-cfg-guest-5g",
			"/interface/wifi add aw:wifi:if:home:2g comment=aw:wifi:if:home:2g configuration=aw-cfg-home-2g disabled=no master-interface=wifi2 name=wifi2-home",
			"/interface/wifi add aw:wifi:if:home:5g comment=aw:wifi:if:home:5g configuration=aw-cfg-home-5g disabled=no master-interface=wifi1 name=wifi1-home",
			ntpUpgrade,
		}
		if diff := cmp.Diff(want, opLines(p)); diff != "" {
			t.Errorf("the plan (-want +got):\n%s", diff)
		}
		// The older set had the home network's tag on the radio, which it
		// only ever set: nobody removed an added row by hand.
		adds := 0
		for _, op := range p.Ops {
			if op.Kind == OpAdd {
				adds++
				if op.Why != "" {
					t.Errorf("%s is marked %q, want no mark", op.Line(), op.Why)
				}
			}
		}
		if adds != 2 {
			t.Errorf("%d adds, want the home network's two virtual interfaces", adds)
		}
		if len(p.Drift) != 0 {
			t.Errorf("drift = %+v, want none", p.Drift)
		}
	})
	t.Run("the tag an older Amberwall wrote on a radio it switched off", func(t *testing.T) {
		// Synthetic: the base router's own 2.4 GHz radio, given that tag.
		f := preM5bRouter(t, fx, "base")
		rowWhere(t, f, "interface/wifi", "name", "wifi2")["comment"] = "aw:wifi:if:2g:off"
		p := Diff(readLive(t, f), mustRender(t, preM5bIntent(t, fx, "base")), Options{Previous: preM5bSet(t, fx, "base")})
		if diff := cmp.Diff(append(slices.Clone(radioRetags), ntpUpgrade), opLines(p)); diff != "" {
			t.Errorf("the plan (-want +got):\n%s", diff)
		}
	})
}

// The probe requires only what the render leaves on the air (M5b spec §5.7,
// ⚑3). A virtual interface stays enabled on a radio that is switched off, and
// on a radio whose first network is switched off, but neither is on the air.
func TestTheProbeRequiresOnlyWhatIsOnTheAir(t *testing.T) {
	no := false
	for _, tc := range []struct {
		name string
		edit func(d *intent.Document)
		want []string
	}{
		{"everything on", func(*intent.Document) {}, []string{"wifi2", "wifi1", "wifi2-guest", "wifi1-guest"}},
		{"a network switched off", func(d *intent.Document) { d.Wifi.SSIDs[1].Enabled = &no }, []string{"wifi2", "wifi1"}},
		{"a radio switched off", func(d *intent.Document) {
			r := d.Wifi.Radios["2g"]
			r.Enabled = false
			d.Wifi.Radios["2g"] = r
		}, []string{"wifi1", "wifi1-guest"}},
		{"the radios' first network switched off", func(d *intent.Document) { d.Wifi.SSIDs[0].Enabled = &no }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tc.edit(doc)
			spec := ProbeSpecFor(doc, mustRender(t, doc), func() string { return "" })
			if diff := cmp.Diff(tc.want, spec.WifiInterfaces); diff != "" {
				t.Errorf("the interfaces the probe requires (-want +got):\n%s", diff)
			}
			if spec.ExpectWifi != (len(tc.want) > 0) {
				t.Errorf("ExpectWifi = %v with %d interfaces on the air", spec.ExpectWifi, len(tc.want))
			}
		})
	}
}

// A band whose radio is switched off has nothing on the air, so switching off
// the network that holds both radios warns about the other band alone (M5b
// spec §5.3).
func TestTheMasterOffWarningSkipsABandWhoseRadioIsOff(t *testing.T) {
	f := predictFor(t, func(d *intent.Document) {
		no := false
		d.Wifi.SSIDs[0].Enabled = &no // "home" holds both radios
		r := d.Wifi.Radios["2g"]
		r.Enabled = false
		d.Wifi.Radios["2g"] = r
	})
	var got []string
	for _, x := range f {
		if x.Rule == "ssid-master-off" {
			got = append(got, x.Message)
		}
	}
	want := []string{"switching off 'MyHome' also takes 'MyHome-Guest' off the air on the 5 GHz band"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ssid-master-off (-want +got):\n%s", diff)
	}
}

// The idle configuration reads as its radio's idle setting, never as a
// "(wifi:idle:…)" fallback, whichever way the band goes.
func TestTheIdleConfigurationReadsAsItsRadiosIdleSetting(t *testing.T) {
	used := loadDoc(t, "hap-ax3-home.yaml")
	unused := loadDoc(t, "hap-ax3-home.yaml")
	for i := range unused.Wifi.SSIDs {
		unused.Wifi.SSIDs[i].Bands = []string{"5g"} // nobody uses 2.4 GHz
	}
	for _, tc := range []struct {
		name     string
		from, to *intent.Document
		want     string
	}{
		{"a band nobody uses any more", used, unused, "Add the 2.4 GHz radio's idle setting"},
		{"a band in use again", unused, used, "Remove the 2.4 GHz radio's idle setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := mustRender(t, tc.from)
			var texts []string
			for _, l := range Describe(Diff(liveOf(t, base), mustRender(t, tc.to), Options{Previous: base}), tc.to) {
				texts = append(texts, l.Text)
			}
			if !slices.Contains(texts, tc.want) {
				t.Errorf("no line reads %q: %q", tc.want, texts)
			}
		})
	}
}

// radioTexts is what the review says about the radios themselves, in plan
// order: the lines of their rows' sets.
func radioTexts(lines []Line) []string {
	var out []string
	for _, l := range lines {
		if strings.HasPrefix(l.Detail, "/interface/wifi set aw:wifi:radio:") {
			out = append(out, l.Text)
		}
	}
	return out
}

// A radio's change reads as the radio (M5b spec §5.7): switched off or on,
// the network it now carries, or no Wi-Fi network at all on a band nobody
// uses.
func TestARadiosChangeReadsAsTheRadio(t *testing.T) {
	no := false
	radioOff := func(band string) func(d *intent.Document) {
		return func(d *intent.Document) {
			r := d.Wifi.Radios[band]
			r.Enabled = false
			d.Wifi.Radios[band] = r
		}
	}
	onlyOn := func(band string) func(d *intent.Document) {
		return func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Bands = []string{band}
			}
		}
	}
	firstOff := func(d *intent.Document) { d.Wifi.SSIDs[0].Enabled = &no }
	guestOff := func(d *intent.Document) { d.Wifi.SSIDs[1].Enabled = &no }
	for _, tc := range []struct {
		name     string
		from, to func(d *intent.Document)
		want     []string
	}{
		{"the first network switched off", nil, firstOff,
			[]string{"Switch off the 2.4 GHz radio", "Switch off the 5 GHz radio"}},
		{"the first network switched back on", firstOff, nil,
			[]string{"Switch on the 2.4 GHz radio", "Switch on the 5 GHz radio"}},
		{"a radio switched off", nil, radioOff("2g"), []string{"Switch off the 2.4 GHz radio"}},
		{"a radio switched back on", radioOff("5g"), nil, []string{"Switch on the 5 GHz radio"}},
		{"the first network deleted", nil, func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[1:] },
			[]string{"The 2.4 GHz radio now carries 'MyHome-Guest'", "The 5 GHz radio now carries 'MyHome-Guest'"}},
		{"the first network deleted, and the next one off", guestOff, func(d *intent.Document) {
			guestOff(d)
			d.Wifi.SSIDs = d.Wifi.SSIDs[1:]
		}, []string{
			"Switch off the 2.4 GHz radio, which now carries 'MyHome-Guest'",
			"Switch off the 5 GHz radio, which now carries 'MyHome-Guest'",
		}},
		{"a band nobody uses", nil, onlyOn("5g"),
			[]string{"Switch off the 2.4 GHz radio, which now carries no Wi-Fi network"}},
		{"a band in use again", onlyOn("2g"), nil, []string{"Switch on the 5 GHz radio, which now carries 'MyHome'"}},
		{"a band nobody uses, on a radio already off", radioOff("5g"), func(d *intent.Document) {
			radioOff("5g")(d)
			onlyOn("2g")(d)
		}, []string{"The 5 GHz radio now carries no Wi-Fi network"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			from, to := loadDoc(t, "hap-ax3-home.yaml"), loadDoc(t, "hap-ax3-home.yaml")
			if tc.from != nil {
				tc.from(from)
			}
			if tc.to != nil {
				tc.to(to)
			}
			prev := mustRender(t, from)
			p := Diff(liveOf(t, prev), mustRender(t, to), Options{Previous: prev})
			if diff := cmp.Diff(tc.want, radioTexts(Describe(p, to))); diff != "" {
				t.Errorf("the radios' lines (-want +got):\n%s", diff)
			}
		})
	}
}

// An older Amberwall's radio takes its new tag at the first apply (M5b spec
// §5.6, ⚑4), and the review says so in words: nothing on the air changes,
// unless the same apply changes what the radio carries.
func TestARadiosNewTagReadsAsARelabel(t *testing.T) {
	const fx = "hap-ax3-home"
	for _, tc := range []struct {
		name string
		edit func(d *intent.Document)
		want []string
	}{
		{"the new tag alone", func(*intent.Document) {}, []string{
			"Amberwall relabels the 2.4 GHz radio — nothing on the air changes",
			"Amberwall relabels the 5 GHz radio — nothing on the air changes",
		}},
		{"the networks reordered in the same apply", func(d *intent.Document) {
			d.Wifi.SSIDs[0], d.Wifi.SSIDs[1] = d.Wifi.SSIDs[1], d.Wifi.SSIDs[0]
		}, []string{
			"The 2.4 GHz radio now carries 'MyHome-Guest'; Amberwall relabels it too",
			"The 5 GHz radio now carries 'MyHome-Guest'; Amberwall relabels it too",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := preM5bIntent(t, fx, "base")
			tc.edit(doc)
			p := Diff(readLive(t, preM5bRouter(t, fx, "base")), mustRender(t, doc), Options{Previous: preM5bSet(t, fx, "base")})
			if diff := cmp.Diff(tc.want, radioTexts(Describe(p, doc))); diff != "" {
				t.Errorf("the radios' lines (-want +got):\n%s", diff)
			}
		})
	}
}

// A radio's set that the sentence cannot say whole reads as Describe's pairs,
// so nothing it changes goes unsaid. Synthetic: a render states only
// configuration and disabled on a radio, names only configurations its
// document renders, and Describe is always handed a document.
func TestARadioSetTheSentenceCannotSayReadsAsPairs(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, tc := range []struct {
		name  string
		doc   *intent.Document
		props map[string]string
		want  string
	}{
		{"a property besides configuration and disabled", doc, map[string]string{"disabled": "yes", "mode": "station"},
			"Change the 2.4 GHz radio: disabled → yes, mode → station"},
		{"a configuration the document does not name", doc, map[string]string{"configuration": "aw-cfg-gone-2g", "disabled": "yes"},
			"Change the 2.4 GHz radio: configuration → aw-cfg-gone-2g, disabled → yes"},
		{"no document", nil, map[string]string{"configuration": "aw-cfg-home-2g"},
			"Change the 2.4 GHz radio: configuration → aw-cfg-home-2g"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Plan{Ops: []Op{{Kind: OpSet, Menu: wifiMenu, Ref: "aw:wifi:radio:2g", ID: "*1", Props: tc.props}}}
			lines := Describe(p, tc.doc)
			if len(lines) != 1 || lines[0].Text != tc.want {
				t.Errorf("lines = %+v, want one reading %q", lines, tc.want)
			}
		})
	}
}

// wifiInterfaceRef reads both kinds of key on the Wi-Fi interface menu: a
// virtual interface's names its network and band, and a radio's its band
// alone (M5b spec §5.7).
func TestWifiInterfaceRefReadsBothKindsOfKey(t *testing.T) {
	type parsed struct {
		SSIDKey, Band string
		OK            bool
	}
	for ref, want := range map[string]parsed{
		"aw:wifi:if:guest:5g":   {"guest", "5g", true},
		"aw:wifi:radio:2g":      {"", "2g", true},
		"aw:wifi:if:2g":         {},
		"aw:wifi:ch:2g":         {},
		"aw:wifi:radio:2g:home": {},
		"aw:net:radio:2g":       {},
	} {
		ssidKey, band, ok := wifiInterfaceRef(ref)
		if got := (parsed{ssidKey, band, ok}); got != want {
			t.Errorf("wifiInterfaceRef(%q) = %+v, want %+v", ref, got, want)
		}
	}
}
