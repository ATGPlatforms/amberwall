package reconcile

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// The Wi-Fi rules that warn about other devices (M5c spec §4.2). They read
// the plan, never the document alone, so most of these tests make a change
// on top of a router that already runs some state (predictInputBetween).

// switchRadioOff switches one of the document's radios off.
func switchRadioOff(d *intent.Document, band string) {
	r := d.Wifi.Radios[band]
	r.Enabled = false
	d.Wifi.Radios[band] = r
}

// ruleFindings is every finding f holds for rule, as "level: message", in the
// order Predict raised them.
func ruleFindings(f []Finding, rule string) []string {
	var out []string
	for _, x := range f {
		if x.Rule == rule {
			out = append(out, x.Level+": "+x.Message)
		}
	}
	return out
}

// planSwitchesRadioOff reports whether plan sets band's radio row to
// disabled=yes. A radio-off negative that keeps this term true shows that
// the term it drops is why nothing fires.
func planSwitchesRadioOff(plan Plan, band string) bool {
	for _, op := range plan.Ops {
		if op.Kind == OpSet && op.Ref == "aw:wifi:radio:"+band && op.Props["disabled"] == "yes" {
			return true
		}
	}
	return false
}

// TestPredictRadioOffNamesTheBand: switching one radio off, while a network
// is on it and the other radio stays on, warns once and names the band. It
// is a warning about other devices, so Strict never promotes it (M5c spec
// §4.1).
func TestPredictRadioOffNamesTheBand(t *testing.T) {
	cases := []struct {
		band string
		want string
	}{
		{"2g", "the 2.4 GHz radio would be switched off; devices on 2.4 GHz that cannot move to 5 GHz would drop off"},
		{"5g", "the 5 GHz radio would be switched off; devices on 5 GHz that cannot move to 2.4 GHz would drop off"},
	}
	for _, c := range cases {
		t.Run(c.band, func(t *testing.T) {
			in := predictInputFor(t, func(d *intent.Document) { switchRadioOff(d, c.band) })
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff([]string{"risky: " + c.want}, ruleFindings(f, "radio-off")); diff != "" {
					t.Errorf("Strict=%v: radio-off (-want +got):\n%s", strict, diff)
				}
				if len(f) != 1 {
					t.Errorf("Strict=%v: findings = %+v, want radio-off alone", strict, f)
				}
			}
		})
	}
}

// TestPredictRadioOffNeedsEachOfItsTerms pins radio-off's four negatives (M5c
// spec §6.1), one per term of "an OpSet of disabled=yes on the radio's row,
// while the document's radio is off and an enabled network carries the
// band", and the rule that all Wi-Fi going off is one no-ssids instead. Every
// row keeps the other terms true.
func TestPredictRadioOffNeedsEachOfItsTerms(t *testing.T) {
	no := false
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		switchesOff    bool   // the plan sets the 2.4 GHz radio's row to disabled=yes
		also           string // a rule the change does raise, or ""
	}{
		{
			name:   "the radio was already off",
			before: func(d *intent.Document) { switchRadioOff(d, "2g") },
			change: func(d *intent.Document) { d.Security.Services["winbox"] = "off" },
			also:   "winbox-off",
		},
		{
			name: "no network is on the band",
			change: func(d *intent.Document) {
				for i := range d.Wifi.SSIDs {
					d.Wifi.SSIDs[i].Bands = []string{"5g"}
				}
				switchRadioOff(d, "2g")
			},
			switchesOff: true,
		},
		{
			name:   "the networks on the band are switched off",
			before: func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} }, // "guest" alone is on 2.4 GHz
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[1].Enabled = &no
				switchRadioOff(d, "2g")
			},
			switchesOff: true,
		},
		{
			name:        "the band's first network is switched off",
			change:      func(d *intent.Document) { d.Wifi.SSIDs[0].Enabled = &no }, // "home" holds both radios
			switchesOff: true,
			also:        "ssid-master-off",
		},
		{
			name: "both radios go off",
			change: func(d *intent.Document) {
				switchRadioOff(d, "2g")
				switchRadioOff(d, "5g")
			},
			switchesOff: true,
			also:        "no-ssids",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if got := planSwitchesRadioOff(in.Plan, "2g"); got != c.switchesOff {
				t.Fatalf("the plan switches the 2.4 GHz radio off = %v, want %v: %+v", got, c.switchesOff, in.Plan.Ops)
			}
			f := Predict(in)
			if got := ruleFindings(f, "radio-off"); got != nil {
				t.Errorf("radio-off = %q, want none (all: %+v)", got, f)
			}
			if c.also != "" && findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// TestPredictNoSSIDsWhenTheLastWiFiGoesOff: no-ssids fires when the plan
// switches off the last Wi-Fi, whichever way that happens, as one finding in
// place of radio-off's; and it keeps its promotion under Strict (M5c spec
// §4.1, §4.2). The sentence is the same for all five.
func TestPredictNoSSIDsWhenTheLastWiFiGoesOff(t *testing.T) {
	const want = "every Wi-Fi network would go off the air; anything connected over Wi-Fi would drop off"
	no := false
	cases := []struct {
		name           string
		before, change func(*intent.Document)
	}{
		{"every network removed", nil, func(d *intent.Document) { d.Wifi.SSIDs = nil }},
		{"every network switched off", nil, func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Enabled = &no
			}
		}},
		{"both radios switched off", nil, func(d *intent.Document) {
			switchRadioOff(d, "2g")
			switchRadioOff(d, "5g")
		}},
		{"the last radio that was on switched off",
			func(d *intent.Document) { switchRadioOff(d, "2g") },
			func(d *intent.Document) { switchRadioOff(d, "5g") }},
		{"the only radio with a network on it switched off",
			func(d *intent.Document) {
				for i := range d.Wifi.SSIDs {
					d.Wifi.SSIDs[i].Bands = []string{"2g"} // the 5 GHz radio carries nothing
				}
			},
			func(d *intent.Document) { switchRadioOff(d, "2g") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			for _, strict := range []bool{false, true} {
				level := "risky"
				if strict {
					level = "fatal"
				}
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff([]string{level + ": " + want}, ruleFindings(f, "no-ssids")); diff != "" {
					t.Errorf("Strict=%v: no-ssids (-want +got):\n%s", strict, diff)
				}
				if got := ruleFindings(f, "radio-off"); got != nil {
					t.Errorf("Strict=%v: radio-off = %q, want none: no-ssids speaks for every band", strict, got)
				}
			}
		})
	}
}

// TestPredictNoSSIDsDoesNotRepeatWhileWiFiIsOff: an apply that changes
// something else while Wi-Fi is already all off draws no no-ssids. Before M5c
// the rule read the document alone, so it repeated on every such apply (M5c
// spec §4.2).
func TestPredictNoSSIDsDoesNotRepeatWhileWiFiIsOff(t *testing.T) {
	no := false
	cases := []struct {
		name   string
		before func(*intent.Document)
	}{
		{"every network already removed", func(d *intent.Document) { d.Wifi.SSIDs = nil }},
		{"every network already switched off", func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Enabled = &no
			}
		}},
		{"both radios already off", func(d *intent.Document) {
			switchRadioOff(d, "2g")
			switchRadioOff(d, "5g")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := Predict(predictInputBetween(t, c.before, func(d *intent.Document) { d.Security.Services["winbox"] = "off" }))
			if findRule(f, "winbox-off") == nil {
				t.Fatalf("winbox-off = <nil>: the change never reached the plan (all: %+v)", f)
			}
			if got := ruleFindings(f, "no-ssids"); got != nil {
				t.Errorf("no-ssids = %q, want none while Wi-Fi was already off (all: %+v)", got, f)
			}
		})
	}
}

// planHas reports whether plan holds an op of kind on ref. A negative that
// keeps this true shows the plan still touches the row, so the term it drops
// is why nothing fires.
func planHas(plan Plan, kind OpKind, ref string) bool {
	for _, op := range plan.Ops {
		if op.Kind == kind && op.Ref == ref {
			return true
		}
	}
	return false
}

// addThingsNetwork adds a guest network the router does not have yet.
func addThingsNetwork(d *intent.Document) {
	d.Networks = append(d.Networks, intent.Network{Key: "iot", Name: "Things", Kind: "guest", VLAN: 30,
		Subnet: "192.168.30.0/24", Gateway: "192.168.30.1",
		DHCP:  intent.DHCP{RangeStart: "192.168.30.100", RangeEnd: "192.168.30.254", LeaseTime: "4h"},
		Ports: []string{}})
}

// switchRadioOn switches band's radio on in d.
func switchRadioOn(d *intent.Document, band string) {
	r := d.Wifi.Radios[band]
	r.Enabled = true
	d.Wifi.Radios[band] = r
}

// planRenames reports whether plan gives the configuration ref a new name,
// the rename trigger of wifi-reconnect. A negative that keeps this true shows
// the trigger holds, so the term it drops is why nothing fires.
func planRenames(plan Plan, ref string) bool {
	for _, op := range plan.Ops {
		if _, ok := op.Props["ssid"]; ok && op.Kind == OpSet && op.Ref == ref {
			return true
		}
	}
	return false
}

// TestPredictBandDroppedNamesTheNetworkAndBand:a network that leaves a band
// that was on the air warns once per band and names both; a network removed
// outright warns once. Either names the network as its devices know it, from
// the router's row, even when the same change renames it. It is a warning
// about other devices, so Strict never promotes it (M5c spec §4.1, §4.2).
func TestPredictBandDroppedNamesTheNetworkAndBand(t *testing.T) {
	const (
		home2g  = "risky: the Wi-Fi network 'MyHome' would no longer be on 2.4 GHz; devices on it that cannot move to 5 GHz would drop off"
		guest2g = "risky: the Wi-Fi network 'MyHome-Guest' would no longer be on 2.4 GHz; devices on it that cannot move to 5 GHz would drop off"
		guest5g = "risky: the Wi-Fi network 'MyHome-Guest' would no longer be on 5 GHz; devices on it that cannot move to 2.4 GHz would drop off"
	)
	onlyOn5g := func(d *intent.Document) {
		for i := range d.Wifi.SSIDs {
			d.Wifi.SSIDs[i].Bands = []string{"5g"}
		}
	}
	cases := []struct {
		name   string
		change func(*intent.Document)
		want   []string
	}{
		{"a network leaves the band whose radio carries it",
			func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} }, []string{home2g}},
		{"a network leaves a band another network holds",
			func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"2g"} }, []string{guest5g}},
		{"a network renamed as it leaves a band", func(d *intent.Document) {
			d.Wifi.SSIDs[0].Name = "MyHome2"
			d.Wifi.SSIDs[0].Bands = []string{"5g"}
		}, []string{home2g}},
		{"every network leaves the band", onlyOn5g, []string{home2g, guest2g}},
		{"every network leaves the band and its radio goes off", func(d *intent.Document) {
			onlyOn5g(d)
			switchRadioOff(d, "2g")
		}, []string{home2g, guest2g}},
		{"a network leaves a band while the other radio goes off", func(d *intent.Document) {
			switchRadioOff(d, "2g")
			d.Wifi.SSIDs[1].Bands = []string{"2g"}
		}, []string{guest5g}},
		{"a network removed", func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] },
			[]string{"risky: the Wi-Fi network 'MyHome-Guest' would be removed; every device on it would drop off"}},
		{"the network the radios carry removed", func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[1:] },
			[]string{"risky: the Wi-Fi network 'MyHome' would be removed; every device on it would drop off"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputFor(t, c.change)
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff(c.want, ruleFindings(f, "band-dropped")); diff != "" {
					t.Errorf("Strict=%v: band-dropped (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictBandDroppedNeedsEachOfItsTerms: each row keeps the plan
// removing (or changing) the named configuration and drops one term of
// band-dropped, so nothing fires. A band that was off the air strands nobody,
// even when its radio comes back on in the same change; a band whose radio
// goes off is radio-off's to say, and all Wi-Fi going off is no-ssids'; a
// network switched off is wifi-off's, and is not said to leave a band; and a
// renamed network keeps its bands.
func TestPredictBandDroppedNeedsEachOfItsTerms(t *testing.T) {
	no := false
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		kind           OpKind // the plan still does this to ref
		ref            string
		also           string // a rule the change does raise, or ""
	}{
		{
			name:   "the band was already off the air",
			before: func(d *intent.Document) { switchRadioOff(d, "2g") },
			change: func(d *intent.Document) { d.Wifi.SSIDs[0].Bands = []string{"5g"} },
			kind:   OpRemove, ref: "aw:wifi:cfg:home:2g",
		},
		{
			name: "the band's radio goes off too",
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[0].Bands = []string{"5g"}
				switchRadioOff(d, "2g")
			},
			kind: OpRemove, ref: "aw:wifi:cfg:home:2g",
			also: "radio-off",
		},
		{
			name:   "all Wi-Fi goes off",
			change: func(d *intent.Document) { d.Wifi.SSIDs = nil },
			kind:   OpRemove, ref: "aw:wifi:cfg:home:2g",
			also: "no-ssids",
		},
		{
			name: "the network is switched off too",
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[1].Enabled = &no
				d.Wifi.SSIDs[1].Bands = []string{"2g"}
			},
			kind: OpRemove, ref: "aw:wifi:cfg:guest:5g",
			also: "wifi-off",
		},
		{
			name:   "the band's radio comes back on",
			before: func(d *intent.Document) { switchRadioOff(d, "2g") },
			change: func(d *intent.Document) {
				switchRadioOn(d, "2g")
				d.Wifi.SSIDs[0].Bands = []string{"5g"}
			},
			kind: OpRemove, ref: "aw:wifi:cfg:home:2g",
		},
		{
			name: "a network removed while both radios were off",
			before: func(d *intent.Document) {
				switchRadioOff(d, "2g")
				switchRadioOff(d, "5g")
			},
			change: func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] },
			kind:   OpRemove, ref: "aw:wifi:cfg:guest:2g",
		},
		{
			name:   "a renamed network keeps its bands",
			change: func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" },
			kind:   OpSet, ref: "aw:wifi:cfg:home:2g",
			also: "wifi-reconnect",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan has no %s of %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			f := Predict(in)
			if got := ruleFindings(f, "band-dropped"); got != nil {
				t.Errorf("band-dropped = %q, want none (all: %+v)", got, f)
			}
			if c.also != "" && findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// TestPredictWifiOffNamesTheNetwork: switching off a Wi-Fi network that was
// on the air warns once, whatever bands it is on, and names the network as
// its devices know it: by the name it had, when the same change renames it.
// A band's first network warns as any other does when no other network is on
// its band, so ssid-master-off does not speak for it. It warns beside what
// else the change draws: radio-off, band-dropped and wifi-reconnect about
// another band or network, ssid-master-off about another network, and
// host-wifi when the Amberwall computer is on this one. It is a warning about
// other devices, so Strict never promotes it (M5c spec §4.1), and applied
// again, to a router that already has the change, it draws nothing.
func TestPredictWifiOffNamesTheNetwork(t *testing.T) {
	const (
		home  = "risky: the Wi-Fi network 'MyHome' would be switched off; every device on it would drop off"
		guest = "risky: the Wi-Fi network 'MyHome-Guest' would be switched off; every device on it would drop off"
	)
	addThings := func(d *intent.Document) {
		d.Wifi.SSIDs = append(d.Wifi.SSIDs, intent.SSID{Key: "iot", Name: "Things", Passphrase: "a long passphrase",
			Security: "wpa2", Network: "guest", Bands: []string{"2g", "5g"}})
	}
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		host           HostAttachment
		also           string // another rule the change raises, or ""
		want           []string
	}{
		{name: "a network switched off",
			change: func(d *intent.Document) { switchWifiOff(d, 1) }, want: []string{guest}},
		{name: "a network renamed as it is switched off",
			change: func(d *intent.Document) {
				switchWifiOff(d, 1)
				d.Wifi.SSIDs[1].Name = "Guest2"
			},
			want: []string{guest}},
		{name: "a network one of whose radios was already off",
			before: func(d *intent.Document) { switchRadioOff(d, "2g") },
			change: func(d *intent.Document) { switchWifiOff(d, 1) }, want: []string{guest}},
		{name: "a band's first network, alone on its band",
			before: func(d *intent.Document) {
				d.Wifi.SSIDs[0].Bands = []string{"2g"}
				d.Wifi.SSIDs[1].Bands = []string{"5g"}
			},
			change: func(d *intent.Document) { switchWifiOff(d, 0) }, want: []string{home}},
		{name: "as a radio goes off",
			change: func(d *intent.Document) {
				switchWifiOff(d, 1)
				switchRadioOff(d, "2g")
			},
			also: "radio-off", want: []string{guest}},
		{name: "as another network leaves a band",
			change: func(d *intent.Document) {
				switchWifiOff(d, 1)
				d.Wifi.SSIDs[0].Bands = []string{"5g"}
			},
			also: "band-dropped", want: []string{guest}},
		{name: "as another network is renamed",
			change: func(d *intent.Document) {
				switchWifiOff(d, 1)
				d.Wifi.SSIDs[0].Name = "MyHome2"
			},
			also: "wifi-reconnect", want: []string{guest}},
		{name: "as the first network on its bands takes another network off the air",
			before: addThings,
			change: func(d *intent.Document) {
				switchWifiOff(d, 0)
				switchWifiOff(d, 1)
			},
			also: "ssid-master-off", want: []string{guest}},
		{name: "the Amberwall computer's own network",
			change: func(d *intent.Document) { switchWifiOff(d, 1) }, host: hostOnGuest5,
			also: "host-wifi", want: []string{guest}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			in.Host = c.host
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff(c.want, ruleFindings(f, "wifi-off")); diff != "" {
					t.Errorf("Strict=%v: wifi-off (-want +got):\n%s", strict, diff)
				}
				if c.also != "" && findRule(f, c.also) == nil {
					t.Errorf("Strict=%v: %s = <nil>, want it (all: %+v)", strict, c.also, f)
				}
			}
			again := predictInputBetween(t, func(d *intent.Document) {
				if c.before != nil {
					c.before(d)
				}
				c.change(d)
			}, nil)
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			again.Host = c.host
			if got := ruleFindings(Predict(again), "wifi-off"); got != nil {
				t.Errorf("applied again: wifi-off = %q, want none", got)
			}
		})
	}
}

// TestPredictWifiOffNeedsEachOfItsTerms: each row has a network off in the
// document, or gone from it, and drops one term of wifi-off, so nothing
// fires. A network that was off the air strands nobody: one the router
// already has switched off, or one on radios that were off. All Wi-Fi going
// off is no-ssids' to say; a band's first network, whose switching off takes
// another network off the air with it, is ssid-master-off's; and a network
// removed is band-dropped's.
func TestPredictWifiOffNeedsEachOfItsTerms(t *testing.T) {
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		kind           OpKind // the plan still does this to ref, unless ref is ""
		ref            string
		also           string // the rule that speaks instead, or ""
	}{
		{name: "the network was already switched off",
			before: func(d *intent.Document) { switchWifiOff(d, 1) },
			change: func(d *intent.Document) { d.Security.Services["winbox"] = "off" },
			also:   "winbox-off"},
		{name: "both radios were off",
			before: func(d *intent.Document) {
				switchRadioOff(d, "2g")
				switchRadioOff(d, "5g")
			},
			change: func(d *intent.Document) { switchWifiOff(d, 1) },
			kind:   OpSet, ref: "aw:wifi:if:guest:5g"},
		{name: "all Wi-Fi goes off",
			change: func(d *intent.Document) {
				switchWifiOff(d, 0)
				switchWifiOff(d, 1)
			},
			kind: OpSet, ref: "aw:wifi:if:guest:5g", also: "no-ssids"},
		{name: "the first network on its bands takes another network off the air",
			change: func(d *intent.Document) { switchWifiOff(d, 0) },
			kind:   OpSet, ref: "aw:wifi:radio:5g", also: "ssid-master-off"},
		{name: "the network is removed",
			change: func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] },
			kind:   OpRemove, ref: "aw:wifi:cfg:guest:5g", also: "band-dropped"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if c.ref != "" && !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan has no %s of %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			f := Predict(in)
			if got := ruleFindings(f, "wifi-off"); got != nil {
				t.Errorf("wifi-off = %q, want none (all: %+v)", got, f)
			}
			if c.also != "" && findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// TestPredictWifiReconnectOnePerTrigger pins each of wifi-reconnect's four
// triggers with its own test (M5c spec §6.1): a rename, a new password,
// security narrowed, and the network moving onto another network. Each warns
// once for the network, however many bands it is on, and Strict never
// promotes it (M5c spec §4.1).
// Security narrowed stands for every change of security here: each has its
// row in TestPredictWifiReconnectWarnsAtEveryChangeOfSecurity.
func TestPredictWifiReconnectOnePerTrigger(t *testing.T) {
	cases := []struct {
		name   string
		change func(*intent.Document)
		want   string
	}{
		{"renamed", func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" },
			"the Wi-Fi network 'MyHome' would be renamed 'MyHome2'; every device on it would drop off until it is connected to 'MyHome2'"},
		{"a new password", func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "a brand new passphrase" },
			"the Wi-Fi password for 'MyHome' would change; every device on it would drop off until it is given the new password"},
		{"WPA2 and WPA3 narrowed to WPA3 only", func(d *intent.Document) { d.Wifi.SSIDs[0].Security = "wpa3" },
			"the Wi-Fi network 'MyHome' would stop accepting WPA2; devices on it that cannot use WPA3 would drop off"},
		{"WPA2 only narrowed to WPA3 only", func(d *intent.Document) { d.Wifi.SSIDs[1].Security = "wpa3" },
			"the Wi-Fi network 'MyHome-Guest' would stop accepting WPA2; devices on it that cannot use WPA3 would drop off"},
		{"moved onto the guest network", func(d *intent.Document) { d.Wifi.SSIDs[0].Network = "guest" },
			"the Wi-Fi network 'MyHome' would move onto the network 'Guests'; every device on it would drop off and reconnect there"},
		{"moved onto the main network", func(d *intent.Document) { d.Wifi.SSIDs[1].Network = "main" },
			"the Wi-Fi network 'MyHome-Guest' would move onto the network 'Home'; every device on it would drop off and reconnect there"},
		{"moved onto a network added in the same change", func(d *intent.Document) {
			addThingsNetwork(d)
			d.Wifi.SSIDs[0].Network = "iot"
		}, "the Wi-Fi network 'MyHome' would move onto the network 'Things'; every device on it would drop off and reconnect there"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputFor(t, c.change)
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff([]string{"risky: " + c.want}, ruleFindings(f, "wifi-reconnect")); diff != "" {
					t.Errorf("Strict=%v: wifi-reconnect (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictWifiReconnectWarnsAtEveryChangeOfSecurity: a network on the air
// whose security changes warns once, under each of the six changes between
// its three settings, for every device on it drops off. WPA2 dropped keeps
// its own sentence, since some devices can't come back; WPA3 offered beside
// WPA2 says so; and every other change says how devices join it changes.
// Under the last two, devices rejoin by themselves. Strict never promotes it.
func TestPredictWifiReconnectWarnsAtEveryChangeOfSecurity(t *testing.T) {
	const (
		narrowed = "the Wi-Fi network 'MyHome-Guest' would stop accepting WPA2; devices on it that cannot use WPA3 would drop off"
		widened  = "the Wi-Fi network 'MyHome-Guest' would start offering WPA3 beside WPA2; devices on it drop off for a few seconds and rejoin by themselves"
		changed  = "the Wi-Fi network 'MyHome-Guest' would change how devices join it; devices on it drop off for a few seconds and rejoin by themselves"
	)
	cases := []struct {
		name, from, to string
		want           string
	}{
		{"WPA2 only to WPA3 only", "wpa2", "wpa3", narrowed},
		{"WPA2 and WPA3 to WPA3 only", "wpa2-wpa3", "wpa3", narrowed},
		{"WPA2 only to WPA2 and WPA3", "wpa2", "wpa2-wpa3", widened},
		{"WPA2 and WPA3 to WPA2 only", "wpa2-wpa3", "wpa2", changed},
		{"WPA3 only to WPA2 only", "wpa3", "wpa2", changed},
		{"WPA3 only to WPA2 and WPA3", "wpa3", "wpa2-wpa3", changed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t,
				func(d *intent.Document) { d.Wifi.SSIDs[1].Security = c.from },
				func(d *intent.Document) { d.Wifi.SSIDs[1].Security = c.to })
			if !planHas(in.Plan, OpSet, "aw:wifi:sec:guest") {
				t.Fatalf("the plan has no %s of aw:wifi:sec:guest: %+v", OpSet, in.Plan.Ops)
			}
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff([]string{"risky: " + c.want}, ruleFindings(Predict(in), "wifi-reconnect")); diff != "" {
					t.Errorf("Strict=%v: wifi-reconnect (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictWifiReconnectReadsSecurityFromTheRouter: the sentence follows
// what the router offered, which a hand edit there can change. A network
// stops accepting WPA2 only where the router accepted it. WPA3 is offered
// beside WPA2 only where the router offered WPA2 and not WPA3, and the change
// keeps the one and adds the other. A network emptied of security on the
// router was open, so a device that joined it was never given the password
// and drops off until it is; beside a new password, that password's own
// sentence says so alone. A network that offered WPA alone wasn't open. And
// beside a setting Amberwall never makes, the router may offer WPA3 already,
// or WPA2 may stay with nothing added. Each names the devices on the network.
func TestPredictWifiReconnectReadsSecurityFromTheRouter(t *testing.T) {
	const (
		open     = "risky: the Wi-Fi network 'MyHome-Guest' would start asking for a password; devices that joined it without one would drop off until they are given the password"
		password = "risky: the Wi-Fi password for 'MyHome-Guest' would change; every device on it would drop off until it is given the new password"
		changed  = "risky: the Wi-Fi network 'MyHome-Guest' would change how devices join it; devices on it drop off for a few seconds and rejoin by themselves"
	)
	cases := []struct {
		name, router, security string
		newPass                bool
		want                   string
	}{
		{"emptied on the router, then WPA3 only", "", "wpa3", false, open},
		{"emptied on the router, then WPA2 and WPA3", "", "wpa2-wpa3", false, open},
		{"emptied on the router, then WPA2 and WPA3 with a new password", "", "wpa2-wpa3", true, password},
		{"WPA alone on the router, then WPA2 and WPA3", "wpa-psk", "wpa2-wpa3", false, changed},
		{"WPA2 and WPA3 beside another setting, then WPA2 and WPA3", "wpa2-psk,wpa3-psk,wpa2-eap", "wpa2-wpa3", false, changed},
		{"WPA2 beside another setting, then WPA2 only", "wpa2-psk,wpa2-eap", "wpa2", false, changed},
	}
	// The set the router was given before the change, which holds the
	// password the guest network had.
	prev := mustRender(t, loadDoc(t, "hap-ax3-home.yaml"))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, func(d *intent.Document) {
				d.Wifi.SSIDs[1].Security = c.security
				if c.newPass {
					d.Wifi.SSIDs[1].Passphrase += "x"
				}
			})
			sec := mustMenu(t, &in.Live, "/interface/wifi/security")
			sec.Rows[indexOfRow(sec.Rows, Ref{Kind: RefAW, Value: "wifi:sec:guest"})].Props["authentication-types"] = c.router
			in.Plan = Diff(in.Live, in.Desired, Options{Previous: prev})
			if !planHas(in.Plan, OpSet, "aw:wifi:sec:guest") {
				t.Fatalf("the plan has no %s of aw:wifi:sec:guest: %+v", OpSet, in.Plan.Ops)
			}
			in.Stations = seenOnWifi
			f := Predict(in)
			if diff := cmp.Diff([]string{c.want}, ruleFindings(f, "wifi-reconnect")); diff != "" {
				t.Errorf("wifi-reconnect (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([][]FindingDevice{{onGuest2g, onGuest5g}}, ruleDevices(f, "wifi-reconnect")); diff != "" {
				t.Errorf("wifi-reconnect's devices (-want +got):\n%s", diff)
			}
		})
	}
}

// TestPredictWifiReconnectSaysNothingOfRejoiningBesideANewNameOrPassword: a
// new password or name says every device drops off until it is given that,
// so a change of security made with one says nothing of devices rejoining by
// themselves. WPA2 dropped still says which devices can't come back.
func TestPredictWifiReconnectSaysNothingOfRejoiningBesideANewNameOrPassword(t *testing.T) {
	const (
		password = "risky: the Wi-Fi password for 'MyHome-Guest' would change; every device on it would drop off until it is given the new password"
		renamed  = "risky: the Wi-Fi network 'MyHome-Guest' would be renamed 'Guest2'; every device on it would drop off until it is connected to 'Guest2'"
		narrowed = "risky: the Wi-Fi network 'MyHome-Guest' would stop accepting WPA2; devices on it that cannot use WPA3 would drop off"
	)
	for _, c := range []struct {
		name, from, to   string
		newName, newPass bool
		want             []string
	}{
		{"WPA3 offered beside WPA2, with a new password", "wpa2", "wpa2-wpa3", false, true, []string{password}},
		{"WPA3 offered beside WPA2, as it is renamed", "wpa2", "wpa2-wpa3", true, false, []string{renamed}},
		{"WPA3 no longer offered, with a new password", "wpa2-wpa3", "wpa2", false, true, []string{password}},
		{"WPA3 no longer offered, as it is renamed", "wpa2-wpa3", "wpa2", true, false, []string{renamed}},
		{"WPA2 dropped, with a new password", "wpa2", "wpa3", false, true, []string{password, narrowed}},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t,
				func(d *intent.Document) { d.Wifi.SSIDs[1].Security = c.from },
				func(d *intent.Document) {
					d.Wifi.SSIDs[1].Security = c.to
					if c.newName {
						d.Wifi.SSIDs[1].Name = "Guest2"
					}
					if c.newPass {
						d.Wifi.SSIDs[1].Passphrase += "x"
					}
				})
			if diff := cmp.Diff(c.want, ruleFindings(Predict(in), "wifi-reconnect")); diff != "" {
				t.Errorf("wifi-reconnect (-want +got):\n%s", diff)
			}
		})
	}
}

// TestPredictWifiReconnectNamesTheNetworkAsItsDevicesKnowIt: a change that
// renames a network and does more to it warns once for each trigger. Every
// sentence but the rename's names the network by the name its devices know,
// the one it had.
func TestPredictWifiReconnectNamesTheNetworkAsItsDevicesKnowIt(t *testing.T) {
	in := predictInputFor(t, func(d *intent.Document) {
		d.Wifi.SSIDs[0].Name = "MyHome2"
		d.Wifi.SSIDs[0].Passphrase = "a brand new passphrase"
		d.Wifi.SSIDs[0].Security = "wpa3"
		d.Wifi.SSIDs[0].Network = "guest"
	})
	want := []string{
		"risky: the Wi-Fi network 'MyHome' would be renamed 'MyHome2'; every device on it would drop off until it is connected to 'MyHome2'",
		"risky: the Wi-Fi password for 'MyHome' would change; every device on it would drop off until it is given the new password",
		"risky: the Wi-Fi network 'MyHome' would stop accepting WPA2; devices on it that cannot use WPA3 would drop off",
		"risky: the Wi-Fi network 'MyHome' would move onto the network 'Guests'; every device on it would drop off and reconnect there",
	}
	if diff := cmp.Diff(want, ruleFindings(Predict(in), "wifi-reconnect")); diff != "" {
		t.Errorf("wifi-reconnect (-want +got):\n%s", diff)
	}
}

// TestPredictWifiReconnectNeedsItsTrigger: each row changes the row a trigger
// reads without the trigger's condition, so nothing fires. The name stays
// when a network is hidden, and its security stays when a network that is
// WPA3 only already is hidden: an earlier apply set it; the network stays
// where it was when its isolation changes or its own network is renumbered;
// and nobody is on a network that is only now added, nor on a band a network
// is only now added to: a row the plan adds is new, and not a change to one.
func TestPredictWifiReconnectNeedsItsTrigger(t *testing.T) {
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		kind           OpKind // the plan still does this to ref
		ref            string
	}{
		{name: "hidden: the name stays",
			change: func(d *intent.Document) { d.Wifi.SSIDs[0].Hidden = true },
			kind:   OpSet, ref: "aw:wifi:cfg:home:2g"},
		{name: "already WPA3 only, and hidden",
			before: func(d *intent.Document) { d.Wifi.SSIDs[0].Security = "wpa3" },
			change: func(d *intent.Document) { d.Wifi.SSIDs[0].Hidden = true },
			kind:   OpSet, ref: "aw:wifi:cfg:home:2g"},
		{name: "client isolation switched off",
			change: func(d *intent.Document) { d.Wifi.SSIDs[1].ClientIsolation = false },
			kind:   OpSet, ref: "aw:wifi:dp:guest"},
		{name: "its own network renumbered",
			change: func(d *intent.Document) { d.Networks[1].VLAN = 30 },
			kind:   OpSet, ref: "aw:wifi:dp:guest"},
		{name: "a new Wi-Fi network added",
			change: func(d *intent.Document) {
				d.Wifi.SSIDs = append(d.Wifi.SSIDs, intent.SSID{Key: "iot", Name: "Things", Passphrase: "a long passphrase",
					Security: "wpa2", Network: "guest", Bands: []string{"2g"}})
			},
			kind: OpAdd, ref: "aw:wifi:cfg:iot:2g"},
		{name: "a network put on a band it was not on",
			before: func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"2g"} },
			change: func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"2g", "5g"} },
			kind:   OpAdd, ref: "aw:wifi:cfg:guest:5g"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan has no %s of %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			f := Predict(in)
			if got := ruleFindings(f, "wifi-reconnect"); got != nil {
				t.Errorf("wifi-reconnect = %q, want none (all: %+v)", got, f)
			}
		})
	}
}

// TestPredictWifiReconnectLeavesAMissingNetworkToSSIDNetwork: a Wi-Fi network
// whose network no longer exists is ssid-network's, and fatal (F8 in
// TestPredictFatalRules). wifi-reconnect says nothing about it, even though
// the plan changes its VLAN. The renderer refuses such a document, so, as F8
// does, the document changes after the plan is made.
func TestPredictWifiReconnectLeavesAMissingNetworkToSSIDNetwork(t *testing.T) {
	in := predictInputFor(t, func(d *intent.Document) { d.Wifi.SSIDs[1].Network = "main" })
	if !planHas(in.Plan, OpSet, "aw:wifi:dp:guest") {
		t.Fatalf("the plan has no %s of aw:wifi:dp:guest: %+v", OpSet, in.Plan.Ops)
	}
	in.Doc.Wifi.SSIDs[1].Network = "gone"
	f := Predict(in)
	if r := findRule(f, "ssid-network"); r == nil || r.Level != "fatal" {
		t.Fatalf("ssid-network = %+v, want it fatal (all: %+v)", r, f)
	}
	if got := ruleFindings(f, "wifi-reconnect"); got != nil {
		t.Errorf("wifi-reconnect = %q, want none (all: %+v)", got, f)
	}
}

// TestPredictWifiReconnectNeedsTheNetworkOnTheAir: wifi-reconnect speaks
// only for a network that was on the air before the change (switched on on
// the router, on a band whose radio was on) and stays on the air after it
// (switched on in the document, on a band whose radio row is on: the radio
// and the band's first network both switched on). Each row renames a network
// and makes one of those terms false, so nothing fires. Nobody is on a network
// that was off the air, even one the change puts back on. A network that goes
// off the air loses its devices whatever it is called: radio-off, no-ssids,
// ssid-master-off or wifi-off says so. The rows where it stays off make a
// before term and an after term false together.
func TestPredictWifiReconnectNeedsTheNetworkOnTheAir(t *testing.T) {
	no := false
	switchGuestOff := func(d *intent.Document) { d.Wifi.SSIDs[1].Enabled = &no }
	renameGuest := func(d *intent.Document) { d.Wifi.SSIDs[1].Name = "Guest2" }
	renameHome := func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" }
	bothRadiosOff := func(d *intent.Document) {
		switchRadioOff(d, "2g")
		switchRadioOff(d, "5g")
	}
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		ref            string // the plan still renames this configuration
		also           string // a rule the change does raise, or ""
	}{
		{name: "switched off on the router, and switched back on as it is renamed",
			before: switchGuestOff,
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[1].Enabled = nil
				renameGuest(d)
			},
			ref: "aw:wifi:cfg:guest:2g"},
		{name: "switched off on the router, and renamed",
			before: switchGuestOff, change: renameGuest, ref: "aw:wifi:cfg:guest:2g"},
		{name: "both radios were off, and come back on as it is renamed",
			before: bothRadiosOff,
			change: func(d *intent.Document) {
				switchRadioOn(d, "2g")
				switchRadioOn(d, "5g")
				renameHome(d)
			},
			ref: "aw:wifi:cfg:home:2g"},
		{name: "both radios were off, and it is renamed",
			before: bothRadiosOff, change: renameHome, ref: "aw:wifi:cfg:home:2g"},
		{name: "switched off as it is renamed",
			change: func(d *intent.Document) {
				switchGuestOff(d)
				renameGuest(d)
			},
			ref: "aw:wifi:cfg:guest:2g", also: "wifi-off"},
		{name: "both radios go off as it is renamed",
			change: func(d *intent.Document) {
				bothRadiosOff(d)
				renameHome(d)
			},
			ref: "aw:wifi:cfg:home:2g", also: "no-ssids"},
		{name: "the radio of its only band goes off as it is renamed",
			before: func(d *intent.Document) { d.Wifi.SSIDs[1].Bands = []string{"5g"} },
			change: func(d *intent.Document) {
				switchRadioOff(d, "5g")
				renameGuest(d)
			},
			ref: "aw:wifi:cfg:guest:5g", also: "radio-off"},
		{name: "the first network on its bands is switched off as it is renamed",
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[0].Enabled = &no
				renameGuest(d)
			},
			ref: "aw:wifi:cfg:guest:2g", also: "ssid-master-off"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if !planRenames(in.Plan, c.ref) {
				t.Fatalf("the plan does not rename %s: %+v", c.ref, in.Plan.Ops)
			}
			f := Predict(in)
			if got := ruleFindings(f, "wifi-reconnect"); got != nil {
				t.Errorf("wifi-reconnect = %q, want none (all: %+v)", got, f)
			}
			if c.also != "" && findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// TestPredictWifiReconnectWhileTheNetworkStaysOnTheAir: one band on the air
// is enough, before and after. A network on two bands that loses one radio in
// the change stays on the air on the other, so radio-off and wifi-reconnect
// both speak; one whose other radio was already off was on the air on the band
// left. Where the network was on the air comes from the router: the radio
// carried it until the change hands the radio to a network put before it, and
// it had a row of its own until the change removes the network that held the
// radio and gives the radio to it.
func TestPredictWifiReconnectWhileTheNetworkStaysOnTheAir(t *testing.T) {
	const (
		home  = "risky: the Wi-Fi network 'MyHome' would be renamed 'MyHome2'; every device on it would drop off until it is connected to 'MyHome2'"
		guest = "risky: the Wi-Fi network 'MyHome-Guest' would be renamed 'Guest2'; every device on it would drop off until it is connected to 'Guest2'"
	)
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		want, radioOff []string
	}{
		{name: "one of its two radios goes off as it is renamed",
			change: func(d *intent.Document) {
				switchRadioOff(d, "2g")
				d.Wifi.SSIDs[0].Name = "MyHome2"
			},
			want:     []string{home},
			radioOff: []string{"risky: the 2.4 GHz radio would be switched off; devices on 2.4 GHz that cannot move to 5 GHz would drop off"}},
		{name: "one of its two radios was already off, and it is renamed",
			before: func(d *intent.Document) { switchRadioOff(d, "2g") },
			change: func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "MyHome2" },
			want:   []string{home}},
		{name: "renamed as a network put before it takes the radios",
			change: func(d *intent.Document) {
				d.Wifi.SSIDs[0].Name = "MyHome2"
				d.Wifi.SSIDs = append([]intent.SSID{{Key: "iot", Name: "Things", Passphrase: "a long passphrase",
					Security: "wpa2", Network: "guest", Bands: []string{"2g", "5g"}}}, d.Wifi.SSIDs...)
			},
			want: []string{home}},
		{name: "renamed as it takes the radios from a network removed",
			change: func(d *intent.Document) {
				d.Wifi.SSIDs = d.Wifi.SSIDs[1:]
				d.Wifi.SSIDs[0].Name = "Guest2"
			},
			want: []string{guest}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := Predict(predictInputBetween(t, c.before, c.change))
			if diff := cmp.Diff(c.want, ruleFindings(f, "wifi-reconnect")); diff != "" {
				t.Errorf("wifi-reconnect (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(c.radioOff, ruleFindings(f, "radio-off")); diff != "" {
				t.Errorf("radio-off (-want +got):\n%s", diff)
			}
		})
	}
}
