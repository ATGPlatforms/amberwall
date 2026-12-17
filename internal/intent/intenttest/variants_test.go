package intenttest_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
)

func TestVariantsStartWithTheDocumentAndLeaveItAlone(t *testing.T) {
	doc := loadFixture(t, "hap-ax3-home")
	before := intenttest.Clone(t, doc)
	vs := intenttest.Variants(t, doc)
	if vs[0].Name != "base" || !reflect.DeepEqual(vs[0].Doc, before) {
		t.Errorf("the first variant is %q; want \"base\", equal to the fixture", vs[0].Name)
	}
	if !reflect.DeepEqual(doc, before) {
		t.Error("Variants changed the document it was given")
	}
	vs[1].Doc.Router.Identity = "changed"
	if vs[2].Doc.Router.Identity == "changed" || doc.Router.Identity == "changed" {
		t.Error("variants share memory with each other or with the fixture")
	}
}

func TestVariantNamesAreUniqueAndEnough(t *testing.T) {
	floors := map[string]int{"hap-ax3-home": 250, "rb5009-home": 220, "chr-ci": 220}
	for fixture, floor := range floors {
		vs := intenttest.Variants(t, loadFixture(t, fixture))
		names, rules := map[string]bool{}, 0
		for _, v := range vs {
			if names[v.Name] {
				t.Errorf("%s: two variants are named %q", fixture, v.Name)
			}
			names[v.Name] = true
			if strings.HasPrefix(v.Name, "rule ") {
				rules++
			}
		}
		if len(vs) < floor || rules != 168 {
			t.Errorf("%s: %d variants, %d of them rule variants; want at least %d, and exactly 168 (7 targets × 3 scopes × 2 schedules × 2 actions × on/off)",
				fixture, len(vs), rules, floor)
		}
	}
}

// ruleCombination names a variant's synthetic rule by every axis the rule
// variants cover, or "" when the variant has none.
func ruleCombination(d *intent.Document) string {
	for _, r := range d.Rules {
		if r.Key == "m5b-variant" {
			return fmt.Sprintf("%s/%s/%v %s scheduled=%v %s enabled=%v", r.Target.Type, r.Target.Protocol,
				r.Target.IncludeSubdomains, r.Scope.Type, r.Schedule != nil, r.Action, r.Enabled)
		}
	}
	return ""
}

func TestVariantsReachEveryAxis(t *testing.T) {
	base := loadFixture(t, "hap-ax3-home")
	vs := intenttest.Variants(t, base)
	ssid := func(d *intent.Document, key string) intent.SSID {
		for _, s := range d.Wifi.SSIDs {
			if s.Key == key {
				return s
			}
		}
		t.Fatalf("no wifi network %q", key)
		return intent.SSID{}
	}
	carries := func(d *intent.Document, band string) bool {
		for _, s := range d.Wifi.SSIDs {
			for _, b := range s.Bands {
				if b == band {
					return true
				}
			}
		}
		return false
	}
	axes := []struct {
		name  string
		holds func(d *intent.Document) bool
	}{
		{"IPv6 off", func(d *intent.Document) bool { return !d.WAN.IPv6.Enabled }},
		{"IPv6 on without prefix delegation", func(d *intent.Document) bool { return d.WAN.IPv6.Enabled && !d.WAN.IPv6.PrefixDelegation }},
		{"IPv6 on with prefix delegation", func(d *intent.Document) bool { return d.WAN.IPv6.Enabled && d.WAN.IPv6.PrefixDelegation }},
		{"hit logging off while bypass blocking is on", func(d *intent.Document) bool { return !d.Protect.LogHits && d.DNS.BlockDNSBypass }},
		{"hit logging on while bypass blocking is on", func(d *intent.Document) bool { return d.Protect.LogHits && d.DNS.BlockDNSBypass }},
		{"port-scan detection flipped", func(d *intent.Document) bool { return d.Protect.PortScanDetection != base.Protect.PortScanDetection }},
		{"DNS over HTTPS", func(d *intent.Document) bool { return d.DNS.Upstream.Mode == "doh" }},
		{"plain DNS", func(d *intent.Document) bool { return d.DNS.Upstream.Mode == "plain" }},
		{"every network relays mDNS", func(d *intent.Document) bool { return d.Networks[0].MDNSRelay && d.Networks[1].MDNSRelay }},
		{"subdomains flipped on a fixture's blocked domain", func(d *intent.Document) bool {
			return d.DNS.BlockedDomains[0].IncludeSubdomains != base.DNS.BlockedDomains[0].IncludeSubdomains
		}},
		{"PPPoE WAN", func(d *intent.Document) bool { return d.WAN.Type == "pppoe" }},
		{"static WAN", func(d *intent.Document) bool { return d.WAN.Type == "static" }},
		{"a device's pause flipped", func(d *intent.Document) bool { return d.Devices[0].Paused != base.Devices[0].Paused }},
		{"a device with no schedule", func(d *intent.Document) bool { return d.Devices[0].Schedule == nil }},
		{"a device's schedule naming a day twice", func(d *intent.Document) bool {
			s := d.Devices[0].Schedule
			return s != nil && s.Enabled && len(s.Allow["mon-sun"]) == 1 && len(s.Allow["mon-fri"]) == 1
		}},
		{"a hidden network", func(d *intent.Document) bool { return ssid(d, "home").Hidden }},
		{"a network switched off", func(d *intent.Document) bool { return !ssid(d, "home").IsEnabled() }},
		{"the guest Wi-Fi moved to the main network", func(d *intent.Document) bool { return ssid(d, "guest").Network == "main" }},
		{"the home Wi-Fi moved to the guest network", func(d *intent.Document) bool { return ssid(d, "home").Network == "guest" }},
		{"the 2.4 GHz radio off", func(d *intent.Document) bool { return !d.Wifi.Radios["2g"].Enabled && d.Wifi.Radios["5g"].Enabled }},
		{"every radio off", func(d *intent.Document) bool { return !d.Wifi.Radios["2g"].Enabled && !d.Wifi.Radios["5g"].Enabled }},
		{"no network on 5 GHz", func(d *intent.Document) bool { return !carries(d, "5g") }},
		{"no network on 2.4 GHz", func(d *intent.Document) bool { return !carries(d, "2g") }},
		{"a fixed 2.4 GHz channel", func(d *intent.Document) bool { return d.Wifi.Radios["2g"].Channel != "auto" }},
		{"a fixed 5 GHz channel", func(d *intent.Document) bool { return d.Wifi.Radios["5g"].Channel != "auto" }},
		{"a fixed 2.4 GHz power", func(d *intent.Document) bool { return d.Wifi.Radios["2g"].TxPower != "auto" }},
		{"a fixed 5 GHz power", func(d *intent.Document) bool { return d.Wifi.Radios["5g"].TxPower != "auto" }},
		{"5 GHz outside the United Kingdom", func(d *intent.Document) bool { return d.Wifi.Radios["5g"].Country != "United Kingdom" }},
		{"a band's first network changed", func(d *intent.Document) bool { return d.Wifi.SSIDs[0].Key != base.Wifi.SSIDs[0].Key }},
	}
	for _, axis := range axes {
		found := false
		for _, v := range vs {
			if axis.holds(v.Doc) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no variant reaches %s", axis.name)
		}
	}
	combos := map[string]bool{}
	for _, v := range vs {
		if c := ruleCombination(v.Doc); c != "" {
			combos[c] = true
		}
	}
	if len(combos) != 168 {
		t.Errorf("the rule variants reach %d distinct combinations; want 168", len(combos))
	}
}
