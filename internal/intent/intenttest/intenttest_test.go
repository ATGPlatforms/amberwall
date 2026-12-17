package intenttest_test

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
)

var fixtures = []string{"hap-ax3-home", "rb5009-home", "chr-ci"}

func loadFixture(t *testing.T, name string) *intent.Document {
	t.Helper()
	data, err := os.ReadFile("../testdata/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

var (
	week = &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}
	all  = intent.Scope{Type: "all"}
	kids = intent.Scope{Type: "group", Ref: "kids"}
)

func stageRule(key, name string, target intent.Target, scope intent.Scope, sched *intent.RuleSchedule) intent.Rule {
	return intent.Rule{Key: key, Name: name, Enabled: true, Action: "block", Target: target, Scope: scope,
		Direction: "outbound", Schedule: sched}
}

// checkRules fails t unless each of want is in d exactly once, as written.
func checkRules(t *testing.T, d *intent.Document, want []intent.Rule) {
	t.Helper()
	for _, w := range want {
		var got []intent.Rule
		for _, r := range d.Rules {
			if r.Key == w.Key {
				got = append(got, r)
			}
		}
		if len(got) != 1 || !reflect.DeepEqual(got[0], w) {
			t.Errorf("rule %s: got %+v, want exactly %+v", w.Key, got, w)
		}
	}
}

func TestCloneIsDeep(t *testing.T) {
	doc := loadFixture(t, "hap-ax3-home")
	on := true
	doc.Wifi.SSIDs[0].Enabled = &on
	c := intenttest.Clone(t, doc)
	c.Wifi.SSIDs[0].Hidden = true
	c.Networks[0].MDNSRelay = true
	c.Rules[0].Scope.Ref = "someone-else"
	*c.Wifi.SSIDs[0].Enabled = false
	if doc.Wifi.SSIDs[0].Hidden {
		t.Error("hiding the clone's first SSID hid the original's")
	}
	if doc.Networks[0].MDNSRelay {
		t.Error("the clone's first network relaying mDNS made the original's relay it")
	}
	if doc.Rules[0].Scope.Ref != "kids" {
		t.Errorf("the clone's first rule's scope moved the original's to %q", doc.Rules[0].Scope.Ref)
	}
	if !*doc.Wifi.SSIDs[0].Enabled {
		t.Error("switching off the clone's first SSID switched off the original's")
	}
}

func TestBeforeAndAfterValidateForEveryFixture(t *testing.T) {
	visited := 0
	for _, fx := range fixtures {
		visited++
		t.Run(fx, func(t *testing.T) {
			base := loadFixture(t, fx)
			if problems := intent.Validate(intenttest.Before(t, base)); len(problems) > 0 {
				t.Errorf("before: %+v", problems)
			}
			if problems := intent.Validate(intenttest.After(t, base)); len(problems) > 0 {
				t.Errorf("after: %+v", problems)
			}
		})
	}
	if visited != 3 {
		t.Fatalf("visited %d fixtures, want 3", visited)
	}
}

func TestBeforeSetsEveryOmittedState(t *testing.T) {
	d := intenttest.Before(t, loadFixture(t, "hap-ax3-home"))
	for _, s := range d.Wifi.SSIDs {
		if !s.Hidden {
			t.Errorf("SSID %s is not hidden", s.Key)
		}
	}
	if got := d.Wifi.Radios["2g"].Channel; got != "2437" {
		t.Errorf("2g channel = %q, want 2437", got)
	}
	if got := d.Wifi.Radios["5g"].Channel; got != "5180" {
		t.Errorf("5g channel = %q, want 5180", got)
	}
	for _, band := range []string{"2g", "5g"} {
		if got := d.Wifi.Radios[band].TxPower; got != "17" {
			t.Errorf("%s txPower = %q, want 17", band, got)
		}
	}
	if !d.Protect.LogHits {
		t.Error("hit logging is off")
	}
	if !d.DNS.BlockDNSBypass {
		t.Error("DNS bypass blocking is off")
	}
	if want := (intent.Upstream{Mode: "doh", Provider: "quad9"}); !reflect.DeepEqual(d.DNS.Upstream, want) {
		t.Errorf("upstream = %+v, want %+v", d.DNS.Upstream, want)
	}
	for _, n := range d.Networks {
		if n.MDNSRelay != (n.Kind == "main") {
			t.Errorf("network %s (%s) relays mDNS: %v", n.Key, n.Kind, n.MDNSRelay)
		}
	}
	for _, list := range []struct {
		name    string
		domains []intent.DomainRef
		added   string
	}{
		{"blocked", d.DNS.BlockedDomains, "m5b-subdomains.example"},
		{"allowed", d.DNS.AllowedDomains, "m5b-allowed.example"},
	} {
		if !slices.ContainsFunc(list.domains, func(r intent.DomainRef) bool { return r.Domain == list.added }) {
			t.Errorf("the %s domains lack %s", list.name, list.added)
		}
		for _, r := range list.domains {
			if !r.IncludeSubdomains {
				t.Errorf("%s domain %s does not include its subdomains", list.name, r.Domain)
			}
		}
	}
	if want := (intent.IPv6{Enabled: true, PrefixDelegation: true}); d.WAN.IPv6 != want {
		t.Errorf("IPv6 = %+v, want %+v", d.WAN.IPv6, want)
	}
	checkRules(t, d, []intent.Rule{
		stageRule("m5b-time", "M5b time", intent.Target{Type: "port", Value: "8443", Protocol: "tcp"}, all, week),
		stageRule("m5b-port", "M5b port", intent.Target{Type: "port", Value: "8080", Protocol: "tcp"}, all, nil),
		stageRule("m5b-domain", "M5b domain",
			intent.Target{Type: "domain", Value: "m5b-domain.example", IncludeSubdomains: true}, kids, nil),
		stageRule("m5b-scope", "M5b scope", intent.Target{Type: "cidr", Value: "192.0.2.0/24"}, kids, nil),
		stageRule("m5b-everyone", "M5b everyone",
			intent.Target{Type: "domain", Value: "m5b-everyone.example", IncludeSubdomains: true}, all, week),
	})
}

// TestAfterFlipsEveryOmittedState starts After from Before's household with
// Before's five rules taken out, so each assertion sees After change a state
// rather than inherit it from the fixture.
func TestAfterFlipsEveryOmittedState(t *testing.T) {
	src := intenttest.Before(t, loadFixture(t, "hap-ax3-home"))
	src.Rules = slices.DeleteFunc(src.Rules, func(r intent.Rule) bool { return strings.HasPrefix(r.Key, "m5b-") })
	d := intenttest.After(t, src)
	for _, s := range d.Wifi.SSIDs {
		if s.Hidden {
			t.Errorf("SSID %s is still hidden", s.Key)
		}
		if s.Network != "main" {
			t.Errorf("SSID %s is on network %q, want main", s.Key, s.Network)
		}
	}
	for band, r := range d.Wifi.Radios {
		if r.Channel != "auto" || r.TxPower != "auto" {
			t.Errorf("%s radio: channel %q, txPower %q; want auto and auto", band, r.Channel, r.TxPower)
		}
	}
	if d.Protect.LogHits {
		t.Error("hit logging is still on")
	}
	if !d.DNS.BlockDNSBypass {
		t.Error("DNS bypass blocking is off: its rows are where hit logging shows")
	}
	if want := (intent.Upstream{Mode: "plain", Servers: []string{"9.9.9.9"}}); !reflect.DeepEqual(d.DNS.Upstream, want) {
		t.Errorf("upstream = %+v, want %+v", d.DNS.Upstream, want)
	}
	for _, n := range d.Networks {
		if n.MDNSRelay {
			t.Errorf("network %s still relays mDNS", n.Key)
		}
	}
	for _, list := range []struct {
		name    string
		domains []intent.DomainRef
		added   string
	}{
		{"blocked", d.DNS.BlockedDomains, "m5b-subdomains.example"},
		{"allowed", d.DNS.AllowedDomains, "m5b-allowed.example"},
	} {
		if !slices.ContainsFunc(list.domains, func(r intent.DomainRef) bool { return r.Domain == list.added }) {
			t.Errorf("the %s domains lack %s", list.name, list.added)
		}
		for _, r := range list.domains {
			if r.IncludeSubdomains {
				t.Errorf("%s domain %s still includes its subdomains", list.name, r.Domain)
			}
		}
	}
	if want := (intent.IPv6{Enabled: true, PrefixDelegation: false}); d.WAN.IPv6 != want {
		t.Errorf("IPv6 = %+v, want %+v", d.WAN.IPv6, want)
	}
	checkRules(t, d, []intent.Rule{
		stageRule("m5b-time", "M5b time", intent.Target{Type: "port", Value: "8443", Protocol: "tcp"}, all, nil),
		stageRule("m5b-port", "M5b port", intent.Target{Type: "cidr", Value: "198.51.100.0/24"}, all, nil),
		stageRule("m5b-domain", "M5b domain", intent.Target{Type: "cidr", Value: "203.0.113.0/24"}, kids, nil),
		stageRule("m5b-scope", "M5b scope", intent.Target{Type: "cidr", Value: "192.0.2.0/24"}, all, nil),
		stageRule("m5b-everyone", "M5b everyone", intent.Target{Type: "domain", Value: "m5b-everyone.example"}, all, nil),
	})

	// A plain upstream keeps its own servers.
	plain := intenttest.After(t, loadFixture(t, "chr-ci"))
	if want := (intent.Upstream{Mode: "plain", Servers: []string{"10.0.2.3"}}); !reflect.DeepEqual(plain.DNS.Upstream, want) {
		t.Errorf("chr-ci upstream = %+v, want %+v", plain.DNS.Upstream, want)
	}
}

func TestBeforeAndAfterCarryTheSameRuleKeys(t *testing.T) {
	keys := []string{"m5b-time", "m5b-port", "m5b-domain", "m5b-scope", "m5b-everyone"}
	for _, fx := range fixtures {
		base := loadFixture(t, fx)
		for _, stage := range []struct {
			name string
			doc  *intent.Document
		}{{"before", intenttest.Before(t, base)}, {"after", intenttest.After(t, base)}} {
			for _, key := range keys {
				n := 0
				for _, r := range stage.doc.Rules {
					if r.Key == key {
						n++
					}
				}
				if n != 1 {
					t.Errorf("%s %s: rule %s appears %d times, want once", fx, stage.name, key, n)
				}
			}
		}
	}
}
