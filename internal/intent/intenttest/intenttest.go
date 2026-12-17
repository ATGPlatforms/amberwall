// Package intenttest holds test-only helpers over intent documents. Import it
// only from _test.go files.
package intenttest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// Clone returns a deep copy of doc.
func Clone(t testing.TB, doc *intent.Document) *intent.Document {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out intent.Document
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

// Before returns doc with every state spec §1 renders by omission switched to
// its "set" side, plus the five synthetic rules stageRules lists. It fails t
// unless the result validates.
func Before(t testing.TB, doc *intent.Document) *intent.Document {
	t.Helper()
	d := Clone(t, doc)
	for i := range d.Wifi.SSIDs {
		d.Wifi.SSIDs[i].Hidden = true
	}
	for band, r := range d.Wifi.Radios {
		switch band {
		case "2g":
			r.Channel = "2437"
		case "5g":
			r.Channel = "5180"
		}
		r.TxPower = "17"
		d.Wifi.Radios[band] = r
	}
	d.Protect.LogHits = true
	d.DNS.BlockDNSBypass = true
	d.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "quad9"}
	for i := range d.Networks {
		if d.Networks[i].Kind == "main" {
			d.Networks[i].MDNSRelay = true
			break
		}
	}
	ensureDomain(&d.DNS.BlockedDomains, "m5b-subdomains.example")
	ensureDomain(&d.DNS.AllowedDomains, "m5b-allowed.example")
	for i := range d.DNS.BlockedDomains {
		d.DNS.BlockedDomains[i].IncludeSubdomains = true
	}
	for i := range d.DNS.AllowedDomains {
		d.DNS.AllowedDomains[i].IncludeSubdomains = true
	}
	d.WAN.IPv6 = intent.IPv6{Enabled: true, PrefixDelegation: true}
	d.Rules = append(d.Rules, stageRules(false)...)
	mustValidate(t, d)
	return d
}

// After returns doc with every one of Before's states flipped back. The same
// five rule keys exist, in their "after" form. It fails t unless the result
// validates.
func After(t testing.TB, doc *intent.Document) *intent.Document {
	t.Helper()
	d := Clone(t, doc)
	for i := range d.Wifi.SSIDs {
		d.Wifi.SSIDs[i].Hidden = false
	}
	for band, r := range d.Wifi.Radios {
		r.Channel, r.TxPower = "auto", "auto"
		d.Wifi.Radios[band] = r
	}
	d.Protect.LogHits = false
	d.DNS.BlockDNSBypass = true
	servers := []string{"9.9.9.9"}
	if doc.DNS.Upstream.Mode == "plain" {
		servers = append([]string(nil), doc.DNS.Upstream.Servers...)
	}
	d.DNS.Upstream = intent.Upstream{Mode: "plain", Servers: servers}
	for i := range d.Networks {
		d.Networks[i].MDNSRelay = false
	}
	ensureDomain(&d.DNS.BlockedDomains, "m5b-subdomains.example")
	ensureDomain(&d.DNS.AllowedDomains, "m5b-allowed.example")
	for i := range d.DNS.BlockedDomains {
		d.DNS.BlockedDomains[i].IncludeSubdomains = false
	}
	for i := range d.DNS.AllowedDomains {
		d.DNS.AllowedDomains[i].IncludeSubdomains = false
	}
	d.WAN.IPv6 = intent.IPv6{Enabled: true, PrefixDelegation: false}
	mainKey := ""
	for _, n := range d.Networks {
		if n.Kind == "main" {
			mainKey = n.Key
			break
		}
	}
	for i := range d.Wifi.SSIDs {
		d.Wifi.SSIDs[i].Network = mainKey
	}
	d.Rules = append(d.Rules, stageRules(true)...)
	mustValidate(t, d)
	return d
}

// stageRules returns the five synthetic rules, in their "before" form or,
// when after is true, their "after" form.
func stageRules(after bool) []intent.Rule {
	week := &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}
	mk := func(key string, target intent.Target, scope intent.Scope, sched *intent.RuleSchedule) intent.Rule {
		return intent.Rule{Key: key, Name: "M5b " + strings.TrimPrefix(key, "m5b-"), Enabled: true, Action: "block",
			Target: target, Scope: scope, Direction: "outbound", Schedule: sched}
	}
	all, kids := intent.Scope{Type: "all"}, intent.Scope{Type: "group", Ref: "kids"}
	if !after {
		return []intent.Rule{
			mk("m5b-time", intent.Target{Type: "port", Value: "8443", Protocol: "tcp"}, all, week),
			mk("m5b-port", intent.Target{Type: "port", Value: "8080", Protocol: "tcp"}, all, nil),
			mk("m5b-domain", intent.Target{Type: "domain", Value: "m5b-domain.example", IncludeSubdomains: true}, kids, nil),
			mk("m5b-scope", intent.Target{Type: "cidr", Value: "192.0.2.0/24"}, kids, nil),
			mk("m5b-everyone", intent.Target{Type: "domain", Value: "m5b-everyone.example", IncludeSubdomains: true}, all, week),
		}
	}
	return []intent.Rule{
		mk("m5b-time", intent.Target{Type: "port", Value: "8443", Protocol: "tcp"}, all, nil),
		mk("m5b-port", intent.Target{Type: "cidr", Value: "198.51.100.0/24"}, all, nil),
		mk("m5b-domain", intent.Target{Type: "cidr", Value: "203.0.113.0/24"}, kids, nil),
		mk("m5b-scope", intent.Target{Type: "cidr", Value: "192.0.2.0/24"}, all, nil),
		mk("m5b-everyone", intent.Target{Type: "domain", Value: "m5b-everyone.example"}, all, nil),
	}
}

// ensureDomain appends name to list unless it is already there.
func ensureDomain(list *[]intent.DomainRef, name string) {
	for _, d := range *list {
		if d.Domain == name {
			return
		}
	}
	*list = append(*list, intent.DomainRef{Domain: name})
}

func mustValidate(t testing.TB, d *intent.Document) {
	t.Helper()
	if problems := intent.Validate(d); len(problems) > 0 {
		t.Fatalf("stage does not validate: %+v", problems)
	}
}
