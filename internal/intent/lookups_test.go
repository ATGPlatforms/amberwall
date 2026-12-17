package intent

import (
	"slices"
	"testing"
)

// TestARulesLookupRowIsTheRenderersChoice is the renderer's three answers
// for a rule's DNS row (render/firewall.go's rule, M5b spec §4.1, §4.2), one
// row per term of the refusal's condition: a block, for everyone, with no
// schedule. Every other domain rule forwards, and a rule on anything but a
// domain has no lookup row at all. Enabled is not part of the answer: the
// callers check it.
func TestARulesLookupRowIsTheRenderersChoice(t *testing.T) {
	domain := Target{Type: "domain", Value: "example.net", IncludeSubdomains: true}
	weekdays := &RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}
	for _, c := range []struct {
		name string
		rule Rule
		want string
	}{
		{"a block for everyone, all day", Rule{Action: "block", Target: domain, Scope: Scope{Type: "all"}}, LookupRefuse},
		{"the same block switched off", Rule{Action: "block", Target: domain, Scope: Scope{Type: "all"}, Enabled: false}, LookupRefuse},
		{"a block for everyone, on a schedule", Rule{Action: "block", Target: domain, Scope: Scope{Type: "all"}, Schedule: weekdays}, LookupForward},
		{"a block for a group", Rule{Action: "block", Target: domain, Scope: Scope{Type: "group", Ref: "kids"}}, LookupForward},
		{"a block for one device", Rule{Action: "block", Target: domain, Scope: Scope{Type: "device", Ref: "tims-laptop"}}, LookupForward},
		{"an allow for everyone, all day", Rule{Action: "allow", Target: domain, Scope: Scope{Type: "all"}}, LookupForward},
		{"a block on an address", Rule{Action: "block", Target: Target{Type: "ip", Value: "203.0.113.9"}, Scope: Scope{Type: "all"}}, ""},
		{"a block on a port", Rule{Action: "block", Target: Target{Type: "port", Value: "23", Protocol: "tcp"}, Scope: Scope{Type: "all"}}, ""},
	} {
		if got := c.rule.LookupRow(); got != c.want {
			t.Errorf("%s: LookupRow() = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestPrivateRelayRowsLeaveAListedNameToTheHousehold is the one answer the
// renderer's rows and the lookup log's verdicts both read (finding 33): no
// relay row while "Send every lookup through the router" is off, and none
// for a name the household lists exactly — blocked, it already renders an
// NXDOMAIN entry of its own; allowed, an NXDOMAIN beside their FWD row would
// conflict, and their allow is their choice to make. Only an exact name
// counts: the IncludeSubdomains flag plays no part.
func TestPrivateRelayRowsLeaveAListedNameToTheHousehold(t *testing.T) {
	visited := 0
	for _, c := range []struct {
		why              string
		force            bool
		blocked, allowed []DomainRef
		want             []string
	}{
		{"the switch is off: no relay row at all", false, nil, nil, nil},
		{"the switch is on: both names, in Apple's order", true, nil, nil,
			[]string{"mask.icloud.com", "mask-h2.icloud.com"}},
		{"a blocked exact name keeps its own row", true,
			[]DomainRef{{Domain: "mask.icloud.com"}}, nil, []string{"mask-h2.icloud.com"}},
		{"an allowed exact name keeps its own row", true,
			nil, []DomainRef{{Domain: "mask-h2.icloud.com"}}, []string{"mask.icloud.com"}},
		{"a parent with subdomains on is not an exact name: both rows", true,
			nil, []DomainRef{{Domain: "icloud.com", IncludeSubdomains: true}},
			[]string{"mask.icloud.com", "mask-h2.icloud.com"}},
		{"the subdomain flag plays no part on a blocked exact name", true,
			[]DomainRef{{Domain: "mask.icloud.com", IncludeSubdomains: true}}, nil,
			[]string{"mask-h2.icloud.com"}},
	} {
		visited++
		d := DNS{ForceLocalDNS: c.force, BlockedDomains: c.blocked, AllowedDomains: c.allowed}
		if got := d.PrivateRelayRows(); !slices.Equal(got, c.want) {
			t.Errorf("%s: PrivateRelayRows() = %q, want %q", c.why, got, c.want)
		}
	}
	if visited < 6 {
		t.Fatalf("only %d rows visited, want at least 6", visited)
	}
}
