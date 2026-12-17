package reconcile

import (
	"context"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestTheNetworkScreenRefusesASubnetWrittenFromItsGateway is spec §2.1 at a
// writer, for this task's rules: a subnet typed with host bits is refused in
// its own sentence, which gives the form to type, and the pending change is
// left as it was.
func TestTheNetworkScreenRefusesASubnetWrittenFromItsGateway(t *testing.T) {
	m, st, f := managedManager(t)
	was := untouchedNow(t, st, f)
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", Subnet: strptr("192.168.20.1/24")}})
	want := intent.Problem{Path: "networks[guest].subnet", Rule: "network-subnet-host-bits",
		Message: "The subnet of 'Guests' must be written from its first address, as 192.168.20.0/24, not '192.168.20.1/24'."}
	if problems := refusalOf(t, err); !hasProblem(problems, want) {
		t.Errorf("problems = %#v, want %#v among them", problems, want)
	}
	if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
		t.Error("the refused write changed the pending change")
	}
}

// TestAWriteBesideAStoredSubnetWithHostBitsIsSaved is ⚑7 at a writer: a
// subnet saved with host bits before this task's rules is not the write's
// problem. Renaming its network on the Network screen is saved, and the
// subnet is kept as it was stored.
func TestAWriteBesideAStoredSubnetWithHostBitsIsSaved(t *testing.T) {
	m, st, _ := managedManager(t)
	plantDraft(t, m, st, func(d *intent.Document) { d.Network("guest").Subnet = "192.168.20.1/24" })
	stored := parkedDoc(t, st)
	if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == "network-subnet-host-bits" }) {
		t.Fatal("the stored subnet draws no network-subnet-host-bits, so the test proves nothing")
	}
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", Name: strptr("Guests 2")}})
	if err != nil {
		t.Fatalf("err = %v, want the change saved beside the subnet it started with", err)
	}
	saved := parkedDoc(t, st)
	if n := saved.Network("guest"); n.Name != "Guests 2" || n.Subnet != "192.168.20.1/24" {
		t.Errorf("guest = %q, %q; want the new name and the subnet as it was stored", n.Name, n.Subnet)
	}
}

// TestTheNetworkScreenRefusesAGatewayOnTheNetworkAddress: a gateway typed
// on its subnet's first address is refused in its own sentence, and the
// pending change is left as it was.
func TestTheNetworkScreenRefusesAGatewayOnTheNetworkAddress(t *testing.T) {
	m, st, f := managedManager(t)
	was := untouchedNow(t, st, f)
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", Gateway: strptr("192.168.20.0")}})
	want := intent.Problem{Path: "networks[guest].gateway", Rule: "network-gateway-reserved",
		Message: "The gateway of 'Guests' can't be '192.168.20.0': nothing on a network can use its first or last address."}
	if problems := refusalOf(t, err); !hasProblem(problems, want) {
		t.Errorf("problems = %#v, want %#v among them", problems, want)
	}
	if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
		t.Error("the refused write changed the pending change")
	}
}

// TestAWriteBesideAStoredGatewayOnTheNetworkAddressIsSaved: a gateway saved
// on its subnet's first address before the reserved-address rules still
// loads, and is not the write's problem. Renaming its network on the Network
// screen is saved, and the gateway is kept as it was stored.
func TestAWriteBesideAStoredGatewayOnTheNetworkAddressIsSaved(t *testing.T) {
	m, st, _ := managedManager(t)
	plantDraft(t, m, st, func(d *intent.Document) { d.Network("guest").Gateway = "192.168.20.0" })
	stored := parkedDoc(t, st)
	if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == "network-gateway-reserved" }) {
		t.Fatal("the stored gateway draws no network-gateway-reserved, so the test proves nothing")
	}
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", Name: strptr("Guests 2")}})
	if err != nil {
		t.Fatalf("err = %v, want the change saved beside the gateway it started with", err)
	}
	saved := parkedDoc(t, st)
	if n := saved.Network("guest"); n.Name != "Guests 2" || n.Gateway != "192.168.20.0" {
		t.Errorf("guest = %q, %q; want the new name and the gateway as it was stored", n.Name, n.Gateway)
	}
}

// TestAWriteBesideAStoredRuleRangeWithHostBitsIsSaved is ⚑7 at the Rules
// screen, which can save a rule's range: a range saved with host bits before
// this task's rules is not the write's problem. Renaming its rule is saved,
// and the range is kept as it was stored.
func TestAWriteBesideAStoredRuleRangeWithHostBitsIsSaved(t *testing.T) {
	m, st, _ := managedManager(t)
	plantDraft(t, m, st, func(d *intent.Document) { d.Rules[0].Target = intent.Target{Type: "cidr", Value: "10.1.2.3/8"} })
	stored := parkedDoc(t, st)
	if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == "rule-range-host-bits" }) {
		t.Fatal("the stored range draws no rule-range-host-bits, so the test proves nothing")
	}
	_, _, err := m.PatchRules(context.Background(), "ajay", RulesPatch{Rule: &RulePatch{Key: "no-tiktok-kids", Name: strptr("No TikTok for kids 2")}})
	if err != nil {
		t.Fatalf("err = %v, want the change saved beside the range it started with", err)
	}
	saved := parkedDoc(t, st)
	if r := saved.Rules[0]; r.Name != "No TikTok for kids 2" || r.Target.Value != "10.1.2.3/8" {
		t.Errorf("rule = %q, %q; want the new name and the range as it was stored", r.Name, r.Target.Value)
	}
}

// TestAWriteBesideAStoredLookupServerWithAZoneIsSaved is ⚑7 at the Protect
// screen, which can save a lookup server: a server saved with a zone before
// this task's rules is not the write's problem. A server put in front of it
// is saved, and the stored one is kept as it was.
func TestAWriteBesideAStoredLookupServerWithAZoneIsSaved(t *testing.T) {
	m, st, _ := managedManager(t)
	plantDraft(t, m, st, func(d *intent.Document) {
		d.DNS.Upstream = intent.Upstream{Mode: "plain", Servers: []string{"fe80::1%ether1"}}
	})
	stored := parkedDoc(t, st)
	if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == "dns-server-zone" }) {
		t.Fatal("the stored server draws no dns-server-zone, so the test proves nothing")
	}
	servers := []string{"9.9.9.9", "fe80::1%ether1"}
	_, err := m.PatchProtect(context.Background(), "ajay", ProtectPatch{Upstream: &UpstreamPatch{Mode: strptr("plain"), Servers: &servers}})
	if err != nil {
		t.Fatalf("err = %v, want the change saved beside the server it started with", err)
	}
	if got := parkedDoc(t, st).DNS.Upstream.Servers; !slices.Equal(got, servers) {
		t.Errorf("servers = %q, want %q: the new one in front of the one as it was stored", got, servers)
	}
}
