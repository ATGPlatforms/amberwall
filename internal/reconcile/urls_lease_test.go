package reconcile

import (
	"context"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestTheNetworkScreenRefusesALeaseTimeWithASpaceAfterIt is spec §2.1 at a
// writer, for this task's rules, and Review Focus 5: a lease time typed with
// a space after it is refused in its own sentence, quoted as typed, and the
// pending change is left as it was.
func TestTheNetworkScreenRefusesALeaseTimeWithASpaceAfterIt(t *testing.T) {
	m, st, f := managedManager(t)
	was := untouchedNow(t, st, f)
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", LeaseTime: strptr("1d ")}})
	want := intent.Problem{Path: "networks[guest].dhcp.leaseTime", Rule: "lease-time-form",
		Message: "The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not '1d '."}
	if problems := refusalOf(t, err); !hasProblem(problems, want) {
		t.Errorf("problems = %#v, want %#v among them", problems, want)
	}
	if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
		t.Error("the refused write changed the pending change")
	}
}

// TestAWriteBesideAStoredLeaseTimeOrBlocklistAddressIsSaved is ⚑7 at the
// screens that edit these values: a lease time or a blocklist's address
// saved before this task's rules is not the write's problem. A save on the
// same screen is saved, and the value is kept as it was stored.
func TestAWriteBesideAStoredLeaseTimeOrBlocklistAddressIsSaved(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		plant func(d *intent.Document)
		rule  string
		write func(m *Manager) error
		kept  func(d intent.Document) bool
	}{
		{"the Network screen, beside a lease time with a space after it",
			func(d *intent.Document) { d.Network("guest").DHCP.LeaseTime = "1d " }, "lease-time-form",
			func(m *Manager) error {
				_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", Name: strptr("Guests 2")}})
				return err
			}, func(d intent.Document) bool {
				n := d.Network("guest")
				return n.Name == "Guests 2" && n.DHCP.LeaseTime == "1d "
			}},
		{"the Protect screen, beside a blocklist address with a space in it",
			func(d *intent.Document) { d.DNS.Adlists[0].URL = "https://lists.example.net/family .txt" }, "blocklist-url-space",
			func(m *Manager) error {
				_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Threats: &ThreatsPatch{LogHits: boolptr(false)}})
				return err
			}, func(d intent.Document) bool {
				return !d.Protect.LogHits && d.DNS.Adlists[0].URL == "https://lists.example.net/family .txt"
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			plantDraft(t, m, st, c.plant)
			stored := parkedDoc(t, st)
			if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == c.rule }) {
				t.Fatalf("the stored value draws no %s, so the row proves nothing", c.rule)
			}
			if err := c.write(m); err != nil {
				t.Fatalf("err = %v, want the change saved beside the value it started with", err)
			}
			if !c.kept(parkedDoc(t, st)) {
				t.Error("the saved change lost the write, or the value it started with")
			}
		})
	}
}
