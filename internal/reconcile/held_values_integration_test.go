//go:build integration

package reconcile

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// M5c Task 40a (Ruling PW-39) — a change that hands a value RouterOS lets
// only one row hold from one row to another reaches the CHR through the
// ordinary apply, and the router reads back the new row alone. Before the
// fix the apply stopped on RouterOS's own refusal: "device already added as
// bridge port" for a port moved to another network. Each subtest starts from
// the fixture and puts it back.
//
// This file sorts before integration_test.go, so the suite runs it before
// TestManagedIntegrationSchedulerRestoreFires, which must run last.
func TestManagedIntegrationAHeldValueMovesToAnotherRow(t *testing.T) {
	rig := ensureManagedCHR(t)
	fixture := func(t *testing.T) *intent.Document {
		t.Helper()
		doc, err := intent.Load([]byte(rig.doc))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { restoreFixture(t, rig) })
		return doc
	}

	t.Run("a port moved to another network", func(t *testing.T) {
		doc := fixture(t)
		if len(doc.Networks) != 1 || !slices.Equal(doc.Networks[0].Ports, []string{"ether2"}) {
			t.Fatalf("chr-ci.yaml must have one network with the port ether2, got %+v", doc.Networks)
		}
		// A second network with no ports, for the port to move to. The
		// network screen edits the networks a household has; this one comes
		// from the document editor.
		addThingsNetwork(doc)
		applyDoc(t, rig, doc)
		settles(t, rig, doc)

		// The move, as the network screen makes it.
		movePort(doc, 0, 1, "ether2")
		p := applyDoc(t, rig, doc)
		if p.OpCount != 2 {
			t.Errorf("moving the port took %d operations, want its two rows: %v", p.OpCount, p.Ops)
		}
		ports := rowsByProp(t, rig, "interface/bridge/port", "comment", "comment", "interface", "pvid")
		row, ok := ports["aw:net:iot:port:ether2"]
		if !ok {
			t.Fatalf("no /interface/bridge/port row carries comment=aw:net:iot:port:ether2; the router has: %v", ports)
		}
		if row["interface"] != "ether2" || row["pvid"] != "30" {
			t.Errorf("aw:net:iot:port:ether2 = %+v, want interface=ether2 pvid=30", row)
		}
		if old, ok := ports["aw:net:main:port:ether2"]; ok {
			t.Errorf("ether2 is still on the main network as well: %+v", old)
		}
		t.Logf("the port as the router reports it: %+v", row)
		settles(t, rig, doc)
	})

	t.Run("a device on a bedtime given a new key", func(t *testing.T) {
		doc := fixture(t)
		d := doc.Device("rig-laptop")
		if d == nil || d.Schedule == nil || !d.Schedule.Enabled {
			t.Fatal("chr-ci.yaml must have rig-laptop, on a bedtime")
		}
		mac, addr := d.MAC, d.ReservedIP
		// Its lease keeps the address and the device, and its bedtime the
		// device: RouterOS refuses a second lease for either on one server,
		// and a second bedtime entry for the device.
		d.Key = "rig-laptop-2"
		for i := range doc.Rules {
			if doc.Rules[i].Scope.Type == "device" && doc.Rules[i].Scope.Ref == "rig-laptop" {
				doc.Rules[i].Scope.Ref = d.Key
			}
		}
		applyDoc(t, rig, doc)
		leases := rowsByProp(t, rig, "ip/dhcp-server/lease", "comment", "comment", "address", "mac-address")
		lease, ok := leases["aw:dev:rig-laptop-2:lease"]
		if !ok {
			t.Fatalf("no static lease carries comment=aw:dev:rig-laptop-2:lease; the router has: %v", leases)
		}
		if lease["address"] != addr || lease["mac-address"] != mac {
			t.Errorf("aw:dev:rig-laptop-2:lease = %+v, want address=%s mac-address=%s", lease, addr, mac)
		}
		if old, ok := leases["aw:dev:rig-laptop:lease"]; ok {
			t.Errorf("the old key's lease is still there: %+v", old)
		}
		devices := rowsByProp(t, rig, "ip/kid-control/device", "name", "name", "mac-address", "user")
		dev, ok := devices["rig-laptop-2"]
		if !ok {
			t.Fatalf("no bedtime device is named rig-laptop-2; the router has: %v", devices)
		}
		if dev["mac-address"] != mac || dev["user"] != "aw-kc-rig-laptop-2" {
			t.Errorf("bedtime device rig-laptop-2 = %+v, want mac-address=%s user=aw-kc-rig-laptop-2", dev, mac)
		}
		if old, ok := devices["rig-laptop"]; ok {
			t.Errorf("the old key's bedtime device is still there: %+v", old)
		}
		t.Logf("the lease and the bedtime device as the router reports them: %+v, %+v", lease, dev)
		settles(t, rig, doc)
	})

	t.Run("a blocked domain put on the allow list", func(t *testing.T) {
		doc := fixture(t)
		i := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-video-kids" })
		if i < 0 || doc.Rules[i].Target.Type != "domain" {
			t.Fatal("chr-ci.yaml must have the domain rule no-video-kids")
		}
		domain := doc.Rules[i].Target.Value
		// The allow list's entry and the rule's both forward the name to
		// the upstream, and RouterOS keys an entry by its name, its type and
		// its answer, so it refuses the second.
		doc.Rules = slices.Delete(doc.Rules, i, i+1)
		doc.DNS.AllowedDomains = append(doc.DNS.AllowedDomains, intent.DomainRef{Domain: domain, IncludeSubdomains: true})
		applyDoc(t, rig, doc)
		entries := rowsByProp(t, rig, "ip/dns/static", "comment", "comment", "name", "type", "forward-to")
		entry, ok := entries["aw:dns:allow:"+domain]
		if !ok {
			t.Fatalf("no /ip/dns/static entry carries comment=aw:dns:allow:%s; the router has: %v", domain, entries)
		}
		if entry["name"] != domain || entry["type"] != "FWD" || entry["forward-to"] != "aw-upstream" {
			t.Errorf("aw:dns:allow:%s = %+v, want name=%s type=FWD forward-to=aw-upstream", domain, entry, domain)
		}
		if old, ok := entries["aw:rule:no-video-kids:dns"]; ok {
			t.Errorf("the rule's entry is still there: %+v", old)
		}
		t.Logf("the entry as the router reports it: %+v", entry)
		settles(t, rig, doc)
	})
}

// A network port someone removed on the router and added again by hand, the
// same port on the same network, is taken over, ticked or not: the review is
// one line, the apply gives the hand row Amberwall's comment, and the router
// keeps the row it has. Before, the apply stopped on RouterOS's "device
// already added as bridge port", or, ticked, the review removed the row and
// added it again. Each subtest starts from the fixture and puts it back.
func TestManagedIntegrationAPortReAddedByHandIsTakenOver(t *testing.T) {
	rig := ensureManagedCHR(t)
	const comment = "aw:net:main:port:ether2"
	for _, tc := range []struct {
		name   string
		ticked bool
	}{{"unticked", false}, {"ticked", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			t.Cleanup(func() { restoreFixture(t, rig) })
			ours, err := rig.rest.Print(ctx, "interface/bridge/port",
				&routeros.PrintOptions{PropList: []string{".id"}, Query: []string{"comment=" + comment}})
			if err != nil {
				t.Fatal(err)
			}
			if len(ours) != 1 {
				t.Fatalf("the rig has %d rows %s, want one", len(ours), comment)
			}
			if err := rig.rest.Remove(ctx, "interface/bridge/port", ours[0][".id"]); err != nil {
				t.Fatal(err)
			}
			hand, err := rig.rest.Add(ctx, "interface/bridge/port", map[string]string{"bridge": "bridge", "interface": "ether2"})
			if err != nil {
				t.Fatal(err)
			}
			rep, err := rig.m.CheckDrift(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var summaries []string
			for _, it := range rep.Items {
				summaries = append(summaries, it.Summary)
			}
			want := []string{"network port ether2 on 'Lab' is missing from the router",
				"Someone added a network port outside Amberwall: ether2 on bridge"}
			if !slices.Equal(summaries, want) {
				t.Fatalf("drift = %q, want %q", summaries, want)
			}
			if _, err := rig.m.Reassert(ctx, "ci", tc.ticked); err != nil {
				t.Fatal(err)
			}
			p, err := rig.m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			const line = "Take over network port ether2 on 'Lab', which someone added on the router by hand"
			if len(p.Lines) != 1 || p.Lines[0].Kind != "set" || p.Lines[0].Text != line {
				t.Fatalf("review = %+v, want the one line %q", p.Lines, line)
			}
			if HasFatal(p.Findings) {
				t.Fatalf("findings = %+v, want none that blocks", p.Findings)
			}
			if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
				t.Fatalf("the take-over = %+v", state.Result)
			}
			rows, err := rig.rest.Print(ctx, "interface/bridge/port",
				&routeros.PrintOptions{PropList: []string{".id", "comment"}, Query: []string{"interface=ether2"}})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0][".id"] != hand || rows[0]["comment"] != comment {
				t.Errorf("ether2's bridge ports = %+v, want the hand row %s alone, with comment=%s", rows, hand, comment)
			}
			if rep, err := rig.m.CheckDrift(ctx); err != nil || len(rep.Items) != 0 {
				t.Errorf("drift after the take-over = %+v %v, want none", rep.Items, err)
			}
		})
	}
}
