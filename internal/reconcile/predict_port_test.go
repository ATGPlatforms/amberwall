package reconcile

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// The rules that warn about devices plugged into a network port the change
// takes off its network, or moves to another (M5c spec §4.2). They read the
// plan, never the document alone, so every change they warn about is also
// tested applied again to a router that already has it.

// dropPort takes port off the network at index i in d.
func dropPort(d *intent.Document, i int, port string) {
	n := &d.Networks[i]
	kept := []string{}
	for _, p := range n.Ports {
		if p != port {
			kept = append(kept, p)
		}
	}
	n.Ports = kept
}

// movePort moves port from the network at index from to the one at index to.
func movePort(d *intent.Document, from, to int, port string) {
	dropPort(d, from, port)
	d.Networks[to].Ports = append(d.Networks[to].Ports, port)
}

// TestPredictPortWarningsNameThePort: a port taken off its network warns
// port-removed, and a port the same change puts on another network warns
// port-moved instead, naming the network it moves to. A removal pairs only
// with the same port added elsewhere. They are warnings about other devices,
// so Strict never promotes them (M5c spec §4.1). The same change applied
// again, to a router that already has it, raises nothing: the rules read the
// plan, not the document (§4.2).
func TestPredictPortWarningsNameThePort(t *testing.T) {
	const (
		ether4Removed = "risky: the network port ether4 would no longer be on any network; anything plugged into it would drop off"
		ether5Removed = "risky: the network port ether5 would no longer be on any network; anything plugged into it would drop off"
		ether5ToGuest = "risky: the network port ether5 would move to 'Guests'; anything plugged into it would drop off until it reconnects there"
	)
	takeOffWhileAnotherMoves := func(d *intent.Document) {
		dropPort(d, 0, "ether4")
		movePort(d, 0, 1, "ether5")
	}
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		rule           string
		want           []string
	}{
		{name: "a port taken off its network", rule: "port-removed",
			change: func(d *intent.Document) { dropPort(d, 0, "ether4") },
			want:   []string{ether4Removed}},
		{name: "two ports taken off", rule: "port-removed",
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				dropPort(d, 0, "ether5")
			},
			want: []string{ether4Removed, ether5Removed}},
		{name: "a network removed with its port", rule: "port-removed",
			before: func(d *intent.Document) {
				addThingsNetwork(d)
				movePort(d, 0, 2, "ether5")
			},
			change: func(d *intent.Document) { d.Networks = d.Networks[:2] },
			want:   []string{ether5Removed}},
		{name: "a port taken off while another port is added elsewhere", rule: "port-removed",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				d.Networks[1].Ports = append(d.Networks[1].Ports, "ether5")
			},
			want: []string{ether4Removed}},
		{name: "a port taken off while another moves: the one taken off", rule: "port-removed",
			change: takeOffWhileAnotherMoves, want: []string{ether4Removed}},
		{name: "a port taken off while another moves: the one that moves", rule: "port-moved",
			change: takeOffWhileAnotherMoves, want: []string{ether5ToGuest}},
		{name: "a port moved to the guest network", rule: "port-moved",
			change: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			want:   []string{ether5ToGuest}},
		{name: "a port moved to a network added in the same change", rule: "port-moved",
			change: func(d *intent.Document) {
				addThingsNetwork(d)
				movePort(d, 0, 2, "ether5")
			},
			want: []string{"risky: the network port ether5 would move to 'Things'; anything plugged into it would drop off until it reconnects there"}},
		{name: "a port moved back to the main network", rule: "port-moved",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) { movePort(d, 1, 0, "ether5") },
			want:   []string{"risky: the network port ether5 would move to 'Home'; anything plugged into it would drop off until it reconnects there"}},
		{name: "two ports swap networks", rule: "port-moved",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) {
				movePort(d, 1, 0, "ether5")
				movePort(d, 0, 1, "ether4")
			},
			want: []string{
				"risky: the network port ether4 would move to 'Guests'; anything plugged into it would drop off until it reconnects there",
				"risky: the network port ether5 would move to 'Home'; anything plugged into it would drop off until it reconnects there",
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff(c.want, ruleFindings(f, c.rule)); diff != "" {
					t.Errorf("Strict=%v: %s (-want +got):\n%s", strict, c.rule, diff)
				}
			}
			done := func(d *intent.Document) {
				if c.before != nil {
					c.before(d)
				}
				c.change(d)
			}
			again := predictInputBetween(t, done, nil)
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			if got := ruleFindings(Predict(again), c.rule); got != nil {
				t.Errorf("applied again: %s = %q, want none", c.rule, got)
			}
		})
	}
}

// TestPredictPortWarningsNeedTheirTrigger: each row keeps the plan touching a
// network's port row, without the rule's condition, so the rule stays silent.
// A moved port is not also taken off; a port taken off is not moved, even
// when another port is added elsewhere in the same change; a network's VLAN
// changing re-tags its ports but keeps them on it; and a port added is new,
// so nothing is plugged into it on its network yet.
func TestPredictPortWarningsNeedTheirTrigger(t *testing.T) {
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		silent         []string
		kind           OpKind // the plan still does this to ref
		ref            string
		also           string // a rule the change does raise, or ""
	}{
		{name: "a moved port is not also taken off",
			change: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			silent: []string{"port-removed"}, kind: OpRemove, ref: "aw:net:main:port:ether5", also: "port-moved"},
		{name: "a port taken off is not moved",
			change: func(d *intent.Document) { dropPort(d, 0, "ether4") },
			silent: []string{"port-moved"}, kind: OpRemove, ref: "aw:net:main:port:ether4", also: "port-removed"},
		{name: "another port added elsewhere is not where it went",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) {
				dropPort(d, 0, "ether4")
				d.Networks[1].Ports = append(d.Networks[1].Ports, "ether5")
			},
			silent: []string{"port-moved"}, kind: OpAdd, ref: "aw:net:guest:port:ether5", also: "port-removed"},
		{name: "a network's VLAN changes",
			before: func(d *intent.Document) { movePort(d, 0, 1, "ether5") },
			change: func(d *intent.Document) { d.Networks[1].VLAN = 25 },
			silent: []string{"port-removed", "port-moved"}, kind: OpSet, ref: "aw:net:guest:port:ether5"},
		{name: "a port added",
			before: func(d *intent.Document) { dropPort(d, 0, "ether5") },
			change: func(d *intent.Document) { d.Networks[0].Ports = append(d.Networks[0].Ports, "ether5") },
			silent: []string{"port-removed", "port-moved"}, kind: OpAdd, ref: "aw:net:main:port:ether5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan does not %s %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			f := Predict(in)
			for _, rule := range c.silent {
				if got := ruleFindings(f, rule); got != nil {
					t.Errorf("%s = %q, want none (all: %+v)", rule, got, f)
				}
			}
			if c.also != "" && findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// handMadePort is the router with a network port someone added outside
// Amberwall: ether5 is on no network in the settings, and on the bridge, the
// main network's, by hand. Its row has no aw:net: ref, only its interface.
func handMadePort(t *testing.T) PredictInput {
	t.Helper()
	in := predictInputBetween(t, func(d *intent.Document) { dropPort(d, 0, "ether5") }, nil)
	addHandMade(t, &in, "/interface/bridge/port", routeros.Object{".id": "*hand", "bridge": "bridge", "interface": "ether5"})
	return in
}

// TestPredictReadsThePortOfANetworkPortSomeoneAdded: host-port and
// port-removed read the port of a network port row someone added outside
// Amberwall from its interface (launch-safety spec O4). Putting the router
// back with "Also remove anything that was added" ticked removes the row,
// and the port leaves its network: refused when the Amberwall computer is
// plugged into it, and a warning naming the devices behind it either way. It
// is the computer's own port that blocks, not another one.
func TestPredictReadsThePortOfANetworkPortSomeoneAdded(t *testing.T) {
	const (
		refused = "fatal: this change is refused: the Amberwall computer is plugged into the network port ether5, which would no longer be on any network, so Amberwall would lose its connection to the router. Plug it into another port on 'Home' first."
		removed = "risky: the network port ether5 would no longer be on any network; anything plugged into it would drop off"
	)
	cases := []struct {
		name     string
		hostPort string
		hostWant []string // host-port
	}{
		{name: "the Amberwall computer's port", hostPort: "ether5", hostWant: []string{refused}},
		{name: "another port", hostPort: "ether3"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := handMadePort(t)
			reassertRemovingAdditions(t, &in)
			if !planRemovesRow(in.Plan, "/interface/bridge/port", "*hand") {
				t.Fatalf("the plan does not remove the network port someone added: %+v", in.Plan.Ops)
			}
			in.Host = HostAttachment{Port: c.hostPort}
			in.Wired = []WiredDevice{{ID: 7, Name: "Printer", Port: "ether5"}, {ID: 8, Name: "Television", Port: "ether3"}}
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				f := Predict(in)
				if diff := cmp.Diff(c.hostWant, ruleFindings(f, "host-port")); diff != "" {
					t.Errorf("Strict=%v: host-port (-want +got):\n%s", strict, diff)
				}
				if diff := cmp.Diff([]string{removed}, ruleFindings(f, "port-removed")); diff != "" {
					t.Errorf("Strict=%v: port-removed (-want +got):\n%s", strict, diff)
				}
				if diff := cmp.Diff([][]FindingDevice{{{ID: 7, Name: "Printer"}}}, ruleDevices(f, "port-removed")); diff != "" {
					t.Errorf("Strict=%v: port-removed's devices (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictPortSomeoneAddedNeedsItsTrigger: each row keeps a row someone
// added on the Amberwall computer's port without one of the rules' terms, so
// host-port and port-removed stay silent. The network port row is kept,
// because the box is not ticked; and the row removed is an address on the
// port, not a network port row.
func TestPredictPortSomeoneAddedNeedsItsTrigger(t *testing.T) {
	cases := []struct {
		name    string
		in      func(t *testing.T) PredictInput
		menu    string // the menu of the row someone added, which has the .id *hand
		removed bool   // the plan removes it
	}{
		{name: "kept: the box is not ticked", menu: "/interface/bridge/port", in: handMadePort},
		{name: "an address on the port", menu: "/ip/address", removed: true,
			in: func(t *testing.T) PredictInput {
				in := predictInputBetween(t, nil, nil)
				addLiveAddress(&in, "192.168.99.1/24", "ether5")
				return in
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := c.in(t)
			if c.removed {
				reassertRemovingAdditions(t, &in)
			}
			if got := planRemovesRow(in.Plan, c.menu, "*hand"); got != c.removed {
				t.Fatalf("the plan removes the row someone added = %v, want %v: %+v", got, c.removed, in.Plan.Ops)
			}
			in.Host = HostAttachment{Port: "ether5"}
			f := Predict(in)
			for _, rule := range []string{"host-port", "port-removed"} {
				if got := ruleFindings(f, rule); got != nil {
					t.Errorf("%s = %q, want none (all: %+v)", rule, got, f)
				}
			}
		})
	}
}

// TestPredictPortMovedLeavesAMissingNetworkAlone: a port the plan moves to a
// network the document does not have cannot be named, and is neither moved
// nor taken off, even with the Amberwall computer plugged into it. The
// renderer refuses such a document, so only an input built by hand reaches
// this, as TestPredictFatalRules's F8 builds one; Predict must not fail on
// it.
func TestPredictPortMovedLeavesAMissingNetworkAlone(t *testing.T) {
	in := predictInputBetween(t, nil, func(d *intent.Document) { movePort(d, 0, 1, "ether5") })
	if !planHas(in.Plan, OpAdd, "aw:net:guest:port:ether5") {
		t.Fatalf("the plan does not add ether5 to the guest network: %+v", in.Plan.Ops)
	}
	in.Doc.Networks[1].Key = "gone"
	in.Host = HostAttachment{Port: "ether5"}
	f := Predict(in)
	for _, rule := range []string{"port-moved", "port-removed", "host-port"} {
		if got := ruleFindings(f, rule); got != nil {
			t.Errorf("%s = %q, want none (all: %+v)", rule, got, f)
		}
	}
}
