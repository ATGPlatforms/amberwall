package reconcile

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// The rules that refuse a change because it would lock Amberwall out of the
// router (M5c spec §4.3): router-address, when the router would stop answering
// at the address Amberwall dials, and host-network-kind, when the Amberwall
// computer would find itself on a guest network. They block whether the apply
// is guarded or not. Each is tested applied again, to a router that already
// has the change: what is already done is no longer this change's to refuse.

// moveHomeGateway moves the router's address on 'Home' from 192.168.88.1 to
// 192.168.88.2; the Amberwall computer, 192.168.88.10, stays on 'Home'.
func moveHomeGateway(d *intent.Document) { d.Networks[0].Gateway = "192.168.88.2" }

// swapNetworkKinds makes 'Home' a guest network, on VLAN 30, and 'Guests' the
// main network. 'Home' keeps its addresses and its ports.
func swapNetworkKinds(d *intent.Document) {
	d.Networks[0].Kind, d.Networks[0].VLAN = "guest", 30
	d.Networks[1].Kind, d.Networks[1].VLAN = "main", 1
}

// swapSubnets gives 'Home' the range of 'Guests', 192.168.20.0/24, and
// 'Guests' the range of 'Home', 192.168.88.0/24, each with its gateway at .1
// and its range handed out from .100. Only the addresses move.
func swapSubnets(d *intent.Document) {
	home, guests := &d.Networks[0], &d.Networks[1]
	home.Subnet, guests.Subnet = guests.Subnet, home.Subnet
	home.Gateway, guests.Gateway = guests.Gateway, home.Gateway
	home.DHCP.RangeStart, guests.DHCP.RangeStart = guests.DHCP.RangeStart, home.DHCP.RangeStart
	home.DHCP.RangeEnd, guests.DHCP.RangeEnd = guests.DHCP.RangeEnd, home.DHCP.RangeEnd
}

// addLiveAddress puts an /ip/address row on the router that Amberwall does not
// own: it carries no comment.
func addLiveAddress(in *PredictInput, address, iface string) {
	for i := range in.Live.Menus {
		if in.Live.Menus[i].Menu.Script == "/ip/address" {
			in.Live.Menus[i].Rows = append(in.Live.Menus[i].Rows, Row{Ref: Ref{Kind: RefAnon, Value: address},
				ID: "*hand", Props: map[string]string{"address": address, "interface": iface}})
			return
		}
	}
}

// reassertRemovingAdditions plans in again as "Put the router back" with
// "Also remove anything that was added" ticked (Reassert(true),
// launch-safety spec O4): nothing in the settings changes, and every row
// Amberwall did not make goes from the menus Amberwall keeps whole, the rows
// the test put on the router included. Only an input that changes nothing
// else is planned again, so the set the router was last given is Desired.
func reassertRemovingAdditions(t *testing.T, in *PredictInput) {
	t.Helper()
	if len(in.Plan.Ops) != 0 {
		t.Fatalf("the input already changes the router: %+v", in.Plan.Ops)
	}
	in.Plan = Diff(in.Live, in.Desired, Options{Previous: in.Desired, RemoveUntagged: true})
}

// addHandMade puts rows someone added outside Amberwall on the router's
// menu script, each read as ReadLive reads it from the router: its own .id,
// and the ref of a row with no aw: comment.
func addHandMade(t *testing.T, in *PredictInput, script string, rows ...routeros.Object) {
	t.Helper()
	read := readRows(t, menuOf(t, script), rows...)
	for i := range in.Live.Menus {
		if in.Live.Menus[i].Menu.Script == script {
			for _, row := range read {
				row.Index = len(in.Live.Menus[i].Rows)
				in.Live.Menus[i].Rows = append(in.Live.Menus[i].Rows, row)
			}
			return
		}
	}
	t.Fatalf("the router has no menu %s", script)
}

// planRemovesRow reports whether plan removes the router's row id from menu.
// A row someone added has no ref a test can know beforehand, only its .id.
func planRemovesRow(plan Plan, menu, id string) bool {
	for _, op := range plan.Ops {
		if op.Kind == OpRemove && op.Menu == menu && op.ID == id {
			return true
		}
	}
	return false
}

// TestPredictRefusesToRemoveTheRouterAddressSomeoneAdded: router-address
// refuses removing any address row whose address is router.host, whoever
// made it (launch-safety spec O4). Someone added the address Amberwall dials
// to the router by hand, and putting the router back with "Also remove
// anything that was added" ticked would remove it.
func TestPredictRefusesToRemoveTheRouterAddressSomeoneAdded(t *testing.T) {
	const want = "fatal: this change is refused: the router would no longer answer at 192.168.88.250, the address Amberwall uses to reach it"
	cases := []struct{ name, routerHost string }{
		{name: "the address", routerHost: "192.168.88.250"},
		{name: "with the port Amberwall dials", routerHost: "192.168.88.250:443"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, nil)
			addLiveAddress(&in, "192.168.88.250/24", "bridge")
			reassertRemovingAdditions(t, &in)
			if !planRemovesRow(in.Plan, "/ip/address", "*hand") {
				t.Fatalf("the plan does not remove the address someone added: %+v", in.Plan.Ops)
			}
			in.RouterHost = c.routerHost
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff([]string{want}, ruleFindings(Predict(in), "router-address")); diff != "" {
					t.Errorf("Strict=%v: router-address (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictRefusesToMoveTheRouterAddress: a change after which the router no
// longer has the address Amberwall dials it at (router.host) is refused, with
// or without the port Amberwall dials. The address is read from an
// /ip/address row Amberwall owns: a network's, or remote access's.
func TestPredictRefusesToMoveTheRouterAddress(t *testing.T) {
	const homeGateway = "fatal: this change is refused: the router would no longer answer at 192.168.88.1, the address Amberwall uses to reach it"
	cases := []struct {
		name           string
		routerHost     string
		before, change func(*intent.Document)
		want           []string
	}{
		{name: "the main network's gateway moves", routerHost: "192.168.88.1",
			change: moveHomeGateway, want: []string{homeGateway}},
		{name: "with the port Amberwall dials", routerHost: "192.168.88.1:443",
			change: moveHomeGateway, want: []string{homeGateway}},
		{name: "a guest network's gateway moves", routerHost: "192.168.20.1",
			change: func(d *intent.Document) { d.Networks[1].Gateway = "192.168.20.2" },
			want:   []string{"fatal: this change is refused: the router would no longer answer at 192.168.20.1, the address Amberwall uses to reach it"}},
		{name: "a guest network removed", routerHost: "192.168.20.1",
			before: func(d *intent.Document) { d.Wifi.SSIDs = d.Wifi.SSIDs[:1] },
			change: func(d *intent.Document) { d.Networks = d.Networks[:1] },
			want:   []string{"fatal: this change is refused: the router would no longer answer at 192.168.20.1, the address Amberwall uses to reach it"}},
		{name: "remote access moves, when Amberwall dials its address", routerHost: "10.44.0.1",
			change: moveRemoteAccess,
			want:   []string{"fatal: this change is refused: the router would no longer answer at 10.44.0.1, the address Amberwall uses to reach it"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			in.RouterHost = c.routerHost
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff(c.want, ruleFindings(Predict(in), "router-address")); diff != "" {
					t.Errorf("Strict=%v: router-address (-want +got):\n%s", strict, diff)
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
			again.RouterHost = c.routerHost
			if got := ruleFindings(Predict(again), "router-address"); got != nil {
				t.Errorf("applied again: router-address = %q, want none", got)
			}
		})
	}
}

// TestPredictRouterAddressSomeoneAddedNeedsItsTrigger: each row keeps an
// address row someone added on the router without one of the rule's terms, so
// router-address stays silent. The row is kept, because the box is not
// ticked; another menu's row holding the address is removed; another address
// someone added is removed; and a copy of Amberwall's own address is removed,
// while Amberwall's own row goes on answering there.
func TestPredictRouterAddressSomeoneAddedNeedsItsTrigger(t *testing.T) {
	cases := []struct {
		name       string
		routerHost string
		add        func(t *testing.T, in *PredictInput)
		menu       string // the menu of the row someone added, which has the .id *hand
		removed    bool   // the plan removes it
	}{
		{name: "kept: the box is not ticked", routerHost: "192.168.88.250", menu: "/ip/address",
			add: func(_ *testing.T, in *PredictInput) { addLiveAddress(in, "192.168.88.250/24", "bridge") }},
		{name: "another menu's row holds the address", routerHost: "192.168.88.250", menu: "/ip/firewall/address-list",
			add: func(t *testing.T, in *PredictInput) {
				addHandMade(t, in, "/ip/firewall/address-list",
					routeros.Object{".id": "*hand", "list": "friends", "address": "192.168.88.250/32"})
			}, removed: true},
		{name: "another address someone added", routerHost: "192.168.88.250", menu: "/ip/address",
			add: func(_ *testing.T, in *PredictInput) { addLiveAddress(in, "192.168.88.249/24", "bridge") }, removed: true},
		{name: "a copy of Amberwall's own address", routerHost: "192.168.88.1", menu: "/ip/address",
			add: func(_ *testing.T, in *PredictInput) { addLiveAddress(in, "192.168.88.1/24", "bridge") }, removed: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, nil)
			c.add(t, &in)
			if c.removed {
				reassertRemovingAdditions(t, &in)
			}
			if got := planRemovesRow(in.Plan, c.menu, "*hand"); got != c.removed {
				t.Fatalf("the plan removes the row someone added = %v, want %v: %+v", got, c.removed, in.Plan.Ops)
			}
			in.RouterHost = c.routerHost
			f := Predict(in)
			if got := ruleFindings(f, "router-address"); got != nil {
				t.Errorf("router-address = %q, want none (all: %+v)", got, f)
			}
		})
	}
}

// TestPredictRouterAddressNeedsItsTrigger: each row keeps the plan changing
// the row that holds the address, or the address Amberwall dials, without the
// rule's condition, so the rule stays silent. A name is not an address, and
// nothing stored is unknown: neither blocks. An address that stays on its row,
// and one on a row Amberwall does not own, which the change leaves alone, still
// answer.
func TestPredictRouterAddressNeedsItsTrigger(t *testing.T) {
	cases := []struct {
		name       string
		routerHost string
		change     func(*intent.Document)
		handMade   string // an /ip/address row on the bridge that Amberwall does not own, or ""
		also       string // a rule the change does raise
	}{
		{name: "a name", routerHost: "router.lan", change: moveHomeGateway, also: "gateway-change"},
		{name: "a name with a port", routerHost: "router.lan:443", change: moveHomeGateway, also: "gateway-change"},
		{name: "nothing stored", routerHost: "", change: moveHomeGateway, also: "gateway-change"},
		{name: "an address that stays on a row that changes", routerHost: "192.168.88.1",
			change: func(d *intent.Document) { d.Networks[0].Subnet = "192.168.88.0/23" }, also: "main-subnet-change"},
		{name: "an address on a row Amberwall does not own", routerHost: "192.168.88.250",
			change: moveHomeGateway, handMade: "192.168.88.250/24", also: "gateway-change"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			if !planHas(in.Plan, OpSet, "aw:net:main:address") {
				t.Fatalf("the plan does not set aw:net:main:address: %+v", in.Plan.Ops)
			}
			in.RouterHost = c.routerHost
			if c.handMade != "" {
				addLiveAddress(&in, c.handMade, "bridge")
			}
			f := Predict(in)
			if got := ruleFindings(f, "router-address"); got != nil {
				t.Errorf("router-address = %q, want none (all: %+v)", got, f)
			}
			if findRule(f, c.also) == nil {
				t.Errorf("%s = <nil>, want it (all: %+v)", c.also, f)
			}
		})
	}
}

// TestPredictRefusesToPutAmberwallOnAGuestNetwork: a change after which the
// Amberwall computer, on the main network before it, is on a guest network is
// refused. The router lets Amberwall in only from the main network. The main
// network can become a guest network, or the computer's addresses can move to
// one.
func TestPredictRefusesToPutAmberwallOnAGuestNetwork(t *testing.T) {
	cases := []struct {
		name   string
		change func(*intent.Document)
		want   []string
	}{
		{name: "its network becomes a guest network", change: swapNetworkKinds,
			want: []string{"fatal: this change is refused: Amberwall's own address 192.168.88.10 would be on 'Home', a guest network, and the router lets Amberwall in only from the main network"}},
		{name: "its addresses move to a guest network", change: swapSubnets,
			want: []string{"fatal: this change is refused: Amberwall's own address 192.168.88.10 would be on 'Guests', a guest network, and the router lets Amberwall in only from the main network"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff(c.want, ruleFindings(Predict(in), "host-network-kind")); diff != "" {
					t.Errorf("Strict=%v: host-network-kind (-want +got):\n%s", strict, diff)
				}
			}
			again := predictInputBetween(t, c.change, nil)
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			if got := ruleFindings(Predict(again), "host-network-kind"); got != nil {
				t.Errorf("applied again: host-network-kind = %q, want none", got)
			}
		})
	}
}

// TestPredictHostNetworkKindNeedsItsTrigger: each row keeps a plan that
// changes the router, without the rule's condition, so the rule stays silent.
// An Amberwall computer that stays on the main network, one outside every
// network, one whose address is unknown, and one already on a guest network
// before the change are not refused here. host-network speaks for a computer
// outside every network.
func TestPredictHostNetworkKindNeedsItsTrigger(t *testing.T) {
	cases := []struct {
		name   string
		hostIP string
		change func(*intent.Document)
	}{
		{name: "it stays on the main network", hostIP: "192.168.88.10",
			change: func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "12h" }},
		{name: "outside every network", hostIP: "10.73.31.204", change: swapNetworkKinds},
		{name: "its address is unknown", hostIP: "", change: swapNetworkKinds},
		{name: "already on a guest network", hostIP: "192.168.20.10",
			change: func(d *intent.Document) { d.Networks[1].DHCP.LeaseTime = "8h" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			if len(in.Plan.Ops) == 0 {
				t.Fatal("the plan is empty")
			}
			in.HostIP = c.hostIP
			f := Predict(in)
			if got := ruleFindings(f, "host-network-kind"); got != nil {
				t.Errorf("host-network-kind = %q, want none (all: %+v)", got, f)
			}
		})
	}
}
