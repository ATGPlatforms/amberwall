package reconcile

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// The rules that warn about devices on a network's addresses and on remote
// access (M5c spec §4.2). Like the Wi-Fi rules they read the plan, never the
// document alone, so every change they warn about is also tested applied
// again to a router that already has it.

// renumberGuests moves the guest network, its gateway and its range from
// 192.168.20.0/24 to 192.168.21.0/24.
func renumberGuests(d *intent.Document) {
	n := &d.Networks[1]
	n.Subnet, n.Gateway = "192.168.21.0/24", "192.168.21.1"
	n.DHCP.RangeStart, n.DHCP.RangeEnd = "192.168.21.100", "192.168.21.254"
}

// moveRemoteAccess moves remote access, and the one device set up for it,
// from 10.44.0.0/24 to 10.45.0.0/24.
func moveRemoteAccess(d *intent.Document) {
	d.VPN.WireGuard.Subnet = "10.45.0.0/24"
	d.VPN.WireGuard.Peers[0].Address = "10.45.0.2/32"
}

// TestPredictNetworkAndRemoteAccessWarnings: each rule fires on its own
// change and names the network, or the port remote access answers on. The
// range and address-range rules cover every network but the Amberwall
// computer's own, which keeps host-dhcp-range and main-subnet-change; the
// router's address is warned about on every network. They are warnings
// about other devices, so Strict never promotes them (M5c spec §4.1). The
// same change applied again, to a router that already has it, raises
// nothing: the rules read the plan, not the document (§4.2).
func TestPredictNetworkAndRemoteAccessWarnings(t *testing.T) {
	const (
		guestsRange  = "risky: the range of addresses handed out on 'Guests' would change; devices on it holding an address outside the new range would have to ask for a new one"
		vpnPort      = "risky: remote access would move from port 13231 to port 13232; no device set up for remote access could reach your home until its code is replaced"
		vpnAddresses = "risky: remote access would use a different range of addresses; no device set up for remote access could reach your home until its code is replaced"
	)
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		hostIP         string // Amberwall's own address, when not testParams.HostIP
		rule           string
		want           []string
	}{
		{name: "a guest network's range", rule: "dhcp-range",
			change: func(d *intent.Document) { d.Networks[1].DHCP.RangeStart = "192.168.20.120" },
			want:   []string{guestsRange}},
		{name: "two networks' ranges", rule: "dhcp-range", before: addThingsNetwork,
			change: func(d *intent.Document) {
				d.Networks[1].DHCP.RangeStart = "192.168.20.120"
				d.Networks[2].DHCP.RangeStart = "192.168.30.120"
			},
			want: []string{guestsRange, "risky: the range of addresses handed out on 'Things' would change; devices on it holding an address outside the new range would have to ask for a new one"}},
		{name: "the main network, with Amberwall outside every network", rule: "dhcp-range", hostIP: "10.73.31.204",
			change: func(d *intent.Document) { d.Networks[0].DHCP.RangeStart = "192.168.88.120" },
			want:   []string{"risky: the range of addresses handed out on 'Home' would change; devices on it holding an address outside the new range would have to ask for a new one"}},
		{name: "a guest network renumbered", rule: "network-renumber", change: renumberGuests,
			want: []string{"risky: 'Guests' would change address range; every device on it would have to ask for a new address before it works again"}},
		{name: "a guest network's gateway", rule: "gateway-change",
			change: func(d *intent.Document) { d.Networks[1].Gateway = "192.168.20.2" },
			want:   []string{"risky: the router's address on 'Guests' would move from 192.168.20.1 to 192.168.20.2; devices on it would lose the internet until they reconnect"}},
		{name: "the Amberwall computer's own network's gateway", rule: "gateway-change",
			change: func(d *intent.Document) { d.Networks[0].Gateway = "192.168.88.2" },
			want:   []string{"risky: the router's address on 'Home' would move from 192.168.88.1 to 192.168.88.2; devices on it would lose the internet until they reconnect"}},
		{name: "remote access's port", rule: "vpn-reconnect",
			change: func(d *intent.Document) { d.VPN.WireGuard.ListenPort = 13232 },
			want:   []string{vpnPort}},
		{name: "remote access's addresses", rule: "vpn-reconnect", change: moveRemoteAccess,
			want: []string{vpnAddresses}},
		{name: "remote access's port and addresses", rule: "vpn-reconnect",
			change: func(d *intent.Document) {
				d.VPN.WireGuard.ListenPort = 13232
				moveRemoteAccess(d)
			},
			want: []string{vpnPort, vpnAddresses}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, c.before, c.change)
			if c.hostIP != "" {
				in.HostIP = c.hostIP
			}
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
			if c.hostIP != "" {
				again.HostIP = c.hostIP
			}
			if len(again.Plan.Ops) != 0 {
				t.Fatalf("applied again, the plan = %+v, want none", again.Plan.Ops)
			}
			if got := ruleFindings(Predict(again), c.rule); got != nil {
				t.Errorf("applied again: %s = %q, want none", c.rule, got)
			}
		})
	}
}

// TestPredictNetworkAndRemoteAccessWarningsNeedTheirTrigger: each row keeps
// the plan changing the row a rule reads, without the rule's condition, so
// the rule stays silent. The Amberwall computer's own network keeps its own
// two rules and draws no second warning; a gateway that moves is not a
// renumbered network, and a renumbered network's own sentence already says
// every device has to ask for a new address; a network that only grows keeps
// its gateway; remote access's address is no network's, and remote access
// that only grows keeps every device's code working; switching remote access
// on or off is the household's own act; a network added is new, so nobody is
// on it yet; and with no device set up for remote access, nobody drops off.
func TestPredictNetworkAndRemoteAccessWarningsNeedTheirTrigger(t *testing.T) {
	cases := []struct {
		name           string
		before, change func(*intent.Document)
		silent         []string
		kind           OpKind // the plan still does this to ref
		ref            string
		also           string // a rule the change does raise, or ""
	}{
		{name: "the Amberwall computer's own range",
			change: func(d *intent.Document) { d.Networks[0].DHCP.RangeStart = "192.168.88.120" },
			silent: []string{"dhcp-range"}, kind: OpSet, ref: "aw:net:main:pool", also: "host-dhcp-range"},
		{name: "the Amberwall computer's own network renumbered",
			change: func(d *intent.Document) {
				d.Networks[0].Subnet = "192.168.88.0/25"
				d.Networks[0].DHCP.RangeEnd = "192.168.88.126"
			},
			silent: []string{"network-renumber"}, kind: OpSet, ref: "aw:net:main:dhcp-net", also: "main-subnet-change"},
		{name: "a gateway that moves is not a renumbered network",
			change: func(d *intent.Document) { d.Networks[1].Gateway = "192.168.20.2" },
			silent: []string{"network-renumber"}, kind: OpSet, ref: "aw:net:guest:dhcp-net", also: "gateway-change"},
		{name: "a renumbered network says so once", change: renumberGuests,
			silent: []string{"gateway-change"}, kind: OpSet, ref: "aw:net:guest:address", also: "network-renumber"},
		{name: "a network that only grows keeps its gateway",
			change: func(d *intent.Document) { d.Networks[1].Subnet = "192.168.20.0/23" },
			silent: []string{"gateway-change"}, kind: OpSet, ref: "aw:net:guest:address", also: "network-renumber"},
		{name: "remote access's own address is no network's", change: moveRemoteAccess,
			silent: []string{"gateway-change"}, kind: OpSet, ref: "aw:vpn:address", also: "vpn-reconnect"},
		{name: "remote access that only grows",
			change: func(d *intent.Document) { d.VPN.WireGuard.Subnet = "10.44.0.0/23" },
			silent: []string{"vpn-reconnect"}, kind: OpSet, ref: "aw:vpn:address"},
		{name: "remote access switched off",
			change: func(d *intent.Document) { d.VPN.WireGuard.Enabled = false },
			silent: []string{"vpn-reconnect"}, kind: OpRemove, ref: "aw:vpn:wg"},
		{name: "remote access switched on",
			before: func(d *intent.Document) { d.VPN.WireGuard.Enabled = false },
			change: func(d *intent.Document) { d.VPN.WireGuard.Enabled = true },
			silent: []string{"vpn-reconnect"}, kind: OpAdd, ref: "aw:vpn:wg"},
		{name: "no device is set up for remote access",
			before: func(d *intent.Document) { d.VPN.WireGuard.Peers = nil },
			change: func(d *intent.Document) { d.VPN.WireGuard.ListenPort = 13232 },
			silent: []string{"vpn-reconnect"}, kind: OpSet, ref: "aw:vpn:wg"},
		{name: "a network the plan adds", change: addThingsNetwork,
			silent: []string{"dhcp-range", "network-renumber", "gateway-change"}, kind: OpAdd, ref: "aw:net:iot:address"},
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
