package takeover

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// chrPrint answers one command with a RC-37 capture, by the name
// routeros.ConsoleName gives it.
func chrPrint(t *testing.T, dir, cmd string) string {
	t.Helper()
	name := routeros.ConsoleName(cmd) + ".txt"
	body, err := os.ReadFile(filepath.Join("..", "routeros", "testdata", "facts-ssh", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// TestTheFinderFindsTheCHRsRouteToEther1 is D2's read half, against RC-37's
// own capture: one active default route, distance 1, on ether1.
func TestTheFinderFindsTheCHRsRouteToEther1(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd, chrPrint(t, "chr", routePrintCmd))
	facts.setPrint(dhcpClientCmd, chrPrint(t, "chr", dhcpClientCmd))
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("the CHR's route gates nothing: %q %q", blocker, help)
	}
	if in.Port != "ether1" || in.State != "connected" {
		t.Fatalf("internet = %+v, want ether1 connected", in)
	}
}

// TestTheFinderTakesTheLowestDistance reads chr-two-routes/'s capture with
// the bridge in the console's interface list (RC-37's second default route,
// distance 5, over the bridge rc37b): the router flags only the distance-1
// row active, and that is the row the finder takes.
func TestTheFinderTakesTheLowestDistance(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd, chrPrint(t, "chr-two-routes", routePrintCmd))
	facts.setInterfaces(ax3Interfaces +
		" 3 R name=rc37b type=bridge mac-address=52:54:00:12:34:57\n")
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("two default routes gate nothing: %q %q", blocker, help)
	}
	if in.Port != "ether1" || in.State != "connected" {
		t.Fatalf("internet = %+v, want the active distance-1 route's ether1 connected", in)
	}
}

// TestTheFinderTakesTheLowestDistanceOfTwoActiveRows pins the distance term
// alone (spec D2, step 1). RC-37 shows RouterOS flags only the best route
// active, so the distance term's two-active-rows case — the shape the design
// assumed, distances 1 and 5 with rc37b in the console's interface list — is
// fed synthetically; the capture-fed test above is the real shape.
func TestTheFinderTakesTheLowestDistanceOfTwoActiveRows(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd,
		"DAd dst-address=0.0.0.0/0 routing-table=main gateway=10.0.2.2 immediate-gw=10.0.2.2%ether1 distance=1 scope=30 target-scope=10 vrf-interface=ether1\n"+
			"DAd dst-address=0.0.0.0/0 routing-table=main gateway=10.0.3.2 immediate-gw=10.0.3.2%rc37b distance=5 scope=30 target-scope=10 vrf-interface=rc37b\n")
	facts.setInterfaces(ax3Interfaces +
		" 3 R name=rc37b type=bridge mac-address=52:54:00:12:34:57\n")
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("two active routes gate nothing: %q %q", blocker, help)
	}
	if in.Port != "ether1" || in.State != "connected" {
		t.Fatalf("internet = %+v, want the distance-1 route's ether1 connected", in)
	}
}

// TestTheFinderReadsTheInterfaceImmediateGwNames pins routeInterface's second
// arm: an immediate-gw that names an interface without a % — a route whose
// gateway rides the interface itself — is the row's interface (spec D2,
// step 1).
func TestTheFinderReadsTheInterfaceImmediateGwNames(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd,
		"DAd dst-address=0.0.0.0/0 routing-table=main gateway=10.0.2.2 immediate-gw=ether2 distance=1 scope=30 target-scope=10 vrf-interface=ether2\n")
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("the route gates nothing: %q %q", blocker, help)
	}
	if in.Port != "ether2" || in.State != "connected" {
		t.Fatalf("internet = %+v, want the interface immediate-gw names: ether2 connected", in)
	}
}

// TestTheFinderReadsTheInterfaceTheGatewayNames pins routeInterface's third
// arm: with no immediate-gw at all, a gateway that names an interface is the
// row's interface (spec D2, step 1).
func TestTheFinderReadsTheInterfaceTheGatewayNames(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd,
		"DAd dst-address=0.0.0.0/0 routing-table=main gateway=ether3 distance=1 scope=30 target-scope=10\n")
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("the route gates nothing: %q %q", blocker, help)
	}
	if in.Port != "ether3" || in.State != "connected" {
		t.Fatalf("internet = %+v, want the interface the gateway names: ether3 connected", in)
	}
}

// TestTheFinderReadsTheRoutersOwnSettingsWhenNoRouteIsActive: with no active
// route, the first enabled DHCP client is taken as configured (spec D2
// step 2), and a disabled row ahead of it is skipped.
func TestTheFinderReadsTheRoutersOwnSettingsWhenNoRouteIsActive(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd, "Flags: D - dynamic\n\n") // the menu, no rows
	facts.setPrint(dhcpClientCmd, "0 X name=client1 interface=ether1 add-default-route=no\n"+
		"1 name=client2 interface=ether2 add-default-route=yes\n")
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("the router's own settings gate nothing: %q %q", blocker, help)
	}
	if in.Port != "ether2" || in.State != "configured" {
		t.Fatalf("internet = %+v, want ether2 configured", in)
	}
}

// TestTheFinderSaysUnknownWhenEverythingIsSilent: with every read empty, the
// state is unknown and the path is the suggested port alone.
func TestTheFinderSaysUnknownWhenEverythingIsSilent(t *testing.T) {
	srv, _ := ax3Server(t, "pw")
	s := dialJobSSH(t, srv)
	f := factsOf(t, s)
	in, blocker, help := findInternet(context.Background(), s, f)
	if blocker != "" || help != "" {
		t.Fatalf("a silent router gates nothing: %q %q", blocker, help)
	}
	if in.State != "unknown" || in.Port != "" {
		t.Fatalf("internet = %+v, want unknown and no port", in)
	}
	// The ax3 has five ports, so the suggested port is ether1; written out
	// rather than computed, so the test does not re-run the finder's own
	// helpers to decide what it wants.
	if len(in.Path) != 1 || in.Path[0] != "ether1" {
		t.Fatalf("path = %v, want the suggested port [ether1]", in.Path)
	}
}

// TestTheFinderCarriesOnWhenTheRouteReadFails: a read that answers a console
// error leaves the state unknown and returns no error — failure is never an
// error here (spec D2).
func TestTheFinderCarriesOnWhenTheRouteReadFails(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.failPrint(routePrintCmd)
	s := dialJobSSH(t, srv)
	// The premise is pinned here, over the same session the finder will use:
	// the read really fails, as *routeros.ExitStatusError — so a wiring
	// regression that strands failPrint's exit status 1 before it reaches
	// ExecRaw fails loudly instead of leaving this test wire-identical to the
	// everything-silent one.
	if _, err := probeRead(ctx, s, routePrintCmd); err == nil {
		t.Fatal("the route read did not fail: failPrint is not reaching the wire")
	} else {
		var exit *routeros.ExitStatusError
		if !errors.As(err, &exit) {
			t.Fatalf("err = %T %v, want *routeros.ExitStatusError", err, err)
		}
	}
	in, blocker, help := findInternet(ctx, s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("a failed read is not an error: %q %q", blocker, help)
	}
	if in.State != "unknown" {
		t.Fatalf("internet = %+v, want unknown", in)
	}
}

// TestTheFinderFollowsPPPoEToItsPort: a route on pppoe-wan is followed to
// the client's interface, ether1, and is connected (synthetic until RC-41:
// the client row is internal/routeros's own menu shape, frozen in
// synthetic/interface-pppoe-client-print-terse-where-name=pppoe-wan.txt —
// an active route dials through an enabled client; X is the disabled flag).
func TestTheFinderFollowsPPPoEToItsPort(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	// routeInterface only accepts names the router has, so the console's
	// interface list carries the client itself.
	facts.setInterfaces(ax3Interfaces + " 7   name=pppoe-wan default-name= type=pppoe-out\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=pppoe-wan immediate-gw=pppoe-wan distance=1 scope=30 target-scope=10 vrf-interface=pppoe-wan\n")
	facts.setPrint("/interface/pppoe-client print terse where name="+routeros.Quote("pppoe-wan"),
		routerCapture(t, "synthetic/interface-pppoe-client-print-terse-where-name=pppoe-wan.txt"))
	s := dialJobSSH(t, srv)
	in, blocker, _ := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" {
		t.Fatalf("blocker = %q", blocker)
	}
	if in.Port != "ether1" || in.State != "connected" {
		t.Fatalf("internet = %+v, want ether1 connected", in)
	}
	if len(in.Path) != 2 || in.Path[0] != "pppoe-wan" || in.Path[1] != "ether1" {
		t.Errorf("path = %q, want the client then the port", in.Path)
	}
}

// TestTheFinderGatesAVLAN: the settings have no VLAN, so after the reset the
// internet wouldn't come back (spec D2 ⚑). The route row is synthetic; the
// VLAN read is chr-vlan's real one, carried to the where-command the finder
// reads — that capture does not exist, and the plain /interface/vlan print
// terse is never read by the finder.
func TestTheFinderGatesAVLAN(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3Interfaces + " 7   name=rc37 default-name= type=vlan\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=rc37 immediate-gw=rc37 distance=1 scope=30 target-scope=10 vrf-interface=rc37\n")
	facts.setPrint("/interface/vlan print terse where name="+routeros.Quote("rc37"),
		chrPrint(t, "chr-vlan", "/interface/vlan print terse"))
	s := dialJobSSH(t, srv)
	_, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "internet-vlan" {
		t.Fatalf("blocker = %q, want internet-vlan", blocker)
	}
	if help != "This router's internet comes in on a VLAN (rc37, on ether2). Amberwall can't set up an internet connection that needs a VLAN yet." {
		t.Errorf("help = %q", help)
	}
}

// TestTheFinderFollowsABridgeThroughTheHostTable: RC-37's chr-bridge
// captures — the route on the bridge, the ARP read giving 10.0.3.2's MAC,
// the bridge host table putting it on ether2.
func TestTheFinderFollowsABridgeThroughTheHostTable(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3Interfaces + " 7   name=rc37b default-name= type=bridge\n")
	facts.setPrint(routePrintCmd, chrPrint(t, "chr-bridge", routePrintCmd))
	arpCmd := "/ip/arp print terse where address=10.0.3.2"
	arpCapture := chrPrint(t, "chr-bridge", arpCmd)
	// The MAC the finder will quote, read out of the ARP capture the same
	// way the finder reads it.
	mac := ""
	for _, row := range routeros.ParseTerse(arpCapture) {
		if row["mac-address"] != "" {
			mac = row["mac-address"]
			break
		}
	}
	if mac == "" {
		t.Fatal("the ARP capture carries no MAC")
	}
	// The finder quotes the MAC, and the overlay answers the command string
	// exactly as the finder builds it; the capture itself was taken unquoted
	// at RC-37, so it is read by its own name.
	hostCmd := "/interface/bridge/host print terse where mac-address=" + routeros.Quote(mac)
	facts.setPrint(arpCmd, arpCapture)
	facts.setPrint(hostCmd, routerCapture(t, "chr-bridge/interface-bridge-host-print-terse-where-mac-address=52:55:0A:00:03:02.txt"))
	s := dialJobSSH(t, srv)
	in, blocker, _ := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" {
		t.Fatalf("blocker = %q", blocker)
	}
	if in.Port != "ether2" || in.State != "connected" {
		t.Fatalf("internet = %+v, want ether2 connected through the bridge", in)
	}
}

// TestTheFinderFollowsABridgeThroughTheHostTableSynthetically is the carrier
// that can tell the host table's two port fields apart: the capture's
// single-member row spells interface= and on-interface= equal (both ether2),
// but RouterOS spells interface= as the bridge and on-interface= as the
// member port that learned the MAC — so the carrier's row names the bridge
// in interface=, and the finder must follow the member, ether2, not the
// bridge itself.
func TestTheFinderFollowsABridgeThroughTheHostTableSynthetically(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3Interfaces + " 7   name=rc37b default-name= type=bridge\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=10.0.3.2 immediate-gw=10.0.3.2%rc37b distance=1 scope=30 target-scope=10 vrf-interface=rc37b\n")
	facts.setPrint("/ip/arp print terse where address=10.0.3.2",
		" 0 DC address=10.0.3.2 mac-address=52:55:0A:00:03:02 interface=rc37b published=no status=reachable vrf=main\n")
	facts.setPrint("/interface/bridge/host print terse where mac-address="+routeros.Quote("52:55:0A:00:03:02"),
		" 0 D mac-address=52:55:0A:00:03:02 interface=rc37b bridge=rc37b on-interface=ether2\n")
	s := dialJobSSH(t, srv)
	in, blocker, _ := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" {
		t.Fatalf("blocker = %q", blocker)
	}
	if in.Port != "ether2" || in.State != "connected" {
		t.Fatalf("internet = %+v, want ether2 connected through the bridge", in)
	}
}

// TestTheFinderGatesMobileDataAndATunnel: an LTE route and a WireGuard route
// (synthetic-lte/ and synthetic-wg/, whose route rows name lte1 and wg-lan
// with no %), a Wi-Fi route on the ax3's own wifi1, and an older-wireless
// wlan row (synthetic/interface-print-terse-wlan.txt) — each naming what the
// internet comes in over.
func TestTheFinderGatesMobileDataAndATunnel(t *testing.T) {
	for _, tc := range []struct {
		name, iface, words, interfaces, route string
	}{
		{"mobile data", "lte1", "mobile data",
			chrPrint(t, "synthetic-lte", "/interface/print terse"),
			chrPrint(t, "synthetic-lte", routePrintCmd)},
		{"a tunnel", "wg-lan", "a tunnel",
			chrPrint(t, "synthetic-wg", "/interface/print terse"),
			chrPrint(t, "synthetic-wg", routePrintCmd)},
		{"Wi-Fi", "wifi1", "Wi-Fi", ax3Interfaces,
			" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=wifi1 immediate-gw=wifi1 distance=1 scope=30 target-scope=10 vrf-interface=wifi1\n"},
		{"the older Wi-Fi", "wlan1", "Wi-Fi",
			routerCapture(t, "synthetic/interface-print-terse-wlan.txt"),
			" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=wlan1 immediate-gw=wlan1 distance=1 scope=30 target-scope=10 vrf-interface=wlan1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, facts := ax3Server(t, "pw")
			facts.setInterfaces(tc.interfaces)
			facts.setPrint(routePrintCmd, tc.route)
			s := dialJobSSH(t, srv)
			_, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
			if blocker != "internet-not-ethernet" {
				t.Fatalf("blocker = %q, want internet-not-ethernet", blocker)
			}
			want := "This router's internet comes in over " + tc.iface + ", which is " + tc.words +
				". Amberwall needs it to come in on an Ethernet port."
			if help != want {
				t.Errorf("help = %q, want %q", help, want)
			}
		})
	}
}

// TestTheFinderStopsAtFourSteps: a chain longer than four stops as unknown,
// with the path so far (spec D2 ⚑). The harness is cyclic, not a five-hop
// chain: the bridge arm passes the gateway unchanged, so every hop reads the
// same two commands — b1's ARP row and the host row that puts the MAC on b2 —
// and the walk cycles over b2 until the bound. The bound is what the test
// pins; mutation 1 proves it. (A true five-hop chain needs a per-hop gateway
// — a design change, not this lane's; PPPoE-over-a-bridge likewise stops
// unknown, untested by design.)
func TestTheFinderStopsAtFourSteps(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3Interfaces +
		" 7   name=b1 default-name= type=bridge mac-address=52:54:00:00:00:01\n" +
		" 8   name=b2 default-name= type=bridge mac-address=52:54:00:00:00:02\n" +
		" 9   name=b3 default-name= type=bridge mac-address=52:54:00:00:00:03\n" +
		" 10  name=b4 default-name= type=bridge mac-address=52:54:00:00:00:04\n" +
		" 11  name=b5 default-name= type=bridge mac-address=52:54:00:00:00:05\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=10.0.9.2 immediate-gw=10.0.9.2%b1 distance=1 scope=30 target-scope=10 vrf-interface=b1\n")
	facts.setPrint("/ip/arp print terse where address=10.0.9.2",
		" 0 DC address=10.0.9.2 mac-address=02:00:00:00:00:09 interface=b1 published=no status=reachable vrf=main\n")
	facts.setPrint("/interface/bridge/host print terse where mac-address="+routeros.Quote("02:00:00:00:00:09"),
		// interface= is the bridge, on-interface= the member that learned
		// the MAC (RouterOS's spelling); the finder follows the member.
		" 0 D mac-address=02:00:00:00:00:09 interface=b1 bridge=b1 on-interface=b2\n")
	s := dialJobSSH(t, srv)
	in, blocker, help := findInternet(context.Background(), s, factsOf(t, s))
	if blocker != "" || help != "" {
		t.Fatalf("the four-step bound gates nothing: %q %q", blocker, help)
	}
	if in.State != "unknown" {
		t.Fatalf("internet = %+v, want unknown past the bound", in)
	}
	if !slices.Equal(in.Path, []string{"b1", "b2", "b2", "b2"}) {
		t.Fatalf("path = %q, want the four names walked [b1 b2 b2 b2]", in.Path)
	}
}

// TestStartRecordsTheInternetAndTheLinks: a Start whose console answers the
// CHR's route read records the internet answer and each port's link in the
// facts it offers.
func TestStartRecordsTheInternetAndTheLinks(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setPrint(routePrintCmd, chrPrint(t, "chr", routePrintCmd))
	j, _ := testJob(t, ax3Fake(), srv)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil {
		t.Fatal("Start recorded no facts")
	}
	if st.Facts.Internet.Port != "ether1" || st.Facts.Internet.State != "connected" {
		t.Fatalf("facts.internet = %+v, want ether1 connected", st.Facts.Internet)
	}
	if !st.Facts.Links["ether1"] || st.Facts.Links["ether2"] {
		t.Fatalf("facts.links = %v, want ether1's R flag true and ether2's false", st.Facts.Links)
	}
}

// TestTheFindersGatesStopStart: the blocker pair lands in Preflight and the
// job stays at the first screen, as preflightFrom's own gates do. The VLAN
// row is the gate's synthetic shape (TestTheFinderGatesAVLAN), the VLAN read
// chr-vlan's real one.
func TestTheFindersGatesStopStart(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3Interfaces + " 7   name=rc37 default-name= type=vlan\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=rc37 immediate-gw=rc37 distance=1 scope=30 target-scope=10 vrf-interface=rc37\n")
	facts.setPrint("/interface/vlan print terse where name="+routeros.Quote("rc37"),
		chrPrint(t, "chr-vlan", "/interface/vlan print terse"))
	j, _ := testJob(t, ax3Fake(), srv)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || st.Facts.Blocker != "internet-vlan" {
		t.Fatalf("facts blocker = %+v, want internet-vlan", st.Facts)
	}
	if st.Intent != "" {
		t.Error("a gated Start offers no configuration to edit")
	}
}

// TestTheFinderTakesTheFirstSourceThatLeadsToAPort is D2 step 2's ⚑ (the
// conductor's ruling): the enabled DHCP client rows are tried first, then the
// enabled PPPoE client rows, then the WAN-list members — the first whose
// follow ends at a port wins, as configured; when none does, the first gate
// met applies; with neither, the answer is unknown.
func TestTheFinderTakesTheFirstSourceThatLeadsToAPort(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sets   func(*consoleFacts)
		want   Internet
		blocks string
	}{
		{
			// A DHCP client on a bridge with no lease has no gateway to ARP
			// for, so the bridge leads nowhere; the WAN list names ether1.
			name: "a DHCP client that leads nowhere, then the WAN list",
			sets: func(facts *consoleFacts) {
				facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
				facts.setPrint(dhcpClientCmd, " 0   interface=bridge1 add-default-route=yes default-route-distance=1 use-peer-dns=yes status=searching...\n")
				facts.setPrint(wanListCmd, " 0   list=WAN interface=ether1\n")
			},
			want: Internet{Port: "ether1", State: "configured", Path: []string{"ether1"}},
		},
		{
			// A leftover DHCP client on the Wi-Fi (a WISP backup) gates;
			// the PPPoE client over ether1 leads to a port, and its port
			// wins with no blocker.
			name: "a gated DHCP client, then a PPPoE client over a port",
			sets: func(facts *consoleFacts) {
				facts.setPrint(dhcpClientCmd, " 0   interface=wifi1 add-default-route=yes status=searching...\n")
				facts.setPrint(pppoeClientCmd, " 0   name=pppoe-out1 interface=ether1 user=isp\n")
			},
			want: Internet{Port: "ether1", State: "configured", Path: []string{"ether1"}},
		},
		{
			// A DHCP client on a VLAN alone: no port anywhere, so the gate
			// it met is the answer.
			name: "a DHCP client on a VLAN alone",
			sets: func(facts *consoleFacts) {
				facts.setInterfaces(ax3Interfaces + " 7   name=rc37 default-name= type=vlan\n")
				facts.setPrint(dhcpClientCmd, " 0   interface=rc37 add-default-route=yes status=searching...\n")
				facts.setPrint("/interface/vlan print terse where name="+routeros.Quote("rc37"),
					" 0   name=rc37 interface=ether2 vlan-id=10\n")
			},
			want:   Internet{State: "unknown", Path: []string{"rc37"}},
			blocks: "internet-vlan",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, facts := ax3Server(t, "pw")
			tc.sets(facts)
			s := dialJobSSH(t, srv)
			in, blocker, _ := findInternet(context.Background(), s, factsOf(t, s))
			if blocker != tc.blocks {
				t.Fatalf("blocker = %q, want %q", blocker, tc.blocks)
			}
			if in.Port != tc.want.Port || in.State != tc.want.State || !slices.Equal(in.Path, tc.want.Path) {
				t.Fatalf("internet = %+v, want %+v", in, tc.want)
			}
		})
	}
}

// TestFindInternetKeepsTheGateway: the finder keeps the active default
// route's gateway, the immediate-gw before its %. A route that names only an
// interface, or settings with no route active, keep none; of two default
// routes, the one the router made active counts.
func TestFindInternetKeepsTheGateway(t *testing.T) {
	for _, tc := range []struct {
		name          string
		sets          func(*consoleFacts)
		gateway, port string
		path          []string
	}{
		{"a DHCP lease on the bridge, the route's gateway the ISP's router", bridgeLeaseInternet,
			"192.168.1.1", "ether1", []string{"bridge", "ether1"}},
		{"a PPPoE route, which names only the interface", func(facts *consoleFacts) {
			facts.setInterfaces(ax3Interfaces + " 7   name=pppoe-out1 default-name= type=pppoe-out\n")
			facts.setPrint(routePrintCmd,
				"DAv dst-address=0.0.0.0/0 routing-table=main gateway=pppoe-out1 immediate-gw=pppoe-out1 distance=1 scope=30 target-scope=10 vrf-interface=pppoe-out1\n")
			facts.setPrint("/interface/pppoe-client print terse where name="+routeros.Quote("pppoe-out1"),
				" 0 R name=pppoe-out1 interface=ether1 user=isp\n")
		}, "", "ether1", []string{"pppoe-out1", "ether1"}},
		{"a DHCP client in the router's settings, and no route", func(facts *consoleFacts) {
			facts.setPrint(routePrintCmd, "Flags: D - dynamic\n\n") // the menu, no rows
			facts.setPrint(dhcpClientCmd, " 0   interface=ether1 add-default-route=yes status=searching...\n")
		}, "", "ether1", []string{"ether1"}},
		{"two default routes, the backup at distance 5 not active", func(facts *consoleFacts) {
			facts.setPrint(routePrintCmd, chrPrint(t, "chr-two-routes", routePrintCmd))
			facts.setInterfaces(ax3Interfaces + " 3 R name=rc37b type=bridge mac-address=52:54:00:12:34:57\n")
		}, "10.0.2.2", "ether1", []string{"ether1"}},
		{"two default routes, the lower distance not active and the backup active", func(facts *consoleFacts) {
			facts.setPrint(routePrintCmd,
				"D d dst-address=0.0.0.0/0 routing-table=main gateway=10.0.2.2 immediate-gw=10.0.2.2%ether1 distance=1 scope=30 target-scope=10 vrf-interface=ether1\n"+
					"DAd dst-address=0.0.0.0/0 routing-table=main gateway=10.0.3.2 immediate-gw=10.0.3.2%ether2 distance=5 scope=30 target-scope=10 vrf-interface=ether2\n")
		}, "10.0.3.2", "ether2", []string{"ether2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, facts := ax3Server(t, "pw")
			tc.sets(facts)
			s := dialJobSSH(t, srv)
			in, blocker, _ := findInternet(context.Background(), s, factsOf(t, s))
			if blocker != "" {
				t.Fatalf("blocker = %q", blocker)
			}
			if in.Gateway != tc.gateway || in.Port != tc.port || !slices.Equal(in.Path, tc.path) {
				t.Errorf("internet = %+v, want gateway %q, port %s, path %q", in, tc.gateway, tc.port, tc.path)
			}
		})
	}
}
