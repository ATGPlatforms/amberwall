package takeover

import (
	"context"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Internet is where the router's internet comes in now, as the router itself
// answered before the reset (Any MikroTik spec D2). Only Start writes it.
type Internet struct {
	// Port is the port, by default name; "" when none was found.
	Port string `json:"port,omitempty"`
	// State is "connected" (a route was followed to a port), "configured"
	// (the router's own settings name the interface, but no route is active)
	// or "unknown".
	State string `json:"state"`
	// Path is what the computer's side is read against, by the names the
	// interfaces have now: from the route's interface down to the port, or,
	// with nothing found, the suggested port alone.
	Path []string `json:"path,omitempty"`
	// Gateway is the active default route's gateway address, the
	// immediate-gw before any %; empty when the route names only an
	// interface, or no route is active. The upstream network is the one on
	// the path that holds it (upstreamOf).
	Gateway string `json:"gateway,omitempty"`
}

// The finder's reads, all prints (Any MikroTik spec D2). The names are the
// commands exactly, so the RC-37 fixtures can be found by them.
const (
	routePrintCmd  = "/ip/route print terse where dst-address=0.0.0.0/0"
	dhcpClientCmd  = "/ip/dhcp-client print terse"
	pppoeClientCmd = "/interface/pppoe-client print terse"
	wanListCmd     = "/interface/list/member print terse where list=WAN"
)

// findInternet reads where the router's internet comes in (Any MikroTik spec
// D2): the active default route first, and with none the router's own
// internet settings — every enabled DHCP client row, then every enabled
// PPPoE client row, then every WAN-list member, in that order — as
// configured. Each answer is followed to a port by its type
// (followInterface): connected from the route, configured from the router's
// own settings. Of the settings, the first whose follow ends at a port wins;
// when none does, the first gate met applies; with neither, the answer is
// unknown. Failure is never an error: a read that fails leaves the state
// unknown and is logged. Only the two gates stop Start.
func findInternet(ctx context.Context, s *routeros.SSH, f *routeros.Facts) (in Internet, blocker, help string) {
	in = Internet{State: "unknown"}
	if iface, gateway, ok := activeDefaultRoute(ctx, s, f); ok {
		in.Gateway = gateway
		return followInterface(ctx, s, f, in, iface, gateway, "connected", 0)
	}
	// Step 2 (spec D2 ⚑): every candidate of one source, then the next
	// source. Each candidate is followed from a fresh path — they are
	// alternatives, not hops of one walk — and the first whose follow ends
	// at a port wins, as configured.
	tryConfigured := func(iface string) (Internet, string, string) {
		return followInterface(ctx, s, f, Internet{State: "unknown"}, iface, "", "configured", 0)
	}
	var gateIn Internet
	var gate, gateHelp string
	firstGate := func(in Internet, blocker, help string) {
		if blocker != "" && gate == "" {
			gateIn, gate, gateHelp = in, blocker, help
		}
	}
	for _, iface := range enabledInterfaces(ctx, s, dhcpClientCmd) {
		res, blocker, help := tryConfigured(iface)
		if res.Port != "" {
			return res, "", ""
		}
		firstGate(res, blocker, help)
	}
	for _, iface := range enabledInterfaces(ctx, s, pppoeClientCmd) {
		res, blocker, help := tryConfigured(iface)
		if res.Port != "" {
			return res, "", ""
		}
		firstGate(res, blocker, help)
	}
	for _, iface := range wanListMembers(ctx, s, f) {
		res, blocker, help := tryConfigured(iface)
		if res.Port != "" {
			return res, "", ""
		}
		firstGate(res, blocker, help)
	}
	if gate != "" {
		return gateIn, gate, gateHelp
	}
	// Nothing was found anywhere: the suggested port's current name is the
	// path the computer's side is read against (Any MikroTik spec D2).
	in.Path = []string{currentName(f, suggestedPort(hardwareOf(f)))}
	return in, "", ""
}

// activeDefaultRoute is the active default route's interface and gateway
// address: the flag column holds A, the lowest distance wins (RC-37), the
// interface is what follows % in immediate-gw — failing that, immediate-gw
// or gateway, when either names an interface the router has — and the
// gateway is the row's immediate-gw before any % (gatewayOf).
func activeDefaultRoute(ctx context.Context, s *routeros.SSH, f *routeros.Facts) (iface, gateway string, ok bool) {
	out, err := probeRead(ctx, s, routePrintCmd)
	if err != nil {
		slog.Warn("could not tell where the router's internet comes in", "err", err)
		return "", "", false
	}
	best, bestGateway, bestDistance := "", "", -1
	for _, row := range routeros.ParseTerse(out) {
		if !strings.Contains(row[routeros.TerseFlags], "A") {
			continue
		}
		distance := 0
		if d, err := strconv.Atoi(row["distance"]); err == nil {
			distance = d
		}
		if bestDistance != -1 && distance >= bestDistance {
			continue
		}
		iface := routeInterface(row, f)
		if iface == "" {
			continue
		}
		best, bestGateway, bestDistance = iface, gatewayOf(row), distance
	}
	return best, bestGateway, best != ""
}

// gatewayOf is the route row's gateway address, the immediate-gw before any
// % — empty when the row names an interface only.
func gatewayOf(row map[string]string) string {
	before, _, found := strings.Cut(row["immediate-gw"], "%")
	if !found {
		return ""
	}
	return before
}

// routeInterface reads one route row's interface (spec D2, step 1).
func routeInterface(row map[string]string, f *routeros.Facts) string {
	if gw := row["immediate-gw"]; gw != "" {
		if _, after, found := strings.Cut(gw, "%"); found {
			return after
		}
		if namesInterface(f, gw) {
			return gw
		}
	}
	if namesInterface(f, row["gateway"]) {
		return row["gateway"]
	}
	return ""
}

// namesInterface reports whether name is an interface this router has.
func namesInterface(f *routeros.Facts, name string) bool {
	if name == "" {
		return false
	}
	for _, i := range f.Interfaces {
		if i.Name == name {
			return true
		}
	}
	return false
}

// enabledInterfaces is every enabled row's interface in a client menu's
// terse print, in row order (spec D2 step 2): the flag column's X is
// disabled, and a row that names no interface has nothing to try.
func enabledInterfaces(ctx context.Context, s *routeros.SSH, cmd string) []string {
	out, err := probeRead(ctx, s, cmd)
	if err != nil {
		slog.Warn("could not tell where the router's internet comes in", "err", err)
		return nil
	}
	var ifaces []string
	for _, row := range routeros.ParseTerse(out) {
		if strings.Contains(row[routeros.TerseFlags], "X") {
			continue
		}
		if iface := row["interface"]; iface != "" {
			ifaces = append(ifaces, iface)
		}
	}
	return ifaces
}

// wanListMembers is every WAN-list member that names an interface the router
// has, in list order.
func wanListMembers(ctx context.Context, s *routeros.SSH, f *routeros.Facts) []string {
	out, err := probeRead(ctx, s, wanListCmd)
	if err != nil {
		slog.Warn("could not tell where the router's internet comes in", "err", err)
		return nil
	}
	var members []string
	for _, row := range routeros.ParseTerse(out) {
		if namesInterface(f, row["interface"]) {
			members = append(members, row["interface"])
		}
	}
	return members
}

// followInterface walks the route's interface down to a port, by its type in
// the facts (spec D2's table), at most four steps. An ether interface is
// done; a PPPoE client is followed to the interface it dials over; a bridge
// is followed through the gateway's MAC address in the ARP table to the
// bridge port that learned it; everything that is not Ethernet is a gate
// (mobile data, Wi-Fi, a tunnel — or a VLAN, which the settings cannot carry
// back). Anything else, or a read that fails, stops as unknown with the path
// so far. Failure is never an error.
func followInterface(ctx context.Context, s *routeros.SSH, f *routeros.Facts, in Internet, iface, gateway, state string, steps int) (Internet, string, string) {
	if steps >= 4 {
		return in, "", ""
	}
	kind, port := interfaceKind(f, iface)
	if kind == "" {
		return in, "", ""
	}
	in.Path = append(in.Path, iface)
	switch kind {
	case "ether":
		in.Port, in.State = port, state
		return in, "", ""
	case "pppoe-out":
		out, err := probeRead(ctx, s, "/interface/pppoe-client print terse where name="+routeros.Quote(iface))
		if err != nil {
			slog.Warn("could not tell where the router's internet comes in", "err", err)
			return in, "", ""
		}
		if rows := routeros.ParseTerse(out); len(rows) > 0 && rows[0]["interface"] != "" {
			return followInterface(ctx, s, f, in, rows[0]["interface"], "", state, steps+1)
		}
		return in, "", ""
	case "vlan":
		return in, "internet-vlan",
			"This router's internet comes in on a VLAN (" + iface + ", on " + vlanUnder(ctx, s, iface) + "). Amberwall can't set up an internet connection that needs a VLAN yet."
	case "bridge":
		mac, ok := arpMAC(ctx, s, gateway)
		if !ok {
			return in, "", ""
		}
		out, err := probeRead(ctx, s, "/interface/bridge/host print terse where mac-address="+routeros.Quote(mac))
		if err != nil {
			slog.Warn("could not tell where the router's internet comes in", "err", err)
			return in, "", ""
		}
		if rows := routeros.ParseTerse(out); len(rows) > 0 && rows[0]["on-interface"] != "" {
			return followInterface(ctx, s, f, in, rows[0]["on-interface"], gateway, state, steps+1)
		}
		return in, "", ""
	case "lte":
		return in, "internet-not-ethernet", notEthernetWords(iface, "mobile data")
	case "wifi", "wlan":
		return in, "internet-not-ethernet", notEthernetWords(iface, "Wi-Fi")
	case "wg", "ovpn-out", "sstp-out", "l2tp-out", "pptp-out", "gre", "eoip", "ipip", "6to4":
		return in, "internet-not-ethernet", notEthernetWords(iface, "a tunnel")
	}
	return in, "", ""
}

// notEthernetWords is the finder's own internet-not-ethernet sentence (spec
// D3's table, the finder's two rows).
func notEthernetWords(iface, what string) string {
	return "This router's internet comes in over " + iface + ", which is " + what +
		". Amberwall needs it to come in on an Ethernet port."
}

// vlanUnder reads the VLAN's own interface, for the gate's sentence.
func vlanUnder(ctx context.Context, s *routeros.SSH, iface string) string {
	out, err := probeRead(ctx, s, "/interface/vlan print terse where name="+routeros.Quote(iface))
	if err != nil {
		return iface
	}
	if rows := routeros.ParseTerse(out); len(rows) > 0 && rows[0]["interface"] != "" {
		return rows[0]["interface"]
	}
	return iface
}

// arpMAC is the gateway's MAC address, from the ARP table.
func arpMAC(ctx context.Context, s *routeros.SSH, gateway string) (string, bool) {
	addr, err := netip.ParseAddr(gateway)
	if err != nil || addr.IsUnspecified() {
		return "", false
	}
	out, err := probeRead(ctx, s, "/ip/arp print terse where address="+addr.String())
	if err != nil {
		slog.Warn("could not tell where the router's internet comes in", "err", err)
		return "", false
	}
	if rows := routeros.ParseTerse(out); len(rows) > 0 && rows[0]["mac-address"] != "" {
		return rows[0]["mac-address"], true
	}
	return "", false
}

// interfaceKind is the interface's type and its default name, or "" for an
// interface the facts do not list.
func interfaceKind(f *routeros.Facts, name string) (kind, defaultName string) {
	for _, i := range f.Interfaces {
		if i.Name == name {
			if i.DefaultName != "" {
				return i.Type, i.DefaultName
			}
			return i.Type, i.Name
		}
	}
	return "", ""
}
