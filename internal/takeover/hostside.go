package takeover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// HostSide is which side of the router Amberwall's computer is on, read off
// the router itself during the preflight (launch-safety spec T0). A job saved
// before this existed decodes with Side "", which every user of it reads as
// unknown and answers with the behaviour that came before.
type HostSide struct {
	Side           string `json:"side"`                     // "lan", "wan" or "routed"; "" when unknown
	Subnet         string `json:"subnet,omitempty"`         // the network holding hostIP, e.g. 10.10.0.0/24
	RouterAddress  string `json:"routerAddress,omitempty"`  // the router's address on it, e.g. 10.10.0.1
	UpstreamSubnet string `json:"upstreamSubnet,omitempty"` // the path's network that holds the gateway, else the first that isn't a /32
	// Interface is the interface the address row that holds the computer
	// names, by the name it has now; the port reads below need it. Port is
	// the port the computer is plugged into, when the router could tell (Any
	// MikroTik spec D2): a computer on the router's Wi-Fi, or one whose port
	// a read failed to name, has none.
	Interface string `json:"interface,omitempty"`
	Port      string `json:"port,omitempty"`
	MAC       string `json:"mac,omitempty"`
	OnWifi    bool   `json:"onWifi,omitempty"`
	SSID      string `json:"ssid,omitempty"`
}

// The sides HostSide.Side names.
const (
	// sideLAN: the computer is on one of the router's own networks.
	sideLAN = "lan"
	// sideWAN: the computer is on the network of the router's internet port,
	// beside the router rather than behind it.
	sideWAN = "wan"
	// sideRouted: no network of the router's holds the computer, so it is
	// beyond another router.
	sideRouted = "routed"
)

// The reads readHostSide makes, all of them prints. The ARP read takes the
// computer's address, and the Wi-Fi read and the bridge-host read its MAC
// address, after the "=".
const (
	addressCommand    = "/ip/address print terse"
	arpCommand        = "/ip/arp print terse where address="
	wifiClientCommand = "/interface/wifi/registration-table print terse where mac-address="
	bridgeHostCommand = "/interface/bridge/host print terse where mac-address="
)

// errPortUnread is what readHostSide wraps a failed bridge host table read in,
// the only read it carries on past (B2).
var errPortUnread = errors.New("takeover: could not read which port the computer running Amberwall is on")

// readHostSide asks the router, over the preflight's own session, which of
// its networks holds Amberwall's computer at hostIP, what its MAC address
// is, whether it is on the router's Wi-Fi, and which port it is plugged
// into. internet is the path the internet was followed through (Any MikroTik
// spec D2) — the names the interfaces have now, from the route's interface
// down to the port — and gateway is the active default route's gateway
// address, "" when the route names only an interface. f is what the router
// says about itself, which tells an interface's kind; a caller that holds no
// facts passes an empty set, and an interface the facts do not list has no
// kind.
//
// The router's addresses decide the side, against the path: the first whose
// network holds hostIP gives the subnet and the router's own address on it,
// and it is side wan when that address is on an interface in the path, side
// lan on any other interface. No such address is side routed. The upstream
// network is the one on the path that holds the gateway; with no gateway, or
// none on the path holding it, it is the path's first that is not a /32: a
// PPPoE client's own address is a /32, so it never becomes one.
//
// The internet on a bridge (spec D2): the address holding the computer is
// then on a bridge in the path, and the side comes from the computer's own
// bridge port — the port the internet was followed to is side wan, another
// port side lan, a port the host table will not name leaves the side
// unknown; the port is kept only when the side comes out lan. The
// computer's own port (spec D2) is kept for the choice rules:
// for a LAN-side computer with a MAC address, its address row's interface
// when that is a port, or the bridge host table's answer when it is a
// bridge. A computer on the router's Wi-Fi, or a read that fails, has none.
//
// hostIP is parsed first and every read written from the parsed address and
// the quoted MAC, so nothing but an address or a MAC reaches the router's
// command line. The Wi-Fi clients are asked only on side lan with a MAC
// address to ask for; a router with no wifi menu answers with a console
// error, which holds no row, so the computer reads as not on Wi-Fi.
//
// An error leaves the side unknown, and the caller logs it and carries on: a
// read that fails, an address that does not parse, or a router that lists no
// addresses at all. A failed bridge host table read is carried on past and
// returned with that HostSide and the first such error, wrapped around
// errPortUnread. On the computer's-port path the side stays lan, no port is
// kept and the Wi-Fi read is still made; on the internet-on-a-bridge path the
// side is left unknown and the Wi-Fi read is not made. Start logs it and
// carries on with those facts, as before; Review's second look logs it and
// keeps what it read — without the port, and with the side unknown on the
// bridge path (B2); Confirm logs it and stops before the reset (C7).
func readHostSide(ctx context.Context, s *routeros.SSH, hostIP string, internet []string, gateway string, f *routeros.Facts) (HostSide, error) {
	addr, err := netip.ParseAddr(hostIP)
	if err != nil {
		return HostSide{}, err
	}
	out, err := probeRead(ctx, s, addressCommand)
	if err != nil {
		return HostSide{}, err
	}
	rows := routeros.ParseTerse(out)
	if len(rows) == 0 {
		return HostSide{}, errors.New("the router listed no addresses")
	}
	onPath := map[string]bool{}
	for _, name := range internet {
		onPath[name] = true
	}
	h := HostSide{Side: sideRouted, UpstreamSubnet: upstreamOf(rows, onPath, gateway)}
	for _, row := range rows {
		prefix, err := netip.ParsePrefix(row["address"])
		if err != nil {
			continue
		}
		network := prefix.Masked()
		iface := row["interface"]
		onInternetPath := onPath[iface]
		if h.Subnet == "" && network.Contains(addr) {
			h.Subnet, h.RouterAddress = network.String(), prefix.Addr().String()
			h.Interface = iface
			h.Side = sideLAN
			if onInternetPath {
				h.Side = sideWAN
			}
		}
	}
	out, err = probeRead(ctx, s, arpCommand+addr.String())
	if err != nil {
		return HostSide{}, err
	}
	if rows := routeros.ParseTerse(out); len(rows) > 0 {
		h.MAC = rows[0]["mac-address"]
	}
	var portErr error
	// The internet on a bridge (spec D2 ⚑): the address holding the
	// computer is on a bridge in the path, and the side comes from the
	// computer's bridge port — the internet port is wan, another is lan,
	// a port the host table will not name, or a host table read that fails,
	// leaves the side unknown and the Wi-Fi read unmade. The computer's own
	// port is kept only when the side comes out lan (spec D2: HostSide.Port
	// is read for side lan): a computer beside the router on its internet
	// side has no port of its own for the choice rules to keep.
	if h.Side == sideWAN && h.Interface != "" {
		if kind, _ := interfaceKind(f, h.Interface); kind == "bridge" && onPath[h.Interface] {
			h.Side = ""
			port, ok, err := bridgePortOf(ctx, s, h.MAC)
			if err != nil && portErr == nil {
				portErr = fmt.Errorf("%w: %w", errPortUnread, err)
			}
			if ok {
				switch {
				case isInternetPort(f, port, internet):
					h.Side = sideWAN
				case port != "":
					h.Port = etherDefault(f, port)
					h.Side = sideLAN
				}
			}
		}
	}
	// The computer's own port (spec D2 ⚑): for a LAN-side computer with a
	// MAC address, the port it is plugged into, from its address row's
	// interface or the bridge host table. A computer on the router's Wi-Fi,
	// or a read that fails, has none: on this path a failed bridge host table
	// read leaves the side lan and the port unset, is returned with the side
	// and the error, and the Wi-Fi read below is still made.
	if h.Port == "" && h.Side == sideLAN && h.MAC != "" && h.Interface != "" {
		kind, port := interfaceKind(f, h.Interface)
		switch kind {
		case "ether":
			h.Port = port
		case "bridge":
			p, ok, err := bridgePortOf(ctx, s, h.MAC)
			if err != nil && portErr == nil {
				portErr = fmt.Errorf("%w: %w", errPortUnread, err)
			}
			if ok {
				h.Port = etherDefault(f, p)
			}
		}
	}
	if h.Side != sideLAN || h.MAC == "" {
		return h, portErr
	}
	out, err = probeRead(ctx, s, wifiClientCommand+routeros.Quote(h.MAC))
	if err != nil {
		return HostSide{}, err
	}
	if rows := routeros.ParseTerse(out); len(rows) > 0 {
		h.OnWifi, h.SSID = true, rows[0]["ssid"]
	}
	return h, portErr
}

// upstreamOf is the upstream network: of the rows whose address parses as a
// prefix, whose interface is on the path and that are not a /32, the first
// whose masked network holds gateway; failing that, the first of them, and ""
// when none is. A gateway that is "" parses to the zero address, which no
// prefix contains, so a missing gateway needs no branch of its own.
func upstreamOf(rows []map[string]string, onPath map[string]bool, gateway string) string {
	gw, _ := netip.ParseAddr(gateway)
	first := ""
	for _, row := range rows {
		prefix, err := netip.ParsePrefix(row["address"])
		if err != nil || !onPath[row["interface"]] || prefix.Bits() == 32 {
			continue
		}
		network := prefix.Masked()
		if first == "" {
			first = network.String()
		}
		if network.Contains(gw) {
			return network.String()
		}
	}
	return first
}

// bridgePortOf is the port a MAC address sits on, from the bridge host
// table. An interface in the path that is not a bridge never reaches here.
// The bool says the table named a port; a failed read returns its error with
// no port, for the caller to carry on past and return.
func bridgePortOf(ctx context.Context, s *routeros.SSH, mac string) (string, bool, error) {
	if mac == "" {
		return "", false, nil
	}
	out, err := probeRead(ctx, s, bridgeHostCommand+routeros.Quote(mac))
	if err != nil {
		return "", false, err
	}
	if rows := routeros.ParseTerse(out); len(rows) > 0 {
		return rows[0]["on-interface"], true, nil
	}
	return "", false, nil
}

// etherDefault is the default name of the ether interface that name carries
// now, or "" when it names anything else — a bridged Wi-Fi interface, a
// bridge, an interface the facts do not list. HostSide.Port is kept in
// default names, the names the settings' ports carry (Any MikroTik spec D2).
func etherDefault(f *routeros.Facts, name string) string {
	kind, defaultName := interfaceKind(f, name)
	if kind != "ether" {
		return ""
	}
	return defaultName
}

// isInternetPort reports whether port — the bridge host table's answer, in
// the name the interface carries now — is the port the internet was followed
// to: the path's last name when the path ends on a port, or the name
// anywhere in a path that ended on a bridge. Port and path are compared in
// both name-spaces, as the router names them now and by default name, like
// with like, so a renamed port is still the one the path ended at (Any
// MikroTik spec D2).
func isInternetPort(f *routeros.Facts, port string, internet []string) bool {
	if port == "" || len(internet) == 0 {
		return false
	}
	last := internet[len(internet)-1]
	kind, defaultName := interfaceKind(f, last)
	if port == last || port == defaultName {
		return true
	}
	return kind == "bridge" && slices.ContainsFunc(internet, func(name string) bool {
		return name == port || etherDefault(f, name) == port
	})
}
