package render

import "strconv"

// earlyGuard is the take-over script's third step (launch-safety spec T2),
// between the LAN core and the WAN. The router runs a take-over script line
// by line, and the line that brings the internet connection up opens the
// router to the internet side; a script the router stops at a refused line
// leaves it as far as it got. So what guards the router from that side runs
// first, in four pieces, each in the order it had in firewall() and
// hardening():
//
//  1. Amberwall's own address in aw-mgmt, then the places the router may be
//     managed from (managementSources);
//  2. the whole IPv4 input chain, fw:in:mgmt to fw:in:drop;
//  3. the whole IPv6 firewall while IPv6 is on, or IPv6 switched off while
//     it is off;
//  4. the MAC server's, MAC WinBox's and neighbour discovery's limits.
//
// Piece 3 is there with IPv6 off too. A reset router has a link-local IPv6
// address on every port whose link is up, the WAN port among them, and
// answers its services on it until IPv6 is switched off. Switching it off
// here closes that with the IPv4 input chain, before the WAN, and ipv6()
// renders nothing then.
//
// It names only aw-mgmt, aw-bad-ipv6 and the interface lists the LAN core
// creates. The forward chain stays in firewall(), because its order is
// positional, and the services' limits stay in hardening(), because www-ssl
// names the certificate system() makes. A script that stops after the early
// guard still lets a LAN computer in through fw:in:lan, and a WAN-side one
// through fw:in:mgmt-wan; the services aren't limited until the end, so SSH
// answers.
func (b *builder) earlyGuard() {
	b.add("/ip/firewall/address-list", "fw:mgmt:host", map[string]string{"list": "aw-mgmt", "address": b.params.HostIP})
	b.managementSources()
	b.filter("fw:in:mgmt", map[string]string{"chain": "input", "action": "accept", "src-address-list": "aw-mgmt", "in-interface-list": "LAN"})
	if b.doc.Security.ManagementFromWan {
		b.filter("fw:in:mgmt-wan", map[string]string{"chain": "input", "action": "accept", "src-address-list": "aw-mgmt", "in-interface-list": "WAN", "protocol": "tcp", "dst-port": "22,443"})
	}
	b.filter("fw:in:established", map[string]string{"chain": "input", "action": "accept", "connection-state": "established,related,untracked"})
	b.filter("fw:in:invalid", map[string]string{"chain": "input", "action": "drop", "connection-state": "invalid"})
	b.filter("fw:in:icmp", map[string]string{"chain": "input", "action": "accept", "protocol": "icmp"})
	b.filter("fw:in:lan", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "LAN"})
	wg := b.doc.VPN.WireGuard
	if wg.Enabled {
		b.filter("fw:in:vpn", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "VPN"})
	}
	if b.hasGuest() {
		b.filter("fw:in:guest-udp", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "GUEST", "protocol": "udp", "dst-port": "53,67,123"})
		b.filter("fw:in:guest-tcp", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "GUEST", "protocol": "tcp", "dst-port": "53"})
	}
	if wg.Enabled {
		b.filter("fw:in:wireguard", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "WAN", "protocol": "udp", "dst-port": strconv.Itoa(wg.ListenPort)})
	}
	b.filter("fw:in:drop", map[string]string{"chain": "input", "action": "drop"})
	if b.doc.WAN.IPv6.Enabled {
		b.firewall6()
	} else {
		b.setp("/ipv6/settings", "", "", map[string]string{"disable-ipv6": "yes"})
	}
	b.setp("/tool/mac-server", "", "", map[string]string{"allowed-interface-list": "LAN"})
	b.setp("/tool/mac-server/mac-winbox", "", "", map[string]string{"allowed-interface-list": "LAN"})
	discover := "LAN"
	if b.doc.Security.NeighborDiscovery == "off" {
		discover = "none"
	}
	b.setp("/ip/neighbor/discovery-settings", "", "", map[string]string{"discover-interface-list": discover})
}
