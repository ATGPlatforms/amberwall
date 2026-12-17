package render

import (
	"net/netip"
	"strconv"
	"strings"
)

const wgInterface = "wireguard1"

// gatewayOf returns the first host address of a CIDR with the same prefix length.
// internal/reconcile's vpnGateway (reconcile/vpn.go) is the same address
// without the prefix, and a client config's DNS line names it. The router
// holds this one, so the two must agree: a change to one is a change to both.
func gatewayOf(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return cidr
	}
	return p.Masked().Addr().Next().String() + "/" + strconv.Itoa(p.Bits())
}

// vpn renders the WireGuard server, peers and the MikroTik cloud DDNS setting.
func (b *builder) vpn() {
	wg := b.doc.VPN.WireGuard
	// ddns-enabled is not a plain boolean on RouterOS 7.24.1: "no" (and
	// "no-forced") are refused outright with a bare "syntax error", confirmed
	// against a real CHR (Task 22's rig) - only "yes" and "auto" parse. "auto"
	// is RouterOS's own out-of-the-box default and, since Amberwall never
	// configures any other cloud-dependent feature (e.g. back-to-home-vpn),
	// behaves as off in every rendered configuration that does not explicitly
	// want MikroTik Cloud DDNS below.
	ddns := "auto"
	if wg.Enabled {
		b.add("/interface/wireguard", "vpn:wg", map[string]string{"name": wgInterface, "listen-port": strconv.Itoa(wg.ListenPort), "private-key": wg.PrivateKey})
		b.add("/interface/list/member", "net:member:vpn:"+wgInterface, map[string]string{"interface": wgInterface, "list": "VPN"})
		b.add("/ip/address", "vpn:address", map[string]string{"address": gatewayOf(wg.Subnet), "interface": wgInterface})
		b.add("/ip/firewall/address-list", "vpn:clients", map[string]string{"list": "aw-vpn-clients", "address": wg.Subnet})
		for _, p := range wg.Peers {
			b.add("/interface/wireguard/peers", "vpn:peer:"+p.Key, map[string]string{
				"name": p.Key, "interface": wgInterface, "public-key": p.PublicKey, "allowed-address": p.Address,
			})
			if !p.AllowLAN {
				ip := strings.TrimSuffix(p.Address, "/32")
				b.filter("vpn:peer:"+p.Key+":no-lan", map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "VPN", "out-interface-list": "!WAN", "src-address": ip})
			}
		}
		if wg.Endpoint.Mode == "mikrotik-cloud" {
			ddns = "yes"
		}
	}
	b.setp("/ip/cloud", "", "", map[string]string{"ddns-enabled": ddns, "update-time": "no"})
}
