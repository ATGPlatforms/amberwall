package render

import "testing"

func TestVPNSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.vpn()
	assertLines(t, b, []string{
		`/interface/wireguard add name=wireguard1 disabled=no listen-port=13231 private-key="dGVzdC1vbmx5LTMyLWJ5dGUtcGxhY2Vob2xkZXIteHg=" comment=aw:vpn:wg`,
		"/interface/list/member add disabled=no interface=wireguard1 list=VPN comment=aw:net:member:vpn:wireguard1",
		"/ip/address add address=10.44.0.1/24 disabled=no interface=wireguard1 comment=aw:vpn:address",
		"/ip/firewall/address-list add address=10.44.0.0/24 disabled=no list=aw-vpn-clients comment=aw:vpn:clients",
		`/interface/wireguard/peers add name=ajay-phone allowed-address=10.44.0.2/32 disabled=no interface=wireguard1 public-key="pPeerPublicKeyBase64ForTestsOnly00000000000=" comment=aw:vpn:peer:ajay-phone`,
		"/ip/cloud set ddns-enabled=yes update-time=no",
	})
}

func TestVPNPeerWithoutLANAndManualEndpoint(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.VPN.WireGuard.Peers[0].AllowLAN = false
	b.doc.VPN.WireGuard.Endpoint.Mode = "manual"
	b.doc.VPN.WireGuard.Endpoint.Host = "home.example.org"
	b.vpn()
	mustContain(t, b.set.Lines(),
		"/ip/firewall/filter add chain=forward action=drop disabled=no in-interface-list=VPN out-interface-list=!WAN src-address=10.44.0.2 comment=aw:vpn:peer:ajay-phone:no-lan",
		"/ip/cloud set ddns-enabled=auto update-time=no",
	)
}

func TestVPNDisabled(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.VPN.WireGuard.Enabled = false
	b.vpn()
	assertLines(t, b, []string{"/ip/cloud set ddns-enabled=auto update-time=no"})
}

func TestGatewayOf(t *testing.T) {
	if got := gatewayOf("10.44.0.0/24"); got != "10.44.0.1/24" {
		t.Errorf("gatewayOf = %q", got)
	}
}
