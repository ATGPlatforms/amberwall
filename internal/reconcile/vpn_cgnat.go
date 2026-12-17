package reconcile

import "net/netip"

// The kinds of NAT a WAN address sits behind (launch-safety spec O6), as
// VPNView.NATKind carries them. A public address is the empty kind, and so
// is an address not known; CarrierNATKnown tells those two apart.
const (
	natCarrier = "carrier"
	natPrivate = "private"
)

// cgnatRanges are the prefixes that mean the WAN is behind the ISP's own
// NAT. MustParsePrefix panics on a bad literal, so at package level that
// failure surfaces at startup, not on whichever call happens to run first.
var cgnatRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // RFC 6598, not 100.0.0.0/8
}

// privateRanges are RFC 1918's: a WAN address in one means another router or
// modem stands between this router and the internet.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// noAddressRanges are the prefixes that mean the WAN has no usable address
// at all (M5c spec §5.2, A12): 169.254.0.0/16 is link-local, what a client
// gives itself when no DHCP server answers, and 0.0.0.0/8 is "this network",
// never a host's own. Neither is carrier NAT or private, and neither is a
// public address. natVerdict skips them as it skips an empty address;
// WANIsCarrierNAT and wanNATKind do not consult them.
var noAddressRanges = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), // RFC 3927
	netip.MustParsePrefix("0.0.0.0/8"),      // RFC 1122 §3.2.1.3
}

// noWANAddress reports whether addr counts as no address at all.
func noWANAddress(addr netip.Addr) bool {
	for _, p := range noAddressRanges {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// WANIsCarrierNAT reports whether the router's WAN address is a carrier-grade
// NAT one, inside 100.64.0.0/10 (RFC 6598): the provider shares one public
// address among several customers, and nothing on the household's side can
// open it to remote access. An RFC 1918 address is not carrier NAT. It means
// another router or modem in front of this one, which a port forward or
// bridge mode opens: the bench router's WAN was 10.73.31.114, behind the
// home router, and a phone reached its tunnel (bench 2026-09-27). wanNATKind
// tells the two apart (launch-safety spec O6).
func WANIsCarrierNAT(addr netip.Addr) bool {
	for _, p := range cgnatRanges {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// wanNATKind is the kind of NAT the WAN address addr sits behind: natCarrier,
// natPrivate, or "" for a public address.
func wanNATKind(addr netip.Addr) string {
	if WANIsCarrierNAT(addr) {
		return natCarrier
	}
	for _, p := range privateRanges {
		if p.Contains(addr) {
			return natPrivate
		}
	}
	return ""
}
