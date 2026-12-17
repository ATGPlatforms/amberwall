package reconcile

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// nextPeerAddress returns the lowest free /32 inside subnet: the gateway (the
// subnet's first host, which /ip/address occupies), the subnet's broadcast
// address, and every address an existing peer holds are skipped. A full
// subnet is an error naming it, and a non-IPv4 subnet is an error: the strict
// tier refuses every write that brings one (intent.Check), but Validate, the
// render gate, does not, so a document stored before that rule can hold one.
func nextPeerAddress(subnet string, peers []intent.Peer) (string, error) {
	sub, err := netip.ParsePrefix(subnet)
	if err != nil {
		return "", err
	}
	if !sub.Addr().Is4() {
		return "", fmt.Errorf("vpn subnet %s: not an IPv4 prefix", sub)
	}
	held := make(map[netip.Addr]struct{}, len(peers))
	for _, peer := range peers {
		a, err := netip.ParsePrefix(peer.Address)
		if err != nil {
			return "", fmt.Errorf("peer %s: address %q: %w", peer.Name, peer.Address, err)
		}
		held[a.Addr()] = struct{}{}
	}
	// The subnet's first host is the gateway, which /ip/address occupies on
	// the router itself; handing it to a peer would collide with the router.
	gateway := sub.Addr().Next()
	// The last address is the IPv4 broadcast and is no peer's address either.
	last := sub.Addr().As4()
	mask := net.CIDRMask(sub.Bits(), 32)
	for i := range last {
		last[i] |= ^mask[i]
	}
	broadcast := netip.AddrFrom4(last)
	for addr := gateway.Next(); sub.Contains(addr) && addr != broadcast; addr = addr.Next() {
		if _, ok := held[addr]; !ok {
			return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
		}
	}
	return "", fmt.Errorf("vpn subnet %s has no free peer address", sub)
}
