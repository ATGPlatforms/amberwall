package reconcile

import (
	"context"
	"net/netip"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// lookupAddr is where the after-change check and the readings of whether
// lookups still work send their name lookup: cfg.DNSAddr's address, but only
// while Amberwall's computer is on one of doc's main networks, where the
// router's firewall lets it manage the router. From the router's internet
// side, or from a network beyond it, the router drops the question, so a
// lookup from there could only fail. "" skips it, as AW_PROBE_DNS=off does.
func (m *Manager) lookupAddr(ctx context.Context, doc *intent.Document) string {
	if m.cfg.DNSAddr == nil || !onOwnNetwork(doc, m.knownHostAddress(ctx)) {
		return ""
	}
	return m.cfg.DNSAddr()
}

// onOwnNetwork reports whether addr, a bare address, is inside the subnet of
// one of doc's main networks. Intent subnets are IPv4, and an address that
// doesn't parse, an empty one or one with a port, is in none of them: the
// rule doesn't guess.
func onOwnNetwork(doc *intent.Document, addr string) bool {
	if doc == nil {
		return false
	}
	a, _ := netip.ParseAddr(addr) // the zero Addr, for one that doesn't parse, is in no subnet
	for _, n := range doc.Networks {
		p, _ := netip.ParsePrefix(n.Subnet)
		if n.Kind == "main" && p.Contains(a) {
			return true
		}
	}
	return false
}

// knownHostAddress is Amberwall's own address as the router last saw it,
// without asking the router again: Protect's view is a page load, and a read
// there could hold it for hostAddressReadBound. AW_HOST_IP wins. Otherwise it
// is hostAddress's last answer, however old, while render.host_ip is still
// the address it was read against, and otherwise render.host_ip. With nothing
// cached, the zero cache matches only an empty render.host_ip, and gives "",
// as render.host_ip would.
func (m *Manager) knownHostAddress(ctx context.Context) string {
	if m.cfg.HostIPOverride != "" {
		return m.cfg.HostIPOverride
	}
	recorded, _, _ := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	m.mu.Lock()
	last := m.hostAddr
	m.mu.Unlock()
	if last.recorded == recorded {
		return last.addr
	}
	return recorded
}
