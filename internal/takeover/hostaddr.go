package takeover

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// DefaultHostAddress reports Amberwall's own address as the router sees it.
//
// It asks the router rather than looking at the connection's local end,
// because those are not the same address in the deployment this product
// actually ships: deploy/compose/docker-compose.yml runs amberwalld with
// bridge networking and port mappings, so the local end is a 172.x address on
// Docker's bridge that the router has never seen. Rendering that into aw-mgmt
// and the syslog target would give the router a management allow-list naming
// nothing, and on the documented bench wiring the managementFromWan rule would
// name it too — locking Amberwall out of the router it had just set up.
//
// AW_HOST_IP overrides everything: a multi-homed host, or one behind a second
// NAT, knows better than either end of this conversation. The host's own
// outbound address is the last resort, for a router that answers SSH but not
// this query.
func DefaultHostAddress(ctx context.Context, s *routeros.SSH, user string) (string, error) {
	if v := strings.TrimSpace(os.Getenv("AW_HOST_IP")); v != "" {
		return v, nil
	}
	// The user is the one typed into the wizard: SessionAddress quotes and
	// escapes it, and cuts it at its first + (M5c spec §2.4). A router with no
	// matching session, or an unknown menu, is no failure here: both fall
	// through to the outbound-address fallback below.
	if addr, err := routeros.SessionAddress(ctx, s, user); err == nil {
		return addr, nil
	}
	if addr := outboundAddress(); addr != "" {
		slog.Warn("the router did not report this session's own address; "+
			"falling back to this host's outbound address — set AW_HOST_IP if that is wrong",
			"address", addr)
		return addr, nil
	}
	return "", errors.New("takeover: could not work out Amberwall's own address as the router sees it — set AW_HOST_IP")
}

// outboundAddress is the local end of a route towards a documentation
// address. No packet is sent — a UDP "connection" only picks a route and binds
// a source address — so this costs nothing and reaches nothing.
func outboundAddress() string {
	c, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		return ""
	}
	defer func() { _ = c.Close() }()
	host, _, err := net.SplitHostPort(c.LocalAddr().String())
	if err != nil {
		return ""
	}
	return host
}
