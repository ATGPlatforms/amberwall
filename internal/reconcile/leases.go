package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// HeldLeases maps an UPPER-CASE MAC to the address of the BOUND lease the
// router holds for it right now, on whichever DHCP server holds it. A MAC with
// no bound lease is absent.
//
// It is the router's own answer to "which address does this device already
// have", which is the address a rule scoped to that device reserves (D2,
// 2026-09-19 bench round). device_ips is deliberately not the source: it is
// what the store last OBSERVED, it holds addresses the router has since
// re-leased to somebody else, and it carries no state at all — a lease the
// router has expired reads exactly like one it is handing out now.
type HeldLeases map[string]string

// ErrLeasesUnreadable wraps a failed read of /ip/dhcp-server/lease. A rule
// that reaches a device cannot be saved correctly without it, so it is an
// error, never a silent fallback to the band.
var ErrLeasesUnreadable = errors.New("reconcile: the router's address leases could not be read")

// leaseMenu is where RouterOS keeps the leases it is currently serving, on
// every DHCP server the router runs at once.
const leaseMenu = "ip/dhcp-server/lease"

// heldLeases reads the addresses the router leases out right now, keyed by
// upper-case MAC. Only a BOUND lease is an address a device holds: a row that
// is `offered` or `waiting` describes one the router is not serving (yet), and
// reserving it would take an address out from under the server still looking
// for somewhere to put that lease.
//
// The read is narrowed to the three properties the answer is built from. A
// router with a busy household's worth of leases has no business sending the
// rest, and none of it is read.
//
// An absent menu is no leases rather than a failure: a router running no DHCP
// server has none, and ReadLive reads an absent menu the same way. Any other
// answer is ErrLeasesUnreadable, because a request that needs an address must
// not be saved on a guess about which one the device already holds.
func (m *Manager) heldLeases(ctx context.Context) (HeldLeases, error) {
	c, err := m.cfg.Client()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLeasesUnreadable, err)
	}
	rows, err := c.Print(ctx, leaseMenu, &routeros.PrintOptions{
		PropList: []string{"mac-address", "address", "status"}})
	if err != nil {
		if routeros.IsNotFound(err) {
			return HeldLeases{}, nil
		}
		return nil, fmt.Errorf("%w: reading %s: %v", ErrLeasesUnreadable, leaseMenu, err)
	}
	held := make(HeldLeases, len(rows))
	for _, row := range rows {
		mac, addr := row["mac-address"], row["address"]
		if row["status"] != "bound" || mac == "" || addr == "" {
			continue
		}
		held[strings.ToUpper(mac)] = addr
	}
	return held, nil
}
