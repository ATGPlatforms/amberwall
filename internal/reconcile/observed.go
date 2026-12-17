package reconcile

import (
	"context"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Observed is what the closures need and cannot read for themselves: for
// each device, keyed by UPPER-CASE MAC, the address it currently holds.
// The mutation closures run a second time in finishApply's flip, against
// the pending draft, when the request's context is long gone — so
// everything they need from the store is resolved before they are built.
// Same reason as storeGroupOf and hostIP.
//
// Upper case because that is what the engine normalises every observed MAC to
// before a device row is written (internal/engine/identity.go) and what
// PromoteDevice writes into the document, while a hand-pasted document may
// carry either.
//
// A device with no entry is not an error and not a zero address: it is a
// device nothing has seen on one, and AllocateAddress reads the empty string
// as "the main network", which is the fallback a brand-new device gets.
type Observed map[string]string

// ObservedOf resolves one store device and its merged aliases.
//
// The aliases come back as well as their addresses because Task 2 promotes
// them, and the caller must not have to ask the store twice for the same
// fact — the second ask would be inside a closure that has no store.
func (m *Manager) ObservedOf(ctx context.Context, d store.Device) (Observed, []store.Device, error) {
	aliases, err := m.cfg.Store.Devices.Aliases(ctx, d.ID)
	if err != nil {
		return nil, nil, err
	}
	obs := make(Observed, 1+len(aliases))
	for _, row := range append([]store.Device{d}, aliases...) {
		ip, ok, err := m.cfg.Store.Devices.CurrentIP(ctx, row.ID)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			obs[strings.ToUpper(row.MAC)] = ip
		}
	}
	return obs, aliases, nil
}
