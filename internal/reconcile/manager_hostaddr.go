package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// hostAddressCacheFor is how long a review trusts the router's last answer
// about Amberwall's own address before it asks again (launch-safety spec T4):
// a review and the apply that follows it ask once between them.
const hostAddressCacheFor = 10 * time.Minute

// hostAddressReadBound bounds the read, the dial and the command together.
// The review waits for it, and DialSSH's own bound covers the dial only, so a
// router that answered the handshake and then stalled would hold the review
// open. A var so a test can shrink it, the same way routerReadBound is.
var hostAddressReadBound = 15 * time.Second

// hostAddrCache is the router's last answer to hostAddress.
type hostAddrCache struct {
	addr     string    // the address the router reported
	at       time.Time // when it reported it, on cfg.Now's clock
	recorded string    // render.host_ip when it reported it
}

// hostAddress is Amberwall's own address as the router sees it now, for a
// review to render and judge with (launch-safety spec T4). HostIPOverride
// wins. Otherwise it asks over cfg.SSH, as the service user, where the
// session it opens comes from (routeros.SessionAddress). It trusts the answer
// for hostAddressCacheFor while render.host_ip stays the address it was read
// against: a take-over or an adoption that records another address is asked
// about afresh. A read that fails falls back to render.host_ip, with fresh
// false, and is not kept, so the next review asks again.
//
// It writes nothing. render.host_ip changes only when an apply that carried
// the new address succeeds (finishApply, ⚑): a review nobody applies, and an
// apply that is refused or fails, leave it as it was.
func (m *Manager) hostAddress(ctx context.Context) (addr string, fresh bool) {
	if m.cfg.HostIPOverride != "" {
		return m.cfg.HostIPOverride, true
	}
	// paramsFor has just read it too. A store that fails between the two
	// reads leaves it empty, which is no address, and the review blocks on
	// it (host-network).
	recorded, _, _ := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	now := m.cfg.Now()
	m.mu.Lock()
	last := m.hostAddr
	m.mu.Unlock()
	if last.recorded == recorded && now.Sub(last.at) < hostAddressCacheFor {
		return last.addr, true
	}
	addr, err := m.readHostAddress(ctx)
	if err != nil {
		slog.Warn("Amberwall could not read its own address from the router; the review uses the one it knew",
			"address", recorded, "err", err)
		return recorded, false
	}
	m.mu.Lock()
	m.hostAddr = hostAddrCache{addr: addr, at: now, recorded: recorded}
	m.mu.Unlock()
	return addr, true
}

// readHostAddress asks the router, within hostAddressReadBound, where the
// session Amberwall opens as its service user comes from.
func (m *Manager) readHostAddress(ctx context.Context) (string, error) {
	if m.cfg.SSH == nil {
		return "", errors.New("no SSH connection to the router is configured")
	}
	ctx, cancel := context.WithTimeout(ctx, hostAddressReadBound)
	defer cancel()
	s, err := m.cfg.SSH(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = s.Close() }()
	return routeros.SessionAddress(ctx, s, takeoverServiceUser)
}
