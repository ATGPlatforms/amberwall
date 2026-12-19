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

// hostAddressCheckEvery is how often Run checks whether Amberwall's own
// address has moved (P8, bench 2). A var so a test can shrink it.
var hostAddressCheckEvery = 15 * time.Minute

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

// checkHostAddress notices when Amberwall's own address has moved and queues
// the current version for review, so the household can give the router the
// new one (P8, bench 2): before this, a move went unnoticed until the next
// apply, and the router's rules still named the old address.
//
// The queued change is the current version again, whose review renders with
// the address the router reports and says so (host-address-changed). It never
// overwrites a pending change. It queues an address once, so a discarded
// update stays discarded until the address moves again or Amberwall restarts.
// Its cost is one sign-in every 15 minutes: the router logs it, and it
// schedules a drift check.
func (m *Manager) checkHostAddress(ctx context.Context) {
	if m.cfg.HostIPOverride != "" || m.cfg.SSH == nil {
		return
	}
	if err := m.comparesRouter(ctx); err != nil {
		return
	}
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return
	}
	if _, pending, err := m.cfg.Store.Drafts.Get(ctx); err != nil || pending {
		return
	}
	addr, err := m.readHostAddress(ctx)
	if err != nil {
		slog.Debug("Amberwall could not read its own address from the router", "err", err)
		return
	}
	recorded, _, err := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	if err != nil {
		slog.Debug("Amberwall could not read its recorded address", "err", err)
		return
	}
	m.mu.Lock()
	m.hostAddr = hostAddrCache{addr: addr, at: m.cfg.Now(), recorded: recorded}
	same := addr == recorded
	if same {
		m.hostQueued = ""
	}
	queued := m.hostQueued
	m.mu.Unlock()
	if same || addr == queued {
		return
	}
	if _, err := m.Finish(ctx, "amberwall"); err != nil {
		slog.Debug("Amberwall could not queue a change for its own address", "err", err)
		return
	}
	m.mu.Lock()
	m.hostQueued = addr
	m.mu.Unlock()
	slog.Info("Amberwall's own address moved; a change that gives the router the new one is waiting for review",
		"was", recorded, "now", addr)
}
