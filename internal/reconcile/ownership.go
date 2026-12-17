package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The router's ID, in two settings (launch-safety spec O1). An ID is
// routeros.RouterID's: "serial:" and the serial number, or "hostkey:" and the
// SSH host key's fingerprint for a router with no serial.
const (
	// SettingBoundRouterID is the router Amberwall manages. It is a render.*
	// setting, so Disconnect keeps it.
	SettingBoundRouterID = "render.router_id"
	// SettingRouterID is the router connected now. Disconnect deletes it with
	// the rest of router.*.
	SettingRouterID = "router.id"
)

// ownsRouter is O1's gate, in front of every write to the router and every
// read that compares the router with the current version. It passes when
// router.id equals render.router_id, both are set, and router.managed is "1".
// It fails with ErrDifferentRouter when the two IDs differ, and with
// ErrNotManaged when there is no router, no binding, or a router Amberwall
// does not manage yet.
//
// It reads settings and nothing else, except on the first check of a data
// directory from before O1 (bindLegacy). Every caller puts it after its cheap
// applyBusy check and before its first router read.
func (m *Manager) ownsRouter(ctx context.Context) error {
	return m.ownership(ctx, false)
}

// ownsRouterForPending is O1's gate for the two callers that send the
// pending change, StartApply and Preview. With no pending change there is
// nothing to send, and it says so first, with ErrNoDraft, as both did before
// O1: the no-pending-change exit comes before any router work (fix round 1,
// item 3). Then it is ownsRouter with O1's one exception: the pending change
// is the adopt-converge draft, which Adopt parks while the router is still
// unmanaged, after binding the ID. The exception waives the managed term and
// nothing else. Every other caller of ownsRouter sends the current version's
// document, or lists made from it, and on a router being adopted that
// document describes the router before it.
func (m *Manager) ownsRouterForPending(ctx context.Context) error {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoDraft
	}
	return m.ownership(ctx, d.Source == "adopt-converge")
}

// ownership is the gate's body. converging is O1's one exception, which only
// ownsRouterForPending passes: the pending change is the adopt-converge draft.
func (m *Manager) ownership(ctx context.Context, converging bool) error {
	s := m.cfg.Store.Settings
	managed, _, err := s.Get(ctx, SettingManaged)
	if err != nil {
		return err
	}
	bound, _, err := s.Get(ctx, SettingBoundRouterID)
	if err != nil {
		return err
	}
	connected, _, err := s.Get(ctx, SettingRouterID)
	if err != nil {
		return err
	}
	if managed == "1" && bound == "" && connected == "" {
		if connected, err = m.bindLegacy(ctx); err != nil {
			return err
		}
		bound = connected
	}
	switch {
	case connected == "" || bound == "":
		return ErrNotManaged
	case connected != bound:
		return ErrDifferentRouter
	case managed == "1" || converging:
		return nil
	}
	return ErrNotManaged
}

// bindLegacy is the first ownership check on a data directory from before
// O1: router.managed is "1" and neither ID is set. The pins prove that the
// router connected is the one being managed, so its ID is read through them
// (pinnedRouterID), and both settings are written. A router with no serial
// and no stored host key has no ID, and nothing is written.
func (m *Manager) bindLegacy(ctx context.Context) (string, error) {
	id, err := m.pinnedRouterID(ctx)
	if err != nil || id == "" {
		return "", err
	}
	for _, k := range []string{SettingRouterID, SettingBoundRouterID} {
		if err := m.cfg.Store.Settings.Set(ctx, k, id); err != nil {
			return "", err
		}
	}
	slog.Info("recorded which router Amberwall manages", "router", id)
	return id, nil
}

// pinnedRouterID is the ID of the router connected now, read through the
// pins: the serial through the pinned client, and the host key from its
// stored pin. A router with neither has none, "".
func (m *Manager) pinnedRouterID(ctx context.Context) (string, error) {
	c, err := m.cfg.Client()
	if err != nil {
		return "", err
	}
	rows, err := c.Print(ctx, "system/routerboard", nil)
	if err != nil && !routeros.IsNotFound(err) { // a CHR has no routerboard
		return "", err
	}
	serial := ""
	if len(rows) > 0 {
		serial = rows[0]["serial-number"]
	}
	fingerprint, _, err := m.cfg.Store.Settings.Get(ctx, "router.ssh_fingerprint")
	if err != nil {
		return "", err
	}
	return routeros.RouterID(serial, fingerprint), nil
}

// bindConnected is Adopt's half of O1: the router connected now becomes the
// one Amberwall manages, so render.router_id takes router.id. A connection
// made before O1, or a router set from AW_ROUTER_HOST, has no router.id, and
// its ID is read through the pins (pinnedRouterID) and recorded as both.
func (m *Manager) bindConnected(ctx context.Context) error {
	s := m.cfg.Store.Settings
	id, _, err := s.Get(ctx, SettingRouterID)
	if err != nil {
		return err
	}
	if id == "" {
		if id, err = m.pinnedRouterID(ctx); err != nil {
			return err
		}
	}
	for _, k := range []string{SettingRouterID, SettingBoundRouterID} {
		if err := s.Set(ctx, k, id); err != nil {
			return err
		}
	}
	return nil
}

// dropDraft deletes the pending change and its "remove additions" flag, for
// a take-over or an Adopt that binds a router (O1): the change was made for
// whichever router was bound before, and nothing checks a draft's base
// version, so it would be applied over the new router's settings. It holds
// the draft lock and checks nothing else, because the take-over records while
// it holds the apply lock, which DeleteDraft refuses on.
func (m *Manager) dropDraft(ctx context.Context) error {
	unlock := m.lockDraft()
	defer unlock()
	if err := m.cfg.Store.Drafts.Delete(ctx); err != nil {
		return err
	}
	return m.cfg.Store.Settings.Delete(ctx, SettingRemoveAdditions)
}

// RecordConnect is Connect's half of O1, which cmd/amberwalld calls once the
// router's settings are written. id is the router connected now, and it is
// recorded as router.id. Amberwall manages that router again when it is the
// one bound (render.router_id), it still carries Amberwall's rows
// (carriesRows, Connect's D21 check), and there is a current version: then
// router.managed is "1", and router.current_version and router.wan_interface
// are restored from the current version, as recordVersion writes them.
// Otherwise all three are deleted, so a Connect while another router was
// connected leaves what a Disconnect and a Connect leave.
func RecordConnect(ctx context.Context, st *store.Store, id string, carriesRows bool) error {
	s := st.Settings
	if err := s.Set(ctx, SettingRouterID, id); err != nil {
		return err
	}
	bound, _, err := s.Get(ctx, SettingBoundRouterID)
	if err != nil {
		return err
	}
	if id != "" && id == bound && carriesRows {
		v, ok, err := st.Versions.Current(ctx)
		if err != nil {
			return err
		}
		if ok {
			doc, err := intent.Load(v.Intent)
			if err != nil {
				return err
			}
			for k, val := range map[string]string{
				SettingManaged: "1", SettingCurrentVersion: strconv.FormatInt(v.ID, 10),
				SettingWANInterface: doc.WAN.Interface,
			} {
				if err := s.Set(ctx, k, val); err != nil {
					return err
				}
			}
			return nil
		}
	}
	for _, k := range []string{SettingManaged, SettingCurrentVersion, SettingWANInterface} {
		if err := s.Delete(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

// AdoptCertName is how render.cert_name follows the certificate www-ssl
// serves. name is the certificate the router said it serves: swapPin passes
// the one its secure shell vouched for, and Connect the one Bootstrap
// pointed www-ssl at. On the router Amberwall manages, a name other than the
// stored one is stored, and the stored one becomes render.prev_cert_name: it
// is still on the router, and it was Amberwall's to use. changed is whether
// anything was written.
//
// A router Amberwall doesn't manage is left alone: render.* belongs to the
// bound router. The stored name is read as paramsFor reads it, so an unset
// one is routeros.DefaultCertName, and one that can't be read is never
// written over.
func AdoptCertName(ctx context.Context, st *store.Store, name string) (changed bool, err error) {
	s := st.Settings
	managed, _, err := s.Get(ctx, SettingManaged)
	if err != nil {
		return false, err
	}
	if managed != "1" || name == "" {
		return false, nil
	}
	old, err := storedCertName(ctx, s)
	if err != nil {
		return false, err
	}
	if old == name {
		return false, nil
	}
	// The previous name first: a failure between the two writes leaves the
	// old certificate counted as Amberwall's twice, never the new name
	// stored without the old one.
	if err := s.Set(ctx, SettingPrevCertName, old); err != nil {
		return false, err
	}
	if err := s.Set(ctx, SettingCertName, name); err != nil {
		return false, err
	}
	slog.Info("adopted the certificate the router's web service serves", "certificate", name, "previous", old)
	return true, nil
}

// storedCertName is render.cert_name as the renderer reads it: the stored
// name, or routeros.DefaultCertName when it is unset or empty. A read error
// is returned, never written over.
func storedCertName(ctx context.Context, s store.SettingsRepo) (string, error) {
	v, _, err := s.Get(ctx, SettingCertName)
	if err != nil {
		return "", err
	}
	if v == "" {
		return routeros.DefaultCertName, nil
	}
	return v, nil
}

// comparesRouter is ownsRouter for the reads that compare the router with
// the current version: the drift check, the audit, Reassert and Finish. To
// them a different router is one Amberwall does not manage (spec O1): a drift
// report against another router is noise, and it leads to "Put the router
// back".
func (m *Manager) comparesRouter(ctx context.Context) error {
	err := m.ownsRouter(ctx)
	if errors.Is(err, ErrDifferentRouter) {
		return ErrNotManaged
	}
	return err
}

// resumesWait is ResumeDue on a router Amberwall does not manage: the pause
// rows stay and their resumes wait. The first tick that finds one due says
// so, once, and the first tick that finds the router owned again ends the
// episode (ResumeDue).
func (m *Manager) resumesWait(ctx context.Context, now time.Time) error {
	due, err := m.cfg.Store.Pauses.Due(ctx, now)
	if err != nil {
		return err
	}
	if len(due) > 0 && m.resumesWaiting.CompareAndSwap(false, true) {
		slog.Info("timed resumes are waiting: the router connected is not the one Amberwall manages")
	}
	return nil
}
