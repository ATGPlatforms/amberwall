package reconcile

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// attachments reads where the Amberwall computer is attached to the router
// (PredictInput.Host, M5c spec §4.4), and the devices the router sees behind
// its interfaces now (PredictInput.Wired, §4.5). The computer is the device
// holding Amberwall's own address, hostIP, now; when a MAC merged into
// another device holds it, it is that device. Its band and Wi-Fi network come
// from its Wi-Fi row, seen within wifiSeenWindow, placed as the Wi-Fi
// warnings place a device (wifiPlace). Its port, and every wired device, come
// from one read of the router's bridge host table, made only when plan adds
// or removes a network port: no other change needs them, and it is the only
// router I/O the review adds. When the table lists the computer behind more
// than one interface, the last row's is its port.
//
// What is not known is left empty, and an unknown attachment never blocks.
// An address that does not parse, an address nobody holds now, a Wi-Fi row
// older than wifiSeenWindow and a computer the table does not list are
// unknown, not errors. A read that fails leaves its part unknown too, and the
// error says which read failed.
func (m *Manager) attachments(ctx context.Context, c routeros.Client, live Live, plan Plan, hostIP string) (HostAttachment, []WiredDevice, error) {
	var host HostAttachment
	var errs []error
	id, known, err := m.hostDevice(ctx, hostIP)
	if err != nil {
		errs = append(errs, err)
	}
	if known {
		w, ok, err := m.cfg.Store.Devices.Wifi(ctx, id)
		switch {
		case err != nil:
			errs = append(errs, err)
		case ok && w.SeenAt.Unix() >= m.cfg.Now().Add(-wifiSeenWindow).Unix():
			// In Unix seconds, as OnWifiSince compares, so the computer is
			// on Wi-Fi here exactly when the Wi-Fi warnings would name it.
			host.Iface = w.Iface
			if band, key, placed := wifiPlace(live, w.Iface); placed {
				host.Band, host.SSID = band, key
			}
		}
	}
	if !plansNetworkPorts(plan) {
		return host, nil, errors.Join(errs...)
	}
	wired, err := m.readBridgeHosts(ctx, c)
	if err != nil {
		return host, nil, errors.Join(append(errs, err)...)
	}
	for _, w := range wired {
		if known && w.ID == id {
			host.Port = w.Port
		}
	}
	return host, wired, errors.Join(errs...)
}

// hostDevice is the device holding hostIP now, or the device its holder was
// merged into. An address that does not parse is held by nobody here, though
// the store would match it as written: what is wrong with it is the
// predictor's to say (F7, M5c spec §2.7).
func (m *Manager) hostDevice(ctx context.Context, hostIP string) (int64, bool, error) {
	addr, err := netip.ParseAddr(hostIP)
	if err != nil {
		return 0, false, nil
	}
	id, ok, err := m.cfg.Store.Devices.OwnerOfIPAt(ctx, addr.String(), m.cfg.Now())
	if err != nil || !ok {
		return 0, false, err
	}
	d, ok, err := m.cfg.Store.Devices.Get(ctx, id)
	if err != nil || !ok {
		return 0, false, err
	}
	d, ok, err = m.cfg.Store.Devices.MergedTarget(ctx, d)
	if err != nil || !ok {
		return 0, false, err
	}
	return d.ID, true, nil
}

// readBridgeHosts reads the router's bridge host table, the MACs the router
// sees behind each of its interfaces now, and names each MAC Amberwall knows
// as the Devices screen does: a MAC merged into another device as that
// device, and each device once for each interface. A MAC Amberwall has never
// seen names nobody.
func (m *Manager) readBridgeHosts(ctx context.Context, c routeros.Client) ([]WiredDevice, error) {
	rows, err := c.Print(ctx, "interface/bridge/host", &routeros.PrintOptions{PropList: []string{"mac-address", "on-interface"}})
	if err != nil {
		return nil, err
	}
	devices, err := m.cfg.Store.Devices.List(ctx, store.DeviceFilter{IncludeMerged: true})
	if err != nil {
		return nil, err
	}
	byID := map[int64]store.Device{}
	for _, d := range devices {
		byID[d.ID] = d
	}
	byMAC := map[string]store.Device{}
	for _, d := range devices {
		if d.MergedInto == nil {
			byMAC[d.MAC] = d
		} else if target, ok := byID[*d.MergedInto]; ok {
			byMAC[d.MAC] = target
		}
	}
	var out []WiredDevice
	named := map[WiredDevice]bool{}
	for _, row := range rows {
		d, ok := byMAC[strings.ToUpper(row["mac-address"])]
		if !ok {
			continue
		}
		w := WiredDevice{ID: d.ID, Name: shownName(d), Port: row["on-interface"]}
		if !named[w] {
			named[w] = true
			out = append(out, w)
		}
	}
	return out, nil
}

// plansNetworkPorts reports whether plan adds or removes a network port, a
// row of /interface/bridge/port (M5c spec §4.4). A network whose VLAN changes
// sets its ports' rows and neither adds nor removes one.
func plansNetworkPorts(plan Plan) bool {
	for _, op := range plan.Ops {
		if op.Menu == "/interface/bridge/port" && (op.Kind == OpAdd || op.Kind == OpRemove) {
			return true
		}
	}
	return false
}

// shownName is the name the Devices screen shows for d: its name, else its
// hostname, else its MAC.
func shownName(d store.Device) string {
	switch {
	case d.Name != "":
		return d.Name
	case d.Hostname != "":
		return d.Hostname
	default:
		return d.MAC
	}
}
