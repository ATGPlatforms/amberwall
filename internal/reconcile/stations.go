package reconcile

import (
	"context"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

// wifiSeenWindow is how lately a device must have been seen on Wi-Fi for the
// review to name it: M5c spec §4.4's 60 s. wifi_state rows are never
// cleared, so an older row may be a device that has left. The Wi-Fi poller
// stamps every connected device on each poll (collect.NewWifiPoller, every
// 15 s plus up to 10 %; engine.processWifi), so a device still connected is
// seen again within about 17 s of ordinary polls, 31.5 s when a poll takes
// its whole 15 s timeout, and about 50 s when one poll fails at once and the
// runner waits out its doubled 30 s. A longer gap names nobody rather than
// someone who may have gone.
const wifiSeenWindow = 60 * time.Second

// stationsSeen is every device seen on Wi-Fi within wifiSeenWindow of now,
// each placed on the band and the network its interface carries
// (wifiPlace). A device on an interface it cannot place is left out: an
// unknown interface names nobody.
func (m *Manager) stationsSeen(ctx context.Context, live Live) ([]Station, error) {
	seen, err := m.cfg.Store.Devices.OnWifiSince(ctx, m.cfg.Now().Add(-wifiSeenWindow))
	if err != nil {
		return nil, err
	}
	var out []Station
	for _, s := range seen {
		if band, key, ok := wifiPlace(live, s.Iface); ok {
			out = append(out, Station{ID: s.ID, Name: s.Name, Band: band, SSID: key})
		}
	}
	return out, nil
}

// wifiPlace is the band and the Wi-Fi network (intent.SSID.Key) the router's
// interface iface carries, read from Amberwall's own row for it on the router,
// which render wrote from the profile's radios (render/wifi.go): a radio's
// row, aw:wifi:radio:<band>, carries its band's first network and names that
// network's configuration (render.WifiConfigName); a virtual interface's row,
// aw:wifi:if:<key>:<band>, carries its own network. It reads the router's
// row, not the draft's: a device on a radio is on the network the radio
// carried when the device was seen, which the draft may change. A radio
// carrying no network (render.IdleConfigName), an interface with no row of
// Amberwall's, and a row whose marker does not read as render wrote it, place
// nobody.
func wifiPlace(live Live, iface string) (band, key string, ok bool) {
	st, _ := live.Menu("/interface/wifi")
	for _, row := range st.Rows {
		if row.Ref.Kind != RefAW || row.Props["name"] != iface {
			continue
		}
		if b, radio := strings.CutPrefix(row.Ref.Value, "wifi:radio:"); radio {
			cfg := row.Props["configuration"]
			k := strings.TrimSuffix(strings.TrimPrefix(cfg, "aw-cfg-"), "-"+b)
			if render.WifiConfigName(k, b) != cfg {
				return "", "", false
			}
			return b, k, true
		}
		if rest, virtual := strings.CutPrefix(row.Ref.Value, "wifi:if:"); virtual {
			k, b, found := strings.Cut(rest, ":")
			if !found {
				return "", "", false
			}
			return b, k, true
		}
	}
	return "", "", false
}
