package collect

import (
	"context"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// wgPeerProps is the whole proplist (M4b spec §8). The endpoint's port is a
// property of its own: current-endpoint-address is a bare IP, the same
// RouterOS shape that /ip/firewall/connection's src-address turned out to
// have.
var wgPeerProps = []string{"comment", "public-key", "last-handshake", "rx", "tx",
	"current-endpoint-address", "current-endpoint-port"}

// WGPeer is one row of /interface/wireguard/peers as Amberwall reads it.
type WGPeer struct {
	Comment         string // aw:vpn:peer:<key>
	PublicKey       string
	LastHandshake   time.Time // zero means never
	RX, TX          int64
	EndpointAddress string // bare IP: the property carries no port
	EndpointPort    string // the endpoint's own property; "" when absent
}

type wgPeerPoller struct{}

// NewWGPeerPoller polls /interface/wireguard/peers every 30 s (M4b spec §8,
// master §8.1).
func NewWGPeerPoller() Poller { return wgPeerPoller{} }

func (wgPeerPoller) Name() string            { return "wgpeers" }
func (wgPeerPoller) Interval() time.Duration { return 30 * time.Second }

func (wgPeerPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "interface/wireguard/peers", &routeros.PrintOptions{PropList: wgPeerProps})
	if err != nil {
		if menuAbsent(err) {
			// No WireGuard on this device: not an error, just no peers
			// (the menuAbsent convention the other pollers follow).
			return Observation{Kind: KindWGPeers, At: time.Now()}, nil
		}
		return Observation{}, err
	}
	obs := Observation{Kind: KindWGPeers, At: time.Now()}
	for _, row := range rows {
		// Identity is the aw:vpn:peer:<key> comment, per the project's
		// identity rule — never name, never .id. A row without one is a
		// peer configured by hand, not Amberwall's to report.
		comment := row["comment"]
		if !strings.HasPrefix(comment, "aw:vpn:peer:") {
			continue
		}
		p := WGPeer{
			Comment:         comment,
			PublicKey:       row["public-key"],
			EndpointAddress: row["current-endpoint-address"],
			EndpointPort:    row["current-endpoint-port"],
		}
		// last-handshake is an AGE, not a timestamp (M4b spec §8's warning
		// box): how long ago the handshake happened, so the instant is poll
		// time minus the age — the same reading the DHCP lease's last-seen
		// needed (D16). Treating the value as a timestamp makes every peer
		// read permanently fresh or permanently dead. ParseUptime errors on
		// "never" and on junk; both mean the peer has never handshook, a
		// zero time.
		if secs, err := ParseUptime(row["last-handshake"]); err == nil {
			p.LastHandshake = obs.At.Add(-time.Duration(secs) * time.Second)
		}
		// Traffic counters are observations of right now; a value the
		// router printed strangely reads as 0 rather than sinking the peer.
		if rx, err := parseUint(row["rx"]); err == nil {
			p.RX = int64(rx)
		}
		if tx, err := parseUint(row["tx"]); err == nil {
			p.TX = int64(tx)
		}
		obs.WGPeers = append(obs.WGPeers, p)
	}
	return obs, nil
}
