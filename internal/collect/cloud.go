package collect

import (
	"context"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// cloudProps is the whole proplist (M4b spec §7): the DDNS name is the only
// property the product reads.
var cloudProps = []string{"dns-name"}

// CloudState is one read of /ip/cloud. An empty DNSName is real evidence —
// DDNS is off, or the router has not been given its name yet — while no
// CloudState at all (a menu-absent device) says nothing.
type CloudState struct {
	DNSName string
}

type cloudPoller struct{}

// NewCloudPoller polls /ip/cloud every 60 s (M4b spec §7): the DDNS name is
// slow-moving state, decided once when the router first asks MikroTik, so it
// needs nothing like the peers poll's cadence.
func NewCloudPoller() Poller { return cloudPoller{} }

func (cloudPoller) Name() string            { return "cloud" }
func (cloudPoller) Interval() time.Duration { return 60 * time.Second }

func (cloudPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "ip/cloud", &routeros.PrintOptions{PropList: cloudProps})
	if err != nil {
		if menuAbsent(err) {
			// A router with no /ip/cloud menu is a normal thing, not an
			// error (the menuAbsent convention the other pollers follow).
			// The observation carries no cloud data on purpose: silence is
			// not evidence, and the engine keeps whatever name it last saw.
			return Observation{Kind: KindCloud, At: time.Now()}, nil
		}
		return Observation{}, err
	}
	obs := Observation{Kind: KindCloud, At: time.Now()}
	if len(rows) > 0 {
		// The menu is a singleton: one row, its dns-name empty until the
		// router has been given its internet name — and that emptiness is
		// evidence the engine acts on.
		obs.Cloud = &CloudState{DNSName: rows[0]["dns-name"]}
	}
	return obs, nil
}
