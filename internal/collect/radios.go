package collect

import (
	"context"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

type radioPoller struct{}

// NewRadioPoller reads, once a minute, the state of each radio Amberwall
// sets up and the household leaves on, with the reader the after-change
// check uses (routeros.ReadRadio). Amberwall's radios are the
// /interface/wifi rows whose comment is "aw:wifi:radio:<band>", for a band
// Amberwall sets up, and that have no master-interface: a virtual AP can
// read back with its radio's comment. A virtual AP, a radio Amberwall leaves
// as it is and a radio switched off are never asked. A radio that cannot be
// read is listed with no state. A router with no Wi-Fi retires it, as it
// does the Wi-Fi poller. As it retires it hands the engine one empty read,
// so a radio that had failed is cleared from the Router screen.
func NewRadioPoller() Poller { return radioPoller{} }

func (radioPoller) Name() string            { return "radios" }
func (radioPoller) Interval() time.Duration { return time.Minute }

func (radioPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "interface/wifi", &routeros.PrintOptions{
		PropList: []string{"name", "comment", "disabled", "master-interface"}})
	switch {
	case err != nil && menuAbsent(err):
		return Observation{Kind: KindRadios, At: time.Now()}, DisableReason("menu absent on this device")
	case err != nil:
		return Observation{}, err
	case len(rows) == 0:
		return Observation{Kind: KindRadios, At: time.Now()}, DisableReason("no wireless interfaces on this device")
	}
	obs := Observation{Kind: KindRadios, At: time.Now()}
	for _, row := range rows {
		band, ours := strings.CutPrefix(row["comment"], "aw:wifi:radio:")
		if !ours || (band != "2g" && band != "5g") || row["master-interface"] != "" || row["disabled"] == "true" {
			continue
		}
		// A radio that cannot be read is listed with no state: ReadRadio
		// answers none with its error.
		state, about, _ := routeros.ReadRadio(ctx, c, row["name"])
		obs.Radios = append(obs.Radios, RadioState{Name: row["name"], Band: band, State: state, About: about})
	}
	return obs, nil
}
