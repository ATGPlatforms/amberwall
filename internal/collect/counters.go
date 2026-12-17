package collect

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

type countersPoller struct{}

// NewCountersPoller reads the router's own packet and byte counters off every
// rule Amberwall rendered, once a minute (spec §7). Sixty seconds because
// these numbers are a headline on one card, not telemetry: the Protect
// screen's "the router has dropped N connections on this list since it loaded
// it" is a sentence about a day, not about this second.
func NewCountersPoller() Poller { return countersPoller{} }

func (countersPoller) Name() string            { return "counters" }
func (countersPoller) Interval() time.Duration { return time.Minute }

// countersMenus are the two chains Amberwall's own rules live in that have
// counters worth reading: the raw drops (the threat lists) and the filter
// chain (the bypass drops, the port-scan rule, the household's own rules).
var countersMenus = []string{"ip/firewall/raw", "ip/firewall/filter"}

func (countersPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	obs := Observation{Kind: KindCounters, At: time.Now()}
	for _, menu := range countersMenus {
		rows, err := c.Print(ctx, menu, &routeros.PrintOptions{
			PropList: []string{"comment", "packets", "bytes"}})
		if err != nil {
			if menuAbsent(err) {
				continue
			}
			return Observation{}, err
		}
		for _, row := range rows {
			key, ok := strings.CutPrefix(row["comment"], "aw:")
			if !ok || key == "" {
				continue
			}
			// A counter RouterOS did not report, or reported as something
			// other than a number, is zero — not a reason to drop the row.
			// The rule IS loaded, and "loaded with nothing counted yet" is a
			// different thing from "never seen", which is what the Protect
			// card shows as null.
			packets, _ := strconv.ParseInt(row["packets"], 10, 64)
			bytes, _ := strconv.ParseInt(row["bytes"], 10, 64)
			obs.Counters = append(obs.Counters, RuleCounter{Key: key, Packets: packets, Bytes: bytes})
		}
	}
	return obs, nil
}
