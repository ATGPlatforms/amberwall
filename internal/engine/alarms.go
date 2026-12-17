package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// processResource updates health and the router's version, records the
// metric sample, and raises router_reboot on an uptime decrease. The dedupe
// key is a boot id derived from the uptime epoch rounded to the minute (M1
// design §5).
func (e *Engine) processResource(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	r := obs.Resource
	e.mu.Lock()
	prev := e.prevUptime
	e.prevUptime = r.UptimeSeconds
	e.health = &Health{CPULoad: r.CPULoad, MemFree: r.FreeMemory, MemTotal: r.TotalMemory,
		UptimeSeconds: r.UptimeSeconds, Temperature: r.Temperature}
	// The router answers "7.24.1 (stable)": the version is what comes
	// before the channel (launch-safety spec T11).
	e.routerVersion, _, _ = strings.Cut(strings.TrimSpace(r.Version), " ")
	e.routerBoard = r.BoardName
	e.mu.Unlock()
	if err := e.store.Metrics.InsertRouter(ctx, store.RouterMetric{TS: obs.At, CPULoad: r.CPULoad,
		MemFree: r.FreeMemory, MemTotal: r.TotalMemory, Temperature: r.Temperature}); err != nil {
		return err
	}
	if prev > 0 && r.UptimeSeconds < prev-5 { // 5 s tolerance for jitter
		bootID := fmt.Sprintf("boot-%d", (obs.At.Unix()-r.UptimeSeconds)/60)
		if err := e.raise(ctx, store.NewAlarm{Type: "router_reboot", DedupeKey: bootID, At: obs.At,
			Payload: map[string]string{"version": r.Version, "board": r.BoardName}}); err != nil {
			return err
		}
		// After the alarm, and after the unlock above: the hook reaches the
		// list sync, which is re-syncing because dynamic rows do not survive
		// a reboot (spec §5, P7).
		e.noteReboot()
	}
	e.emit(Event{Name: "status", Data: e.Status()})
	return nil
}
