package engine

import (
	"context"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
)

// RuleCount is one rendered rule's counters as the router reports them, and
// the moment Amberwall first saw them after a start or a reset. D9: the
// router owns the number, and its reset on reboot is what "since the rule was
// loaded" means, which is why there is no table behind this.
type RuleCount struct {
	Packets int64
	Bytes   int64
	Since   time.Time
}

// processCounters keeps the latest value per key. A DECREASE is a reset — a
// reboot, or an apply that removed and re-added the rule — and it is the only
// signal the router gives that the counter's own clock started again.
func (e *Engine) processCounters(_ context.Context, obs collect.Observation) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.counters == nil {
		e.counters = map[string]RuleCount{}
	}
	for _, c := range obs.Counters {
		prev, seen := e.counters[c.Key]
		since := prev.Since
		if !seen || c.Packets < prev.Packets {
			since = obs.At
		}
		e.counters[c.Key] = RuleCount{Packets: c.Packets, Bytes: c.Bytes, Since: since}
	}
	return nil
}

// RuleCounters is a snapshot, copied: a caller holds it across a whole
// request and must not be able to edit the engine's own state.
func (e *Engine) RuleCounters() map[string]RuleCount {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]RuleCount, len(e.counters))
	for k, v := range e.counters {
		out[k] = v
	}
	return out
}

// noteReboot calls Config.OnReboot, outside the engine's lock. The uptime
// decrease processResource sees is the one reboot path (launch-safety spec
// S2), and it calls this after its alarm, never from under e.mu: the hook
// reaches the manager's own lock through ApplyFinished, so calling it under
// this one would make a lock-order pair out of two packages that otherwise
// share nothing (P7).
func (e *Engine) noteReboot() {
	if e.cfg.OnReboot != nil {
		e.cfg.OnReboot()
	}
}
