package engine

import (
	"context"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// processSyslog turns one received line into a timeline event, a lookup, a
// hit, or a raw row for M3's parsers (spec §7).
func (e *Engine) processSyslog(ctx context.Context, obs collect.Observation) error {
	line := obs.Syslog
	if line == nil {
		return nil
	}
	if err := e.noteSyslog(ctx, obs.At); err != nil {
		return err
	}
	switch line.Event {
	case "router_login", "router_logout":
		// M2a raises no alarms for account lines — they are timeline events
		// and the drift trigger (design D3).
		return e.store.Events.Append(ctx, line.Event, map[string]string{
			"user": line.User, "from": line.From, "via": line.Service})
	case "router_login_failure":
		// Still a timeline event and still the drift trigger, exactly as in
		// M2a; the burst on top of it is new (spec §7).
		if err := e.store.Events.Append(ctx, line.Event, map[string]string{
			"user": line.User, "from": line.From, "via": line.Service}); err != nil {
			return err
		}
		return e.noteLoginFailure(ctx, line.From, line.Service, line.At)
	case "router_started":
		// A timeline event and nothing more (launch-safety spec S2). Anyone
		// on the LAN can send a line as the router, and this one used to
		// raise router_reboot, which pushes, and poke the list sync, which
		// holds back the household's applies. The uptime check raises the
		// alarm and pokes the sync on its own (alarms.go), at most one poll
		// later.
		return e.store.Events.Append(ctx, line.Event, nil)
	}
	// The dns topic has an owner (M3a) and now so does the firewall topic
	// (spec §7). A line either owner handles is not also stored raw; one
	// neither understands — a DoH transport error, a firewall line whose
	// prefix carries no direction (P43) — falls through to the ring exactly
	// as it did.
	if l := e.queryLog(); l != nil && l.Observe(ctx, *line) {
		return nil
	}
	if l := e.hitsLog(); l != nil && l.Observe(ctx, *line) {
		return e.alarmForFirewall(ctx, *line)
	}
	if err := e.store.Syslog.Append(ctx, store.SyslogRow{At: line.At, Facility: line.Facility,
		Severity: line.Severity, Host: line.Host, Message: line.Message}); err != nil {
		return err
	}
	e.syslogSincePrune++
	if e.syslogSincePrune >= syslogPruneEvery {
		e.syslogSincePrune = 0
		return e.store.Syslog.Prune(ctx, e.cfg.SyslogKeep)
	}
	return nil
}

// syslogPruneEvery bounds how often the ring is trimmed. Set to 1 (prune on
// every raw line) rather than a larger batch: any batch > 1 leaves a window
// where the ring briefly exceeds SyslogKeep, and TestUnclassifiedSyslogIsStoredRawAndPruned
// checks the cap immediately after a handful of appends, not after a
// production-sized batch has accumulated. The counter/threshold shape is kept
// (rather than pruning inline) so a future change back to a coarser batch —
// e.g. once the ring is large enough that per-line deletes show up in
// profiling — is a one-line change here, not a rewrite.
const syslogPruneEvery = 1

// noteSyslog records an accepted line and closes an open syslog gap (P15):
// the alarm is acknowledged, a recovery event is written, and the clock
// starts again from this line.
//
// The two halves of telemetry_gap are twins, and this says so because the
// comment here has twice claimed otherwise. The REST half — presence.go's
// notePoll — acknowledges its own alarm the same way, since M4a: both halves
// are seeded from the store's open alarms at the engine's first Tick (P10),
// so a half that only appended a recovery event would re-seed at every
// restart and never be closed by the daemon at all. The only difference left
// between them is the dedupe key and the "source" marker in the payload.
func (e *Engine) noteSyslog(ctx context.Context, at time.Time) error {
	e.mu.Lock()
	e.lastSyslogAt = at
	wasOpen := e.syslogGapOpen
	e.syslogGapOpen = false
	e.mu.Unlock()
	if !wasOpen {
		return nil
	}
	if _, err := e.store.Alarms.AckOpen(ctx, "telemetry_gap", "telemetry:syslog"); err != nil {
		return err
	}
	return e.store.Events.Append(ctx, "telemetry_recovered", map[string]string{
		"source": "syslog", "at": at.UTC().Format(time.RFC3339)})
}
