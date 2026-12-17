package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// notePoll records a successful poll instant and closes an open telemetry
// gap: the alarm is acknowledged, a recovery event is written, and the clock
// starts again from this poll.
//
// The acknowledgement is not optional and is why this is the exact twin of
// syslog.go's noteSyslog. seedGaps raises this flag again at every start from
// any telemetry_gap still "new" (P10), so a half that never acknowledges its
// own alarm re-seeds for ever: one telemetry_recovered event per restart, an
// alarm nobody but a household could ever close, and the two halves
// permanently out of step (M3d's carried defect).
func (e *Engine) notePoll(ctx context.Context, at time.Time) error {
	e.mu.Lock()
	e.lastPoll = at
	wasOpen := e.gapOpen
	e.gapOpen = false
	e.mu.Unlock()
	if !wasOpen {
		return nil
	}
	if _, err := e.store.Alarms.AckOpen(ctx, "telemetry_gap", "telemetry"); err != nil {
		return err
	}
	// No "source" key: that is the syslog half's marker, and both the
	// notifier (internal/notify's Format) and the web (format.ts's
	// alarmTitle) tell the halves apart by its absence.
	return e.store.Events.Append(ctx, "telemetry_recovered", map[string]string{
		"at": at.UTC().Format(time.RFC3339)})
}

// noteRESTFailure records the kind of the latest failed REST call, which the
// router manager reports whenever it changes (M5c §3.4, ⚑6). Tick reads it.
func (e *Engine) noteRESTFailure(obs collect.Observation) {
	if obs.RESTFailure == nil {
		return
	}
	e.mu.Lock()
	e.restMismatch = obs.RESTFailure.Mismatch
	e.restRefused = obs.RESTFailure.Refused
	e.mu.Unlock()
}

// seen handles one observation of a MAC from any source (master §8.3: device
// created on first observation from any source): upsert, IP history, the
// new_device alarm, and the online transition.
//
// Two instants, deliberately. seenAt is when the device was last heard from:
// what last_seen records and what markSeen's staleness gate measures.
// observedAt is when Amberwall read the fact. ARP and Wi-Fi know only the
// present moment and pass obs.At for both. A lease passes obs.At − its own
// last-seen and obs.At, because RouterOS keeps a dynamic lease bound until it
// expires — a day on the main network — and that last-seen is the time since
// the device last spoke DHCP, not since it was last present (finding 28, D16).
// The address history and the new_device alarm keep the poll time: both are
// about what Amberwall knows and when, and an old valid_from would close
// other devices' open address ranges before they began.
func (e *Engine) seen(ctx context.Context, rawMAC, hostname, ip string, seenAt, observedAt time.Time) (store.Device, error) {
	mac, ok := normalizeMAC(rawMAC)
	if !ok {
		return store.Device{}, nil
	}
	dev, created, err := e.store.Devices.UpsertSeen(ctx, store.SeenDevice{
		MAC: mac, Hostname: hostname, Vendor: vendorFor(mac),
		Randomized: isRandomizedMAC(mac), At: seenAt})
	if err != nil {
		return store.Device{}, err
	}
	if ip != "" {
		if err := e.store.Devices.RecordIP(ctx, dev.ID, ip, observedAt); err != nil {
			return store.Device{}, err
		}
		// The address may have just changed hands, and the attribution cache
		// answers by address for thirty seconds without knowing when the hit
		// is for (P9). Outside e.mu — Attribution takes that call — and after
		// the write, so the next question is answered from the row this just
		// made.
		e.Attribution().Forget(ip)
	}
	if created {
		if err := e.raise(ctx, store.NewAlarm{Type: "new_device", DedupeKey: mac,
			DeviceID: &dev.ID, At: observedAt, Payload: map[string]string{"mac": mac, "name": dev.Name,
				"hostname": dev.Hostname, "vendor": dev.Vendor, "ip": ip}}); err != nil {
			return store.Device{}, err
		}
	}
	if err := e.markSeen(ctx, dev, seenAt, created); err != nil {
		return store.Device{}, err
	}
	return dev, nil
}

// markSeen flips an offline device online (presence event, opt-in alarm, SSE).
// created is true when seen just inserted this device: the "devices" SSE
// event carries Kind "created" instead of "presence" so a brand-new device
// (born online) fires exactly one devices event, not two.
//
// The online transition itself (and its opt-in alarm) is gated on staleness:
// a sighting older than the online window, relative to the engine's clock, is
// evidence the device *was* seen but not evidence it is online *now*, so it
// is not trusted to flip presence (master §8.4; PresenceOnlineS overrides the
// window per device). last_seen and IP history are unaffected — seen already
// recorded those unconditionally before calling here (Task 6 review, fix
// round 1: the engine's clock is injectable via the unexported now field so
// this stays deterministic in tests instead of depending on real time.Now).
func (e *Engine) markSeen(ctx context.Context, dev store.Device, at time.Time, created bool) error {
	if dev.Online {
		return nil
	}
	window := e.cfg.OnlineWindow
	if dev.PresenceOnlineS != nil {
		window = time.Duration(*dev.PresenceOnlineS) * time.Second
	}
	if e.now().Sub(at) > window {
		return nil
	}
	if err := e.store.Devices.SetOnline(ctx, dev.ID, true); err != nil {
		return err
	}
	if err := e.store.Presence.Record(ctx, dev.ID, "online", at); err != nil {
		return err
	}
	if err := e.store.Events.Append(ctx, "presence", map[string]any{
		"deviceId": dev.ID, "mac": dev.MAC, "state": "online"}); err != nil {
		return err
	}
	kind := "presence"
	if created {
		kind = "created"
	}
	e.emit(Event{Name: "devices", Data: DeviceEvent{ID: dev.ID, MAC: dev.MAC, Name: dev.Name,
		Hostname: dev.Hostname, Vendor: dev.Vendor, Online: true, Kind: kind}})
	if dev.NotifyPresence {
		// A paired state alarm acknowledges its open counterpart on raise
		// (I1): otherwise a still-"new" device_offline from a previous
		// departure would dedupe-suppress every later departure forever.
		if _, err := e.store.Alarms.AckOpen(ctx, "device_offline", dev.MAC+"+offline"); err != nil {
			return err
		}
		return e.raise(ctx, store.NewAlarm{Type: "device_online", DedupeKey: dev.MAC + "+online",
			DeviceID: &dev.ID, At: at, Payload: map[string]string{"mac": dev.MAC, "name": dev.Name,
				"hostname": dev.Hostname}})
	}
	return nil
}

// markOffline flips an online device offline.
func (e *Engine) markOffline(ctx context.Context, dev store.Device, at time.Time) error {
	if err := e.store.Devices.SetOnline(ctx, dev.ID, false); err != nil {
		return err
	}
	if err := e.store.Presence.Record(ctx, dev.ID, "offline", at); err != nil {
		return err
	}
	if err := e.store.Events.Append(ctx, "presence", map[string]any{
		"deviceId": dev.ID, "mac": dev.MAC, "state": "offline"}); err != nil {
		return err
	}
	e.emit(Event{Name: "devices", Data: DeviceEvent{ID: dev.ID, MAC: dev.MAC, Name: dev.Name,
		Hostname: dev.Hostname, Vendor: dev.Vendor, Online: false, Kind: "presence"}})
	if dev.NotifyPresence {
		// See the symmetric comment in markSeen: close the open device_online
		// before raising device_offline.
		if _, err := e.store.Alarms.AckOpen(ctx, "device_online", dev.MAC+"+online"); err != nil {
			return err
		}
		return e.raise(ctx, store.NewAlarm{Type: "device_offline", DedupeKey: dev.MAC + "+offline",
			DeviceID: &dev.ID, At: at, Payload: map[string]string{"mac": dev.MAC, "name": dev.Name,
				"hostname": dev.Hostname}})
	}
	return nil
}

func (e *Engine) processARP(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	for _, a := range obs.ARP {
		if !a.Complete || a.MAC == "" {
			continue
		}
		if _, err := e.seen(ctx, a.MAC, "", a.Address, obs.At, obs.At); err != nil {
			return err
		}
	}
	return nil
}

// processWifi: presence + Wi-Fi details from the registration table — never
// from the generic interface `running` flag (spike S10 binding).
func (e *Engine) processWifi(ctx context.Context, obs collect.Observation) error {
	if err := e.notePoll(ctx, obs.At); err != nil {
		return err
	}
	for _, w := range obs.Wifi {
		dev, err := e.seen(ctx, w.MAC, "", "", obs.At, obs.At)
		if err != nil {
			return err
		}
		if dev.ID == 0 {
			continue // unparseable MAC
		}
		if err := e.store.Devices.UpsertWifi(ctx, dev.ID, store.WifiState{SSID: w.SSID,
			Iface: w.Interface, Signal: w.Signal, TxRate: w.TxRate, RxRate: w.RxRate,
			SeenAt: obs.At}); err != nil {
			return err
		}
	}
	return nil
}

// seedGaps sets the two gap flags from the telemetry_gap alarms a previous
// run left open (P10). The halves are told apart by the dedupe key they were
// raised under — "telemetry" for the REST half (Tick, below) and
// "telemetry:syslog" for the syslog half, whose payload also carries
// source=syslog — because that key is also what AckOpen closes them by.
//
// Called once, from the first Tick; a store that will not answer leaves the
// engine unseeded so the next tick tries again. The read happens outside
// e.mu: Tick and Process share that lock and neither may hold it across a
// query. A poll landing between the read and the write lowers a flag this
// then raises again, which costs one extra recovery event and never a lost one.
func (e *Engine) seedGaps(ctx context.Context) error {
	e.mu.Lock()
	done := e.seeded
	e.mu.Unlock()
	if done {
		return nil
	}
	open, err := e.store.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap", State: "new"})
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range open {
		switch a.DedupeKey {
		case "telemetry":
			e.gapOpen = true
		case "telemetry:syslog":
			e.syslogGapOpen = true
		}
	}
	e.seeded = true
	return nil
}

// Tick runs time-based evaluation: telemetry_gap and offline transitions.
// serve calls it every 15 s.
func (e *Engine) Tick(ctx context.Context, now time.Time) error {
	// The engine's bounded state (launch-safety spec S2): the alarm budget's
	// hour turns, and the login-failure sources whose window has run out go.
	// Before anything that can return early.
	e.mu.Lock()
	turned := e.turnBudgetLocked(hourBucket(now))
	e.pruneLoginFailsLocked(now)
	e.mu.Unlock()
	logHeldBack(turned)
	// First, so the two checks below see the alarms the previous run left
	// open rather than two flags a restart zeroed (P10).
	if err := e.seedGaps(ctx); err != nil {
		return err
	}
	e.mu.Lock()
	last := e.lastPoll
	open := e.gapOpen
	gapAfter := e.cfg.GapAfter
	// ⚑6 (M5c §3.4): while the router's identity alarm is open and the
	// latest REST failure is a certificate mismatch, the router is
	// answering, so "Lost contact" would be false. It is held back, and one
	// already open closes. Every tick that holds it back restarts its clock,
	// so when the hold ends the router gets the usual two minutes: a router
	// whose new certificate was just confirmed has time to answer a poll,
	// and one that stops answering is lost two minutes later.
	// A refused password holds it back too: the router answers, and only
	// Amberwall's sign-in fails.
	held := len(e.unconfirmed) > 0 && (e.restMismatch || e.restRefused)
	if held {
		e.heldAt = now
	}
	since := last
	if e.heldAt.After(since) {
		since = e.heldAt
	}
	e.mu.Unlock()
	if held && open {
		// Acknowledged, as notePoll does, but with no telemetry_recovered
		// event: the router has answered no poll.
		if _, err := e.store.Alarms.AckOpen(ctx, "telemetry_gap", "telemetry"); err != nil {
			return err
		}
		e.mu.Lock()
		e.gapOpen = false
		e.mu.Unlock()
	}
	if !last.IsZero() && !open && now.Sub(since) >= gapAfter {
		e.mu.Lock()
		e.gapOpen = true
		e.mu.Unlock()
		if err := e.raise(ctx, store.NewAlarm{Type: "telemetry_gap", DedupeKey: "telemetry", At: now,
			Payload: map[string]string{"lastPollAt": last.UTC().Format(time.RFC3339)}}); err != nil {
			return err
		}
	}

	// The syslog half (spec §11, P15): a line was heard once, none for
	// SyslogGapAfter, and the router is still answering polls — so this is
	// the log forwarding, not the router. A router that has never sent a
	// line is not a gap: the forwarding may simply not be applied yet.
	e.mu.Lock()
	lastLine, syslogOpen, syslogAfter := e.lastSyslogAt, e.syslogGapOpen, e.cfg.SyslogGapAfter
	reachable := !e.lastPoll.IsZero() && now.Sub(e.lastPoll) < 30*time.Second
	e.mu.Unlock()
	if !lastLine.IsZero() && !syslogOpen && reachable && now.Sub(lastLine) >= syslogAfter {
		e.mu.Lock()
		e.syslogGapOpen = true
		e.mu.Unlock()
		if err := e.raise(ctx, store.NewAlarm{Type: "telemetry_gap", DedupeKey: "telemetry:syslog", At: now,
			Payload: map[string]string{"source": "syslog", "lastLineAt": lastLine.UTC().Format(time.RFC3339)}}); err != nil {
			return err
		}
	}
	// The resume job (spec §6, D7). Outside e.mu, for the reason noteReboot
	// is (counters.go): the hook reaches the reconcile manager's own lock,
	// and a hook called under this one would make a lock-order pair out of
	// two packages that otherwise share nothing. Tick holds no lock here, so
	// this is a rule about where the call goes rather than something to
	// unlock first.
	//
	// The error is logged, not returned, exactly as the rollup scheduler's
	// below is: the manager puts the pause row back and the next pass
	// retries it (spec §12), and the offline sweep beneath must not stop
	// because a router would not answer.
	//
	// The sentence names the sweep and never a resume: the hook prunes pause
	// rows whose subject has gone before it resumes what is due, and returns
	// the first failure of either. A prune failure — during which no resume is
	// attempted at all — would otherwise be described as a failed one. Which
	// half failed is already in the stream above, said by the manager that
	// can tell them apart.
	if e.cfg.ResumeDue != nil {
		if err := e.cfg.ResumeDue(ctx, now); err != nil {
			slog.Warn("the pause sweep had trouble", "err", err)
		}
	}

	// The opt-in daily update check (M4b spec §9). Outside e.mu like the
	// hooks above: the check dials the router, and a hook that ran under
	// this lock would make a lock-order pair out of two packages that
	// otherwise share nothing.
	e.maybeCheckForUpdates(ctx, now)

	on := true
	devs, err := e.store.Devices.List(ctx, store.DeviceFilter{Online: &on, IncludeMerged: true})
	if err != nil {
		return err
	}
	for _, d := range devs {
		window := e.cfg.OfflineAfter
		if d.PresenceOfflineS != nil {
			window = time.Duration(*d.PresenceOfflineS) * time.Second
		}
		if now.Sub(d.LastSeen) < window {
			continue
		}
		if err := e.markOffline(ctx, d, now); err != nil {
			return err
		}
	}
	// The three writers' drop counters, snapshotted hourly (P12), before the
	// flush below can add to them.
	e.refreshDropped(now)
	// What the interface polls accumulated lands here even when the conntrack
	// poller is failing (spec §8): a flush with nothing to write is free.
	if u := e.Usage(); u != nil {
		u.Flush(ctx)
	}

	// The folds and the hourly prunes (spec §9). An error here is logged,
	// not returned: presence work must not stop because a fold could not.
	if r := e.Rollups(); r != nil {
		if err := r.Tick(ctx, now); err != nil {
			slog.Warn("the rollup scheduler had trouble", "err", err)
		}
	}
	return nil
}
