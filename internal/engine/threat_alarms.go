package engine

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The login-failure burst's window and threshold (spec §7).
const (
	LoginBurstWindow = 10 * time.Minute
	LoginBurstCount  = 5
)

// maxLoginFailSources bounds loginFails (launch-safety spec S2): while it
// holds this many sources, a failure from a new one is not counted.
const maxLoginFailSources = 1024

// hourBucket and tenMinuteBucket are the two dedupe clocks (decision P10).
// They are written out here, once, because two writers that spell a key
// differently dedupe against nothing at all.
func hourBucket(at time.Time) int64      { return at.UTC().Unix() / 3600 }
func tenMinuteBucket(at time.Time) int64 { return at.UTC().Unix() / 600 }

// deviceLabel is the name a household reads for a device, falling back the
// way every screen does — custom name, hostname, MAC — and finally to the
// source address when no device owns it at all (decision P27): an outbound
// hit from a static-addressed thing nobody has ever seen lease is rare but
// real, and " tried to reach a known malicious address" is not a sentence.
func (e *Engine) deviceLabel(ctx context.Context, id *int64, fallback string) string {
	if id == nil {
		return fallback
	}
	d, ok, err := e.store.Devices.Get(ctx, *id)
	if err != nil || !ok {
		return fallback
	}
	switch {
	case d.Name != "":
		return d.Name
	case d.Hostname != "":
		return d.Hostname
	default:
		return d.MAC
	}
}

// alarmForFirewall raises what a firewall line deserves, if anything (spec
// §7's table). It runs after HitsLog.Observe has stored the row, and reads
// the same attribution cache, so naming the device costs no extra query.
func (e *Engine) alarmForFirewall(ctx context.Context, line collect.SyslogLine) error {
	obs := line.Firewall
	if obs == nil {
		return nil
	}
	switch obs.Kind {
	case collect.FirewallKindThreat:
		// D7: only OUTBOUND. A listed address knocking from the WAN is
		// counted and shown, never notified — otherwise a scanned WAN is a
		// phone buzzing all night, and the dedupe alone would not be enough.
		if obs.Direction != "out" {
			return nil
		}
		// M5b spec §4.3: with "Tell me about hits" off, a router that still
		// logs — not fixed yet, or edited by hand — does not notify against
		// the household's choice. HitsLog.Observe has already recorded the
		// hit, so the device page still counts it.
		if on, err := e.hitAlarmsWanted(ctx); err != nil || !on {
			return err
		}
		id := e.deviceForHit(ctx, obs, line.At)
		name := e.deviceLabel(ctx, id, obs.Src)
		feedName := obs.Feed
		if entry, ok := feeds.Curated(obs.Feed); ok {
			feedName = entry.Name
		}
		key := obs.Src
		if id != nil {
			key = strconv.FormatInt(*id, 10)
		}
		return e.raiseBudgeted(ctx, store.NewAlarm{
			Type:      "threat_hit",
			DedupeKey: fmt.Sprintf("%s|%s|%s|%d", key, obs.Dst, obs.Feed, hourBucket(line.At)),
			DeviceID:  id, At: line.At,
			Payload: map[string]string{"name": name, "src": obs.Src, "dst": obs.Dst,
				"dstPort": strconv.Itoa(obs.DstPort), "proto": obs.Proto,
				"feed": obs.Feed, "feedName": feedName},
		})

	case collect.FirewallKindPortScan:
		id := e.deviceForHit(ctx, obs, line.At)
		return e.raiseBudgeted(ctx, store.NewAlarm{
			Type:      "port_scan",
			DedupeKey: fmt.Sprintf("%s|%d", obs.Src, hourBucket(line.At)),
			DeviceID:  id, At: line.At,
			Payload: map[string]string{"name": e.deviceLabel(ctx, id, obs.Src), "src": obs.Src},
		})
	}
	// A bypass attempt raises nothing: it is a device trying its own DNS and
	// failing, which the device page counts and the household does not need
	// woken for.
	return nil
}

// hitAlarmsWanted is Config.LogHits: whether the household has "Tell me
// about hits" on. Nil means on.
func (e *Engine) hitAlarmsWanted(ctx context.Context) (bool, error) {
	if e.cfg.LogHits == nil {
		return true, nil
	}
	return e.cfg.LogHits(ctx)
}

// deviceForHit is the same attribution the hits log made, out of the same
// cache: the MAC when the line carried one, the source address otherwise. The
// time is the LINE's own, the moment it arrived (launch-safety spec S2),
// because that is the moment the address ownership question is about, and it
// is what HitsLog.Observe passed a moment earlier, so this is a cache hit
// rather than a second query.
func (e *Engine) deviceForHit(ctx context.Context, obs *collect.FirewallObservation, at time.Time) *int64 {
	a := e.Attribution()
	if id := a.DeviceForMAC(ctx, obs.SrcMAC); id != nil {
		return id
	}
	return a.DeviceFor(ctx, obs.Src, at)
}

// noteLoginFailure keeps a sliding ten-minute window per source and raises on
// the fifth (spec §7, decision P10). The fifth CLEARS the slice, so a sixth
// starts a new count rather than re-raising on every failure from then on —
// the alarm dedupe would suppress it inside the same ten-minute bucket, but
// the next bucket would otherwise raise on its very first failure. The burst
// names the device that held the source address at the moment of the failure
// when one did (D8), and the lookup is made outside the window's lock.
func (e *Engine) noteLoginFailure(ctx context.Context, from, via string, at time.Time) error {
	if from == "" {
		return nil
	}
	e.mu.Lock()
	if e.loginFails == nil {
		e.loginFails = map[string][]time.Time{}
	}
	if _, held := e.loginFails[from]; !held && len(e.loginFails) >= maxLoginFailSources {
		// Full: a LAN host can name ever-new sources in forged lines. The
		// failure is not counted, and one Warn an hour says so.
		warn := at.Sub(e.loginFailsFullAt) >= time.Hour
		if warn {
			e.loginFailsFullAt = at
		}
		e.mu.Unlock()
		if warn {
			slog.Warn("login failures from new addresses were not counted: too many addresses at once",
				"limit", maxLoginFailSources)
		}
		return nil
	}
	kept := e.loginFails[from][:0]
	for _, t := range e.loginFails[from] {
		if at.Sub(t) < LoginBurstWindow {
			kept = append(kept, t)
		}
	}
	kept = append(kept, at)
	burst := len(kept) >= LoginBurstCount
	if burst {
		kept = nil
	}
	e.loginFails[from] = kept
	// The entry is a nil slice after a burst, until Tick drops it
	// (pruneLoginFailsLocked).
	e.mu.Unlock()
	if !burst {
		return nil
	}
	// D8 (finding 20): the burst named a bare address, so a household was told
	// "from 192.168.88.2" about the laptop it knows as Ajays-MBP. The
	// attribution comes AFTER the unlock above on purpose: e.Attribution takes
	// e.mu itself, and asking for it while the window is held deadlocks this
	// goroutine — every later line, and every other writer, behind it. One
	// lookup per burst: the same cache the hits log reads (P8), and the time
	// is the failure's own, which is the moment ownership is a question about.
	id := e.Attribution().DeviceFor(ctx, from, at)
	payload := map[string]string{"from": from, "via": via, "count": strconv.Itoa(LoginBurstCount)}
	if id != nil {
		// deviceLabel is the same chain the screens read a device by (name,
		// hostname, MAC), falling back to the address again for a device
		// nobody has named yet: a subject that is empty is worse than one
		// that repeats what the sentence already says.
		payload["name"] = e.deviceLabel(ctx, id, from)
	}
	return e.raiseBudgeted(ctx, store.NewAlarm{
		Type:      "login_failure_burst",
		DedupeKey: fmt.Sprintf("%s|%d", from, tenMinuteBucket(at)),
		DeviceID:  id,
		At:        at,
		Payload:   payload,
	})
}

// pruneLoginFailsLocked drops the sources whose newest failure is
// LoginBurstWindow old or older, and those a burst has emptied
// (launch-safety spec S2). Tick calls it. Called with e.mu held.
func (e *Engine) pruneLoginFailsLocked(now time.Time) {
	for from, times := range e.loginFails {
		var newest time.Time
		for _, t := range times {
			if t.After(newest) {
				newest = t
			}
		}
		if newest.IsZero() || now.Sub(newest) >= LoginBurstWindow {
			delete(e.loginFails, from)
		}
	}
}
