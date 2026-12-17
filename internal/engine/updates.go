package engine

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// updateCheckEvery is the daily cadence of the opt-in update check, and
// updateRetryAfter how soon a check that failed is tried again (M5c spec
// §5.1, A11): not at the next 15-second tick, and not the next day. Like the
// drift manager's daily schedule, the gate lives in memory: a restart simply
// makes the first tick after start due.
const (
	updateCheckEvery = 24 * time.Hour
	updateRetryAfter = time.Hour
)

// CheckForUpdates runs the router's own update check and raises
// update_available when the latest version differs from the installed one.
// The alarm for any other version is retired (M5c spec §5.1). It does nothing
// at all unless the household switched the check on, and a check the router
// could not answer is reported as failed.
//
// The check is the router's own: one command asks MikroTik which version is
// newest for the router's channel, and the print reads the answer back from
// /system/package/update. Amberwall only reads it — upgrading stays a
// deliberate manual act on the household's side, never something Amberwall
// does to the device that is also its route home.
func (e *Engine) CheckForUpdates(ctx context.Context) error {
	raw, _, err := e.store.Settings.Get(ctx, store.SettingUpdateCheckDaily)
	if err != nil {
		return err
	}
	if raw != "1" {
		return nil
	}
	if e.cfg.RouterClient == nil {
		return nil
	}
	c, err := e.cfg.RouterClient()
	if err != nil {
		return err
	}
	if _, err := c.Command(ctx, "system/package/update/check-for-updates", nil); err != nil {
		return err
	}
	rows, err := c.Print(ctx, "system/package/update", nil)
	if err != nil {
		return err
	}
	var row routeros.Object
	if len(rows) > 0 {
		row = rows[0]
	}
	installed, latest := row["installed-version"], row["latest-version"]
	if latest == "" {
		// A router that says it is up to date without naming the newest
		// version is up to date, as the audit reads it (reconcile's
		// updateChecked). Anything else without a newest version gives no
		// version to keep or raise: no status, a check still running, an
		// error, even a status saying that a new version exists. So no alarm
		// changes, and the error has the tick try again in an hour (A11).
		if !strings.Contains(strings.ToLower(row["status"]), "up to date") {
			return fmt.Errorf("the router's update check gave no answer (status %q)", row["status"])
		}
		latest = installed
	}
	// The one update_available alarm to keep is the one for the version the
	// router names newest now. Every other is retired: an alarm for a
	// version the household skipped closes when a newer one is named, and
	// every one closes once the installed version catches up (spec §9's
	// "cleared when the installed version catches up"). An acknowledged
	// alarm for the same version stays quiet.
	keep := ""
	if latest != installed {
		keep = "update_available:" + latest
	}
	if _, err := e.store.Alarms.RetireExcept(ctx, "update_available", keep); err != nil {
		return err
	}
	if keep == "" {
		return nil
	}
	return e.raiseUnlessSeen(ctx, store.NewAlarm{
		Type:      "update_available",
		DedupeKey: keep,
		At:        e.now(),
		Payload: map[string]string{"installed": installed, "latest": latest,
			"channel": row["channel"]},
	})
}

// maybeCheckForUpdates is CheckForUpdates' daily scheduler, beside Tick's
// other periodic work (the resume hook above it, the offline sweep below).
// The setting is read here too so that a household who turns the check on
// gets the first run on the very next tick rather than after a full interval:
// the gate moves only when the setting let the check run at all, so while
// the check is off — the default — this costs one settings read per tick and
// no router contact whatsoever.
func (e *Engine) maybeCheckForUpdates(ctx context.Context, now time.Time) {
	e.mu.Lock()
	next := e.nextUpdateCheck
	e.mu.Unlock()
	if now.Before(next) {
		return
	}
	raw, _, err := e.store.Settings.Get(ctx, store.SettingUpdateCheckDaily)
	if err != nil {
		slog.Warn("the update-check setting could not be read; skipping this tick", "err", err)
		return
	}
	if raw != "1" {
		return
	}
	// Logged, not returned, exactly as the resume hook above: the offline
	// sweep beneath must not stop because a router would not answer. A
	// check that got an answer comes round again the next day, and one that
	// failed in an hour (A11).
	next = now.Add(updateCheckEvery)
	if err := e.CheckForUpdates(ctx); err != nil {
		slog.Warn("the update check failed; it is tried again in an hour", "err", err)
		next = now.Add(updateRetryAfter)
	}
	e.mu.Lock()
	e.nextUpdateCheck = next
	e.mu.Unlock()
}
