package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// RollupLag is how long past a period's end the scheduler waits before
// folding it (P4): a usage minute receives its last delta from the first
// poll after it ends, up to thirty seconds later under the stretched
// interval, plus the flush. Two minutes covers that with room, and the
// lookup log's seven seconds are inside it.
const RollupLag = 2 * time.Minute

// RollupMaxFoldsPerTick is how many periods one job folds in one Tick (P5).
// A household whose daemon has been off for a year has about 8 760 unfolded
// hours, and folding them all inside one Tick holds the store's single
// connection for the whole catch-up while the screens wait on it
// (m3c.md:343-346). A job that hits the cap stops for this tick and resumes
// at the next — fifteen seconds later — its mark being the last period it
// actually folded, so nothing is skipped and nothing is folded twice.
const RollupMaxFoldsPerTick = 500

// RollupsConfig wires the scheduler.
type RollupsConfig struct {
	Store *store.Store
	// QueryLog is the lookup log, whose hourly fold and two prunes run under
	// this scheduler (P7). Nil: no lookup job and no lookup prune.
	QueryLog *DNSLog
	// Local is the household's timezone, for the day job (D13). Nil is
	// time.Local.
	Local *time.Location
	// Lag is RollupLag when zero.
	Lag time.Duration
	// Sweeps run once an hour, after the prunes: the attribution cache's and
	// the answer cache's.
	Sweeps []func(now time.Time)
}

// RollupHealth is one job's state for the health block (spec §11).
type RollupHealth struct {
	Name      string
	Through   time.Time
	LastError string
}

// period is a job's calendar: the start and end of the period containing t.
type period func(t time.Time) (start, next time.Time)

type rollupJob struct {
	name     string
	period   period
	earliest func(ctx context.Context) (time.Time, bool, error)
	fold     func(ctx context.Context, start, next time.Time) error
}

// Rollups owns every fold and every setting-driven prune (D9, spec §9). Tick
// is called from the engine's tick every fifteen seconds: folds are
// attempted on every call — a job with nothing due costs one row read, and a
// fold that failed on a cancelled context is retried on the next tick rather
// than the next hour (P6) — while the prunes and the sweeps run once an hour.
type Rollups struct {
	cfg  RollupsConfig
	jobs []rollupJob

	mu       sync.Mutex
	errs     map[string]string
	through  map[string]time.Time
	lastHour time.Time
}

// NewRollups builds the scheduler with its job table (spec §9).
func NewRollups(cfg RollupsConfig) *Rollups {
	if cfg.Local == nil {
		cfg.Local = time.Local
	}
	if cfg.Lag == 0 {
		cfg.Lag = RollupLag
	}
	r := &Rollups{cfg: cfg, errs: map[string]string{}, through: map[string]time.Time{}}
	utcHour := func(t time.Time) (time.Time, time.Time) {
		s := t.UTC().Truncate(time.Hour)
		return s, s.Add(time.Hour)
	}
	localDay := func(t time.Time) (time.Time, time.Time) {
		y, m, d := t.In(cfg.Local).Date()
		s := time.Date(y, m, d, 0, 0, 0, 0, cfg.Local)
		return s, s.AddDate(0, 0, 1)
	}
	r.jobs = []rollupJob{
		{name: "usage_1h", period: utcHour, earliest: cfg.Store.Usage.EarliestMinute, fold: cfg.Store.Usage.RollupHours},
		// The day job folds MINUTES (P3): UTC hours straddle a local
		// midnight in a half-hour timezone, minutes never do.
		{name: "usage_1d", period: localDay, earliest: cfg.Store.Usage.EarliestMinute, fold: cfg.Store.Usage.RollupDays},
	}
	if cfg.QueryLog != nil {
		r.jobs = append(r.jobs, rollupJob{name: "dns_1h", period: utcHour,
			earliest: cfg.Store.DNS.EarliestQuery, fold: cfg.QueryLog.Fold})
	}
	return r
}

// Tick folds every settled period each job has not folded, then, once an
// hour, prunes every table under its live setting and runs the sweeps. The
// prunes run whatever the folds did (spec §14): a failing fold never stops
// retention. Errors are joined; the engine logs them.
func (r *Rollups) Tick(ctx context.Context, now time.Time) error {
	settled := now.Add(-r.cfg.Lag)
	var errs []error
	for _, j := range r.jobs {
		if err := r.runJob(ctx, j, settled); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", j.name, err))
		}
	}
	r.mu.Lock()
	hour := now.UTC().Truncate(time.Hour)
	due := hour.After(r.lastHour)
	if due {
		r.lastHour = hour
	}
	r.mu.Unlock()
	if due {
		errs = append(errs, r.prune(ctx, now)...)
		for _, sweep := range r.cfg.Sweeps {
			sweep(now)
		}
	}
	return errors.Join(errs...)
}

// runJob folds one job forward to the settled instant (P6). The mark is the
// START of the last period folded; with no mark, it is set to the period
// before the earliest source row's — or before the current one when there
// are no rows — and persisted before anything is folded. At most
// RollupMaxFoldsPerTick periods are folded per call (P5); a job that hits the
// cap simply resumes from its mark on the next tick.
func (r *Rollups) runJob(ctx context.Context, j rollupJob, settled time.Time) error {
	through, ok, err := r.cfg.Store.Usage.RollupMark(ctx, j.name)
	if err != nil {
		return r.noteJob(j.name, err)
	}
	if !ok {
		start, _ := j.period(settled)
		if e, has, err := j.earliest(ctx); err != nil {
			return r.noteJob(j.name, err)
		} else if has {
			start, _ = j.period(e)
		}
		through, _ = j.period(start.Add(-time.Second))
		if err := r.cfg.Store.Usage.SetRollupMark(ctx, j.name, through); err != nil {
			return r.noteJob(j.name, err)
		}
	}
	for folded := 0; folded < RollupMaxFoldsPerTick; folded++ {
		_, next := j.period(through)
		start, end := j.period(next)
		if end.After(settled) {
			break
		}
		if err := j.fold(ctx, start, end); err != nil {
			return r.noteJob(j.name, err)
		}
		if err := r.cfg.Store.Usage.SetRollupMark(ctx, j.name, start); err != nil {
			return r.noteJob(j.name, err)
		}
		through = start
	}
	r.mu.Lock()
	r.through[j.name] = through
	delete(r.errs, j.name)
	r.mu.Unlock()
	return nil
}

func (r *Rollups) noteJob(name string, err error) error {
	r.mu.Lock()
	r.errs[name] = err.Error()
	r.mu.Unlock()
	return err
}

// prune runs every setting-driven prune. A setting of zero is "for ever"
// for the daily table alone (spec §9); for every other table it falls back
// to the default, so a hand-edited zero cannot empty a table.
func (r *Rollups) prune(ctx context.Context, now time.Time) []error {
	st := r.cfg.Store
	days := func(key string, def int) time.Duration {
		n := st.Settings.DaysOr(ctx, key, def)
		if n <= 0 {
			n = def
		}
		return time.Duration(n) * 24 * time.Hour
	}
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	minutes := days(store.SettingUsageMinutesRetentionDays, store.DefaultUsageMinutesRetentionDays)
	add(st.Usage.PruneMinutes(ctx, now.Add(-minutes)))
	add(st.Usage.PruneWAN(ctx, now.Add(-minutes)))
	add(st.Usage.PruneHours(ctx, now.Add(-days(store.SettingUsageHoursRetentionDays, store.DefaultUsageHoursRetentionDays))))
	if d := st.Settings.DaysOr(ctx, store.SettingUsageDaysRetentionDays, store.DefaultUsageDaysRetentionDays); d > 0 {
		add(st.Usage.PruneDays(ctx, now.Add(-time.Duration(d)*24*time.Hour)))
	}
	add(st.Usage.PruneDestinations(ctx, now.Add(-days(store.SettingUsageDestinationsRetentionDays, store.DefaultUsageDestinationsRetentionDays))))
	if r.cfg.QueryLog != nil {
		add(r.cfg.QueryLog.Prune(ctx, now))
	}
	return errs
}

// Status is every job's mark and last error, in job order.
func (r *Rollups) Status() []RollupHealth {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RollupHealth, 0, len(r.jobs))
	for _, j := range r.jobs {
		out = append(out, RollupHealth{Name: j.name, Through: r.through[j.name], LastError: r.errs[j.name]})
	}
	return out
}
