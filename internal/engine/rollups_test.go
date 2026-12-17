package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// rollupsAt builds a scheduler over st. The clock is Tick's argument, not the
// scheduler's: every test below passes the instant it means.
func rollupsAt(t *testing.T, st *store.Store, l *DNSLog, sweeps ...func(time.Time)) *Rollups {
	t.Helper()
	return NewRollups(RollupsConfig{Store: st, QueryLog: l, Local: time.UTC, Sweeps: sweeps})
}

func minutesAt(t *testing.T, st *store.Store, device int64, at time.Time, up, down int64) {
	t.Helper()
	if err := st.Usage.AddBatch(context.Background(), []store.UsageMinute{{DeviceID: device, TS: at, Up: up, Down: down}}, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func hour(t *testing.T, st *store.Store, device int64, start time.Time) store.Totals {
	t.Helper()
	got, err := st.Usage.HourTotals(context.Background(), device, start, start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestRollupsCatchUpAcrossAGap pins P6: a job with no mark starts behind the
// earliest row, folds every settled period on its first tick, and folds
// only what is new after that — including empty periods, whose mark still
// advances.
func TestRollupsCatchUpAcrossAGap(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	h0 := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	for i := range 4 { // 10:00, 11:00, 12:00, 13:00 each hold one minute
		minutesAt(t, st, 1, h0.Add(time.Duration(i)*time.Hour).Add(5*time.Minute), int64(i+1)*10, int64(i+1))
	}
	now := h0.Add(4*time.Hour + 3*time.Minute) // 14:03: the 13:00 hour settled a minute ago
	r := rollupsAt(t, st, nil)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if got := hour(t, st, 1, h0.Add(time.Duration(i)*time.Hour)); got != (store.Totals{Up: int64(i+1) * 10, Down: int64(i + 1)}) {
			t.Fatalf("hour %d after the catch-up = %+v", i, got)
		}
	}
	mark, ok, _ := st.Usage.RollupMark(ctx, "usage_1h")
	if !ok || !mark.Equal(h0.Add(3*time.Hour)) {
		t.Fatalf("mark after the catch-up = %v %v, want 13:00", mark, ok)
	}
	// The same tick again folds nothing new.
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	// Two hours on, the empty 14:00 and 15:00 hours fold to nothing and the
	// mark still moves past them.
	now = h0.Add(6*time.Hour + 3*time.Minute)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if mark, _, _ := st.Usage.RollupMark(ctx, "usage_1h"); !mark.Equal(h0.Add(5 * time.Hour)) {
		t.Fatalf("mark after two empty hours = %v, want 15:00", mark)
	}
	// A fresh install with nothing at all: the mark is the period before the
	// current one, and nothing folds.
	empty := testStore(t)
	r2 := rollupsAt(t, empty, nil)
	if err := r2.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if mark, ok, _ := empty.Usage.RollupMark(ctx, "usage_1h"); !ok || !mark.Equal(now.Add(-RollupLag).Truncate(time.Hour).Add(-time.Hour)) {
		t.Fatalf("a fresh install's mark = %v %v", mark, ok)
	}
}

func TestRollupsFoldOnlySettledPeriods(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	h := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	minutesAt(t, st, 1, h.Add(30*time.Minute), 10, 10)
	// 11:01: the 10:00 hour ended a minute ago, inside the lag — not yet.
	now := h.Add(time.Hour + time.Minute)
	r := rollupsAt(t, st, nil)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got := hour(t, st, 1, h); got != (store.Totals{}) {
		t.Fatalf("an hour inside the lag was folded: %+v", got)
	}
	// 11:02: settled.
	now = h.Add(time.Hour + RollupLag)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got := hour(t, st, 1, h); got != (store.Totals{Up: 10, Down: 10}) {
		t.Fatalf("the settled hour = %+v", got)
	}
}

func TestRollupsFoldTheLocalDayFromMinutes(t *testing.T) {
	ctx := context.Background()
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	st := testStore(t)
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, kolkata) // 18:30 UTC on the 9th
	next := day.AddDate(0, 0, 1)
	minutesAt(t, st, 1, day.Add(-time.Minute), 1, 1)
	minutesAt(t, st, 1, day, 10, 10)
	minutesAt(t, st, 1, next.Add(-time.Minute), 20, 20)
	minutesAt(t, st, 1, next, 100, 100)
	now := next.Add(RollupLag + time.Minute)
	r := NewRollups(RollupsConfig{Store: st, Local: kolkata})
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.UsageDayForTest(ctx, 1, day)
	if err != nil || !ok || got != (store.Totals{Up: 30, Down: 30}) {
		t.Fatalf("the local day = %+v %v %v, want 30/30", got, ok, err)
	}
	if _, ok, _ := st.UsageDayForTest(ctx, 1, next); ok {
		t.Fatal("the day in progress was folded")
	}
}

// TestRollupsAFailingJobKeepsItsMarkAndStopsNothingElse pins P6's second
// half and spec §14: the failed job's mark stays, its error is reported,
// the other jobs fold, and the prunes still run.
func TestRollupsAFailingJobKeepsItsMarkAndStopsNothingElse(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	h := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	minutesAt(t, st, 1, h.Add(30*time.Minute), 10, 10)
	minutesAt(t, st, 1, h.Add(-40*24*time.Hour), 1, 1) // older than the minutes retention
	if err := st.DropUsageHoursForTest(ctx); err != nil {
		t.Fatal(err)
	}
	now := h.Add(time.Hour + RollupLag)
	r := rollupsAt(t, st, nil)
	err := r.Tick(ctx, now)
	if err == nil {
		t.Fatal("a job with no table to fold into reported success")
	}
	var hours, days RollupHealth
	for _, s := range r.Status() {
		switch s.Name {
		case "usage_1h":
			hours = s
		case "usage_1d":
			days = s
		}
	}
	if hours.LastError == "" {
		t.Fatalf("the hours job's error is not reported: %+v", hours)
	}
	if days.LastError != "" || days.Through.IsZero() {
		t.Fatalf("the days job did not run: %+v", days)
	}
	// The old minute is gone: the prunes ran.
	if got, _ := st.Usage.MinuteTotals(ctx, 1, h.Add(-41*24*time.Hour), h.Add(-39*24*time.Hour)); got != (store.Totals{}) {
		t.Fatalf("the prune did not run: %+v", got)
	}
	// The hours job's mark was written (the period before the earliest row)
	// and never advanced.
	mark, ok, _ := st.Usage.RollupMark(ctx, "usage_1h")
	if !ok || !mark.Before(h) {
		t.Fatalf("the failed job's mark = %v %v", mark, ok)
	}
}

func TestRollupsPruneOnceAnHourUnderLiveSettings(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 10, 10, 30, 0, 0, time.UTC)
	old := now.Add(-2 * 24 * time.Hour)
	minutesAt(t, st, 1, old, 1, 1)
	if err := st.Settings.Set(ctx, store.SettingUsageMinutesRetentionDays, "1"); err != nil {
		t.Fatal(err)
	}
	r := rollupsAt(t, st, nil)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Usage.MinuteTotals(ctx, 1, old, old.Add(time.Minute)); got != (store.Totals{}) {
		t.Fatalf("a live setting of 1 day did not prune a 2-day-old minute: %+v", got)
	}
	// A second tick in the same hour does not prune again: a row that
	// appears is safe until the next hour.
	minutesAt(t, st, 1, old, 1, 1)
	now = now.Add(time.Minute)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Usage.MinuteTotals(ctx, 1, old, old.Add(time.Minute)); got == (store.Totals{}) {
		t.Fatal("the prune ran twice in one hour")
	}
	// "0" for a table that is never kept for ever falls back to the default,
	// which keeps the row; only the days table takes zero as "for ever".
	if err := st.Settings.Set(ctx, store.SettingUsageMinutesRetentionDays, "0"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Usage.MinuteTotals(ctx, 1, old, old.Add(time.Minute)); got == (store.Totals{}) {
		t.Fatal("a zero minutes retention pruned everything")
	}
}

// TestDaysRetentionZeroKeepsEveryRow pins spec §8's one zero: usage_1d is
// kept for ever unless the household asks otherwise, so neither a missing
// setting nor an explicit "0" may delete a row — the guard the generic
// days() helper must not swallow (final review, I4). A positive setting still
// prunes.
func TestDaysRetentionZeroKeepsEveryRow(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 10, 10, 30, 0, 0, time.UTC)
	two, three := time.Date(2024, 9, 10, 0, 0, 0, 0, time.UTC), time.Date(2023, 9, 10, 0, 0, 0, 0, time.UTC)
	for _, day := range []time.Time{two, three} {
		if err := st.SetUsageDayForTest(ctx, 1, day, 10, 20); err != nil {
			t.Fatal(err)
		}
	}
	r := rollupsAt(t, st, nil)
	survives := func(t *testing.T, msg string) {
		t.Helper()
		for _, day := range []time.Time{two, three} {
			if _, ok, err := st.UsageDayForTest(ctx, 1, day); err != nil || !ok {
				t.Fatalf("%s: the %s row = %v %v", msg, day.Format(time.DateOnly), ok, err)
			}
		}
	}
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	survives(t, "with the retention unset")
	// "0" is the same "for ever", written down.
	if err := st.Settings.Set(ctx, store.SettingUsageDaysRetentionDays, "0"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	survives(t, "with a zero retention")
	// A positive setting is a prune like any other.
	if err := st.Settings.Set(ctx, store.SettingUsageDaysRetentionDays, "1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	for _, day := range []time.Time{two, three} {
		if _, ok, err := st.UsageDayForTest(ctx, 1, day); err != nil || ok {
			t.Fatalf("a one-day retention kept the %s row: %v %v", day.Format(time.DateOnly), ok, err)
		}
	}
}

func TestRollupsRunTheSweepsOnceAnHour(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	var swept []time.Time
	r := rollupsAt(t, st, nil, func(at time.Time) { swept = append(swept, at) })
	for _, at := range []time.Time{now, now.Add(time.Minute), now.Add(time.Hour)} {
		if err := r.Tick(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	if len(swept) != 2 || !swept[1].Equal(now.Add(time.Hour)) {
		t.Fatalf("sweeps = %v, want one per hour", swept)
	}
}

// TestRollupsCatchUpStopsAtTheCapAndResumesNextTick pins P5 and closes
// m3c.md:343-346: a household whose daemon has been off for weeks has
// hundreds of unfolded periods, and folding all of them inside one Tick
// holds the single database connection for the whole catch-up. A job now
// folds at most RollupMaxFoldsPerTick periods per tick, keeps its mark at
// the last period it actually folded, and finishes on the next tick —
// fifteen seconds later in production.
func TestRollupsCatchUpStopsAtTheCapAndResumesNextTick(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	h0 := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	// One minute row 600 hours back: 600 settled hours for the hours job to
	// fold, which is more than the cap and less than twice it.
	start := h0.Add(-600 * time.Hour)
	minutesAt(t, st, 1, start.Add(5*time.Minute), 10, 1)
	now := h0.Add(3 * time.Minute) // the 09:00 hour settled a minute ago
	r := rollupsAt(t, st, nil)

	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	// The mark begins one period behind the earliest row, so RollupMaxFoldsPerTick
	// folds leave it exactly that many hours on from where it began.
	capped := start.Add(-time.Hour + RollupMaxFoldsPerTick*time.Hour)
	mark, ok, err := st.Usage.RollupMark(ctx, "usage_1h")
	if err != nil || !ok || !mark.Equal(capped) {
		t.Fatalf("the mark after one tick = %v %v %v, want %v", mark, ok, err, capped)
	}
	if got := hour(t, st, 1, start); got != (store.Totals{Up: 10, Down: 1}) {
		t.Fatalf("the first folded hour = %+v, want the seeded minute", got)
	}
	var hours RollupHealth
	for _, s := range r.Status() {
		if s.Name == "usage_1h" {
			hours = s
		}
	}
	if !hours.Through.Equal(capped) || hours.LastError != "" {
		t.Fatalf("Status after the capped tick = %+v, want through %v and no error", hours, capped)
	}

	// The next tick finishes the catch-up: the remaining hundred periods are
	// inside the cap, so the mark reaches the last settled hour.
	if err := r.Tick(ctx, now); err != nil {
		t.Fatal(err)
	}
	current := h0.Add(-time.Hour)
	if mark, _, _ := st.Usage.RollupMark(ctx, "usage_1h"); !mark.Equal(current) {
		t.Fatalf("the mark after the second tick = %v, want the last settled hour %v", mark, current)
	}
	for _, s := range r.Status() {
		if s.Name == "usage_1h" && !s.Through.Equal(current) {
			t.Fatalf("Status after the catch-up = %+v, want through %v", s, current)
		}
	}
}
