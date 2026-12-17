package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func TestSelectGuardIsTheEightyOpGate(t *testing.T) {
	cases := []struct {
		ops       int
		scheduler bool
		force     bool
		want      GuardKind
		wantErr   bool
	}{
		{0, false, false, GuardNothingToSend, false}, // nothing to send needs no protection
		{0, true, true, GuardNothingToSend, false},
		{1, true, false, GuardSafeMode, false},
		{MaxSafeModeOps, false, false, GuardSafeMode, false},     // exactly 80 still fits
		{MaxSafeModeOps + 1, true, false, GuardScheduler, false}, // 81 falls through
		{MaxSafeModeOps + 1, false, false, "", true},             // no fallback → refused
		{MaxSafeModeOps + 1, false, true, GuardNone, false},      // force runs unguarded
		{500, true, false, GuardScheduler, false},
	}
	for _, c := range cases {
		got, err := SelectGuard(c.ops, c.scheduler, c.force)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("SelectGuard(%d, %v, %v) = %q, %v", c.ops, c.scheduler, c.force, got, err)
		}
		if c.wantErr {
			if !errors.Is(err, ErrTooLarge) {
				t.Errorf("refusal must wrap ErrTooLarge: %v", err)
			}
			if !strings.Contains(err.Error(), "81 changes") && c.ops == MaxSafeModeOps+1 {
				t.Errorf("refusal must name the size: %v", err)
			}
		}
	}
	// The 80 is not arbitrary: spike S2 measured RouterOS silently leaving safe
	// mode past ~100 actions, with an Abort then reverting nothing at all.
	if MaxSafeModeOps >= 100 {
		t.Fatal("the safe-mode gate must stay below RouterOS's 100-action cliff")
	}
}

func TestSchedulerAvailability(t *testing.T) {
	cases := []struct {
		name string
		mode routeros.Object
		want bool
	}{
		{"home blocks it", routeros.Object{"mode": "home"}, false},
		{"basic allows it", routeros.Object{"mode": "basic"}, true},
		{"advanced allows it", routeros.Object{"mode": "advanced"}, true},
		{"enterprise allows it", routeros.Object{"mode": "enterprise"}, true},
		// Decision 13 (2026-09-11): the guard fails closed. A router that
		// never told us it has a scheduler is not a router with a scheduler,
		// whether the menu is absent (the CHR) or the read failed — running a
		// large apply behind "Protected by a scheduled restore" with nothing
		// behind those words is the one outcome that costs a router.
		{"no menu at all (CHR)", nil, false},
		{"read empty (unknown)", routeros.Object{}, false},
		{"a row with neither key", routeros.Object{".id": "*1"}, false},
		// The unified rule (audit item fourteen's own stricter check, now
		// SelectGuard's too): a device-mode row that explicitly reports the
		// scheduler flag itself off blocks the guard even outside "home" —
		// the same loss of the safety net by another route.
		{"advanced but scheduler off", routeros.Object{"mode": "advanced", "scheduler": "no"}, false},
		{"advanced with scheduler on", routeros.Object{"mode": "advanced", "scheduler": "yes"}, true},
		{"home wins even if scheduler reads on", routeros.Object{"mode": "home", "scheduler": "yes"}, false},
		// Positive confirmation is what counts, and the flag is it: a row
		// carrying the flag and nothing else still confirms the scheduler.
		{"the flag alone confirms it", routeros.Object{"scheduler": "yes"}, true},
	}
	for _, c := range cases {
		if got := SchedulerAvailable(c.mode); got != c.want {
			t.Errorf("%s: SchedulerAvailable(%+v) = %v, want %v", c.name, c.mode, got, c.want)
		}
	}
}

// TestAnUnconfirmedSchedulerRefusesAndSaysWhy is the second half of decision
// 13: a household reading "this change is too large to apply safely" has to
// be told what could not be confirmed, not only how many changes there were.
// force is untouched by any of this — it is the same escape hatch it always
// was.
func TestAnUnconfirmedSchedulerRefusesAndSaysWhy(t *testing.T) {
	_, err := SelectGuard(MaxSafeModeOps+1, SchedulerAvailable(nil), false)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("SelectGuard with an unconfirmed scheduler = %v, want ErrTooLarge", err)
	}
	if !strings.Contains(err.Error(), "could not be confirmed") {
		t.Errorf("refusal = %q, want it to say the router's scheduler could not be confirmed", err)
	}
	if !strings.Contains(err.Error(), "81 changes") {
		t.Errorf("refusal = %q, want it to keep naming the size", err)
	}
	if kind, err := SelectGuard(MaxSafeModeOps+1, SchedulerAvailable(nil), true); err != nil || kind != GuardNone {
		t.Errorf("forced = %q, %v, want force to still run it unguarded", kind, err)
	}
}

func TestSchedulerGuardSchedulesFifteenMinutesOut(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	f.Tables["system/scheduler"] = []routeros.Object{}
	f.Tables["file"] = []routeros.Object{}
	now := time.Date(2026, 9, 3, 13, 0, 0, 0, time.UTC)
	g := NewSchedulerGuard(f, "aw-pre-7", func() time.Time { return now })
	if g.Kind() != GuardScheduler {
		t.Fatalf("kind = %q", g.Kind())
	}
	if err := g.Open(ctx); err != nil {
		t.Fatal(err)
	}
	if !g.RestoreAt().Equal(now.Add(15 * time.Minute)) {
		t.Fatalf("restoreAt = %v, want %v", g.RestoreAt(), now.Add(15*time.Minute))
	}
	rows := f.Tables["system/scheduler"]
	if len(rows) != 1 {
		t.Fatalf("scheduler rows = %+v", rows)
	}
	row := rows[0]
	if row["start-time"] != "13:15:00" || row["start-date"] != "sep/03/2026" {
		t.Errorf("schedule = %s %s, want the apply bound (10m) + probe + margin after now", row["start-date"], row["start-time"])
	}
	if row["interval"] != "0s" {
		t.Errorf("interval = %q, want a one-shot", row["interval"])
	}
	if !regexp.MustCompile(`^/system/backup load name=aw-pre-7 password="[A-Za-z0-9_-]{32}"$`).MatchString(row["on-event"]) {
		t.Errorf("on-event = %q, want it to load aw-pre-7 with a 32-character password", row["on-event"])
	}
	if row["comment"] != "aw:guard:restore" {
		t.Errorf("the guard's own object must be tagged, never found by .id: %q", row["comment"])
	}
	// the backup itself was taken before the scheduler was armed
	saved := false
	for _, c := range f.Calls {
		if c == "command system/backup/save" {
			saved = true
		}
		if c == "add system/scheduler" && !saved {
			t.Fatal("the scheduler was armed before the backup existed")
		}
	}
	if !saved {
		t.Fatal("no backup was taken")
	}
	// Commit disarms the scheduler and removes the backup file
	f.Tables["file"] = []routeros.Object{{".id": "*f1", "name": "aw-pre-7.backup"}}
	if err := g.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.Tables["system/scheduler"]) != 0 {
		t.Errorf("the restore scheduler survived a successful apply: %+v", f.Tables["system/scheduler"])
	}
	if len(f.Tables["file"]) != 0 {
		t.Errorf("the pre-apply backup was left on the router: %+v", f.Tables["file"])
	}
}

func TestSchedulerGuardAbortLeavesTheRestoreArmed(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	f.Tables["system/scheduler"] = []routeros.Object{}
	f.Tables["file"] = []routeros.Object{}
	g := NewSchedulerGuard(f, "aw-pre-8", time.Now)
	if err := g.Open(ctx); err != nil {
		t.Fatal(err)
	}
	if err := g.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	// Abort must NOT disarm: the scheduled restore is the recovery path, and it
	// has to work even when REST has stopped answering.
	if len(f.Tables["system/scheduler"]) != 1 {
		t.Fatal("abort removed the scheduled restore — the router would have no way back")
	}
	if !strings.Contains(g.Describe(), "reboot") {
		t.Errorf("the preview copy must warn about the reboot: %q", g.Describe())
	}
}

func TestSchedulerGuardOpenRefusesWhileARestoreIsPending(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	// A restore left armed by an earlier, aborted apply: the router is going
	// to reboot into its previous configuration on its own.
	f.Tables["system/scheduler"] = []routeros.Object{{".id": "*s1", "comment": "aw:guard:restore"}}
	f.Tables["file"] = []routeros.Object{}
	g := NewSchedulerGuard(f, "aw-pre-10", time.Now)
	err := g.Open(ctx)
	if !errors.Is(err, ErrRestorePending) {
		t.Fatalf("Open while a restore is pending = %v, want ErrRestorePending", err)
	}
	if !strings.Contains(err.Error(), "reboot") {
		t.Errorf("the refusal must explain in plain language: %q", err)
	}
	for _, c := range f.Calls {
		if c == "command system/backup/save" {
			t.Fatal("a new backup was taken even though a restore was already pending")
		}
	}
	if !g.RestoreAt().IsZero() {
		t.Errorf("restoreAt = %v, want zero: Open refused before arming anything new", g.RestoreAt())
	}
}

// TestRestorePendingIsGuardAgnostic is fix round 1, item 1: the check has to
// be usable by StartApply's preflight before any guard is even chosen, not
// just by schedulerGuard.Open, so it is its own exported function.
func TestRestorePendingIsGuardAgnostic(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	// no system/scheduler table at all: a menu the Fake never saw a Print
	// against reads as "nothing pending", never an error — an absent menu
	// here would otherwise invent a danger, which is why this one reads
	// open where deviceModeOf now reads closed (decision 13).
	if pending, err := RestorePending(ctx, f); err != nil || pending {
		t.Fatalf("pending = %v %v, want false with the menu absent", pending, err)
	}
	f.Tables["system/scheduler"] = []routeros.Object{}
	if pending, err := RestorePending(ctx, f); err != nil || pending {
		t.Fatalf("pending = %v %v, want false with nothing armed", pending, err)
	}
	f.Tables["system/scheduler"] = []routeros.Object{{".id": "*s1", "comment": guardComment}}
	if pending, err := RestorePending(ctx, f); err != nil || !pending {
		t.Fatalf("pending = %v %v, want true with a restore armed", pending, err)
	}
	// an unrelated scheduler entry must not count
	f.Tables["system/scheduler"] = []routeros.Object{{".id": "*s2", "comment": "someone-elses-job"}}
	if pending, err := RestorePending(ctx, f); err != nil || pending {
		t.Fatalf("pending = %v %v, want false for an unrelated scheduler row", pending, err)
	}
}

// savingRouter wraps a Fake so a test sees what a router would do with the
// scheduler guard's calls: system/backup/save keeps its arguments and leaves
// <name>.backup in the file menu, and a print of the file menu, a remove from
// it, or the add of the scheduler row can be made to fail.
type savingRouter struct {
	*routeros.Fake
	saves        []map[string]string
	printFiles   error
	removeFile   error
	addScheduler error
}

func (r *savingRouter) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	if path == "system/scheduler" && r.addScheduler != nil {
		return "", r.addScheduler
	}
	return r.Fake.Add(ctx, path, props)
}

func (r *savingRouter) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	rows, err := r.Fake.Command(ctx, path, args)
	if err != nil || path != "system/backup/save" {
		return rows, err
	}
	r.saves = append(r.saves, maps.Clone(args))
	if _, err := r.Fake.Add(ctx, "file", map[string]string{"name": args["name"] + ".backup"}); err != nil {
		return nil, err
	}
	return rows, nil
}

func (r *savingRouter) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "file" && r.printFiles != nil {
		return nil, r.printFiles
	}
	return r.Fake.Print(ctx, path, opts)
}

func (r *savingRouter) Remove(ctx context.Context, path, id string) error {
	if path == "file" && r.removeFile != nil {
		return r.removeFile
	}
	return r.Fake.Remove(ctx, path, id)
}

// newSavingRouter is a router with the menus the scheduler guard reads, and
// these files in its file menu.
func newSavingRouter(files ...string) *savingRouter {
	r := &savingRouter{Fake: routeros.NewFake()}
	r.Tables["system/scheduler"] = []routeros.Object{}
	r.Tables["file"] = []routeros.Object{}
	for i, name := range files {
		r.Tables["file"] = append(r.Tables["file"], routeros.Object{".id": fmt.Sprintf("*f%d", i+1), "name": name})
	}
	return r
}

// fileNames lists the names in r's file menu, in order.
func (r *savingRouter) fileNames() []string {
	var names []string
	for _, row := range r.Tables["file"] {
		names = append(names, row["name"])
	}
	return names
}

func TestSchedulerGuardOpenRemovesTheBackupWhenArmingFails(t *testing.T) {
	ctx := context.Background()
	// The backup is in the file menu only once Open has saved it, as on a
	// router. Seeded ahead of Open, it would look like a restore point an
	// earlier apply left behind, and Open would remove it before the save,
	// whether or not a failed arming cleans up after itself.
	r := newSavingRouter()
	r.addScheduler = errors.New("boom")
	g := NewSchedulerGuard(r, "aw-pre-9", time.Now)
	if err := g.Open(ctx); err == nil {
		t.Fatal("want an error from Open when arming the restore scheduler fails")
	}
	if len(r.saves) != 1 {
		t.Fatalf("backup saves = %d, want 1", len(r.saves))
	}
	if got := r.fileNames(); len(got) != 0 {
		t.Errorf("the orphaned backup was left on the router: %q", got)
	}
	if len(r.Tables["system/scheduler"]) != 0 {
		t.Errorf("a scheduler row survived despite Add failing: %+v", r.Tables["system/scheduler"])
	}
	if !g.RestoreAt().IsZero() {
		t.Errorf("restoreAt = %v, want zero after a failed Open", g.RestoreAt())
	}
}

// TestSchedulerGuardLocksTheRestorePoint: the restore point is the router's
// whole configuration, every secret in it, and it was saved with no password.
// Open now saves it under a fresh password of its own, which only the
// restore's own on-event carries. A failure message never prints the
// password, only its shape.
func TestSchedulerGuardLocksTheRestorePoint(t *testing.T) {
	ctx := context.Background()
	shape := regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
	open := func() (password string) {
		t.Helper()
		r := newSavingRouter()
		g := NewSchedulerGuard(r, "aw-pre-7", time.Now)
		if err := g.Open(ctx); err != nil {
			t.Fatal(err)
		}
		if len(r.saves) != 1 {
			t.Fatalf("backup saves = %d, want 1", len(r.saves))
		}
		save := r.saves[0]
		if save["name"] != "aw-pre-7" {
			t.Errorf("saved as %q, want aw-pre-7", save["name"])
		}
		password = save["password"]
		if !shape.MatchString(password) {
			t.Fatalf("the restore point was saved with a password of %d characters, want 32 random URL-safe ones", len(password))
		}
		rows := r.Tables["system/scheduler"]
		if len(rows) != 1 {
			t.Fatalf("scheduler rows = %d, want 1", len(rows))
		}
		want := `/system/backup load name=aw-pre-7 password="` + password + `"`
		if got := rows[0]["on-event"]; got != want {
			t.Errorf("on-event = %q, want %q", strings.ReplaceAll(got, password, "<pw>"),
				`/system/backup load name=aw-pre-7 password="<pw>"`)
		}
		return password
	}
	if first, second := open(), open(); first == second {
		t.Error("two restore points were saved with the same password, want a fresh one each time")
	}
}

// TestSchedulerGuardRemovesTheRestorePointsEarlierAppliesLeftBehind: a
// restore that fires loads its backup and reboots, and the file stays on the
// router for good. With no restore armed, every aw-pre-<stamp>.backup is one
// of those, and Open removes them before it saves its own. Each kept file
// pins one part of the name: the take-over's copy the prefix, the export the
// .backup, and aw-pre-notes.backup the stamp's digits.
func TestSchedulerGuardRemovesTheRestorePointsEarlierAppliesLeftBehind(t *testing.T) {
	ctx := context.Background()
	r := newSavingRouter(
		"aw-pre-1700000000.backup",
		"aw-before-20261002-051627.backup",
		"aw-pre-1700000600.backup",
		"aw-pre-1700000000.rsc",
		"aw-pre-notes.backup",
		"household.backup",
	)
	g := NewSchedulerGuard(r, "aw-pre-1700001200", time.Now)
	if err := g.Open(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"aw-before-20261002-051627.backup",
		"aw-pre-1700000000.rsc",
		"aw-pre-notes.backup",
		"household.backup",
		"aw-pre-1700001200.backup", // Open's own, saved after the clean-up
	}
	if got := r.fileNames(); !slices.Equal(got, want) {
		t.Errorf("files after Open = %q, want %q", got, want)
	}
}

// TestSchedulerGuardKeepsTheRestorePointOfAnArmedRestore: a restore armed by
// an earlier, aborted apply is waiting to load its file, so Open refuses
// before it removes anything.
func TestSchedulerGuardKeepsTheRestorePointOfAnArmedRestore(t *testing.T) {
	ctx := context.Background()
	r := newSavingRouter("aw-pre-1700000000.backup")
	r.Tables["system/scheduler"] = []routeros.Object{{".id": "*s1", "comment": guardComment}}
	g := NewSchedulerGuard(r, "aw-pre-1700001200", time.Now)
	if err := g.Open(ctx); !errors.Is(err, ErrRestorePending) {
		t.Fatalf("Open = %v, want ErrRestorePending", err)
	}
	if got := r.fileNames(); !slices.Equal(got, []string{"aw-pre-1700000000.backup"}) {
		t.Errorf("files after the refusal = %q, want the armed restore's file kept", got)
	}
	for _, c := range r.Calls {
		if strings.HasPrefix(c, "remove file") || strings.HasPrefix(c, "print file") {
			t.Errorf("Open called %q while a restore was armed", c)
		}
	}
}

// TestSchedulerGuardOpensWhenTheCleanUpFails: removing leftovers is best
// effort. A failed read of the file menu, or a failed remove, is logged, and
// Open still saves and arms its own restore point.
func TestSchedulerGuardOpensWhenTheCleanUpFails(t *testing.T) {
	for _, tc := range []struct {
		name     string
		breakIt  func(r *savingRouter)
		wantLogs []string
	}{
		{"the file menu cannot be read",
			func(r *savingRouter) { r.printFiles = errors.New("print boom") },
			[]string{"could not list the router's files", "print boom"}},
		{"a leftover cannot be removed",
			func(r *savingRouter) { r.removeFile = errors.New("remove boom") },
			[]string{"could not remove a restore point", "aw-pre-1700000000.backup", "remove boom"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureSlog(t)
			r := newSavingRouter("aw-pre-1700000000.backup")
			tc.breakIt(r)
			g := NewSchedulerGuard(r, "aw-pre-1700001200", time.Now)
			if err := g.Open(context.Background()); err != nil {
				t.Fatalf("Open = %v, want it to open anyway", err)
			}
			if len(r.saves) != 1 || len(r.Tables["system/scheduler"]) != 1 {
				t.Errorf("saves = %d, scheduler rows = %d, want the restore point saved and armed",
					len(r.saves), len(r.Tables["system/scheduler"]))
			}
			for _, want := range tc.wantLogs {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("the warning does not say %q:\n%s", want, logs.String())
				}
			}
		})
	}
}

// captureSlog redirects the default slog logger to an in-memory buffer for
// the rest of the test, restoring the previous default on cleanup, so a test
// can assert on a warning's text without depending on stderr.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// TestSchedulerGuardArmsTheRestoreInTheRoutersOwnClock is fix round 2: RouterOS
// interprets a scheduler's start-date/start-time in its own clock, never in
// UTC or the host's, so a host in one time zone managing a router in another
// must arm the restore against a fresh read of the router's own
// /system/clock, not against g.now(). Production defect: the CHR CI runner
// was UTC while the rig's rendered clock was Europe/London, so a schedule
// computed from the host's clock landed an hour in the past on the router
// and never fired (GitHub run 33881230902). Both /system/clock date shapes
// RouterOS 7.x is known to report are exercised here: ISO (newer builds,
// confirmed against a real CHR 7.24.1) and rosDate's own mon/dd/yyyy (older
// builds).
func TestSchedulerGuardArmsTheRestoreInTheRoutersOwnClock(t *testing.T) {
	cases := []struct{ name, date string }{
		{"ISO date (newer RouterOS 7.x)", "2026-09-04"},
		{"legacy date (older RouterOS 7.x)", "sep/04/2026"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			f := routeros.NewFake()
			f.Tables["system/scheduler"] = []routeros.Object{}
			f.Tables["file"] = []routeros.Object{}
			// The router is an hour ahead of the host — the same split as
			// the CI defect above. gmt-offset here is a plain count of
			// seconds east of UTC; TestParseGMTOffset locks in the signed
			// "hh:mm" shape a real CHR 7.24.1 was seen to report instead.
			f.Tables["system/clock"] = []routeros.Object{{
				"time": "15:05:43", "date": c.date, "gmt-offset": "3600", "time-zone-name": "Europe/London",
			}}
			hostNow := time.Date(2026, 9, 4, 14, 5, 43, 0, time.UTC)
			saved := SchedulerRestoreDelay
			SchedulerRestoreDelay = 30 * time.Second
			t.Cleanup(func() { SchedulerRestoreDelay = saved })

			g := NewSchedulerGuard(f, "aw-pre-clock", func() time.Time { return hostNow })
			if err := g.Open(ctx); err != nil {
				t.Fatal(err)
			}
			rows := f.Tables["system/scheduler"]
			if len(rows) != 1 {
				t.Fatalf("scheduler rows = %+v", rows)
			}
			row := rows[0]
			if row["start-time"] != "15:06:13" {
				t.Errorf("start-time = %q, want 15:06:13 (the router's own clock, 15:05:43, plus the delay)", row["start-time"])
			}
			if row["start-date"] != "sep/04/2026" {
				t.Errorf("start-date = %q, want sep/04/2026", row["start-date"])
			}
			want := hostNow.Add(30 * time.Second)
			if !g.RestoreAt().Equal(want) {
				t.Errorf("RestoreAt() = %v, want %v (the router's restore instant translated back via gmt-offset)", g.RestoreAt(), want)
			}
		})
	}
}

// TestSchedulerGuardOpenFallsBackAndLogsWhenTheClockReadFails covers a router
// that answers /system/clock with nothing Open can use (here, a Fake that
// never saw the menu seeded at all, reading as a 404 — the same shape every
// other scheduler-guard test in this file has always left it in, now
// exercising the fallback this fix adds rather than an accident). The guard
// must still open — the apply's safety depends on it — falling back to
// arming the restore in the host's own clock exactly as before fix round 2,
// but naming the reason in a warning.
func TestSchedulerGuardOpenFallsBackAndLogsWhenTheClockReadFails(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	f.Tables["system/scheduler"] = []routeros.Object{}
	f.Tables["file"] = []routeros.Object{}
	logs := captureSlog(t)
	hostNow := time.Date(2026, 9, 4, 14, 5, 43, 0, time.UTC)
	saved := SchedulerRestoreDelay
	SchedulerRestoreDelay = 30 * time.Second
	t.Cleanup(func() { SchedulerRestoreDelay = saved })

	g := NewSchedulerGuard(f, "aw-pre-clockfail", func() time.Time { return hostNow })
	if err := g.Open(ctx); err != nil {
		t.Fatalf("a failing clock read must still open the guard: %v", err)
	}
	row := f.Tables["system/scheduler"][0]
	if row["start-time"] != "14:06:13" || row["start-date"] != "sep/04/2026" {
		t.Errorf("schedule = %s %s, want the host-clock fallback (14:05:43 + 30s)", row["start-date"], row["start-time"])
	}
	want := hostNow.Add(30 * time.Second)
	if !g.RestoreAt().Equal(want) {
		t.Errorf("RestoreAt() = %v, want the host-clock fallback %v", g.RestoreAt(), want)
	}
	if !strings.Contains(logs.String(), "clock") {
		t.Errorf("a failing clock read must log a warning naming the reason: %q", logs.String())
	}
}

// TestSchedulerGuardRestoreAtFallsBackToHostClockWithoutGMTOffset covers a
// router that reports date/time but no gmt-offset at all: the schedule is
// still armed correctly against the router's own clock (arming only ever
// needed date/time), but RestoreAt() has nothing to translate that reading
// back to a real instant with, so it reports the host-clock fallback instead
// of a wrong instant asserted with false confidence.
func TestSchedulerGuardRestoreAtFallsBackToHostClockWithoutGMTOffset(t *testing.T) {
	ctx := context.Background()
	f := routeros.NewFake()
	f.Tables["system/scheduler"] = []routeros.Object{}
	f.Tables["file"] = []routeros.Object{}
	f.Tables["system/clock"] = []routeros.Object{{"time": "15:05:43", "date": "2026-09-04"}} // no gmt-offset
	hostNow := time.Date(2026, 9, 4, 14, 5, 43, 0, time.UTC)
	saved := SchedulerRestoreDelay
	SchedulerRestoreDelay = 30 * time.Second
	t.Cleanup(func() { SchedulerRestoreDelay = saved })

	g := NewSchedulerGuard(f, "aw-pre-nooffset", func() time.Time { return hostNow })
	if err := g.Open(ctx); err != nil {
		t.Fatal(err)
	}
	row := f.Tables["system/scheduler"][0]
	if row["start-time"] != "15:06:13" || row["start-date"] != "sep/04/2026" {
		t.Errorf("schedule = %s %s, want the router's own clock (15:05:43) plus the delay", row["start-date"], row["start-time"])
	}
	want := hostNow.Add(30 * time.Second)
	if !g.RestoreAt().Equal(want) {
		t.Errorf("RestoreAt() = %v, want the host-clock fallback %v (no gmt-offset to translate with)", g.RestoreAt(), want)
	}
}

// TestParseGMTOffset locks in both /system/clock gmt-offset shapes RouterOS
// 7.x has been seen to report: a signed "hh:mm" clock offset (confirmed
// against a real CHR 7.24.1, e.g. "+00:00") and a plain count of seconds east
// of UTC.
func TestParseGMTOffset(t *testing.T) {
	cases := []struct {
		in     string
		want   time.Duration
		wantOK bool
	}{
		{"+00:00", 0, true},
		{"+01:00", time.Hour, true},
		{"-05:00", -5 * time.Hour, true},
		{"3600", time.Hour, true},
		{"-18000", -5 * time.Hour, true},
		{"", 0, false},
		{"garbage", 0, false},
	}
	for _, c := range cases {
		got, ok := parseGMTOffset(c.in)
		if got != c.want || ok != c.wantOK {
			t.Errorf("parseGMTOffset(%q) = %v, %v, want %v, %v", c.in, got, ok, c.want, c.wantOK)
		}
	}
}

// fakeSafeMode is the seam the safe-mode guard is built on; the real thing is
// exercised against live RouterOS by the CHR guard-revert test (Task 22).
type fakeSafeMode struct {
	calls     []string
	commitErr error
}

func (f *fakeSafeMode) Commit(context.Context) error {
	f.calls = append(f.calls, "commit")
	return f.commitErr
}
func (f *fakeSafeMode) Abort() error { f.calls = append(f.calls, "abort"); return nil }
func (f *fakeSafeMode) Close() error { f.calls = append(f.calls, "close"); return nil }

func TestSafeModeGuardCommitsAndAborts(t *testing.T) {
	ctx := context.Background()
	conn := &fakeSafeMode{}
	opens := 0
	g := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) { opens++; return conn, nil })
	if g.Kind() != GuardSafeMode || !strings.Contains(g.Describe(), "safe mode") {
		t.Fatalf("kind/describe = %q %q", g.Kind(), g.Describe())
	}
	if !g.RestoreAt().IsZero() {
		t.Error("only the scheduler guard has a restore time")
	}
	if err := g.Open(ctx); err != nil || opens != 1 {
		t.Fatalf("open = %v (%d opens)", err, opens)
	}
	if err := g.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(conn.calls, ",") != "commit" {
		t.Errorf("calls = %v", conn.calls)
	}
	// abort path
	conn2 := &fakeSafeMode{}
	g2 := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) { return conn2, nil })
	if err := g2.Open(ctx); err != nil {
		t.Fatal(err)
	}
	if err := g2.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	// the drop, then the take that confirms the put-back, released at once
	if strings.Join(conn2.calls, ",") != "abort,commit" {
		t.Errorf("calls = %v", conn2.calls)
	}
	// aborting or committing without opening is a no-op, never a panic
	g3 := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) { return &fakeSafeMode{}, nil })
	if err := g3.Abort(ctx); err != nil {
		t.Errorf("abort before open = %v", err)
	}
}

// TestSafeModeGuardKeepsTheHeldErrorFindable is O2's guard half (launch-safety
// spec): Apply can wait for a router that still holds safe mode only if the
// guard's error keeps routeros.ErrSafeModeHeld in its chain, under the guard's
// own words, and every new Open dials again.
func TestSafeModeGuardKeepsTheHeldErrorFindable(t *testing.T) {
	ctx := context.Background()
	dials := 0
	g := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) {
		dials++
		return nil, routeros.ErrSafeModeHeld
	})
	for i := 1; i <= 2; i++ {
		err := g.Open(ctx)
		if !errors.Is(err, routeros.ErrSafeModeHeld) {
			t.Fatalf("Open %d = %v, want routeros.ErrSafeModeHeld in its chain", i, err)
		}
		if !strings.HasPrefix(err.Error(), "reconcile: could not put the router into safe mode: ") {
			t.Errorf("Open %d = %q, want the guard's own words first", i, err)
		}
		if dials != i {
			t.Errorf("%d dials after %d opens, want one dial for each", dials, i)
		}
	}
	// A failed Open holds nothing, so there is nothing to release.
	if err := g.Abort(ctx); err != nil {
		t.Errorf("Abort after a failed Open = %v, want nil", err)
	}
}

// safeModeRouter stands behind the safe-mode guard's open seam, and is the
// session every take hands back. It writes each take, drop and release into
// one log, in order. takes answers each take in turn, the guard's own Open
// first, and releases each release; the last answer repeats, and none, or
// nil, is a success. A take on an ended context fails, as a real dial does.
// lefts is the time each take's context had left, or -1 with no deadline.
type safeModeRouter struct {
	takes, releases []error
	dropErr         error
	log             []string
	lefts           []time.Duration
	took, released  int
}

func nthAnswer(answers []error, n int) error {
	if len(answers) == 0 {
		return nil
	}
	return answers[min(n, len(answers)-1)]
}

func (r *safeModeRouter) open(ctx context.Context) (safeModeConn, error) {
	left := time.Duration(-1)
	if deadline, ok := ctx.Deadline(); ok {
		left = time.Until(deadline)
	}
	r.lefts = append(r.lefts, left)
	err := ctx.Err()
	if err == nil {
		err = nthAnswer(r.takes, r.took)
	}
	r.took++
	switch {
	case err == nil:
		r.log = append(r.log, "take")
		return r, nil
	case errors.Is(err, routeros.ErrSafeModeHeld):
		r.log = append(r.log, "held")
	default:
		r.log = append(r.log, "refused")
	}
	return nil, err
}

func (r *safeModeRouter) Commit(context.Context) error {
	err := nthAnswer(r.releases, r.released)
	r.released++
	if err != nil {
		r.log = append(r.log, "release failed")
		return err
	}
	r.log = append(r.log, "release")
	return nil
}

func (r *safeModeRouter) Abort() error { r.log = append(r.log, "drop"); return r.dropErr }
func (r *safeModeRouter) Close() error { r.log = append(r.log, "close"); return nil }

// heldForAMinute is every wait for a router that answers held throughout.
// They add up to SafeModeHeldWait.
var heldForAMinute = []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second,
	10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second, 6 * time.Second}

// putBackCase is one way the router answers while a session is put back.
type putBackCase struct {
	name            string
	takes, releases []error // safeModeRouter's answers
	dropErr         error
	cut             error // what each wait returns: the confirmation's own time ran out
	ended           bool  // the apply's context has ended before the guard lets go
	wantLog         string
	wantWaits       []time.Duration
	wantErr         string // the error, whole; "" for none
	wantIn          error  // an error the result must keep in its chain
}

// checkPutBack opens a safe-mode guard on a safeModeRouter, lets it go with
// letGo, and checks what the router saw, the waits and the error. No test
// waits for real: each wait is recorded, and ends as the real one does when
// its context has. Every take after the guard's own Open runs on a context
// the apply's end doesn't end, bounded by SafeModeHeldWait and one more take.
func checkPutBack(t *testing.T, c putBackCase, letGo func(Guard, context.Context) error) {
	t.Helper()
	saved := safeModeHeldSleep
	t.Cleanup(func() { safeModeHeldSleep = saved })
	var waits []time.Duration
	safeModeHeldSleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if c.cut != nil {
			return c.cut
		}
		return ctx.Err()
	}
	r := &safeModeRouter{takes: c.takes, releases: c.releases, dropErr: c.dropErr}
	g := newSafeModeGuardWith(r.open)
	if err := g.Open(context.Background()); err != nil {
		t.Fatalf("open = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if c.ended {
		cancel()
	}
	err := letGo(g, ctx)
	if got := strings.Join(r.log, ","); got != c.wantLog {
		t.Errorf("the router saw %s, want %s", got, c.wantLog)
	}
	if !slices.Equal(waits, c.wantWaits) {
		t.Errorf("waits = %v, want %v", waits, c.wantWaits)
	}
	gotErr := ""
	if err != nil {
		gotErr = err.Error()
	}
	if gotErr != c.wantErr {
		t.Errorf("error = %q, want %q", gotErr, c.wantErr)
	}
	if c.wantIn != nil && !errors.Is(err, c.wantIn) {
		t.Errorf("error = %v, want %v in its chain", err, c.wantIn)
	}
	for i, left := range r.lefts[1:] {
		if left <= SafeModeHeldWait || left > SafeModeHeldWait+30*time.Second {
			t.Errorf("take %d after the guard's own had %v left, want more than SafeModeHeldWait, and 30s more at most", i+1, left)
		}
	}
}

// TestSafeModeAbortWaitsUntilTheRouterHasPutTheChangeBack: dropping safe mode
// is not the put-back. RouterOS undoes the session on its own clock once the
// connection closes, and lets a new session take safe mode only when it has
// finished. So Abort drops, then takes safe mode and releases it at once, and
// only then returns: the next review reads the router as it was put back. A
// failed drop still waits, and its error comes first, joined with the
// confirmation's, so that a confirmation that gave up is never hidden.
func TestSafeModeAbortWaitsUntilTheRouterHasPutTheChangeBack(t *testing.T) {
	const giveUp = "the router had not finished putting the change back after a minute: routeros: safe mode is still held by another session"
	dropped := errors.New("closing the connection: broken pipe")
	stuck := errors.New("routeros: leaving safe mode: console closed: EOF")
	held := routeros.ErrSafeModeHeld
	abort := func(g Guard, ctx context.Context) error { return g.Abort(ctx) }
	for _, c := range []putBackCase{
		{name: "taken again at once", wantLog: "take,drop,take,release"},
		{name: "the drop fails", dropErr: dropped, wantLog: "take,drop,take,release", wantErr: dropped.Error()},
		{name: "the confirming release fails", releases: []error{stuck},
			wantLog: "take,drop,take,release failed", wantErr: stuck.Error()},
		{name: "both fail", dropErr: dropped, releases: []error{stuck},
			wantLog: "take,drop,take,release failed", wantErr: dropped.Error() + "\n" + stuck.Error(), wantIn: stuck},
		{name: "the drop fails, and the router is busy for a minute", dropErr: dropped, takes: []error{nil, held},
			wantLog: "take,drop" + strings.Repeat(",held", 9), wantWaits: heldForAMinute,
			wantErr: dropped.Error() + "\n" + giveUp, wantIn: held},
	} {
		t.Run(c.name, func(t *testing.T) { checkPutBack(t, c, abort) })
	}
}

// TestSafeModeAbortRetriesAnyErrorUntilTheRouterAnswers: while RouterOS is
// still undoing, a take is answered held, and a change that cut the router's
// secure shell is undone before the shell answers again. Both are retried, at
// once and then on openGuard's schedule, never faster: a take every 50 ms
// slowed the undo from under a second to seven. An apply that has already
// ended is the one that most needs the confirmation, so it still runs.
func TestSafeModeAbortRetriesAnyErrorUntilTheRouterAnswers(t *testing.T) {
	const s = time.Second
	held, refused := routeros.ErrSafeModeHeld, errors.New("dial +ct: connection refused")
	abort := func(g Guard, ctx context.Context) error { return g.Abort(ctx) }
	for _, c := range []putBackCase{
		{name: "held twice", takes: []error{nil, held, held, nil},
			wantLog: "take,drop,held,held,take,release", wantWaits: []time.Duration{2 * s, 4 * s}},
		{name: "the secure shell is cut, then answers", takes: []error{nil, refused, nil},
			wantLog: "take,drop,refused,take,release", wantWaits: []time.Duration{2 * s}},
		{name: "held once, after the apply has ended", takes: []error{nil, held, nil}, ended: true,
			wantLog: "take,drop,held,take,release", wantWaits: []time.Duration{2 * s}},
	} {
		t.Run(c.name, func(t *testing.T) { checkPutBack(t, c, abort) })
	}
}

// TestSafeModeAbortGivesUpAfterAMinute: a router still undoing after
// SafeModeHeldWait gets no more waits, and Abort says so, with the last take's
// error wrapped. Apply turns it into a warning, and the next apply waits for
// safe mode as before. A confirmation whose own time runs out during a wait
// stops there.
func TestSafeModeAbortGivesUpAfterAMinute(t *testing.T) {
	const giveUp = "the router had not finished putting the change back after a minute: routeros: safe mode is still held by another session"
	held := routeros.ErrSafeModeHeld
	abort := func(g Guard, ctx context.Context) error { return g.Abort(ctx) }
	for _, c := range []putBackCase{
		{name: "only held answers", takes: []error{nil, held},
			wantLog: "take,drop" + strings.Repeat(",held", 9), wantWaits: heldForAMinute, wantErr: giveUp, wantIn: held},
		{name: "its own time runs out during a wait", takes: []error{nil, held}, cut: context.DeadlineExceeded,
			wantLog: "take,drop,held", wantWaits: heldForAMinute[:1], wantErr: giveUp, wantIn: held},
	} {
		t.Run(c.name, func(t *testing.T) { checkPutBack(t, c, abort) })
	}
}

// TestSafeModeCommitConfirmsThePutBackWhenItsReleaseFails: a release that
// fails closes the session all the same, and RouterOS then keeps or undoes
// the change on its own clock. Commit waits until it has done one or the
// other, and returns the release's error, joined with the confirmation's if
// that gave up. A release that worked needs no confirmation.
func TestSafeModeCommitConfirmsThePutBackWhenItsReleaseFails(t *testing.T) {
	stuck := errors.New("routeros: leaving safe mode: console closed: EOF")
	held := routeros.ErrSafeModeHeld
	commit := func(g Guard, ctx context.Context) error { return g.Commit(ctx) }
	for _, c := range []putBackCase{
		{name: "released", wantLog: "take,release"},
		{name: "the release fails, then the router answers", releases: []error{stuck, nil},
			wantLog: "take,release failed,take,release", wantErr: stuck.Error(), wantIn: stuck},
		{name: "the release fails, and the router is busy for a minute", takes: []error{nil, held}, releases: []error{stuck},
			wantLog: "take,release failed" + strings.Repeat(",held", 9), wantWaits: heldForAMinute,
			wantErr: stuck.Error() + "\nthe router had not finished putting the change back after a minute: " + held.Error(), wantIn: stuck},
	} {
		t.Run(c.name, func(t *testing.T) { checkPutBack(t, c, commit) })
	}
}

// TestTheNothingToSendGuardOpensNothing: a plan with no operations writes
// nothing, so its guard opens nothing on the router and has nothing to put
// back. It never reaches "opened": a change that ends before it is kept never
// started. Keeping the change is all it records.
func TestTheNothingToSendGuardOpensNothing(t *testing.T) {
	ctx := context.Background()
	g := NothingToSendGuard()
	if err := g.Open(ctx); err != nil || g.Stage() != StageNotOpened {
		t.Fatalf("open = %v, stage %q; want nil, still %q", err, g.Stage(), StageNotOpened)
	}
	if err := g.Abort(ctx); err != nil || g.Stage() != StageNotOpened {
		t.Errorf("abort = %v, stage %q; want nil, still %q", err, g.Stage(), StageNotOpened)
	}
	if err := g.Commit(ctx); err != nil || g.Stage() != StageKept {
		t.Errorf("commit = %v, stage %q; want nil, %q", err, g.Stage(), StageKept)
	}
	if g.Kind() != GuardNothingToSend || g.Describe() != nothingToSendWords || !g.RestoreAt().IsZero() {
		t.Errorf("kind %q, describe %q, restore at %v; want %q, %q, none", g.Kind(), g.Describe(), g.RestoreAt(),
			GuardNothingToSend, nothingToSendWords)
	}
}

func TestNoGuardIsAnHonestNoOp(t *testing.T) {
	ctx := context.Background()
	g := NoGuard()
	for _, err := range []error{g.Open(ctx), g.Commit(ctx), g.Abort(ctx)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if g.Kind() != GuardNone || !strings.Contains(strings.ToLower(g.Describe()), "not protected") {
		t.Errorf("kind/describe = %q %q", g.Kind(), g.Describe())
	}
	if !strings.Contains(g.Describe(), "only with force") {
		t.Errorf("describe must carry the spec's framing that this only runs via force: %q", g.Describe())
	}
}
