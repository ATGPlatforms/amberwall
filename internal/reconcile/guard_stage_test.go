package reconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// stageRouter is the router behind the scheduler guard in the stage test: a
// savingRouter, so a restore point it saves lands in its file menu. Its call
// named wrong, as routeros.Fake records the call without the row's id, fails,
// or panics when panics is set.
type stageRouter struct {
	*savingRouter
	wrong  string
	panics bool
}

func (r *stageRouter) goWrong(call string) error {
	if call != r.wrong {
		return nil
	}
	if r.panics {
		panic("simulated panic on " + call)
	}
	return errors.New("the router did not answer " + call)
}

func (r *stageRouter) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	if err := r.goWrong("command " + path); err != nil {
		return nil, err
	}
	return r.savingRouter.Command(ctx, path, args)
}

func (r *stageRouter) Remove(ctx context.Context, path, id string) error {
	if err := r.goWrong("remove " + path); err != nil {
		return err
	}
	return r.savingRouter.Remove(ctx, path, id)
}

// stageSafeMode is a safeModeRouter whose take or release, as panicOn names
// it, panics.
type stageSafeMode struct {
	*safeModeRouter
	panicOn string
}

func (r *stageSafeMode) open(ctx context.Context) (safeModeConn, error) {
	if r.panicOn == "take" {
		panic("simulated panic on take")
	}
	if _, err := r.safeModeRouter.open(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *stageSafeMode) Commit(ctx context.Context) error {
	if r.panicOn == "release" {
		panic("simulated panic on release")
	}
	return r.safeModeRouter.Commit(ctx)
}

// keptThenPanics panics once the guard it wraps has kept the change.
type keptThenPanics struct{ Guard }

func (g keptThenPanics) Commit(ctx context.Context) error {
	if err := g.Guard.Commit(ctx); err != nil {
		return err
	}
	panic("simulated panic after keeping the change")
}

// TestAChangeSaysWhatItsProtectionReached: a change that ends early, by a
// failure or by a panic, takes its outcome from how far its protection got,
// never from the protection's kind alone. Before the guard opens, nothing was
// written. Once it is open, it can still put the change back: safe mode does,
// the scheduled restore will, at its time, and with no protection the router
// keeps whatever went through. Once keeping has begun, the router may still
// undo the change, or the restore may still run. Once the scheduled restore's
// job is gone, nothing will put the change back, so the change is kept, and
// the restore point left behind is a warning. Only a change that did not work
// is pushed, and a change that was kept gives no restore time.
func TestAChangeSaysWhatItsProtectionReached(t *testing.T) {
	const (
		couldNotStart = "A change to your router could not start"
		didNotWork    = "A change to your router did not work"
		notStarted    = "Nothing was changed."
		undid         = "Amberwall undid it."
		unconfirmed   = "Amberwall could not confirm your router was put back."
		mayUndo       = "It passed its checks, but Amberwall could not finish keeping it, so your router may undo it by itself."
		scheduled     = "Your router will put it back at 21:30 by restarting with the settings it had before."
		mayPutBack    = "It passed its checks, but Amberwall could not finish keeping it, so your router may put it back " +
			"at 21:30 by restarting with the settings it had before."
		unprotected = "It was made without protection, so your router keeps whatever part of it went through."
	)
	// The test's Manager has no secure shell, so every change that worked
	// keeps no copy of the router's own configuration.
	snapshot := Warning{Words: "Amberwall kept no copy of your router's own configuration with this change, " +
		"because it has no secure connection to your router."}
	fileLeft := func(detail string) Warning {
		return Warning{Words: "The change was kept, but Amberwall could not delete the copy of your router's settings " +
			"it saved before the change. It will try again the next time it saves one.", Detail: detail}
	}
	stopped := Warning{Words: "Amberwall stopped unexpectedly after keeping the change.",
		Detail: "apply recovered from a panic: simulated panic after keeping the change"}
	for _, tc := range []struct {
		name string
		kind GuardKind
		// wrong is what goes wrong: "open" (the guard's take, or its save of
		// the restore point), "check" (the check after the change), "keep"
		// (the release, or the removal of the restore's job), "file" (the
		// removal of the restore point) or "" (nothing, but with panics, the
		// apply panics once the guard has kept the change).
		wrong        string
		panics       bool
		wantOK       bool
		wantOutcome  Outcome
		wantRestore  bool   // the result gives the restore time, 21:30
		wantTitle    string // the push's title, "" for no push
		wantSaid     string // the push's sentence before the error
		wantWarnings []Warning
	}{
		{name: "safe mode that cannot open", kind: GuardSafeMode, wrong: "open",
			wantOutcome: OutcomeNotStarted, wantTitle: couldNotStart, wantSaid: notStarted},
		{name: "safe mode that panics as it opens", kind: GuardSafeMode, wrong: "open", panics: true,
			wantOutcome: OutcomeNotStarted, wantTitle: couldNotStart, wantSaid: notStarted},
		{name: "safe mode open when the check fails", kind: GuardSafeMode, wrong: "check",
			wantOutcome: OutcomePutBack, wantTitle: didNotWork, wantSaid: undid},
		{name: "safe mode open when the check panics", kind: GuardSafeMode, wrong: "check", panics: true,
			wantOutcome: OutcomeUnconfirmed, wantTitle: didNotWork, wantSaid: unconfirmed},
		{name: "safe mode whose release fails", kind: GuardSafeMode, wrong: "keep",
			wantOutcome: OutcomeReleaseFailed, wantTitle: didNotWork, wantSaid: mayUndo},
		{name: "safe mode whose release panics", kind: GuardSafeMode, wrong: "keep", panics: true,
			wantOutcome: OutcomeReleaseFailed, wantTitle: didNotWork, wantSaid: mayUndo},
		{name: "safe mode that kept the change", kind: GuardSafeMode,
			wantOK: true, wantWarnings: []Warning{snapshot}},
		{name: "safe mode that kept the change before a panic", kind: GuardSafeMode, panics: true,
			wantOK: true, wantWarnings: []Warning{stopped, snapshot}},
		{name: "a scheduled restore that cannot save its restore point", kind: GuardScheduler, wrong: "open",
			wantOutcome: OutcomeNotStarted, wantTitle: couldNotStart, wantSaid: notStarted},
		{name: "a scheduled restore that panics as it saves its restore point", kind: GuardScheduler, wrong: "open",
			panics: true, wantOutcome: OutcomeNotStarted, wantTitle: couldNotStart, wantSaid: notStarted},
		{name: "a scheduled restore armed when the check fails", kind: GuardScheduler, wrong: "check",
			wantOutcome: OutcomeScheduled, wantRestore: true, wantTitle: didNotWork, wantSaid: scheduled},
		{name: "a scheduled restore armed when the check panics", kind: GuardScheduler, wrong: "check", panics: true,
			wantOutcome: OutcomeScheduled, wantRestore: true, wantTitle: didNotWork, wantSaid: scheduled},
		{name: "a scheduled restore whose job cannot be removed", kind: GuardScheduler, wrong: "keep",
			wantOutcome: OutcomeReleaseFailed, wantRestore: true, wantTitle: didNotWork, wantSaid: mayPutBack},
		{name: "a scheduled restore that panics as its job is removed", kind: GuardScheduler, wrong: "keep",
			panics: true, wantOutcome: OutcomeReleaseFailed, wantRestore: true, wantTitle: didNotWork, wantSaid: mayPutBack},
		{name: "a scheduled restore whose restore point cannot be deleted", kind: GuardScheduler, wrong: "file",
			wantOK: true, wantWarnings: []Warning{fileLeft("the router did not answer remove file"), snapshot}},
		{name: "a scheduled restore that panics as its restore point is deleted", kind: GuardScheduler, wrong: "file",
			panics: true, wantOK: true,
			wantWarnings: []Warning{fileLeft("apply recovered from a panic: simulated panic on remove file"), snapshot}},
		{name: "a scheduled restore that kept the change", kind: GuardScheduler,
			wantOK: true, wantWarnings: []Warning{snapshot}},
		{name: "a scheduled restore that kept the change before a panic", kind: GuardScheduler, panics: true,
			wantOK: true, wantWarnings: []Warning{stopped, snapshot}},
		{name: "no protection when the check fails", kind: GuardNone, wrong: "check",
			wantOutcome: OutcomeUnprotected, wantTitle: didNotWork, wantSaid: unprotected},
		{name: "no protection when the check panics", kind: GuardNone, wrong: "check", panics: true,
			wantOutcome: OutcomeUnprotected, wantTitle: didNotWork, wantSaid: unprotected},
		{name: "no protection, and the change went through", kind: GuardNone,
			wantOK: true, wantWarnings: []Warning{snapshot}},
		{name: "no protection, and the change went through before a panic", kind: GuardNone, panics: true,
			wantOK: true, wantWarnings: []Warning{stopped, snapshot}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, _, f := managedManager(t)
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			fakeApplyClock(t)
			var g Guard
			switch tc.kind {
			case GuardSafeMode:
				r := &stageSafeMode{safeModeRouter: &safeModeRouter{}}
				switch {
				case tc.wrong == "open" && tc.panics:
					r.panicOn = "take"
				case tc.wrong == "open":
					r.takes = []error{errors.New("dial +ct: connection refused")}
				case tc.wrong == "keep" && tc.panics:
					r.panicOn = "release"
				case tc.wrong == "keep":
					r.releases = []error{errors.New("leaving safe mode: broken pipe"), nil}
				}
				g = newSafeModeGuardWith(r.open)
			case GuardScheduler:
				f.Tables["system/scheduler"] = []routeros.Object{}
				f.Tables["file"] = []routeros.Object{}
				clock := f.Tables["system/clock"][0] // the router's own clock, which arms the restore
				clock["date"], clock["time"], clock["gmt-offset"] = "2026-11-08", "21:15:00", "+00:00"
				calls := map[string]string{"open": "command system/backup/save", "keep": "remove system/scheduler", "file": "remove file"}
				r := &stageRouter{savingRouter: &savingRouter{Fake: f}, wrong: calls[tc.wrong], panics: tc.panics}
				g = NewSchedulerGuard(r, "aw-pre-1", func() time.Time { return time.Date(2026, 11, 8, 21, 15, 0, 0, time.UTC) })
			default:
				g = NoGuard()
			}
			if tc.wrong == "" && tc.panics {
				g = keptThenPanics{g}
			}
			m.newGuard = func(GuardKind, int64) Guard { return g }
			m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
				return func(context.Context) ProbeResult {
					switch {
					case tc.wrong == "check" && tc.panics:
						panic("simulated panic in the check")
					case tc.wrong == "check":
						return ProbeResult{Failed: "internet route",
							Checks: []ProbeCheck{{Name: "internet route", Detail: "the router has no route to the internet"}}}
					}
					return ProbeResult{OK: true}
				}, nil
			}
			drainEvents(m)
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			res := waitForApply(t, m).Result
			if res.OK != tc.wantOK || res.Outcome != tc.wantOutcome {
				t.Errorf("result = ok %v, outcome %q, want ok %v, outcome %q (error %q)",
					res.OK, res.Outcome, tc.wantOK, tc.wantOutcome, res.Error)
			}
			got, want := "none", "none"
			if res.RestoreAt != nil {
				got = res.RestoreAt.UTC().String()
			}
			if tc.wantRestore {
				want = time.Date(2026, 11, 8, 21, 30, 0, 0, time.UTC).String()
			}
			if got != want {
				t.Errorf("restore at = %s, want %s: a restore time only while the restore's job may still run", got, want)
			}
			if !slices.Equal(res.Warnings, tc.wantWarnings) {
				t.Errorf("warnings = %+v, want %+v", res.Warnings, tc.wantWarnings)
			}
			_, raised := endingEvents(m)
			if tc.wantTitle == "" {
				if len(raised) != 0 {
					t.Errorf("%d apply_failed alarms raised for a change that was kept, want none", len(raised))
				}
				return
			}
			if len(raised) != 1 {
				t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
			}
			if _, push := pushOf(t, raised[0]); push.Title != tc.wantTitle || !strings.HasPrefix(push.Body, tc.wantSaid+" ") {
				t.Errorf("push = %q / %q, want %q / %q and then the error", push.Title, push.Body, tc.wantTitle, tc.wantSaid)
			}
		})
	}
}

// TestARefusalAfterWaitingForSafeModeLeavesNothingOpened drives the real
// safe-mode guard, wrapped as an apply wraps it, through openGuard: a take
// answers held, and the next opens on a router read again. A router that has
// changed has safe mode let go with nothing written, so the guard's stage is
// a change's that never started, whether or not the release works. A router
// as it was leaves the wrapped guard's own stage.
func TestARefusalAfterWaitingForSafeModeLeavesNothingOpened(t *testing.T) {
	for _, tc := range []struct {
		name      string
		now       string // the router's hash read again; the plan's is "reviewed"
		commitErr error  // what safe mode's release fails with
		want      GuardStage
	}{
		{name: "a router that has changed", now: "changed", want: StageNotOpened},
		{name: "a router that has changed, and a release that fails", now: "changed",
			commitErr: errors.New("routeros: safe mode release: EOF"), want: StageNotOpened},
		{name: "a router as it was", now: "reviewed", want: StageOpened},
	} {
		t.Run(tc.name, func(t *testing.T) {
			noHeldWaits(t)
			conn := fakeSafeMode{commitErr: tc.commitErr}
			takes := 0
			inner := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) {
				if takes++; takes == 1 {
					return nil, routeros.ErrSafeModeHeld
				}
				return &conn, nil
			})
			g := &waitedGuard{Guard: inner, want: "reviewed", reread: func(context.Context) (string, error) {
				return tc.now, nil
			}}
			_ = openGuard(context.Background(), g, func() {})
			if got := g.Stage(); got != tc.want {
				t.Errorf("stage = %q, want %q", got, tc.want)
			}
		})
	}
}

// panicsOnRelease is a safe-mode connection whose release panics.
type panicsOnRelease struct{ fakeSafeMode }

func (p *panicsOnRelease) Commit(context.Context) error { panic("simulated panic on release") }

// TestAPanicInTheReleaseAfterARefusalSaysTheChangeNeverStarted: an apply waits
// for safe mode and the router changes meanwhile, so the waited guard refuses
// the plan and lets safe mode go with nothing written. That release panics.
// Nothing was written, so the change never started.
func TestAPanicInTheReleaseAfterARefusalSaysTheChangeNeverStarted(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fakeApplyClock(t)
	takes := 0
	conn := &panicsOnRelease{}
	m.newGuard = func(GuardKind, int64) Guard {
		return newSafeModeGuardWith(func(context.Context) (safeModeConn, error) {
			if takes++; takes > 1 {
				return conn, nil
			}
			typedInWinbox(f) // the router changes while Amberwall waits
			return nil, routeros.ErrSafeModeHeld
		})
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	res := waitForApply(t, m).Result
	if res.Outcome != OutcomeNotStarted {
		t.Errorf("outcome = %q (error %q), want %q: nothing was written", res.Outcome, res.Error, OutcomeNotStarted)
	}
}
