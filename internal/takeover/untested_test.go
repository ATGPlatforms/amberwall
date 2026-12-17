package takeover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// untestedBoard is the board these tests use: one setBoard away from the ax3
// harness, and not on hardware's tested list — only "hAP ax^3" is (Any
// MikroTik spec D3).
const untestedBoard = "hEX refresh"

// untestedServer is the ax3 harness answering as a board Amberwall has not
// been tested on: the same ports and radios, so the same offered settings
// fit it, and the gates have nothing else to say about it (Task 5's
// TestABoardAmberwallHasntTestedGetsNoBlocker).
func untestedServer(t *testing.T) (*sshtest.Server, *consoleFacts) {
	t.Helper()
	srv, facts := ax3Server(t, "pw")
	facts.setBoard(untestedBoard)
	return srv, facts
}

// parkUntestedRow parks a job row the way staleTest's staleJob does, but on
// the untested board: a look whose facts name the board and no ports — one
// from before the hardware part — or any other shape a test needs, with
// fresh timestamps so the expiry's answer never comes ahead of the refusal
// being tested.
func parkUntestedRow(t *testing.T, st *store.Store, state string) store.TakeoverJob {
	t.Helper()
	facts, err := json.Marshal(map[string]any{
		"board": untestedBoard, "profile": "hEX", "version": "7.24.1", "hostIp": "10.73.31.204",
	})
	if err != nil {
		t.Fatal(err)
	}
	job := store.TakeoverJob{State: state, Step: "preflight", Facts: facts,
		RouterHost: "ax3", RouterUser: "admin", HostIP: "10.73.31.204",
		StartedAt: time.Now(), UpdatedAt: time.Now()}
	saved, err := st.Takeover.Put(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

// putStartOfferedSettings is the wizard's own round trip: the settings Start
// offered, with the country and the time zone chosen, sent back through
// PutIntent, so the job stands at configured. The part's test bodies
// sketched PutIntent(ax3IntentYAML(t)) — a document whose hardware part
// names ports only, which LoadFor's fit refuses on ANY live job, the tested
// board included ("The hardware lines in these settings are for another
// router"), because the offered settings carry the radios and Defaults
// fills in exactly the Hardware it is given.
func putStartOfferedSettings(t *testing.T, j *Job, st Status) {
	t.Helper()
	doc, err := intent.Load([]byte(st.Intent))
	if err != nil {
		t.Fatal(err)
	}
	choosePlace(doc)
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.PutIntent(context.Background(), "ajay", string(y)); err != nil {
		t.Fatal(err)
	}
}

// TestReviewAndConfirmRefuseWithoutTheTick is the failing-first pair: an
// untested board's job reaches neither the script nor the reset until the
// box is ticked (spec D3).
func TestReviewAndConfirmRefuseWithoutTheTick(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setBoard("hEX refresh")
	// takenOverFake, not ax3Fake: this job is one Confirm away from running
	// every step against this same router, and the REST fake must answer as
	// a router the take-over configured — ax3Fake leaves verify polling
	// forever (reviewedJobParts' own rule).
	j, _ := testJobWith(t, takenOverFake(), srv, nil)
	st, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	putStartOfferedSettings(t, j, st)
	if _, err := j.Review(context.Background(), "ajay", ""); !errors.Is(err, ErrUntestedNotAccepted) {
		t.Fatalf("Review = %v, want ErrUntestedNotAccepted", err)
	}
	// The tick, then Review runs.
	if _, err := j.AcceptUntested(context.Background(), "ajay"); err != nil {
		t.Fatalf("AcceptUntested: %v", err)
	}
	if _, err := j.Review(context.Background(), "ajay", ""); err != nil {
		t.Fatalf("Review after the tick: %v", err)
	}
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatalf("Confirm after the tick: %v", err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
}

// TestConfirmRefusesWithoutTheTick is the refusal at Confirm itself: the
// server enforces the tick, so it holds even on a job parked at reviewed
// whose look never met it — another tab or an API client cannot skip it.
// The first test's Confirm runs only after the tick, so this row is where
// the apply-side refusal is proved (and where Step 6's fifth mutation
// fails).
func TestConfirmRefusesWithoutTheTick(t *testing.T) {
	ctx := context.Background()
	srv, _ := untestedServer(t)
	j, st := testJobWith(t, ax3Fake(), srv, nil)
	startStatus, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	putStartOfferedSettings(t, j, startStatus)
	// Park the row at reviewed by hand: Review itself refuses an untested
	// job without the tick, so a reviewed row without one can only come
	// from the store — which is exactly the caller this refusal exists for.
	row := mustActive(t, j)
	row.State = string(StateReviewed)
	if _, err := st.Takeover.Put(ctx, row); err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrUntestedNotAccepted) {
		t.Fatalf("Confirm = %v, want ErrUntestedNotAccepted", err)
	}
}

// TestANewTakeoverStartsWithoutTheTick: the tick is kept in the job's facts,
// so it belongs to that one look at the router — a new take-over starts
// without it, and there is no store migration (spec D3 ⚑).
func TestANewTakeoverStartsWithoutTheTick(t *testing.T) {
	ctx := context.Background()
	srv, _ := untestedServer(t)
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.AcceptUntested(ctx, "ajay"); err != nil {
		t.Fatalf("AcceptUntested: %v", err)
	}
	if st, err = j.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || !st.Facts.UntestedAccepted {
		t.Fatalf("Status after the tick shows no tick in the facts: %+v", st.Facts)
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	// A fresh take-over on the same router: the new job's facts carry no
	// tick, and the warning and the refusal come back with it.
	st, err = j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || st.Facts.UntestedAccepted {
		t.Fatalf("a new take-over's facts carry the old tick: %+v", st.Facts)
	}
	if !st.Untested {
		t.Error("the new job is on the same untested board and must say so")
	}
}

// TestTheStatusSaysUntested: Status.Untested and the facts' warning for an
// untested board; neither for a tested one; the tick shows in the facts
// after AcceptUntested and after a reload.
func TestTheStatusSaysUntested(t *testing.T) {
	ctx := context.Background()
	srv, _ := untestedServer(t)
	j, st0 := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Untested {
		t.Fatalf("Start's Status says Untested = false for a %s", untestedBoard)
	}
	if st.Facts == nil || !slices.ContainsFunc(st.Facts.Warnings, func(w string) bool {
		return strings.Contains(w, "hasn't been tested on the "+untestedBoard)
	}) {
		t.Fatalf("the untested board's facts carry no warning: %+v", st.Facts)
	}
	// The tick, in the facts — and the warning still computed beside it.
	if _, err := j.AcceptUntested(ctx, "ajay"); err != nil {
		t.Fatalf("AcceptUntested: %v", err)
	}
	if st, err = j.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || !st.Facts.UntestedAccepted {
		t.Fatalf("the tick is not in the facts after AcceptUntested: %+v", st.Facts)
	}
	// The warning is computed when shown and never stored: the row's facts
	// name no untested warning at all.
	row := mustActive(t, j)
	if strings.Contains(string(row.Facts), "hasn't been tested") {
		t.Errorf("the untested warning must never be stored in the facts: %s", row.Facts)
	}
	// A reload — a Job over the store the database outlived — shows both
	// again, computed from the same look.
	j2, _ := testJobOn(t, st0, ax3Fake(), srv, nil)
	st2, err := j2.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.Untested || st2.Facts == nil || !st2.Facts.UntestedAccepted {
		t.Fatalf("after a reload: untested = %v, tick = %+v", st2.Untested, st2.Facts)
	}
	// The tested board says neither.
	srv3, _ := ax3Server(t, "pw")
	j3, _ := testJobWith(t, ax3Fake(), srv3, nil)
	st3, err := j3.Start(ctx, "ajay", StartRequest{Host: srv3.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st3.Untested {
		t.Error("the hAP ax^3 is the tested board and must not read untested")
	}
	for _, w := range st3.Facts.Warnings {
		if strings.Contains(w, "hasn't been tested") {
			t.Errorf("the tested board's facts carry the untested warning: %q", w)
		}
	}
}

// TestABlockedJobIsNeverUntested and TestAnOutOfDateJobIsNeverUntested are
// this plan's Review Focus 1: the AND's other terms. A job with a blocker,
// or with out-of-date facts, shows no tick and no warning — a tick box
// beside "your RouterOS is too old" would offer Continue into a gate.
func TestABlockedJobIsNeverUntested(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	// Untested board AND below the version floor: both terms of the AND are
	// live at once, so the pin bites the blocker term and not the tested
	// list.
	facts.setBoard(untestedBoard)
	facts.setVersion("7.23.1")
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || st.Facts.Blocker == "" {
		t.Fatalf("the version floor must stop this job first: %+v", st.Facts)
	}
	if st.Untested {
		t.Error("a blocked job reads untested: a tick box beside \"your RouterOS is too old\" would offer Continue into a gate")
	}
	for _, w := range st.Facts.Warnings {
		if strings.Contains(w, "hasn't been tested") {
			t.Errorf("a blocked job's facts carry the untested warning: %q", w)
		}
	}
}

// TestAnOutOfDateJobIsNeverUntested is the AND's staleFacts term, on
// staleJob's shape parked on the untested board at configured.
func TestAnOutOfDateJobIsNeverUntested(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	parkUntestedRow(t, st, "configured")
	s, err := j.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !s.FactsOutOfDate {
		t.Fatalf("Status says FactsOutOfDate = false for a look from before the hardware part")
	}
	if s.Untested {
		t.Error("an out-of-date job reads untested: the Check-again gate must come first, and alone")
	}
	if s.Facts != nil {
		for _, w := range s.Facts.Warnings {
			if strings.Contains(w, "hasn't been tested") {
				t.Errorf("an out-of-date job's facts carry the untested warning: %q", w)
			}
		}
	}
}

// TestAcceptUntestedInEachState: preflight and configured accept; reviewed
// and a blocked preflight answer ErrWrongState (the conductor's whole-branch
// review R6, which supersedes ruling R-P1); running answers ErrWrongState and
// the finished states ErrNoJob; a tested board changes nothing and answers
// the Status, with the facts and UpdatedAt unchanged; calling it twice is
// harmless.
func TestAcceptUntestedInEachState(t *testing.T) {
	ctx := context.Background()
	// The three accepting states, one job walking them in order.
	srv, _ := untestedServer(t)
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StatePreflight {
		t.Fatalf("state = %v, want preflight", st.State)
	}
	if st, err = j.AcceptUntested(ctx, "ajay"); err != nil {
		t.Fatalf("preflight: AcceptUntested = %v, want accepted", err)
	}
	if st.Facts == nil || !st.Facts.UntestedAccepted {
		t.Errorf("preflight: the tick is not in the facts: %+v", st.Facts)
	}
	// Calling it twice is harmless.
	if _, err := j.AcceptUntested(ctx, "ajay"); err != nil {
		t.Fatalf("the second call = %v, want harmless", err)
	}
	putStartOfferedSettings(t, j, st)
	if st, err = j.AcceptUntested(ctx, "ajay"); err != nil {
		t.Fatalf("configured: AcceptUntested = %v, want accepted", err)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	// A reviewed job answers ErrWrongState: accepting one would rewrite
	// UpdatedAt and so defuse the review's thirty-minute expiry, and store
	// a consent nobody was asked for (the review R6 supersedes R-P1).
	before := mustActive(t, j)
	if _, err := j.AcceptUntested(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Fatalf("reviewed: AcceptUntested = %v, want ErrWrongState", err)
	}
	after := mustActive(t, j)
	if after.UpdatedAt != before.UpdatedAt || !bytes.Equal(after.Facts, before.Facts) {
		t.Error("reviewed: the refused AcceptUntested rewrote the row")
	}
	// running answers ErrWrongState. The finished states are not active rows
	// at all — Store.Takeover.Active never returns one — so AcceptUntested
	// answers ErrNoJob for them, not ErrWrongState: the part's code reads
	// the active row first, and a finished set-up is nothing to act on.
	jr, str := ax3JobOnEmptyStore(t)
	staleJob(t, str, "running")
	if _, err := jr.AcceptUntested(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Errorf("running: AcceptUntested = %v, want ErrWrongState", err)
	}
	for _, state := range []string{"done", "failed", "abandoned"} {
		jf, stf := ax3JobOnEmptyStore(t)
		staleJob(t, stf, state)
		if _, err := jf.AcceptUntested(ctx, "ajay"); !errors.Is(err, ErrNoJob) {
			t.Errorf("%s: AcceptUntested = %v, want ErrNoJob (a finished set-up is not an active row)", state, err)
		}
	}
	// A blocked preflight answers ErrWrongState (review R6): the tick belongs
	// to a router Amberwall may set up, and the preflight's refusal stands
	// until the look at the router passes again.
	srv3, facts3 := ax3Server(t, "pw")
	facts3.setMemory("512.0MiB")
	j3, _ := testJobWith(t, ax3Fake(), srv3, nil)
	st3, err := j3.Start(ctx, "ajay", StartRequest{Host: srv3.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st3.Facts == nil || st3.Facts.Blocker == "" {
		t.Fatalf("the small-memory router must stop on a blocker: %+v", st3.Facts)
	}
	if _, err := j3.AcceptUntested(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Errorf("blocked preflight: AcceptUntested = %v, want ErrWrongState", err)
	}
	// A tested board changes nothing and answers the Status: no untested
	// flag, no untested warning, and no row written — facts and UpdatedAt
	// unchanged, so no consent nobody was asked for is stored.
	srv2, _ := ax3Server(t, "pw")
	j2, _ := testJobWith(t, ax3Fake(), srv2, nil)
	st2, err := j2.Start(ctx, "ajay", StartRequest{Host: srv2.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st2.Untested {
		t.Fatal("the hAP ax^3 is the tested board; this row is meaningless")
	}
	before2 := mustActive(t, j2)
	if st2, err = j2.AcceptUntested(ctx, "ajay"); err != nil {
		t.Fatalf("tested board: AcceptUntested = %v, want the Status", err)
	}
	after2 := mustActive(t, j2)
	if after2.UpdatedAt != before2.UpdatedAt || !bytes.Equal(after2.Facts, before2.Facts) {
		t.Error("tested board: AcceptUntested rewrote the row; it must change nothing")
	}
	if st2.Untested {
		t.Error("a tested board reads untested after AcceptUntested")
	}
	for _, w := range st2.Facts.Warnings {
		if strings.Contains(w, "hasn't been tested") {
			t.Errorf("a tested board's facts carry the untested warning after AcceptUntested: %q", w)
		}
	}
}

// TestAcceptUntestedRefusesStaleFacts: D5's fifth refusal (spec D5) — the
// tick belongs to one look at the router, and a look from before the
// hardware part is not one to record it against.
func TestAcceptUntestedRefusesStaleFacts(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	staleJob(t, st, "configured")
	if _, err := j.AcceptUntested(context.Background(), "ajay"); !errors.Is(err, ErrFactsOutOfDate) {
		t.Fatalf("AcceptUntested = %v, want ErrFactsOutOfDate", err)
	}
}

// TestTheReviewStepNamesTheUntestedBoardOnce: the review step shows the
// found card's warnings again (the status's facts.warnings), then the
// review's own, Review's answer on a fresh review and the status's warnings
// after a reload. Review adds no untested line of its own, so either way an
// untested board is named once, in the found card's words, and the tested
// board not at all.
func TestTheReviewStepNamesTheUntestedBoardOnce(t *testing.T) {
	const found = "Amberwall hasn't been tested on the " + untestedBoard + ". If setting it up fails, Amberwall " +
		"offers to put back the settings the router has now. If that fails too, the router's reset button returns " +
		"it to MikroTik's own settings."
	for _, tc := range []struct {
		name     string
		untested bool
	}{
		{"a board Amberwall has not been tested on", true},
		{"the tested hAP ax^3", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, facts := ax3Server(t, "pw")
			if tc.untested {
				facts.setBoard(untestedBoard)
			}
			j, _ := testJobWith(t, ax3Fake(), srv, nil)
			started, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			putStartOfferedSettings(t, j, started)
			if tc.untested {
				if _, err := j.AcceptUntested(ctx, "ajay"); err != nil {
					t.Fatal(err)
				}
			}
			res, err := j.Review(ctx, "ajay", "")
			if err != nil {
				t.Fatal(err)
			}
			st, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			reloaded := slices.Clone(st.Facts.Warnings)
			for _, w := range st.Warnings {
				reloaded = append(reloaded, w.Message)
			}
			for _, view := range []struct {
				name  string
				lines []string
			}{
				{"fresh", append(slices.Clone(st.Facts.Warnings), res.Warnings...)},
				{"after a reload", reloaded},
			} {
				var named []string
				for _, l := range view.lines {
					if strings.Contains(l, "hasn't been tested on the ") {
						named = append(named, l)
					}
				}
				want := []string(nil)
				if tc.untested {
					want = []string{found}
				}
				if !slices.Equal(named, want) {
					t.Errorf("%s, the review step names the board in %q; want %q", view.name, named, want)
				}
			}
		})
	}
}
