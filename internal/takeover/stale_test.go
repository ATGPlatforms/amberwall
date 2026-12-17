package takeover

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// ax3JobOnEmptyStore is a job wired to the ax3 console and the after-reset
// REST fake, over an empty store.
func ax3JobOnEmptyStore(t *testing.T) (*Job, *store.Store) {
	t.Helper()
	srv, _ := ax3Server(t, "pw")
	j, st := testJobOn(t, emptyStore(t), ax3Fake(), srv, nil)
	return j, st
}

// ax3IntentYAML is a settings document that fits the ax3, as YAML.
func ax3IntentYAML(t *testing.T) string {
	t.Helper()
	doc := intent.Defaults(intent.DefaultsInput{
		Hardware:     intent.Hardware{Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"}},
		WANInterface: "ether1", Timezone: testTimezone, Country: testCountry,
	})
	raw, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// staleJob is a job whose facts were written before the hardware part
// existed: the fields the old Preflight carried, and no hardware. It is
// parked in the store the way the upgrade finds one, at the state given.
// StartedAt and UpdatedAt are fresh: a review is only refused as expired
// once half an hour has passed since it happened, and an old row's zero
// UpdatedAt would answer that instead of the out-of-date refusal.
func staleJob(t *testing.T, st *store.Store, state string) store.TakeoverJob {
	t.Helper()
	doc := intent.Defaults(intent.DefaultsInput{
		Hardware:     intent.Hardware{Ports: []string{"ether1", "ether2"}},
		WANInterface: "ether1", Timezone: testTimezone, Country: testCountry,
	})
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	facts, err := json.Marshal(map[string]any{
		"board": "hAP ax^3", "profile": "hap-ax3", "version": "7.24.1", "hostIp": "10.73.31.204",
	})
	if err != nil {
		t.Fatal(err)
	}
	job := store.TakeoverJob{State: state, Step: "preflight",
		StartedAt: time.Now(), UpdatedAt: time.Now(),
		Facts: facts, Intent: raw,
		RouterHost: "ax3", RouterUser: "admin", HostIP: "10.73.31.204"}
	saved, err := st.Takeover.Put(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

// TestAConfiguredJobWhoseFactsHaveNoHardwareRefusesReview is D5's
// failing-first test: today Review renders it.
func TestAConfiguredJobWhoseFactsHaveNoHardwareRefusesReview(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	staleJob(t, st, "configured")
	_, err := j.Review(context.Background(), "ajay", "")
	if err == nil {
		t.Fatal("Review must refuse a job whose look predates the upgrade")
	}
	if !strings.Contains(err.Error(), "updated since it looked at this router") {
		t.Fatalf("err = %v, want the out-of-date refusal", err)
	}
}

// TestEveryUnconfirmedStepRefusesOutOfDateFacts: PutIntent, RestoreSaved,
// Review and Confirm, one test each (spec §4.1).
func TestEveryUnconfirmedStepRefusesOutOfDateFacts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state string
		call  func(j *Job) error
	}{
		{"put-intent", "configured", func(j *Job) error {
			_, err := j.PutIntent(context.Background(), "ajay", ax3IntentYAML(t))
			return err
		}},
		{"review", "configured", func(j *Job) error {
			_, err := j.Review(context.Background(), "ajay", "")
			return err
		}},
		{"restore-saved", "preflight", func(j *Job) error {
			_, err := j.RestoreSaved(context.Background(), "ajay")
			return err
		}},
		{"confirm", "reviewed", func(j *Job) error {
			return j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, st := ax3JobOnEmptyStore(t)
			staleJob(t, st, tc.state)
			err := tc.call(j)
			if err == nil {
				t.Fatal("the step must refuse a job whose look predates the upgrade")
			}
			if !strings.Contains(err.Error(), "updated since it looked at this router") {
				t.Fatalf("err = %v, want the out-of-date refusal", err)
			}
		})
	}
}

// TestARunningJobWithOldFactsCarriesOn: confirmed jobs finish, and the
// recorded version's internet port comes from the document, whose part the
// upgrade filled (spec D5). The row is the resume shape, with the upgrade
// landing mid-run: stale facts, a state past the reset.
func TestARunningJobWithOldFactsCarriesOn(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepVerify, StateRunning)
	job := jobIn(t, st)
	job.Facts = []byte(`{"board":"hAP ax^3","profile":"hap-ax3","version":"7.24.1"}`)
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j := jobOverWithSSH(t, st, srv)
	j.Resume(ctx)
	waitForState(t, j, StateDone, 10*time.Second)
	v, ok, err := j.cfg.Store.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("the take-over recorded no version: %v %v", ok, err)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if doc.WAN.Interface != "ether1" || doc.Router.Hardware.Board != "hAP ax^3" {
		t.Errorf("the recorded document = %q/%+v", doc.WAN.Interface, doc.Router.Hardware)
	}
}

// TestAStaleJobIsAbandonedAndStartsAgain: Check again is "Stop setting up"
// — the job is abandoned, its script comes off the router when Review had
// put one there, and a fresh Start runs (spec D5).
func TestAStaleJobIsAbandonedAndStartsAgain(t *testing.T) {
	for _, state := range []string{"preflight", "configured", "reviewed"} {
		t.Run(state, func(t *testing.T) {
			srv, _ := ax3Server(t, "pw")
			c := routeros.NewFake()
			j, st := testJobOn(t, emptyStore(t), c, srv, nil)
			staleJob(t, st, state)
			if state == "reviewed" {
				srv.SetFile(ScriptName, []byte("# the review's upload"))
			}
			// Abandon's tidy-up dials the router to take the set-up file off,
			// as Review's own would have: the credentials are armed the way
			// the wizard left them, or the removal is logged away best-effort.
			job := mustActive(t, j)
			j.rearm(&job, "pw")
			if err := j.Abandon(context.Background(), "ajay"); err != nil {
				t.Fatalf("Abandon: %v", err)
			}
			if _, ok := srv.File(ScriptName); ok {
				t.Error("the set-up file must come off the router")
			}
			after, _, err := st.Takeover.Latest(context.Background())
			if err != nil || after.State != "abandoned" {
				t.Fatalf("the job = %+v %v", after, err)
			}
			// And a fresh look runs: the ax3 answers again.
			if _, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
				t.Fatalf("Start after Check again: %v", err)
			}
			st2, err := j.Status(context.Background())
			if err != nil || st2.FactsOutOfDate {
				t.Fatalf("the fresh look is not stale: %+v %v", st2, err)
			}
		})
	}
}

// TestStatusFlagsOutOfDateFacts: statusOf sets the flag for the stale states
// and not for a job with the part, a running job or a finished one. Start
// alone answers ErrJobActive while the stale row is still there, so the test
// walks the wizard's real flow: Check again (Abandon), then Start.
func TestStatusFlagsOutOfDateFacts(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	staleJob(t, st, "configured")
	got, err := j.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.FactsOutOfDate {
		t.Error("a stale configured job must be flagged")
	}
	// Check again: the stale job is abandoned, its credentials armed the way
	// the wizard's own would be, and a fresh look runs.
	job := mustActive(t, j)
	j.rearm(&job, "pw")
	if err := j.Abandon(context.Background(), "ajay"); err != nil {
		t.Fatal(err)
	}
	fresh, err := j.Start(context.Background(), "ajay", StartRequest{Host: "ax3", User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.FactsOutOfDate {
		t.Error("a fresh look is not stale")
	}
}

// TestARouterWithNoEthernetPortIsBlockedNotStale is review R8's failing-first
// test: staleFacts gains the spec's no-blocker term, so a job with a blocker
// is never stale — the stale card's "look again" would otherwise answer with
// the same blocker forever.
func TestARouterWithNoEthernetPortIsBlockedNotStale(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(" 0  S name=wifi1 default-name=wifi1 type=wifi mac-address=AA:BB:CC:00:00:07\n" +
		" 1  S name=wifi2 default-name=wifi2 type=wifi mac-address=AA:BB:CC:00:00:08\n")
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || st.Facts.Blocker != "internet-not-ethernet" {
		t.Fatalf("the radio-only router must stop on internet-not-ethernet: %+v", st.Facts)
	}
	if st.FactsOutOfDate {
		t.Error("a blocked job is never stale: Start flags factsOutOfDate")
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Facts == nil || got.Facts.Blocker != "internet-not-ethernet" {
		t.Fatalf("Status blocker = %+v, want internet-not-ethernet", got.Facts)
	}
	if got.FactsOutOfDate {
		t.Error("a blocked job is never stale: Status flags factsOutOfDate")
	}
}
