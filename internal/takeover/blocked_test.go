package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// blockedCarryOnJob parks a job the way the old, unguarded flow left one: a
// blocked preflight carried on through PutIntent to the state given, its
// facts still carrying the blocker. The shape of staleJob, with the ports
// kept, so it is the blocker the doors must answer, never the stale-facts
// refusal.
func blockedCarryOnJob(t *testing.T, st *store.Store, state string) store.TakeoverJob {
	t.Helper()
	doc := intent.Defaults(intent.DefaultsInput{
		Hardware:     intent.Hardware{Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"}},
		WANInterface: "ether1", Timezone: testTimezone, Country: testCountry,
	})
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	facts, err := json.Marshal(Preflight{
		Board: "hAP ax^3", Version: "7.24.1", HostIP: "10.73.31.204",
		Hardware:    intent.Hardware{Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"}},
		Blocker:     "not-enough-memory",
		BlockerHelp: "This router has 512 MiB of RAM; Amberwall needs 1 GiB to run on.",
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

// TestPutIntentRefusesABlockedPreflight is review R7's failing-first test for
// the settings step: a job whose preflight has a blocker goes no further, or
// an API client gives a router Amberwall refused a configuration of its own.
func TestPutIntentRefusesABlockedPreflight(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setMemory("512.0MiB")
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts == nil || st.Facts.Blocker == "" {
		t.Fatalf("the small-memory router must stop on a blocker: %+v", st.Facts)
	}
	// A blocked Start offers no settings (st.Intent is not a document), so
	// the settings are built as the wizard's would be, from the part the
	// preflight read.
	doc := intent.Defaults(intent.DefaultsInput{Hardware: st.Facts.Hardware, WANInterface: "ether1",
		Country: testCountry, Timezone: testTimezone, Guest: true})
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.PutIntent(ctx, "ajay", string(y)); !errors.Is(err, ErrWrongState) {
		t.Fatalf("PutIntent on a blocked preflight = %v, want ErrWrongState", err)
	}
}

// TestReviewRefusesABlockedPreflight is R7 at Review: a blocked preflight
// carried on to configured (the shape the unguarded flow left) must not be
// reviewed — and so neither carried to reviewed nor confirmed.
func TestReviewRefusesABlockedPreflight(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	blockedCarryOnJob(t, st, "configured")
	if _, err := j.Review(context.Background(), "ajay", ""); !errors.Is(err, ErrWrongState) {
		t.Fatalf("Review on a blocked preflight = %v, want ErrWrongState", err)
	}
}

// TestConfirmRefusesABlockedPreflight is R7 at Confirm: the door answers
// before the phrase, so a blocked preflight carried to reviewed (the shape
// the unguarded flow left) is ErrWrongState, never a reset.
func TestConfirmRefusesABlockedPreflight(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	blockedCarryOnJob(t, st, "reviewed")
	err := j.Confirm(context.Background(), "ajay", "not the phrase", "", false)
	if !errors.Is(err, ErrWrongState) {
		t.Fatalf("Confirm on a blocked preflight = %v, want ErrWrongState (the door, before the phrase)", err)
	}
}
