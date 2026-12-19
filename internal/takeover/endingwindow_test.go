package takeover

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
)

// TestARestoreNeverShowsAFinishedRowWithARunningMessage is spec §6.4's own
// failing-first test, on the seam the code offers: the store's WriteHook runs
// after every committed write to takeover_jobs, with the connection
// free — exactly where a GET /takeover reader lands between the row write and
// the message append at the base, which is the window PR #14's CI flake
// lived in (StateRestored, last message still "putting your old settings
// back"). The invariant is the one every reader depends on: a row whose state
// ends the job never has "running" as its last message — whatever the ending
// (spec ⚑5).
//
// The hook must fire, or the test proves nothing: the firing floor is
// measured (the restore path commits at least twice — its "running" step and
// its terminal write), and a nil hook or an unfired one fails the test. Each
// firing must also decode the message list as the Progress the job wrote, and
// at least one must end in a "running" message, or the invariant was never
// tested: a list that fails to decode, or decodes to nothing, fails the test
// rather than passing it.
func TestARestoreNeverShowsAFinishedRowWithARunningMessage(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := failedTakeover(t) // ends in partial
	putBack(srv)

	var mu sync.Mutex
	var fires int
	var violations []string
	var decodeErrs []string
	var runningSeen int
	j.cfg.Store.Takeover.WriteHook = func() {
		// The hook runs synchronously after a commit, before the writer's
		// next store call: whatever it reads is a state a concurrent reader
		// could read too.
		job, ok, err := j.cfg.Store.Takeover.Latest(ctx)
		if err != nil || !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fires++
		var list []Progress
		if err := json.Unmarshal(job.Messages, &list); err != nil {
			decodeErrs = append(decodeErrs, err.Error())
			return
		}
		last := ""
		if len(list) > 0 {
			last = list[len(list)-1].Status
		}
		if last == "running" {
			runningSeen++
		}
		if State(job.State).finished() && last == "running" {
			violations = append(violations, "state "+job.State+" with last message status running")
		}
	}
	defer func() { j.cfg.Store.Takeover.WriteHook = nil }()

	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)

	mu.Lock()
	defer mu.Unlock()
	if fires < 2 {
		t.Fatalf("the write hook fired %d time(s), want at least 2 — the test never observed a committed write", fires)
	}
	for _, e := range decodeErrs {
		t.Errorf("the message list did not decode as Progress: %s", e)
	}
	if runningSeen < 1 {
		t.Fatalf("no committed write ended in a running message (%d firings) — the test never observed a step in progress", fires)
	}
	for _, v := range violations {
		t.Errorf("a reader between the writes saw: %s", v)
	}
}
