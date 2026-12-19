package takeover

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestCloseTakesAFailedSetUpOffTheWizard: after a failed take-over nothing in
// the app could close it, so every screen kept offering it (P3, bench 2).
// Close hides it from Status and Recover while keeping the way back — the
// sealed credentials and the "before Amberwall" copy stay.
func TestCloseTakesAFailedSetUpOffTheWizard(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepVerify, StateFailed)
	job := jobIn(t, st)
	job.RouterBackup = "aw-before-20261219-101500"
	if job.Creds.Empty() {
		t.Fatal("the fixture must hold the sealed credentials a failed job keeps")
	}
	job.Creds.BackupPassword = "backup-test-password"
	saved, err := st.Takeover.Put(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{
		JobID: saved.ID, RouterBackup: saved.RouterBackup,
		Export: "/system identity", Backup: []byte{0x00, 0x42},
	}); err != nil {
		t.Fatal(err)
	}

	j := jobOver(t, st)
	if err := j.Close(ctx, currentID(t, j)); err != nil {
		t.Fatalf("close = %v, want nil", err)
	}

	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 0 || got.State != "" {
		t.Errorf("status after close = job %d, state %q; want no set-up", got.ID, got.State)
	}

	latest, ok, err := st.Takeover.Latest(ctx)
	if err != nil || !ok {
		t.Fatalf("latest after close: ok=%v err=%v", ok, err)
	}
	if !latest.Closed || latest.State != string(StateFailed) {
		t.Errorf("latest after close = closed %v, state %q; want closed true, state %q",
			latest.Closed, latest.State, StateFailed)
	}
	if !reflect.DeepEqual(latest.Creds, saved.Creds) {
		t.Error("the job's sealed credentials did not survive the close")
	}

	data, _, err := j.Snapshot(ctx, 0, "export")
	if err != nil || string(data) != "/system identity" {
		t.Errorf("snapshot after close = %q (%v); want the stored export", data, err)
	}

	for _, action := range []string{"restore", "retry", "check", "finish"} {
		if _, err := j.Recover(ctx, "ajay", currentID(t, j), action, ""); !errors.Is(err, ErrNoJob) {
			t.Errorf("recover %s after close = %v; want ErrNoJob", action, err)
		}
	}

	if err := j.Close(ctx, currentID(t, j)); !errors.Is(err, ErrNoJob) {
		t.Errorf("second close = %v; want ErrNoJob", err)
	}
}

// TestCloseTakesAPutBackSetUpOffTheWizard: a set-up whose settings were put
// back can be closed too, so the wizard opens on sign-in again.
func TestCloseTakesAPutBackSetUpOffTheWizard(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepReset, StateRestored)
	j := jobOver(t, st)
	if err := j.Close(ctx, currentID(t, j)); err != nil {
		t.Fatalf("close = %v, want nil", err)
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 0 || got.State != "" {
		t.Errorf("status after close = job %d, state %q; want no set-up", got.ID, got.State)
	}
}

// TestCloseRefusesASetUpThatHasNotEnded: Close is only for a set-up that has
// ended; an unfinished one, or one that worked or was abandoned, is refused
// and stays visible.
func TestCloseRefusesASetUpThatHasNotEnded(t *testing.T) {
	for _, tc := range []struct {
		state State
		step  Step
	}{
		{StatePreflight, StepPreflight},
		{StateConfigured, StepRender},
		{StateReviewed, StepRender},
		{StateRunning, StepReset},
		{StateDone, StepAudit},
		{StateAbandoned, StepPreflight},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			ctx := context.Background()
			st := storeWithJob(t, tc.step, tc.state)
			j := jobOver(t, st)
			if err := j.Close(ctx, currentID(t, j)); !errors.Is(err, ErrWrongState) {
				t.Fatalf("close in state %s = %v; want ErrWrongState", tc.state, err)
			}
			got, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got.ID == 0 {
				t.Errorf("status after a refused close = job %d, state %q; want the job still shown", got.ID, got.State)
			}
		})
	}
}

// TestCloseWithNoSetUpIsNoJob: closing when there is no set-up is ErrNoJob.
func TestCloseWithNoSetUpIsNoJob(t *testing.T) {
	j := New(Config{Store: emptyStore(t)})
	if err := j.Close(context.Background(), currentID(t, j)); !errors.Is(err, ErrNoJob) {
		t.Fatalf("close with no set-up = %v; want ErrNoJob", err)
	}
}

// TestCloseRefusesASetUpThePageDidNotShow is the review of #17, A2: Close acts
// only on the set-up the page shows, named by its id. A request for another
// set-up, or for none (0), is refused as ErrJobChanged before anything is
// done, so an out-of-date page cannot close a newer set-up.
func TestCloseRefusesASetUpThePageDidNotShow(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepVerify, StateFailed)
	j := jobOver(t, st)
	id := currentID(t, j)
	if id == 0 {
		t.Fatal("the fixture must have a current set-up")
	}
	for _, wrong := range []int64{id + 1, 0} {
		if err := j.Close(ctx, wrong); !errors.Is(err, ErrJobChanged) {
			t.Errorf("close(%d) = %v; want ErrJobChanged", wrong, err)
		}
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != id || got.State != StateFailed {
		t.Errorf("status after a refused close = job %d, state %q; want job %d, state %q",
			got.ID, got.State, id, StateFailed)
	}
	if lastJob(t, j).Closed {
		t.Error("a refused close must not close the set-up")
	}
	if err := j.Close(ctx, id); err != nil {
		t.Fatalf("close(%d) = %v; want nil", id, err)
	}
}
