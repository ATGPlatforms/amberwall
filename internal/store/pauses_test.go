package store

import (
	"context"
	"testing"
	"time"
)

func TestPausesSetGetDeleteAndList(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_500_000, 0).UTC()
	deadline := at.Add(30 * time.Minute)

	// A device paused for thirty minutes, and a rule paused until somebody says.
	if err := st.Pauses.Set(ctx, Pause{Kind: "device", Key: "kids-ipad", Until: &deadline, At: at}); err != nil {
		t.Fatal(err)
	}
	if err := st.Pauses.Set(ctx, Pause{Kind: "rule", Key: "no-telnet", At: at}); err != nil {
		t.Fatal(err)
	}

	got, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || !ok {
		t.Fatalf("Get = %v %v", ok, err)
	}
	if got.Until == nil || !got.Until.Equal(deadline) || !got.At.Equal(at) {
		t.Fatalf("the device's pause came back as %+v", got)
	}
	open, ok, err := st.Pauses.Get(ctx, "rule", "no-telnet")
	if err != nil || !ok {
		t.Fatalf("Get = %v %v", ok, err)
	}
	if open.Until != nil {
		t.Fatalf("an open-ended pause came back with a deadline: %v", *open.Until)
	}

	// A subject that is not paused, under a kind that does not collide with
	// one that is: kind and key together are the identity.
	if _, ok, err := st.Pauses.Get(ctx, "rule", "kids-ipad"); err != nil || ok {
		t.Fatalf("Get on an unpaused subject = %v %v", ok, err)
	}

	// Set is an upsert: pressing "until tomorrow" over a running pause moves
	// the deadline instead of failing on the primary key.
	tomorrow := at.Add(12 * time.Hour)
	if err := st.Pauses.Set(ctx, Pause{Kind: "device", Key: "kids-ipad", Until: &tomorrow, At: at.Add(time.Minute)}); err != nil {
		t.Fatalf("a second Set on the same subject: %v", err)
	}
	moved, _, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || moved.Until == nil || !moved.Until.Equal(tomorrow) || !moved.At.Equal(at.Add(time.Minute)) {
		t.Fatalf("after moving the deadline = %+v (%v)", moved, err)
	}

	// List: the soonest deadline first, the open-ended pause last.
	all, err := st.Pauses.List(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("List = %d rows (%v)", len(all), err)
	}
	if all[0].Key != "kids-ipad" || all[1].Key != "no-telnet" || all[1].Until != nil {
		t.Fatalf("List order = %+v", all)
	}

	// Delete, and deleting again.
	if err := st.Pauses.Delete(ctx, "device", "kids-ipad"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
		t.Fatalf("after Delete = %v %v", ok, err)
	}
	if err := st.Pauses.Delete(ctx, "device", "kids-ipad"); err != nil {
		t.Fatalf("deleting a row that is not there must not fail: %v", err)
	}
}

func TestPausesDueOnlyReturnsPassedDeadlines(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	now := time.Unix(1_757_500_000, 0).UTC()
	past := now.Add(-time.Minute)
	exactly := now
	future := now.Add(time.Hour)

	for _, p := range []Pause{
		{Kind: "device", Key: "old", Until: &past, At: now.Add(-time.Hour)},
		{Kind: "device", Key: "exactly-now", Until: &exactly, At: now.Add(-time.Hour)},
		{Kind: "device", Key: "later", Until: &future, At: now},
		{Kind: "rule", Key: "until-i-say", At: now},
	} {
		if err := st.Pauses.Set(ctx, p); err != nil {
			t.Fatal(err)
		}
	}

	due, err := st.Pauses.Due(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, p := range due {
		keys = append(keys, p.Key)
	}
	// A deadline exactly on the tick is due: the tick runs once a minute (D7),
	// and waiting for the next one is a minute of internet nobody asked for.
	if len(keys) != 2 || keys[0] != "old" || keys[1] != "exactly-now" {
		t.Fatalf("Due = %v, want the passed deadline and the one on the tick", keys)
	}
	// A deadline that passed while the daemon was down is due on the first
	// tick after start — the same query with a much later now. The open-ended
	// pause is still not one of them.
	late, err := st.Pauses.Due(ctx, now.Add(48*time.Hour))
	if err != nil || len(late) != 3 {
		t.Fatalf("Due after a long gap = %d rows (%v)", len(late), err)
	}
}

// TestPausesDeleteIfUnchangedOnlyTakesTheRowItRead is the primitive behind the
// resume sweep's prune. Kind and key are not a row's identity in time: device
// keys are minted from a display name, so a household that replaces a device
// and reuses its name mints the key an old pause row still holds, and a delete
// decided from a listing taken earlier must not fire on whatever row happens
// to be there when it runs.
func TestPausesDeleteIfUnchangedOnlyTakesTheRowItRead(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_500_000, 0).UTC()
	if err := st.Pauses.Set(ctx, Pause{Kind: "device", Key: "kids-ipad", At: at}); err != nil {
		t.Fatal(err)
	}
	listed, err := st.Pauses.List(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List = %d rows (%v)", len(listed), err)
	}

	// The household pauses the key again between the listing and the delete,
	// so the row the listing read is no longer the row in the table.
	later := at.Add(30 * time.Minute)
	deadline := later.Add(30 * time.Minute)
	if err := st.Pauses.Set(ctx, Pause{Kind: "device", Key: "kids-ipad",
		Until: &deadline, At: later}); err != nil {
		t.Fatal(err)
	}
	cleared, err := st.Pauses.DeleteIfUnchanged(ctx, listed[0])
	if err != nil {
		t.Fatal(err)
	}
	if cleared {
		t.Fatal("the delete ran against a row the listing never read")
	}
	kept, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || !ok {
		t.Fatalf("the rewritten row = %v %v, want it left alone", ok, err)
	}
	if kept.Until == nil || !kept.Until.Equal(deadline) || !kept.At.Equal(later) {
		t.Fatalf("the rewritten row came back as %+v", kept)
	}

	// The row it DID read is the one it takes: a row that has not moved on is
	// deleted, and one that is not there at all is false without an error, the
	// same shape Delete promises.
	if cleared, err = st.Pauses.DeleteIfUnchanged(ctx, kept); err != nil || !cleared {
		t.Fatalf("DeleteIfUnchanged on the row it read = %v %v, want it deleted", cleared, err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
		t.Fatalf("after the delete = %v %v", ok, err)
	}
	if cleared, err = st.Pauses.DeleteIfUnchanged(ctx, kept); err != nil || cleared {
		t.Fatalf("DeleteIfUnchanged on a row that is gone = %v %v, want false and no error", cleared, err)
	}
}
