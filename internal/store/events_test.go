package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// retentionNow is when every prune in the retention tests runs.
var retentionNow = time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)

// smallChunks makes each prune delete two rows at a time until the test
// ends, so a handful of rows takes several chunks.
func smallChunks(t *testing.T) {
	t.Helper()
	prev := dnsPruneChunk
	dnsPruneChunk = 2
	t.Cleanup(func() { dnsPruneChunk = prev })
}

// writeEvent writes an event of type typ at at. Append writes time.Now().
func writeEvent(t *testing.T, s *Store, typ string, at time.Time) {
	t.Helper()
	if _, err := s.db.ExecContext(context.Background(),
		`INSERT INTO events (at, type, payload) VALUES (?, ?, '{}')`, at.Unix(), typ); err != nil {
		t.Fatal(err)
	}
}

// eventsLeft is the types of the events left, oldest first.
func eventsLeft(t *testing.T, s *Store) []string {
	t.Helper()
	evs, err := s.Events.List(context.Background(), 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for i := len(evs) - 1; i >= 0; i-- {
		out = append(out, evs[i].Type)
	}
	return out
}

// TestEventsPruneDeletesEventsOlderThan90Days is launch-safety spec S2:
// events older than 90 days go, a chunk at a time, until none is left.
func TestEventsPruneDeletesEventsOlderThan90Days(t *testing.T) {
	s := testStore(t)
	smallChunks(t)
	for i := range 5 {
		writeEvent(t, s, fmt.Sprintf("old%d", i), retentionNow.Add(-100*24*time.Hour+time.Duration(i)*time.Hour))
	}
	writeEvent(t, s, "a second past 90 days", retentionNow.Add(-90*24*time.Hour-time.Second))
	writeEvent(t, s, "90 days", retentionNow.Add(-90*24*time.Hour))
	writeEvent(t, s, "an hour", retentionNow.Add(-time.Hour))
	if err := s.Events.Prune(context.Background(), retentionNow); err != nil {
		t.Fatal(err)
	}
	if got, want := eventsLeft(t, s), []string{"90 days", "an hour"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("events left = %q, want %q", got, want)
	}
}

// TestEventsPruneDeletesEveryEventWhenAllAreOld: with no event younger than
// 90 days, there is no first young row to stop at.
func TestEventsPruneDeletesEveryEventWhenAllAreOld(t *testing.T) {
	s := testStore(t)
	smallChunks(t)
	for i := range 5 {
		writeEvent(t, s, fmt.Sprintf("old%d", i), retentionNow.Add(-100*24*time.Hour+time.Duration(i)*time.Hour))
	}
	if err := s.Events.Prune(context.Background(), retentionNow); err != nil {
		t.Fatal(err)
	}
	if got := eventsLeft(t, s); len(got) != 0 {
		t.Fatalf("events left = %q, want none", got)
	}
}

// TestEventsPruneKeepsTheNewest200000 is launch-safety spec S2: at most
// 200 000 events stay, the newest.
func TestEventsPruneKeepsTheNewest200000(t *testing.T) {
	if eventsMaxRows != 200_000 {
		t.Fatalf("events keep at most %d rows, want 200000", eventsMaxRows)
	}
	s := testStore(t)
	smallChunks(t)
	prev := eventsMaxRows
	eventsMaxRows = 3
	t.Cleanup(func() { eventsMaxRows = prev })
	for i := range 8 {
		writeEvent(t, s, fmt.Sprintf("e%d", i), retentionNow.Add(time.Duration(i-8)*time.Minute))
	}
	for range 2 { // the second prune finds the table at the cap, and deletes nothing
		if err := s.Events.Prune(context.Background(), retentionNow); err != nil {
			t.Fatal(err)
		}
		if got, want := eventsLeft(t, s), []string{"e5", "e6", "e7"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("events left = %q, want %q", got, want)
		}
	}
}
