package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// writeAudit writes an audit entry for action at at. Append writes
// time.Now().
func writeAudit(t *testing.T, s *Store, action string, at time.Time) {
	t.Helper()
	if _, err := s.db.ExecContext(context.Background(),
		`INSERT INTO audit_log (at, user, action, detail, from_ip) VALUES (?, 'admin', ?, '', '192.0.2.10')`,
		at.Unix(), action); err != nil {
		t.Fatal(err)
	}
}

// auditLeft is the actions of the audit entries left, oldest first.
func auditLeft(t *testing.T, s *Store) []string {
	t.Helper()
	entries, err := s.Audit.List(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for i := len(entries) - 1; i >= 0; i-- {
		out = append(out, entries[i].Action)
	}
	return out
}

// TestAuditPruneDeletesEntriesOlderThan365Days is launch-safety spec S2:
// audit entries older than 365 days go, a chunk at a time, until none is
// left.
func TestAuditPruneDeletesEntriesOlderThan365Days(t *testing.T) {
	s := testStore(t)
	smallChunks(t)
	for i := range 5 {
		writeAudit(t, s, fmt.Sprintf("old%d", i), retentionNow.Add(-400*24*time.Hour+time.Duration(i)*time.Hour))
	}
	writeAudit(t, s, "a second past 365 days", retentionNow.Add(-365*24*time.Hour-time.Second))
	writeAudit(t, s, "365 days", retentionNow.Add(-365*24*time.Hour))
	writeAudit(t, s, "100 days", retentionNow.Add(-100*24*time.Hour))
	if err := s.Audit.Prune(context.Background(), retentionNow); err != nil {
		t.Fatal(err)
	}
	if got, want := auditLeft(t, s), []string{"365 days", "100 days"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("audit entries left = %q, want %q", got, want)
	}
}

// TestAuditPruneKeepsTheNewest100000 is launch-safety spec S2: at most
// 100 000 audit entries stay, the newest.
func TestAuditPruneKeepsTheNewest100000(t *testing.T) {
	if auditMaxRows != 100_000 {
		t.Fatalf("the audit log keeps at most %d rows, want 100000", auditMaxRows)
	}
	s := testStore(t)
	smallChunks(t)
	prev := auditMaxRows
	auditMaxRows = 3
	t.Cleanup(func() { auditMaxRows = prev })
	for i := range 8 {
		writeAudit(t, s, fmt.Sprintf("a%d", i), retentionNow.Add(time.Duration(i-8)*time.Minute))
	}
	for range 2 { // the second prune finds the log at the cap, and deletes nothing
		if err := s.Audit.Prune(context.Background(), retentionNow); err != nil {
			t.Fatal(err)
		}
		if got, want := auditLeft(t, s), []string{"a5", "a6", "a7"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("audit entries left = %q, want %q", got, want)
		}
	}
}
