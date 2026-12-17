package main

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestMaintenancePrunesWhenNoBackupIsDue is launch-safety spec S2: the
// backup check returns early while the last backup is under a day old, so
// the prunes must run before it.
func TestMaintenancePrunesWhenNoBackupIsDue(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Events.Append(ctx, "router_started", nil); err != nil {
		t.Fatal(err)
	}
	a, _, err := st.Alarms.Raise(ctx, store.NewAlarm{Type: "new_device", DedupeKey: "aa:bb:cc:dd:ee:ff", At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Alarms.Ack(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Audit.Append(ctx, "admin", "settings.update", "", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	// 400 days on, all three rows are past their retention, and the last
	// backup is an hour old.
	now := time.Now().Add(400 * 24 * time.Hour)
	last := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)
	if err := st.Settings.Set(ctx, "backup.last", last); err != nil {
		t.Fatal(err)
	}
	maintainOnce(ctx, st, now)
	if got, _, err := st.Settings.Get(ctx, "backup.last"); err != nil || got != last {
		t.Fatalf("backup.last = %q, %v; want %q: no backup was due", got, err, last)
	}
	events, err := st.Events.List(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := st.Audit.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 || len(alarms) != 0 || len(audit) != 0 {
		t.Fatalf("left after maintenance: %d events, %d alarms, %d audit entries; want none", len(events), len(alarms), len(audit))
	}
}
