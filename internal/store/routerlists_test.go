package store

import (
	"context"
	"testing"
	"time"
)

// TestRouterListsUpsertKeepsAFailureStreak pins P9: failures is the count of
// consecutive syncs that recorded an error, failing_since is when the streak
// began, and one success clears both — all inside Upsert's own statement.
func TestRouterListsUpsertKeepsAFailureStreak(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	menu, list := "/ip/firewall/address-list", "aw-threat-feodo"
	t1 := time.Unix(1_757_000_000, 0).UTC()
	get := func() RouterListRow {
		t.Helper()
		rows, err := st.RouterLists.List(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("rows = %d %v", len(rows), err)
		}
		return rows[0]
	}
	// A new row that succeeded: no streak.
	if err := st.RouterLists.Upsert(ctx, RouterListRow{Menu: menu, List: list, Wanted: 5, Present: 5,
		LastSync: t1, LastOK: t1, Method: "rest"}); err != nil {
		t.Fatal(err)
	}
	if row := get(); row.Failures != 0 || !row.FailingSince.IsZero() {
		t.Fatalf("after a success: %+v", row)
	}
	// Two failures: the streak is two, and it began at the first.
	t2, t3 := t1.Add(time.Hour), t1.Add(2*time.Hour)
	for _, at := range []time.Time{t2, t3} {
		if err := st.RouterLists.Upsert(ctx, RouterListRow{Menu: menu, List: list, Wanted: 5, Present: 5,
			LastSync: at, Method: "none", Error: "the router could not be reached"}); err != nil {
			t.Fatal(err)
		}
	}
	row := get()
	if row.Failures != 2 || !row.FailingSince.Equal(t2) {
		t.Fatalf("after two failures: failures = %d, since = %v, want 2 since %v", row.Failures, row.FailingSince, t2)
	}
	// last_ok still stands from the success, as before.
	if !row.LastOK.Equal(t1) {
		t.Fatalf("last_ok = %v, want %v", row.LastOK, t1)
	}
	// A success clears the streak.
	t4 := t1.Add(3 * time.Hour)
	if err := st.RouterLists.Upsert(ctx, RouterListRow{Menu: menu, List: list, Wanted: 5, Present: 5,
		LastSync: t4, LastOK: t4, Method: "rest"}); err != nil {
		t.Fatal(err)
	}
	if row := get(); row.Failures != 0 || !row.FailingSince.IsZero() || !row.LastOK.Equal(t4) {
		t.Fatalf("after the success: %+v", row)
	}
	// A brand-new row that failed starts its streak at one, from its own sync.
	if err := st.RouterLists.Upsert(ctx, RouterListRow{Menu: menu, List: "aw-threat-dshield", Wanted: 20,
		LastSync: t4, Method: "none", Error: "the router could not be reached"}); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.RouterLists.List(ctx)
	for _, r := range rows {
		if r.List == "aw-threat-dshield" && (r.Failures != 1 || !r.FailingSince.Equal(t4)) {
			t.Fatalf("a new failing row: %+v", r)
		}
	}
}
