package store

import (
	"context"
	"testing"
	"time"
)

func TestRouterListsRepo(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	row := RouterListRow{Menu: "/ip/firewall/address-list", List: "aw-threat-feodo",
		Wanted: 5, Present: 5, LastSync: at, LastOK: at, Method: "rest"}
	if err := st.RouterLists.Upsert(ctx, row); err != nil {
		t.Fatal(err)
	}
	// A second sync of the same list replaces the row rather than adding one:
	// the router is the truth and there is no history here.
	failed := row
	failed.Present, failed.Method, failed.Error = 3, "import", "the router refused the import"
	failed.LastSync = at.Add(time.Hour)
	if err := st.RouterLists.Upsert(ctx, failed); err != nil {
		t.Fatal(err)
	}
	// And a second list on the other menu is a second row.
	if err := st.RouterLists.Upsert(ctx, RouterListRow{Menu: "/ipv6/firewall/address-list",
		List: "aw-doh-resolvers", Wanted: 1365, Present: 1365, LastSync: at, LastOK: at, Method: "import"}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.RouterLists.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want two", rows)
	}
	// Ordered by menu then list, so the card's rows do not move between reads.
	if rows[0].Menu != "/ip/firewall/address-list" || rows[1].Menu != "/ipv6/firewall/address-list" {
		t.Fatalf("rows are not ordered: %+v", rows)
	}
	got := rows[0]
	if got.Present != 3 || got.Method != "import" || got.Error != "the router refused the import" {
		t.Fatalf("the failed sync did not replace the row: %+v", got)
	}
	// last_ok is the LAST SUCCESS, and a failing sync must not move it: the
	// card's "Lists updated <when>" is how a household knows how stale the
	// router's copy is.
	if !got.LastOK.Equal(at) || !got.LastSync.Equal(at.Add(time.Hour)) {
		t.Fatalf("timestamps = %v / %v", got.LastOK, got.LastSync)
	}
}

// TestRouterListsLastOKSurvivesAFailedSync pins the one case the test above
// cannot see: a failing sync carries NO success of its own (a zero LastOK,
// which the store writes as NULL), and the row it replaces had one. The rows
// the earlier success put on the router are still there and still dropping
// packets, so the card must go on saying when the lists were last known good
// rather than "never succeeded".
func TestRouterListsLastOKSurvivesAFailedSync(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	row := RouterListRow{Menu: "/ip/firewall/address-list", List: "aw-threat-feodo",
		Wanted: 5, Present: 5, LastSync: at, LastOK: at, Method: "rest"}
	if err := st.RouterLists.Upsert(ctx, row); err != nil {
		t.Fatal(err)
	}
	failed := row
	failed.LastSync, failed.LastOK = at.Add(time.Hour), time.Time{}
	failed.Method, failed.Error = "none", "the router could not be reached"
	if err := st.RouterLists.Upsert(ctx, failed); err != nil {
		t.Fatal(err)
	}
	rows, err := st.RouterLists.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want one", rows)
	}
	if !rows[0].LastOK.Equal(at) {
		t.Fatalf("LastOK = %v, want the earlier success %v kept", rows[0].LastOK, at)
	}
	if !rows[0].LastSync.Equal(at.Add(time.Hour)) {
		t.Fatalf("LastSync = %v, want the failure's own time", rows[0].LastSync)
	}
	// And a later success still moves it: the old value is kept only because
	// the failed row carried none, not because the column is frozen.
	again := row
	again.LastSync, again.LastOK = at.Add(2*time.Hour), at.Add(2*time.Hour)
	if err := st.RouterLists.Upsert(ctx, again); err != nil {
		t.Fatal(err)
	}
	if rows, err = st.RouterLists.List(ctx); err != nil {
		t.Fatal(err)
	}
	if !rows[0].LastOK.Equal(at.Add(2 * time.Hour)) {
		t.Fatalf("LastOK = %v, want the new success %v", rows[0].LastOK, at.Add(2*time.Hour))
	}
}

func TestThreatHitsRepo(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	dev := func(id int64) *int64 { return &id }
	now := time.Unix(1_757_000_000, 0).UTC()
	rows := []ThreatHit{
		{At: now.Add(-2 * time.Hour), DeviceID: dev(1), Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", DstPort: 443, Proto: "TCP", Feed: "feodo"},
		{At: now.Add(-time.Hour), DeviceID: dev(1), Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "198.51.100.7", DstPort: 80, Proto: "TCP", Feed: "firehol-level1"},
		{At: now.Add(-time.Hour), DeviceID: dev(2), Kind: "bypass", Direction: "out",
			Src: "192.168.88.21", Dst: "1.1.1.1", DstPort: 853, Proto: "TCP", Feed: "dot"},
		// An inbound hit has no device at all, which is the reason device_id
		// is nullable.
		{At: now.Add(-30 * time.Minute), Kind: "threat", Direction: "in",
			Src: "203.0.113.9", Dst: "192.0.2.1", DstPort: 22, Proto: "TCP", Feed: "feodo"},
		{At: now.Add(-10 * time.Minute), DeviceID: dev(2), Kind: "portscan", Direction: "out",
			Src: "192.168.88.21", Dst: "192.168.88.30", Proto: "TCP"},
	}
	if err := st.ThreatHits.InsertBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := st.ThreatHits.InsertBatch(ctx, nil); err != nil {
		t.Fatalf("an empty batch must be a no-op: %v", err)
	}

	// Newest first, and a cursor that ends at zero on the last page.
	page, next, err := st.ThreatHits.List(ctx, ThreatHitFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 || page[0].Kind != "portscan" || next == 0 {
		t.Fatalf("page = %+v, next = %d", page, next)
	}
	rest, next2, err := st.ThreatHits.List(ctx, ThreatHitFilter{Limit: 10, Before: next})
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 3 || next2 != 0 {
		t.Fatalf("second page = %d rows, next = %d", len(rest), next2)
	}
	// Filters.
	for _, c := range []struct {
		name string
		f    ThreatHitFilter
		want int
	}{
		{"by device", ThreatHitFilter{DeviceID: dev(1)}, 2},
		{"by kind", ThreatHitFilter{Kind: "threat"}, 3},
		{"by direction", ThreatHitFilter{Direction: "in"}, 1},
		{"by both", ThreatHitFilter{Kind: "threat", Direction: "out"}, 2},
		{"nobody's address", ThreatHitFilter{DeviceID: dev(0)}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, _, err := st.ThreatHits.List(ctx, c.f)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != c.want {
				t.Fatalf("%d rows, want %d: %+v", len(got), c.want, got)
			}
		})
	}
	// A stored row comes back exactly as it went in, nullable columns and all.
	one, _, err := st.ThreatHits.List(ctx, ThreatHitFilter{Kind: "portscan"})
	if err != nil || len(one) != 1 {
		t.Fatal(err)
	}
	if one[0].DstPort != 0 || one[0].Feed != "" || one[0].Proto != "TCP" {
		t.Fatalf("the port-scan row = %+v, want no port and no feed", one[0])
	}

	// The summary, over the whole window and for one device.
	sum, err := st.ThreatHits.Summary(ctx, now.Add(-24*time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Outbound != 2 || sum.Inbound != 1 || sum.Bypass != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	// Two devices have hits; the inbound one belongs to nobody and is not a
	// third.
	if sum.Devices != 2 {
		t.Fatalf("devices = %d, want 2", sum.Devices)
	}
	if !sum.LastAt.Equal(now.Add(-10 * time.Minute)) {
		t.Fatalf("lastAt = %v", sum.LastAt)
	}
	one2, err := st.ThreatHits.Summary(ctx, now.Add(-24*time.Hour), dev(2))
	if err != nil {
		t.Fatal(err)
	}
	if one2.Outbound != 0 || one2.Bypass != 1 || one2.Devices != 0 {
		t.Fatalf("device 2's summary = %+v, want its one bypass and no device table", one2)
	}
	// A window that excludes everything.
	empty, err := st.ThreatHits.Summary(ctx, now.Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if empty.Outbound+empty.Inbound+empty.Bypass+empty.Devices != 0 || !empty.LastAt.IsZero() {
		t.Fatalf("an empty window = %+v", empty)
	}

	// Retention.
	if err := st.ThreatHits.Prune(ctx, now.Add(-45*time.Minute)); err != nil {
		t.Fatal(err)
	}
	left, _, err := st.ThreatHits.List(ctx, ThreatHitFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 2 {
		t.Fatalf("%d rows after the prune, want the two newest: %+v", len(left), left)
	}
}

// TestThreatHitsPruneDropsEveryOldRowInChunks is the retention window over
// more than one chunk. Prune deletes a bounded number of rows per statement
// so a household that shortens its retention does not hold store.Open's
// single SQLite connection — and every reader behind it — for one enormous
// delete, and the loop is what turns those bounded deletes into "everything
// older than the cutoff". With the default chunk the prune above empties its
// three stale rows in one statement, so a loop that stopped after one chunk
// would look identical; here the chunk is two and there are nine stale rows,
// so only a loop that keeps going until a statement touches nothing leaves
// none behind.
func TestThreatHitsPruneDropsEveryOldRowInChunks(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	prev := threatPruneChunk
	threatPruneChunk = 2
	t.Cleanup(func() { threatPruneChunk = prev })

	base := time.Unix(1_757_000_000, 0).UTC()
	cutoff := base.Add(time.Hour)
	rows := make([]ThreatHit, 0, 12)
	// Nine stale rows: four full chunks and a remainder of one.
	for i := range 9 {
		rows = append(rows, ThreatHit{At: base.Add(time.Duration(i) * time.Minute),
			Kind: "threat", Direction: "out", Src: "192.168.88.20", Dst: "203.0.113.9",
			DstPort: 443, Proto: "TCP", Feed: "feodo"})
	}
	// Three on the far side of the cutoff, which the prune must not touch —
	// the boundary itself included, since "older than" is strict.
	keep := []time.Time{cutoff, cutoff.Add(time.Minute), cutoff.Add(2 * time.Minute)}
	for _, at := range keep {
		rows = append(rows, ThreatHit{At: at, Kind: "threat", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9", DstPort: 443, Proto: "TCP", Feed: "feodo"})
	}
	if err := st.ThreatHits.InsertBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if err := st.ThreatHits.Prune(ctx, cutoff); err != nil {
		t.Fatal(err)
	}
	left, _, err := st.ThreatHits.List(ctx, ThreatHitFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != len(keep) {
		t.Fatalf("%d rows after the prune, want %d: %+v", len(left), len(keep), left)
	}
	got := map[int64]bool{}
	for _, h := range left {
		got[h.At.Unix()] = true
	}
	for _, at := range keep {
		if !got[at.Unix()] {
			t.Errorf("the prune took the row at %v: %+v", at, left)
		}
	}
}
