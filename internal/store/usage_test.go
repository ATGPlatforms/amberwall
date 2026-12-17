package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

var usageT0 = time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)

func TestUsageAddBatchIsAdditive(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	m := UsageMinute{DeviceID: 1, TS: usageT0, Up: 100, Down: 1000}
	d := UsageDest{DeviceID: 1, TS: usageT0, IP: "203.0.113.9", Port: 443, Proto: "tcp", Name: "", Up: 100, Down: 1000, Conns: 1}
	w := WANMinute{TS: usageT0, Rx: 1200, Tx: 120}
	for range 2 {
		if err := st.Usage.AddBatch(ctx, []UsageMinute{m}, []UsageDest{d}, []WANMinute{w}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.Usage.MinuteTotals(ctx, 1, usageT0, usageT0.Add(time.Minute))
	if err != nil || got != (Totals{Up: 200, Down: 2000}) {
		t.Fatalf("minute totals after two adds = %+v %v, want doubled", got, err)
	}
	wan, err := st.Usage.WANTotals(ctx, usageT0, usageT0.Add(time.Minute))
	if err != nil || wan != (Totals{Up: 240, Down: 2400}) {
		t.Fatalf("wan totals = %+v %v, want up 240 (tx) down 2400 (rx)", wan, err)
	}
	dests, err := st.Usage.Destinations(ctx, 1, usageT0, usageT0.Add(time.Hour), 10)
	if err != nil || len(dests) != 1 || dests[0].Conns != 2 || dests[0].Down != 2000 {
		t.Fatalf("destinations after two adds = %+v %v", dests, err)
	}
	// A name arriving on a later add fills an empty one; a name already there
	// is kept over a later different one.
	d.Name = "video.example"
	if err := st.Usage.AddBatch(ctx, nil, []UsageDest{d}, nil); err != nil {
		t.Fatal(err)
	}
	d.Name = "other.example"
	if err := st.Usage.AddBatch(ctx, nil, []UsageDest{d}, nil); err != nil {
		t.Fatal(err)
	}
	dests, _ = st.Usage.Destinations(ctx, 1, usageT0, usageT0.Add(time.Hour), 10)
	if len(dests) != 1 || dests[0].Name != "video.example" || dests[0].Address != "" {
		t.Fatalf("destinations after naming = %+v", dests)
	}
	// An empty batch is not a transaction.
	if err := st.Usage.AddBatch(ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestUsageTotalsHonourTheirWindows(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	if err := st.Usage.AddBatch(ctx, []UsageMinute{
		{DeviceID: 1, TS: usageT0.Add(-time.Minute), Up: 1, Down: 1}, // before
		{DeviceID: 1, TS: usageT0, Up: 10, Down: 10},
		{DeviceID: 1, TS: usageT0.Add(9 * time.Minute), Up: 100, Down: 100},
		{DeviceID: 1, TS: usageT0.Add(10 * time.Minute), Up: 1000, Down: 1000}, // at `to`: excluded
		{DeviceID: 2, TS: usageT0, Up: 5, Down: 5},
		{DeviceID: 0, TS: usageT0, Up: 7, Down: 7},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	from, to := usageT0, usageT0.Add(10*time.Minute)
	if got, _ := st.Usage.MinuteTotals(ctx, 1, from, to); got != (Totals{Up: 110, Down: 110}) {
		t.Fatalf("device 1 = %+v", got)
	}
	if got, _ := st.Usage.AllMinuteTotals(ctx, from, to); got != (Totals{Up: 122, Down: 122}) {
		t.Fatalf("all devices, nobody's included = %+v, want 122", got)
	}
	// Hours read the hours table only.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO usage_1h (device_id, ts, up, down) VALUES (1, ?, 4000, 5000)`, usageT0.Unix()); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Usage.HourTotals(ctx, 1, usageT0, usageT0.Add(time.Hour)); got != (Totals{Up: 4000, Down: 5000}) {
		t.Fatalf("hour totals = %+v", got)
	}
	// An empty window is zeroes, not an error.
	if got, err := st.Usage.MinuteTotals(ctx, 9, from, to); err != nil || got != (Totals{}) {
		t.Fatalf("a device with nothing = %+v %v", got, err)
	}
}

func TestUsageDestinationsGroupByNameThenAddress(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	h := usageT0
	if err := st.Usage.AddBatch(ctx, nil, []UsageDest{
		// One name over two addresses and two ports: one group, the biggest
		// member's port and protocol.
		{DeviceID: 1, TS: h, IP: "203.0.113.10", Port: 443, Proto: "tcp", Name: "video.example", Up: 10, Down: 5000, Conns: 3},
		{DeviceID: 1, TS: h, IP: "203.0.113.11", Port: 8443, Proto: "tcp", Name: "video.example", Up: 1, Down: 100, Conns: 1},
		{DeviceID: 1, TS: h.Add(time.Hour), IP: "203.0.113.10", Port: 443, Proto: "tcp", Name: "video.example", Up: 10, Down: 4000, Conns: 2},
		// Unnamed rows group by address.
		{DeviceID: 1, TS: h, IP: "198.51.100.7", Port: 22, Proto: "tcp", Up: 300, Down: 20, Conns: 1},
		{DeviceID: 1, TS: h, IP: "198.51.100.7", Port: 80, Proto: "tcp", Up: 1, Down: 2, Conns: 1},
		{DeviceID: 1, TS: h, IP: "192.0.2.1", Port: 0, Proto: "icmp", Up: 84, Down: 84, Conns: 1},
		// Another device's rows never show.
		{DeviceID: 2, TS: h, IP: "203.0.113.10", Port: 443, Proto: "tcp", Name: "video.example", Up: 1, Down: 1, Conns: 1},
		// Outside the window.
		{DeviceID: 1, TS: h.Add(-time.Hour), IP: "203.0.113.99", Port: 443, Proto: "tcp", Up: 9999, Down: 9999, Conns: 9},
	}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := st.Usage.Destinations(ctx, 1, h, h.Add(2*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []Destination{
		{Name: "video.example", Port: 443, Proto: "tcp", Up: 21, Down: 9100, Conns: 6},
		{Address: "198.51.100.7", Port: 22, Proto: "tcp", Up: 301, Down: 22, Conns: 2},
		{Address: "192.0.2.1", Port: 0, Proto: "icmp", Up: 84, Down: 84, Conns: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("destinations =\n%+v\nwant\n%+v", got, want)
	}
	// The limit is the top n by bytes.
	if got, _ := st.Usage.Destinations(ctx, 1, h, h.Add(2*time.Hour), 1); len(got) != 1 || got[0].Name != "video.example" {
		t.Fatalf("top 1 = %+v", got)
	}
	// Nothing in the window is an empty slice, not nil, so the wire says [].
	if got, err := st.Usage.Destinations(ctx, 3, h, h.Add(time.Hour), 10); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("nothing = %#v %v", got, err)
	}
}

func TestUsageRollupHoursReplacesRatherThanAdds(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	h := usageT0
	if err := st.Usage.AddBatch(ctx, []UsageMinute{
		{DeviceID: 1, TS: h.Add(-time.Minute), Up: 1, Down: 1}, // the hour before
		{DeviceID: 1, TS: h, Up: 10, Down: 20},
		{DeviceID: 1, TS: h.Add(59 * time.Minute), Up: 30, Down: 40},
		{DeviceID: 0, TS: h.Add(5 * time.Minute), Up: 7, Down: 7},
		{DeviceID: 1, TS: h.Add(time.Hour), Up: 100, Down: 100}, // the hour after
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	for range 2 { // twice: a fold is a complete sum and repeating it changes nothing
		if err := st.Usage.RollupHours(ctx, h, h.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := st.Usage.HourTotals(ctx, 1, h, h.Add(time.Hour)); got != (Totals{Up: 40, Down: 60}) {
		t.Fatalf("device 1's hour = %+v, want 40/60 once", got)
	}
	if got, _ := st.Usage.HourTotals(ctx, 0, h, h.Add(time.Hour)); got != (Totals{Up: 7, Down: 7}) {
		t.Fatalf("nobody's hour = %+v", got)
	}
	// A minute that lands after the fold is picked up by a re-fold: the sum
	// is complete, never incremental.
	if err := st.Usage.AddBatch(ctx, []UsageMinute{{DeviceID: 1, TS: h.Add(30 * time.Minute), Up: 1, Down: 1}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Usage.RollupHours(ctx, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Usage.HourTotals(ctx, 1, h, h.Add(time.Hour)); got != (Totals{Up: 41, Down: 61}) {
		t.Fatalf("device 1's re-folded hour = %+v, want 41/61", got)
	}
}

func TestUsageRollupDaysFoldsMinutesOfALocalDay(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	kolkata, err := time.LoadLocation("Asia/Kolkata") // UTC+5:30: midnight is 18:30 UTC (P3)
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	day := time.Date(2026, 9, 10, 0, 0, 0, 0, kolkata)
	next := day.AddDate(0, 0, 1)
	if err := st.Usage.AddBatch(ctx, []UsageMinute{
		{DeviceID: 1, TS: day.Add(-time.Minute), Up: 1, Down: 1}, // 23:59 the day before, local
		{DeviceID: 1, TS: day, Up: 10, Down: 10},                 // 00:00 local = 18:30 UTC
		{DeviceID: 1, TS: day.Add(12 * time.Hour), Up: 20, Down: 20},
		{DeviceID: 1, TS: next.Add(-time.Minute), Up: 30, Down: 30},
		{DeviceID: 1, TS: next, Up: 100, Down: 100},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Usage.RollupDays(ctx, day, next); err != nil {
		t.Fatal(err)
	}
	var up, down int64
	if err := st.db.QueryRowContext(ctx, `SELECT up, down FROM usage_1d WHERE device_id = 1 AND ts = ?`, day.Unix()).Scan(&up, &down); err != nil {
		t.Fatal(err)
	}
	if up != 60 || down != 60 {
		t.Fatalf("the local day = %d/%d, want 60/60", up, down)
	}
}

func TestUsageEarliestMinute(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	if _, ok, err := st.Usage.EarliestMinute(ctx); err != nil || ok {
		t.Fatalf("an empty table = %v %v, want none", ok, err)
	}
	if err := st.Usage.AddBatch(ctx, []UsageMinute{
		{DeviceID: 1, TS: usageT0.Add(time.Hour), Up: 1, Down: 1},
		{DeviceID: 2, TS: usageT0, Up: 1, Down: 1},
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Usage.EarliestMinute(ctx)
	if err != nil || !ok || !got.Equal(usageT0) {
		t.Fatalf("earliest = %v %v %v, want %v", got, ok, err, usageT0)
	}
}

func TestUsagePrunesRunInChunksAndBlankNamesToo(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	prev := dnsPruneChunk
	dnsPruneChunk = 2
	t.Cleanup(func() { dnsPruneChunk = prev })
	old, keep := usageT0.Add(-48*time.Hour), usageT0
	var minutes []UsageMinute
	var dests []UsageDest
	var wan []WANMinute
	for i := range 5 {
		minutes = append(minutes, UsageMinute{DeviceID: int64(i), TS: old, Up: 1, Down: 1},
			UsageMinute{DeviceID: int64(i), TS: keep, Up: 1, Down: 1})
		dests = append(dests, UsageDest{DeviceID: int64(i), TS: old, IP: "203.0.113.9", Port: 443, Proto: "tcp", Name: "old.example", Up: 1, Down: 1, Conns: 1},
			UsageDest{DeviceID: int64(i), TS: keep, IP: "203.0.113.9", Port: 443, Proto: "tcp", Name: "keep.example", Up: 1, Down: 1, Conns: 1})
		wan = append(wan, WANMinute{TS: old.Add(time.Duration(i) * time.Minute), Rx: 1, Tx: 1},
			WANMinute{TS: keep.Add(time.Duration(i) * time.Minute), Rx: 1, Tx: 1})
	}
	if err := st.Usage.AddBatch(ctx, minutes, dests, wan); err != nil {
		t.Fatal(err)
	}
	for _, m := range []UsageMinute{{DeviceID: 1, TS: old}, {DeviceID: 1, TS: keep}} {
		if _, err := st.db.ExecContext(ctx, `INSERT INTO usage_1h (device_id, ts, up, down) VALUES (?, ?, 1, 1)`, m.DeviceID, m.TS.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `INSERT INTO usage_1d (device_id, ts, up, down) VALUES (?, ?, 1, 1)`, m.DeviceID, m.TS.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := usageT0.Add(-time.Hour)
	for name, prune := range map[string]func(context.Context, time.Time) error{
		"minutes": st.Usage.PruneMinutes, "hours": st.Usage.PruneHours, "days": st.Usage.PruneDays,
		"destinations": st.Usage.PruneDestinations, "wan": st.Usage.PruneWAN,
	} {
		if err := prune(ctx, cutoff); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("usage_1m") != 5 || count("dest_1h") != 5 || count("wan_1m") != 5 || count("usage_1h") != 1 || count("usage_1d") != 1 {
		t.Fatalf("after the prunes: minutes %d, dests %d, wan %d, hours %d, days %d; want 5, 5, 5, 1, 1",
			count("usage_1m"), count("dest_1h"), count("wan_1m"), count("usage_1h"), count("usage_1d"))
	}
	// Blanking is chunked the same way and leaves everything else alone.
	if err := st.Usage.BlankNames(ctx); err != nil {
		t.Fatal(err)
	}
	var named int
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM dest_1h WHERE name != ''`).Scan(&named); err != nil {
		t.Fatal(err)
	}
	if named != 0 || count("dest_1h") != 5 {
		t.Fatalf("after blanking: %d named of %d rows", named, count("dest_1h"))
	}
}

func TestUsageRollupMarks(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	if _, ok, err := st.Usage.RollupMark(ctx, "usage_1h"); err != nil || ok {
		t.Fatalf("a missing mark = %v %v", ok, err)
	}
	for _, at := range []time.Time{usageT0, usageT0.Add(time.Hour)} {
		if err := st.Usage.SetRollupMark(ctx, "usage_1h", at); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := st.Usage.RollupMark(ctx, "usage_1h")
	if err != nil || !ok || !got.Equal(usageT0.Add(time.Hour)) {
		t.Fatalf("mark = %v %v %v", got, ok, err)
	}
	// Marks are per job.
	if _, ok, _ := st.Usage.RollupMark(ctx, "dns_1h"); ok {
		t.Fatal("another job's mark answered")
	}
}
