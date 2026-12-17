package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestUsageFlushLandsEveryBucketInOneGo(t *testing.T) {
	ctx := context.Background()
	u, st, dev := usageRig(t, time.UTC)
	u.cfg.Answers.Note(dev, netipMust(remoteIP), "video.example", usageAt.Add(-time.Minute))
	u.Observe(ctx, ctObs(usageAt, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 100, 2000)))
	u.ObserveWAN(usageAt, 10_000, 5_000)
	u.ObserveWAN(usageAt.Add(5*time.Second), 12_500, 5_100)
	if s := u.Stats(); s.Buffered != 3 {
		t.Fatalf("buffered before the flush = %d, want a minute, a destination and a WAN minute", s.Buffered)
	}
	u.Flush(ctx)
	if s := u.Stats(); s.Buffered != 0 || s.Dropped != 0 {
		t.Fatalf("stats after the flush = %+v", s)
	}
	minute := usageAt.Truncate(time.Minute)
	if got, _ := st.Usage.MinuteTotals(ctx, dev, minute, minute.Add(time.Minute)); got != (store.Totals{Up: 100, Down: 2000}) {
		t.Fatalf("minute in the store = %+v", got)
	}
	dests, _ := st.Usage.Destinations(ctx, dev, usageAt.Truncate(time.Hour), usageAt.Add(time.Hour), 10)
	if len(dests) != 1 || dests[0].Name != "video.example" || dests[0].Port != 443 || dests[0].Conns != 1 || dests[0].Down != 2000 {
		t.Fatalf("destinations in the store = %+v", dests)
	}
	if got, _ := st.Usage.WANTotals(ctx, minute, minute.Add(time.Minute)); got != (store.Totals{Up: 100, Down: 2500}) {
		t.Fatalf("WAN minute in the store = %+v, want up 100 (tx) down 2500 (rx)", got)
	}
	// A second flush with nothing new writes nothing and doubles nothing.
	u.Flush(ctx)
	if got, _ := st.Usage.MinuteTotals(ctx, dev, minute, minute.Add(time.Minute)); got != (store.Totals{Up: 100, Down: 2000}) {
		t.Fatalf("an empty flush changed the store: %+v", got)
	}
}

func TestUsageFlushRetriesThenDropsWithACounter(t *testing.T) {
	ctx := context.Background()
	u, st, _ := usageRig(t, time.UTC)
	u.Observe(ctx, ctObs(usageAt, pollGap, tcp(phoneIP, 1, remoteIP, 443, 0, 0)))
	u.Observe(ctx, ctObs(usageAt.Add(pollGap), pollGap, tcp(phoneIP, 1, remoteIP, 443, 100, 200)))
	// A store that will not answer keeps the rows for the next flush, and
	// what arrives meanwhile adds to them.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	u.Flush(ctx)
	// The attribution cache still remembers the phone (30 s TTL), so this
	// delta lands under the same keys without touching the closed store.
	u.Observe(ctx, ctObs(usageAt.Add(20*time.Second), pollGap, tcp(phoneIP, 1, remoteIP, 443, 150, 300)))
	if b := u.minutes[minuteKey{device: firstDevice(u), ts: usageAt.Unix()}]; b == nil || b.up != 150 || b.down != 300 {
		t.Fatalf("after a failed flush and one more delta: %+v, want up 150 down 300 (the kept rows plus the new)", b)
	}
	for i := range maxFailedTicks - 2 {
		u.Flush(ctx)
		if s := u.Stats(); s.Buffered == 0 {
			t.Fatalf("the rows were dropped after %d failed flushes, want %d", i+2, maxFailedTicks)
		}
	}
	u.Flush(ctx)
	if s := u.Stats(); s.Buffered != 0 || s.Dropped != 2 {
		t.Fatalf("stats after a minute of failures = %+v, want the two rows dropped and counted", s)
	}
	// Nothing to write is never a failed tick: a hundred empty flushes
	// against the closed store drop nothing.
	for range 100 {
		u.Flush(ctx)
	}
	if s := u.Stats(); s.Dropped != 2 {
		t.Fatalf("empty flushes counted as failures: %+v", s)
	}
}

// firstDevice is the id the rig's one device got.
func firstDevice(u *Usage) int64 {
	for k := range u.minutes {
		if k.device != 0 {
			return k.device
		}
	}
	return 0
}

func TestUsageSeedReadsTodayFromTheTables(t *testing.T) {
	ctx := context.Background()
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	st := testStore(t)
	// Kolkata's 2026-09-10 runs from 18:30 UTC on the 9th; "now" is 03:00
	// UTC on the 10th, 08:30 local.
	now := time.Date(2026, 9, 10, 3, 0, 0, 0, time.UTC)
	midnight := time.Date(2026, 9, 10, 0, 0, 0, 0, kolkata)
	if err := st.Usage.AddBatch(ctx, []store.UsageMinute{
		{DeviceID: 1, TS: midnight.Add(-time.Minute), Up: 1, Down: 1}, // yesterday, local
		{DeviceID: 1, TS: midnight, Up: 10, Down: 20},
		{DeviceID: 0, TS: now.Truncate(time.Minute), Up: 5, Down: 5}, // the current minute counts
	}, nil, []store.WANMinute{
		{TS: midnight.Add(-time.Minute), Rx: 1, Tx: 1},
		{TS: midnight.Add(time.Hour), Rx: 300, Tx: 100},
	}); err != nil {
		t.Fatal(err)
	}
	u := NewUsage(UsageConfig{Store: st, Now: func() time.Time { return now }, Local: kolkata})
	if err := u.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	if got := u.Today(now); got != (TodayTotals{Up: 15, Down: 25, RouterUp: 100, RouterDown: 300}) {
		t.Fatalf("today after the seed = %+v", got)
	}
}
