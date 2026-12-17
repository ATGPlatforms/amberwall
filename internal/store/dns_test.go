package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func idOf(v int64) *int64 { return &v }

// seedQueries writes a small, hand-checkable log: two devices, one unowned
// address, four verdicts, spread over six minutes. Two of the rows share an
// instant — a burst in one second is the ordinary case, not a corner — and
// they are the pair either side of the first page boundary in
// TestDNSListIsNewestFirstAndPages, which is what makes that test able to see
// a cursor keyed on the time instead of the id.
func seedQueries(t *testing.T, st *Store, base time.Time) {
	t.Helper()
	rows := []DNSQuery{
		{At: base, DeviceID: idOf(1), ClientIP: "192.168.88.20", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "hagezi-light", Outcome: "resolved"},
		{At: base.Add(time.Minute), DeviceID: idOf(1), ClientIP: "192.168.88.20", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "hagezi-light"},
		{At: base.Add(2 * time.Minute), DeviceID: idOf(1), ClientIP: "192.168.88.20", Name: "news.example", QType: "A", Verdict: "allowed", Outcome: "resolved"},
		{At: base.Add(4 * time.Minute), DeviceID: idOf(2), ClientIP: "192.168.88.21", Name: "www.google.com", QType: "A", Verdict: "rewritten", ListKey: "safe-search"},
		{At: base.Add(4 * time.Minute), DeviceID: nil, ClientIP: "192.168.88.99", Name: "tracker.example", QType: "AAAA", Verdict: "blocked", ListKey: "oisd-small"},
		{At: base.Add(5 * time.Minute), DeviceID: idOf(2), ClientIP: "192.168.88.21", Name: "nas.home", QType: "A", Verdict: "local", Outcome: "resolved"},
	}
	if err := st.DNS.InsertBatch(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
}

func dnsStore(t *testing.T) (*Store, time.Time) {
	t.Helper()
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	base := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	for _, mac := range []string{"AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"} {
		if _, _, err := st.Devices.UpsertSeen(ctx, SeenDevice{MAC: mac, At: base}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Devices.Rename(ctx, 1, "Ajay's phone"); err != nil {
		t.Fatal(err)
	}
	seedQueries(t, st, base)
	return st, base
}

func TestDNSListIsNewestFirstAndPages(t *testing.T) {
	ctx := context.Background()
	st, _ := dnsStore(t)
	rows, next, err := st.DNS.List(ctx, DNSFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != "nas.home" || rows[1].Name != "tracker.example" {
		t.Fatalf("first page = %+v", rows)
	}
	if next != rows[1].ID {
		t.Fatalf("next = %d, want the last row's id %d", next, rows[1].ID)
	}
	page2, next2, err := st.DNS.List(ctx, DNSFilter{Limit: 2, Before: next})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || page2[0].Name != "www.google.com" {
		t.Fatalf("second page = %+v", page2)
	}
	// The last page reports no cursor, so "Show more" can go away.
	last, next3, err := st.DNS.List(ctx, DNSFilter{Limit: 50, Before: next2})
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 2 || next3 != 0 {
		t.Fatalf("last page = %d rows, next = %d", len(last), next3)
	}
	// The two rows either side of the first page boundary share a timestamp on
	// purpose: a burst of lookups lands in the same second all the time, and a
	// cursor keyed on the time rather than the id would either drop one of them
	// or hand it out twice. Every row appears exactly once, in descending id
	// order, across the three pages.
	if !rows[1].At.Equal(page2[0].At) {
		t.Fatal("the fixture no longer straddles a page boundary with two rows at the same instant")
	}
	paged := append(append(append([]DNSQuery{}, rows...), page2...), last...)
	if len(paged) != 6 {
		t.Fatalf("the three pages hold %d rows, want 6", len(paged))
	}
	for i, q := range paged {
		if want := int64(6 - i); q.ID != want {
			t.Fatalf("paged row %d has id %d, want %d: a row was dropped or repeated across a tie", i, q.ID, want)
		}
	}
	// A limit outside the allowed range is clamped, never trusted.
	if rows, _, _ := st.DNS.List(ctx, DNSFilter{Limit: 5000}); len(rows) != 6 {
		t.Fatalf("an over-large limit returned %d rows", len(rows))
	}
}

func TestDNSListFilters(t *testing.T) {
	ctx := context.Background()
	st, _ := dnsStore(t)
	blocked, _, err := st.DNS.List(ctx, DNSFilter{Verdict: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked) != 3 {
		t.Fatalf("blocked = %d rows", len(blocked))
	}
	// "Allowed" on the screen means everything that was not blocked, which is
	// what a household means by it: allowed, rewritten and local all resolved.
	allowed, _, _ := st.DNS.List(ctx, DNSFilter{Verdict: "allowed"})
	if len(allowed) != 3 {
		t.Fatalf("allowed = %d rows", len(allowed))
	}
	mine, _, _ := st.DNS.List(ctx, DNSFilter{DeviceID: idOf(1)})
	if len(mine) != 3 {
		t.Fatalf("device 1 = %d rows", len(mine))
	}
	found, _, _ := st.DNS.List(ctx, DNSFilter{Q: "example"})
	if len(found) != 4 {
		t.Fatalf("search = %d rows", len(found))
	}
	// A search string is matched, not interpreted: % and _ are literals.
	if rows, _, _ := st.DNS.List(ctx, DNSFilter{Q: "%"}); len(rows) != 0 {
		t.Fatalf("a percent sign matched %d rows; it must be a literal", len(rows))
	}
	both, _, _ := st.DNS.List(ctx, DNSFilter{DeviceID: idOf(1), Verdict: "blocked", Q: "ads"})
	if len(both) != 2 {
		t.Fatalf("combined filters = %d rows", len(both))
	}
}

// TestDNSListFilterDeviceZeroMeansUnowned is ruling R14: 0 is the sentinel
// the summary reports for addresses nobody owned, never a real device id, so
// filtering by it must mean "device_id IS NULL" rather than an equality that
// can never hit a NULL row.
func TestDNSListFilterDeviceZeroMeansUnowned(t *testing.T) {
	ctx := context.Background()
	st, _ := dnsStore(t)
	// dnsStore seeds rows owned by devices 1 and 2, and exactly one unowned
	// row (tracker.example).
	unowned, _, err := st.DNS.List(ctx, DNSFilter{DeviceID: idOf(0)})
	if err != nil {
		t.Fatal(err)
	}
	if len(unowned) != 1 || unowned[0].Name != "tracker.example" {
		t.Fatalf("device=0 = %+v, want just the unowned row", unowned)
	}
}

func TestDNSSummary(t *testing.T) {
	ctx := context.Background()
	st, base := dnsStore(t)
	s, err := st.DNS.Summary(ctx, base.Add(-time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 6 || s.Blocked != 3 {
		t.Fatalf("summary = %+v", s)
	}
	if len(s.Devices) != 3 {
		t.Fatalf("devices = %+v", s.Devices)
	}
	if s.Devices[0].DeviceID != 1 || s.Devices[0].Name != "Ajay's phone" || s.Devices[0].Total != 3 || s.Devices[0].Blocked != 2 {
		t.Fatalf("busiest device = %+v", s.Devices[0])
	}
	// An address no device owns is still a row, with device 0 and no name:
	// the screen shows the bare address for it (spec §6).
	last := s.Devices[len(s.Devices)-1]
	if last.DeviceID != 0 || last.Name != "" {
		t.Fatalf("the unowned address = %+v", last)
	}
	if len(s.TopBlocked) != 2 || s.TopBlocked[0].Name != "ads.example" ||
		s.TopBlocked[0].Count != 2 || s.TopBlocked[0].ListKey != "hagezi-light" {
		t.Fatalf("topBlocked = %+v", s.TopBlocked)
	}
	// Scoped to one device, the totals and the top names are that device's.
	mine, err := st.DNS.Summary(ctx, base.Add(-time.Hour), idOf(2))
	if err != nil {
		t.Fatal(err)
	}
	if mine.Total != 2 || mine.Blocked != 0 || len(mine.Devices) != 0 || len(mine.TopBlocked) != 0 {
		t.Fatalf("device summary = %+v", mine)
	}
	// The window is a window: nothing before it counts.
	empty, _ := st.DNS.Summary(ctx, base.Add(time.Hour), nil)
	if empty.Total != 0 {
		t.Fatalf("outside the window = %+v", empty)
	}
}

// TestDNSSummaryDeviceZeroMeansUnowned is Summary's side of ruling R14: the
// device page's Lookups section can click the summary's own deviceId-0 row
// and have it round-trip to just the addresses nobody owned.
func TestDNSSummaryDeviceZeroMeansUnowned(t *testing.T) {
	ctx := context.Background()
	st, base := dnsStore(t)
	s, err := st.DNS.Summary(ctx, base.Add(-time.Hour), idOf(0))
	if err != nil {
		t.Fatal(err)
	}
	// tracker.example is the one unowned row: blocked, by oisd-small.
	if s.Total != 1 || s.Blocked != 1 {
		t.Fatalf("device=0 summary = %+v, want just the unowned row's totals", s)
	}
	if len(s.Devices) != 0 {
		t.Fatalf("a device's own summary has no device table: %+v", s.Devices)
	}
	if len(s.TopBlocked) != 1 || s.TopBlocked[0].Name != "tracker.example" || s.TopBlocked[0].ListKey != "oisd-small" {
		t.Fatalf("topBlocked = %+v", s.TopBlocked)
	}
}

func TestDNSRollupRetentionAndDeleteAll(t *testing.T) {
	ctx := context.Background()
	st, base := dnsStore(t)
	hour := base.Truncate(time.Hour)
	if err := st.DNS.Rollup(ctx, hour, hour.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var rows, blocked, total int
	if err := st.db.QueryRowContext(ctx,
		`SELECT count(*), COALESCE(sum(blocked), 0), COALESCE(sum(count), 0) FROM dns_1h`).Scan(&rows, &blocked, &total); err != nil {
		t.Fatal(err)
	}
	// Five distinct (device, name) pairs, six lookups, three blocked.
	if rows != 5 || total != 6 || blocked != 3 {
		t.Fatalf("rollup = %d rows, %d lookups, %d blocked", rows, total, blocked)
	}
	var unowned int
	if err := st.db.QueryRowContext(ctx,
		`SELECT count(*) FROM dns_1h WHERE device_id = 0 AND name = 'tracker.example'`).Scan(&unowned); err != nil {
		t.Fatal(err)
	}
	if unowned != 1 {
		t.Error("an unowned address must roll up under device 0, not vanish")
	}
	// Running the same hour twice is what a restart does; it must not double.
	if err := st.DNS.Rollup(ctx, hour, hour.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COALESCE(sum(count), 0) FROM dns_1h`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 6 {
		t.Fatalf("a second rollup of the same hour doubled the counts: %d", total)
	}

	if err := st.DNS.PruneRaw(ctx, base.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	left, _, _ := st.DNS.List(ctx, DNSFilter{})
	if len(left) != 3 {
		t.Fatalf("after pruning, %d raw rows remain", len(left))
	}
	if err := st.DNS.PruneRollups(ctx, hour.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM dns_1h`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d rollup rows survived their retention", rows)
	}

	// Switching the log off deletes both tables (D3), not just one.
	seedQueries(t, st, base)
	if err := st.DNS.Rollup(ctx, hour, hour.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.DNS.DeleteAll(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := st.DNS.Count(ctx)
	if err != nil || n != 0 {
		t.Fatalf("Count after DeleteAll = %d %v", n, err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM dns_1h`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d rollup rows survived the switch-off", rows)
	}
}

// A caller whose window does not begin exactly on the hour — a first tick
// after a restart, a catch-up pass — must still write the hour's start as ts
// (P15), or a day's rollups land on a dozen different marks and nothing can
// group them.
func TestDNSRollupWritesTheHourStartEvenFromAMisalignedWindow(t *testing.T) {
	ctx := context.Background()
	st, base := dnsStore(t)
	hour := base.Truncate(time.Hour)
	if err := st.DNS.Rollup(ctx, hour.Add(90*time.Second), hour.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var marks int
	var ts int64
	if err := st.db.QueryRowContext(ctx,
		`SELECT count(DISTINCT ts), COALESCE(min(ts), 0) FROM dns_1h`).Scan(&marks, &ts); err != nil {
		t.Fatal(err)
	}
	if marks != 1 || ts != hour.Unix() {
		t.Fatalf("rollup wrote %d distinct marks, earliest %d; want one at the hour %d", marks, ts, hour.Unix())
	}
}

func TestDNSInsertBatchIsAllOrNothing(t *testing.T) {
	ctx := context.Background()
	st, base := dnsStore(t)
	before, _ := st.DNS.Count(ctx)
	err := st.DNS.InsertBatch(ctx, []DNSQuery{
		{At: base, ClientIP: "10.0.0.1", Name: "ok.example", QType: "A", Verdict: "allowed"},
		{At: base, ClientIP: "10.0.0.1", Name: "bad.example", QType: "A", Verdict: "nonsense"},
	})
	if err == nil {
		t.Fatal("a row outside the verdict CHECK must fail the batch")
	}
	if after, _ := st.DNS.Count(ctx); after != before {
		t.Fatalf("a failed batch left %d rows behind", after-before)
	}
	// An empty batch is the ordinary case on a quiet network.
	if err := st.DNS.InsertBatch(ctx, nil); err != nil {
		t.Fatalf("an empty batch = %v", err)
	}
}

// A prune must not hold the one SQLite connection (store.Open keeps
// SetMaxOpenConns(1)) for the length of one enormous DELETE — the same
// argument engine.maxBatch makes for the flush, and a household can make this
// one span most of the table by lowering the retention on the Protect screen.
// So it deletes in chunks, and the loop keeps going until there is nothing
// left: a chunked delete that ran once would silently keep the rest.
func TestDNSPruneDeletesInChunksUntilNothingIsLeft(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	base := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	prev := dnsPruneChunk
	dnsPruneChunk = 10
	t.Cleanup(func() { dnsPruneChunk = prev })

	// 25 old rows and 3 recent ones, in both tables: three chunks and a
	// remainder, with something on the other side of the cutoff that must
	// survive.
	var rows []DNSQuery
	for i := 0; i < 25; i++ {
		rows = append(rows, DNSQuery{At: base.Add(time.Duration(i) * time.Second), ClientIP: "192.168.88.20",
			Name: fmt.Sprintf("old%d.example", i), QType: "A", Verdict: "allowed"})
	}
	for i := 0; i < 3; i++ {
		rows = append(rows, DNSQuery{At: base.Add(2*time.Hour + time.Duration(i)*time.Second), ClientIP: "192.168.88.20",
			Name: fmt.Sprintf("new%d.example", i), QType: "A", Verdict: "allowed"})
	}
	if err := st.DNS.InsertBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}
	// The rollup table takes the same helper, and has no id column of its
	// own — it is pruned through its rowid.
	if err := st.DNS.Rollup(ctx, base, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.DNS.Rollup(ctx, base.Add(2*time.Hour), base.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}

	if err := st.DNS.PruneRaw(ctx, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, _, err := st.DNS.List(ctx, DNSFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d raw rows survived the prune, want the 3 inside the window", len(got))
	}
	for _, r := range got {
		if !strings.HasPrefix(r.Name, "new") {
			t.Errorf("a row past the cutoff survived: %+v", r)
		}
	}

	if err := st.DNS.PruneRollups(ctx, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sums, err := st.DNSRollupsForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for name := range sums {
		if !strings.HasPrefix(name, "new") {
			t.Errorf("a rollup row past the cutoff survived: %s", name)
		}
	}
	if len(sums) != 3 {
		t.Fatalf("%d rollup names survived, want the 3 inside the window: %v", len(sums), sums)
	}
}

func TestDNSEarliestQuery(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	if _, ok, err := st.DNS.EarliestQuery(ctx); err != nil || ok {
		t.Fatalf("an empty log = %v %v", ok, err)
	}
	at := time.Unix(1_757_000_000, 0).UTC()
	if err := st.DNS.InsertBatch(ctx, []DNSQuery{
		{At: at.Add(time.Hour), ClientIP: "192.168.88.20", Name: "b.example", QType: "A", Verdict: "allowed"},
		{At: at, ClientIP: "192.168.88.20", Name: "a.example", QType: "A", Verdict: "allowed"},
	}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.DNS.EarliestQuery(ctx)
	if err != nil || !ok || !got.Equal(at) {
		t.Fatalf("earliest = %v %v %v, want %v", got, ok, err, at)
	}
}

// TestTopBlockedNamesTheListWithMostBlocksNotTheLargestKey pins P8
// (m3a.md:451-455): a MAX(list_key) fallback picked the lexicographically
// largest key regardless of how many blocks it made.
func TestTopBlockedNamesTheListWithMostBlocksNotTheLargestKey(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	since := time.Unix(1_756_000_000, 0).UTC()
	rows := []DNSQuery{
		// "z-list" sorts after "a-list" but blocked this name only once,
		// against a-list's three — the busiest list must win, not the
		// lexicographically largest key.
		{At: since.Add(time.Minute), ClientIP: "192.168.88.10", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "z-list"},
		{At: since.Add(2 * time.Minute), ClientIP: "192.168.88.10", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "a-list"},
		{At: since.Add(3 * time.Minute), ClientIP: "192.168.88.10", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "a-list"},
		{At: since.Add(4 * time.Minute), ClientIP: "192.168.88.10", Name: "ads.example", QType: "A", Verdict: "blocked", ListKey: "a-list"},
		// A tie: "bbb" and "aaa" both block "tie.example" twice — the
		// smaller key wins.
		{At: since.Add(5 * time.Minute), ClientIP: "192.168.88.10", Name: "tie.example", QType: "A", Verdict: "blocked", ListKey: "bbb"},
		{At: since.Add(6 * time.Minute), ClientIP: "192.168.88.10", Name: "tie.example", QType: "A", Verdict: "blocked", ListKey: "bbb"},
		{At: since.Add(7 * time.Minute), ClientIP: "192.168.88.10", Name: "tie.example", QType: "A", Verdict: "blocked", ListKey: "aaa"},
		{At: since.Add(8 * time.Minute), ClientIP: "192.168.88.10", Name: "tie.example", QType: "A", Verdict: "blocked", ListKey: "aaa"},
	}
	if err := s.DNS.InsertBatch(ctx, rows); err != nil {
		t.Fatal(err)
	}
	sum, err := s.DNS.Summary(ctx, since, nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]DNSNameCount{}
	for _, n := range sum.TopBlocked {
		byName[n.Name] = n
	}
	if got := byName["ads.example"]; got.ListKey != "a-list" || got.Count != 4 {
		t.Fatalf("ads.example = %+v, want list a-list (3 blocks beat z-list's 1), count 4", got)
	}
	if got := byName["tie.example"]; got.ListKey != "aaa" || got.Count != 4 {
		t.Fatalf("tie.example = %+v, want the smaller key aaa on a 2-2 tie, count 4", got)
	}
}
