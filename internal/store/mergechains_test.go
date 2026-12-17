package store

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestOpenFlattensAChainWrittenBeforeTheGuard is the data half of the
// whole-branch review's finding. Merge refuses to build a chain now, but that
// guard is enforced at WRITE time and says nothing about a database written
// before it existed. Aliases selects one level, so the deepest row of such a
// chain is invisible to every caller that reads aliases — a pause, a bedtime
// and a rule scope all miss it, and the device rejoins on that network
// unaffected, which is the exact harm the merged-device work closed.
//
// The chain is seeded with raw SQL because Merge itself can no longer build
// one. Depth three, not two: being a TARGET never set your own merged_into,
// so the pre-guard code bounded the depth at nothing but how many merges
// somebody performed by hand.
func TestOpenFlattensAChainWrittenBeforeTheGuard(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, 32)
	copy(key, "0123456789abcdef0123456789abcdef")

	// A fully migrated database, then a chain written straight into it.
	st, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	for id, mac := range map[int]string{1: "AA:BB:CC:00:00:01", 2: "AA:BB:CC:00:00:02",
		3: "AA:BB:CC:00:00:03", 4: "AA:BB:CC:00:00:04"} {
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO devices (id, mac, first_seen, last_seen) VALUES (?, ?, 1, 2)`, id, mac); err != nil {
			t.Fatal(err)
		}
	}
	// 1 -> 2 -> 3 -> 4. Only 4 is a real device as far as a household is
	// concerned; the rest are the same laptop on other networks.
	for _, pair := range [][2]int{{1, 2}, {2, 3}, {3, 4}} {
		if _, err := st.db.ExecContext(ctx,
			`UPDATE devices SET merged_into = ? WHERE id = ?`, pair[1], pair[0]); err != nil {
			t.Fatal(err)
		}
	}
	// Prove the damage exists before the repair, so a passing test after it
	// cannot be passing because the fixture was never broken.
	before, err := st.Devices.Aliases(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 {
		t.Fatalf("the seeded chain is not the shape this test is about: Aliases(4) = %d rows, want 1", len(before))
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open: the repair runs from Open, as reencryptV2 does.
	//
	// The log is captured because the line it writes is the whole reason this
	// repair is a Go function rather than a migration: a migration is a SQL
	// string and reports nothing, so "how many rows moved" would not exist —
	// and the entire value of knowing whether a real household's database ever
	// held a chain is that number. `if moved > 0` → `if false` leaves this
	// package green without the assertion below.
	logs := captureLogs(t)
	st2, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatalf("Open on a database holding a chain: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	said := logs.String()
	if !strings.Contains(said, "flattened merged-device chains written before the guard existed") ||
		!strings.Contains(said, "rows=2") {
		t.Errorf("the repair must say how many rows it moved, and this chain moves 2 of its 3 aliases (device 3 already named its root): %q", said)
	}

	after, err := st2.Devices.Aliases(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 3 {
		t.Fatalf("Aliases(4) after the repair = %d rows, want all 3: a chain's deepest row is what the repair is for", len(after))
	}
	got := map[int64]bool{}
	for _, d := range after {
		got[d.ID] = true
	}
	for _, id := range []int64{1, 2, 3} {
		if !got[id] {
			t.Errorf("device %d is still not an alias of 4", id)
		}
	}
	// Nothing invented an alias for a device that never had one.
	orphan, err := st2.Devices.Aliases(ctx, 1)
	if err != nil || len(orphan) != 0 {
		t.Fatalf("Aliases(1) = %v (%v), want none", orphan, err)
	}
}

// TestFlattenIsIdempotentAndQuietOnACleanDatabase pins the other half: the
// ordinary Open, on the ordinary database, must do nothing and say it did
// nothing. This runs on every start, so a repair that rewrote rows each time
// would be a write amplifier nobody asked for.
func TestFlattenIsIdempotentAndQuietOnACleanDatabase(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	mk := func(mac string) Device {
		t.Helper()
		d, _, err := st.Devices.UpsertSeen(ctx, SeenDevice{MAC: mac, At: time.Unix(1_757_000_000, 0)})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	alias, target := mk("AA:BB:CC:00:00:01"), mk("AA:BB:CC:00:00:02")
	if err := st.Devices.Merge(ctx, alias.ID, target.ID); err != nil {
		t.Fatal(err)
	}

	// An ordinary one-level merge is not a chain and must not be touched.
	for i := range 3 {
		moved, unresolved, err := flattenMergeChains(ctx, st.db)
		if err != nil {
			t.Fatal(err)
		}
		if unresolved {
			t.Fatalf("run %d reported an unresolved chain on a database that has none", i)
		}
		if moved != 0 {
			t.Fatalf("run %d moved %d row(s) on a database with no chain", i, moved)
		}
	}
	got, err := st.Devices.Aliases(ctx, target.ID)
	if err != nil || len(got) != 1 || got[0].ID != alias.ID {
		t.Fatalf("the ordinary merge was disturbed: %v (%v)", got, err)
	}
}

// TestFlattenCountsOnlyTheRowsItMoved pins the count, which is the reason
// this repair is a Go function rather than a migration: a migration returns
// an error and nothing else, so "how many rows moved" would not exist — and
// the whole value of knowing whether a real household's database ever held a
// chain is that number. A version that rewrote every alias to the value it
// already held would report work it did not do, and a WARN built on it would
// stop meaning anything.
//
// The chain is seeded with raw SQL for the same reason as the test above, and
// the count is checked here rather than through Open because Open does not
// return it.
func TestFlattenCountsOnlyTheRowsItMoved(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	for id, mac := range map[int]string{1: "AA:BB:CC:00:00:01", 2: "AA:BB:CC:00:00:02",
		3: "AA:BB:CC:00:00:03", 4: "AA:BB:CC:00:00:04"} {
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO devices (id, mac, first_seen, last_seen) VALUES (?, ?, 1, 2)`, id, mac); err != nil {
			t.Fatal(err)
		}
	}
	// 1 -> 2 -> 3 -> 4: three aliases, but only 1 and 2 point somewhere other
	// than their true root. Device 3 already names 4, so it has nothing to
	// move and must not be counted as though it had.
	for _, pair := range [][2]int{{1, 2}, {2, 3}, {3, 4}} {
		if _, err := st.db.ExecContext(ctx,
			`UPDATE devices SET merged_into = ? WHERE id = ?`, pair[1], pair[0]); err != nil {
			t.Fatal(err)
		}
	}
	moved, unresolved, err := flattenMergeChains(ctx, st.db)
	if err != nil {
		t.Fatal(err)
	}
	if moved != 2 {
		t.Fatalf("the repair reported %d row(s) moved, want 2: device 3 already pointed at its root", moved)
	}
	if unresolved {
		t.Fatalf("a chain that WAS resolved is being reported as unresolved: the warning becomes noise nobody reads")
	}
	// And a second pass has nothing left to do, which is what makes running it
	// on every Open affordable rather than a write amplifier.
	again, againUnresolved, err := flattenMergeChains(ctx, st.db)
	if err != nil {
		t.Fatal(err)
	}
	if again != 0 {
		t.Fatalf("the second pass over a flattened database moved %d row(s), want none", again)
	}
	if againUnresolved {
		t.Fatalf("the second pass reported an unresolved chain on a database it had just flattened")
	}
	after, err := st.Devices.Aliases(ctx, 4)
	if err != nil || len(after) != 3 {
		t.Fatalf("Aliases(4) = %d rows (%v), want all 3", len(after), err)
	}
}

// seedDeviceRows puts n devices (ids 1..n) into a store and applies each pair
// as a raw merged_into write, which is how every test below builds a shape
// Merge itself now refuses to build.
func seedDeviceRows(ctx context.Context, t *testing.T, st *Store, n int, pairs [][2]int) {
	t.Helper()
	for id := range n {
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO devices (id, mac, first_seen, last_seen) VALUES (?, ?, 1, 2)`,
			id+1, fmt.Sprintf("AA:BB:CC:00:00:%02X", id+1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range pairs {
		if _, err := st.db.ExecContext(ctx,
			`UPDATE devices SET merged_into = ? WHERE id = ?`, pair[1], pair[0]); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFlattenLeavesACycleUntouched pins the bound on the walk, which is a
// hang rather than a wrong answer without it. Merge refuses to build a cycle
// — even a two-cycle — but the threat model for whatever is already on disk
// was always "some future bug wrote it", and on a cyclic merged_into graph a
// walk with no depth limit never terminates: every row has a merged_into, so
// no row ever reaches the terminal filter. Open gates on this function's
// error and the daemon's context carries no deadline, so that is not a failed
// start, it is a start that never finishes — worse than the invisible alias
// this repair exists for.
//
// The context is bounded so the failure mode is a test that fails rather than
// a test that hangs; on a bounded walk this query finishes in milliseconds
// and the bound is never approached.
func TestFlattenLeavesACycleUntouched(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st := testStore(t)
	seedDeviceRows(ctx, t, st, 3, [][2]int{{1, 2}, {2, 3}, {3, 1}})
	moved, unresolved, err := flattenMergeChains(ctx, st.db)
	if err != nil {
		t.Fatalf("a cycle must not stop the repair: %v", err)
	}
	if moved != 0 {
		t.Fatalf("the repair moved %d row(s) in a cycle, want none: no row in a cycle has a root", moved)
	}
	if !unresolved {
		t.Fatalf("a chain that could not be resolved was left silently: nobody learns the database is corrupt, and the aliases it hides stay invisible")
	}
	// And it left the rows exactly as it found them, rather than inventing a
	// root or clearing the link. A cycle is not repaired, and pretending
	// otherwise would be the repair guessing.
	for id, want := range map[int]int{1: 2, 2: 3, 3: 1} {
		var got sql.NullInt64
		if err := st.db.QueryRowContext(ctx,
			`SELECT merged_into FROM devices WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !got.Valid || int(got.Int64) != want {
			t.Fatalf("device %d now points at %v, want %d: a cycle must be left alone", id, got, want)
		}
	}
}

// TestFlattenWalksADeeperChain is the depth half. Depth is not two: being a
// merge TARGET never set your own merged_into, so the pre-guard code bounded
// the length only by how many merges somebody performed by hand. Six rows is
// past anything the other tests seed, and the bound on the walk is orders of
// magnitude past this, so a pass here says the walk follows the chain to its
// end rather than stopping one hop short.
func TestFlattenWalksADeeperChain(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	pairs := make([][2]int, 0, 5)
	for i := 1; i <= 5; i++ { // 1 -> 2 -> 3 -> 4 -> 5 -> 6
		pairs = append(pairs, [2]int{i, i + 1})
	}
	seedDeviceRows(ctx, t, st, 6, pairs)

	moved, _, err := flattenMergeChains(ctx, st.db)
	if err != nil {
		t.Fatal(err)
	}
	// Four, not five: device 5 already named its root.
	if moved != 4 {
		t.Fatalf("the repair moved %d row(s) in a six-deep chain, want 4", moved)
	}
	after, err := st.Devices.Aliases(ctx, 6)
	if err != nil || len(after) != 5 {
		t.Fatalf("Aliases(6) = %d rows (%v), want all 5", len(after), err)
	}
}

// TestFlattenReportsACycleBesideAResolvableChain is the completeness half of
// the signal, which round 2 asked for as "a chain was found and nothing
// moved". That is sound — it cannot fire on a database this repair can fix —
// and it is not complete: it is ONE boolean over the whole database, so a
// cycle sitting beside an ordinary resolvable chain moved that chain's row,
// made the count nonzero, and reported nothing. The cycle stayed broken and
// silent, which is the silence the signal exists to end.
//
// Not a contrived pairing. "A database written before the guard" is this
// task's own motivating case and may well hold several chains, and a cycle
// needs only the future bug the bound already invokes.
//
// The residue is detected by construction here: the existence check runs
// again after the update, so whatever chain is still standing afterwards is
// what the repair could not reach, whatever else the database held.
func TestFlattenReportsACycleBesideAResolvableChain(t *testing.T) {
	// Bounded like TestFlattenLeavesACycleUntouched, and for the same reason:
	// under a regressed depth bound the cycle half of this fixture never
	// terminates, and a test that fails beats a test that hangs — this one ran
	// to the package timeout and took the suite to 601 seconds.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st := testStore(t)
	// 1 -> 2 -> 3 resolves; 4 -> 5 -> 6 -> 4 cannot, and the two share no row.
	seedDeviceRows(ctx, t, st, 6, [][2]int{{1, 2}, {2, 3}, {4, 5}, {5, 6}, {6, 4}})

	moved, unresolved, err := flattenMergeChains(ctx, st.db)
	if err != nil {
		t.Fatal(err)
	}
	if moved != 1 {
		t.Fatalf("the repair moved %d row(s), want 1: only device 1 had a root to move to", moved)
	}
	if !unresolved {
		t.Fatalf("a cycle beside a resolvable chain went unreported, because the resolved chain's own moved row hid it")
	}
	// The half that could be repaired still was: a database with one broken
	// corner does not abandon the rest.
	after, err := st.Devices.Aliases(ctx, 3)
	if err != nil || len(after) != 2 {
		t.Fatalf("Aliases(3) = %d rows (%v), want devices 1 and 2", len(after), err)
	}
	// And the cycle is left exactly as it was found, as the pure-cycle test
	// requires.
	for id, want := range map[int]int{4: 5, 5: 6, 6: 4} {
		var got sql.NullInt64
		if err := st.db.QueryRowContext(ctx,
			`SELECT merged_into FROM devices WHERE id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !got.Valid || int(got.Int64) != want {
			t.Fatalf("device %d now points at %v, want %d: the cycle must be left alone", id, got, want)
		}
	}
}

// TestOpenOnACyclicChainWarnsAndStillStarts pins the other line Open can write,
// and the half of the repair that has no count behind it: a cycle has no root,
// so nothing moves and the only thing a household's operator ever learns is
// that one was found and left alone. Replacing `if unresolved` with `if false`
// leaves the package green without this test, which would make the daemon
// start on a corrupt database in silence.
//
// The store Open returns has to be usable as well: the repair is deliberately
// not a gate, so a cycle must leave a daemon that starts and serves, with the
// cyclic rows untouched for whoever repairs them by hand.
func TestOpenOnACyclicChainWarnsAndStillStarts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, 32)
	copy(key, "0123456789abcdef0123456789abcdef")

	st, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	seedDeviceRows(ctx, t, st, 3, [][2]int{{1, 2}, {2, 3}, {3, 1}})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	logs := captureLogs(t)
	st2, err := Open(ctx, dir, key)
	if err != nil {
		t.Fatalf("a cycle must not stop the daemon from starting: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })

	got := logs.String()
	if !strings.Contains(got, "a merged-device chain was found and could not be resolved") {
		t.Errorf("a cycle that could not be resolved was left silently: %q", got)
	}
	if strings.Contains(got, "flattened merged-device chains") {
		t.Errorf("nothing moved in a cycle, so nothing may be reported as moved: %q", got)
	}
	// Usable, not merely open: a read of the table the repair just walked.
	rows, err := st2.Devices.List(ctx, DeviceFilter{IncludeMerged: true})
	if err != nil || len(rows) != 3 {
		t.Fatalf("the store Open returned is not usable: %d rows (%v)", len(rows), err)
	}
}

// safeBuffer is a log sink two goroutines may touch: slog writes to it and the
// assertion reads it. The same helper internal/feeds, internal/engine and
// cmd/amberwalld each carry, because the two warnings Open can raise are its
// only report of what the chain repair found and nothing else can see them.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLogs points the default logger at a buffer for one test.
func captureLogs(t *testing.T) *safeBuffer {
	t.Helper()
	var logs safeBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logs
}
