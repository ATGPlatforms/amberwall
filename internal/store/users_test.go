package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

// newUsersTestStore opens a fresh, throwaway store. Callers own the Close
// (the concurrent test below closes eagerly per iteration instead of piling
// up 20 deferred Cleanups).
func newUsersTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// createN seeds n users named u0..u(n-1).
func createN(t *testing.T, st *Store, n int) []User {
	t.Helper()
	ctx := context.Background()
	users := make([]User, n)
	for i := 0; i < n; i++ {
		u, err := st.Users.Create(ctx, fmt.Sprintf("u%d", i), "hash")
		if err != nil {
			t.Fatal(err)
		}
		users[i] = u
	}
	return users
}

func TestUsersDeleteGuardsTheLastUser(t *testing.T) {
	ctx := context.Background()
	st := newUsersTestStore(t)
	t.Cleanup(func() { _ = st.Close() })
	users := createN(t, st, 2)

	// With 2 users, deleting the other succeeds.
	ok, err := st.Users.Delete(ctx, users[1].ID)
	if err != nil || !ok {
		t.Fatalf("delete second user = %v %v", ok, err)
	}
	if n, err := st.Users.Count(ctx); err != nil || n != 1 {
		t.Fatalf("count after delete = %d %v", n, err)
	}

	// With 1 user left, delete is blocked: no row removed, the user remains.
	ok, err = st.Users.Delete(ctx, users[0].ID)
	if err != nil || ok {
		t.Fatalf("delete last user = %v %v (must be blocked)", ok, err)
	}
	if _, found, err := st.Users.GetByID(ctx, users[0].ID); err != nil || !found {
		t.Fatalf("last user must remain: found=%v err=%v", found, err)
	}

	// A bogus id is a no-op: no row removed, no error (idempotent-delete
	// convention, matching the other repos' Delete methods).
	ok, err = st.Users.Delete(ctx, 999999)
	if err != nil || ok {
		t.Fatalf("delete bogus id = %v %v", ok, err)
	}
}

// TestUsersDeleteConcurrentMutualIsAtomic is the regression tripwire for the
// review finding: two goroutines each deleting the *other* of the last two
// users must never both succeed. Before the fix, the last-user guard lived
// in Go (handleUserDelete's Count-then-Delete), which is a classic TOCTOU —
// both goroutines could read Count()==2 before either delete committed, both
// proceed, and drain the table to zero (cascading every session away and
// reopening unauthenticated first-run setup). The guard now lives in the
// DELETE statement's own WHERE clause, so it is evaluated atomically with
// the write.
//
// This seeds exactly the two users being mutually deleted (not a third
// bystander) each iteration: that's the precise "last two admins" shape the
// review described, and it's the only shape where the "count >= 1" floor
// below is a meaningful assertion rather than one a surviving bystander
// would satisfy regardless of whether the guard works.
func TestUsersDeleteConcurrentMutualIsAtomic(t *testing.T) {
	ctx := context.Background()
	const iterations = 20
	for i := 0; i < iterations; i++ {
		st := newUsersTestStore(t)
		users := createN(t, st, 2)

		var wg sync.WaitGroup
		var okA, okB bool
		var errA, errB error
		wg.Add(2)
		go func() { defer wg.Done(); okA, errA = st.Users.Delete(ctx, users[0].ID) }()
		go func() { defer wg.Done(); okB, errB = st.Users.Delete(ctx, users[1].ID) }()
		wg.Wait()

		if errA != nil || errB != nil {
			t.Fatalf("iteration %d: delete errors: %v / %v", i, errA, errB)
		}
		n, err := st.Users.Count(ctx)
		if err != nil {
			t.Fatalf("iteration %d: count: %v", i, err)
		}
		if n < 1 {
			t.Fatalf("iteration %d: user table drained to %d rows (okA=%v okB=%v)", i, n, okA, okB)
		}
		if okA && okB {
			t.Fatalf("iteration %d: both mutual deletes of the last two users reported success", i)
		}
		_ = st.Close()
	}
}

// TestUsersCreateFirstIsAtomicUnderRacingRequests is CreateFirst's own
// regression tripwire, the same shape as
// TestUsersDeleteConcurrentMutualIsAtomic just above: N goroutines racing
// CreateFirst against an empty table must produce exactly one successful
// insert, because the guard is the INSERT ... SELECT ... WHERE clause
// itself, not a Count-then-Insert pair a Go caller could do (and
// auth.Service.Setup used to, before Task 28) with a stale read in the gap.
func TestUsersCreateFirstIsAtomicUnderRacingRequests(t *testing.T) {
	ctx := context.Background()
	const n = 8
	st := newUsersTestStore(t)
	t.Cleanup(func() { _ = st.Close() })

	var wg sync.WaitGroup
	oks := make([]bool, n)
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			_, oks[i], errs[i] = st.Users.CreateFirst(ctx, fmt.Sprintf("racer%d", i), "hash")
		}(i)
	}
	wg.Wait()

	succeeded := 0
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: %v", i, err)
		}
		if oks[i] {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d of %d racing CreateFirst calls reported success, want exactly 1", succeeded, n)
	}
	if got, err := st.Users.Count(ctx); err != nil || got != 1 {
		t.Fatalf("final user count = %d %v, want exactly 1", got, err)
	}
}
