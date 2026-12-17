package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestFeedsRepoRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	at := time.Unix(1_757_000_000, 0).UTC()

	if err := st.Feeds.Upsert(ctx, Feed{Key: "hagezi-light", Kind: "adlist", URL: "https://a.example/l.txt"}); err != nil {
		t.Fatal(err)
	}
	// Upsert is also how a curated URL is corrected after a catalogue change,
	// and it must not throw away the counters when it does.
	if err := st.Feeds.SetFetched(ctx, "hagezi-light", at, 79491, "\"etag-1\"", "Sun, 07 Sep 2026 08:09:00 GMT"); err != nil {
		t.Fatal(err)
	}
	if err := st.Feeds.Upsert(ctx, Feed{Key: "hagezi-light", Kind: "adlist", URL: "https://a.example/l2.txt"}); err != nil {
		t.Fatal(err)
	}
	f, ok, err := st.Feeds.Get(ctx, "hagezi-light")
	if err != nil || !ok {
		t.Fatalf("Get = %v %v", ok, err)
	}
	if f.URL != "https://a.example/l2.txt" {
		t.Errorf("url = %q", f.URL)
	}
	if f.Entries != 79491 || f.ETag != "\"etag-1\"" || !f.LastOK.Equal(at) || !f.LastFetch.Equal(at) {
		t.Errorf("a re-upsert lost the counters: %+v", f)
	}

	// A failure keeps last_ok and the entry count — the copy on disk is still
	// the last good one, and the screen says "Last fetched <when>. Failing
	// since <when>: <reason>." off exactly these two timestamps (spec §12).
	later := at.Add(6 * time.Hour)
	if err := st.Feeds.SetError(ctx, "hagezi-light", later, "502 Bad Gateway"); err != nil {
		t.Fatal(err)
	}
	f, _, _ = st.Feeds.Get(ctx, "hagezi-light")
	if f.Error != "502 Bad Gateway" || !f.LastFetch.Equal(later) || !f.LastOK.Equal(at) || f.Entries != 79491 {
		t.Fatalf("after a failure: %+v", f)
	}

	// A 304 refreshes last_fetch and nothing else, and clears the error.
	even := later.Add(6 * time.Hour)
	if err := st.Feeds.Touch(ctx, "hagezi-light", even); err != nil {
		t.Fatal(err)
	}
	f, _, _ = st.Feeds.Get(ctx, "hagezi-light")
	if f.Error != "" || !f.LastFetch.Equal(even) || !f.LastOK.Equal(even) || f.Entries != 79491 {
		t.Fatalf("after a 304: %+v", f)
	}

	// A success clears a previous error.
	if err := st.Feeds.SetError(ctx, "hagezi-light", even, "timeout"); err != nil {
		t.Fatal(err)
	}
	if err := st.Feeds.SetFetched(ctx, "hagezi-light", even, 80000, "", ""); err != nil {
		t.Fatal(err)
	}
	f, _, _ = st.Feeds.Get(ctx, "hagezi-light")
	if f.Error != "" || f.Entries != 80000 {
		t.Fatalf("a success must clear the error: %+v", f)
	}

	if err := st.Feeds.Upsert(ctx, Feed{Key: "doh-resolvers-v4", Kind: "resolvers-v4", URL: "https://a.example/v4.txt"}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Feeds.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("List = %d %v", len(rows), err)
	}
	if rows[0].Key != "doh-resolvers-v4" {
		t.Errorf("List must be ordered by key for a stable view: %+v", rows)
	}
	if err := st.Feeds.Delete(ctx, "doh-resolvers-v4"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Feeds.Get(ctx, "doh-resolvers-v4"); ok {
		t.Error("Delete left the row behind")
	}
	// A key nobody ever added is not an error, it is just absent.
	if _, ok, err := st.Feeds.Get(ctx, "nope"); ok || err != nil {
		t.Errorf("Get(nope) = %v %v", ok, err)
	}
}

// Every writer but Upsert works on a key that must already exist. A mistyped
// or unregistered key updating nothing at all would leave the fetcher
// believing it had recorded a fetch it never recorded — and the screen showing
// a list as never fetched while the file on disk is current — so a write that
// touches no row is reported rather than swallowed.
func TestFeedsRepoWritersRefuseAKeyNobodyRegistered(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // store_test.go:11
	at := time.Unix(1_757_000_000, 0).UTC()
	writers := map[string]func() error{
		"SetFetched": func() error { return st.Feeds.SetFetched(ctx, "ghost", at, 1, "", "") },
		"Touch":      func() error { return st.Feeds.Touch(ctx, "ghost", at) },
		"SetError":   func() error { return st.Feeds.SetError(ctx, "ghost", at, "502 Bad Gateway") },
	}
	for name, write := range writers {
		if err := write(); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("%s on an unknown key = %v, want sql.ErrNoRows", name, err)
		}
	}
	// Delete is the exception (ruling R4): removing a list that is already gone
	// is the outcome the caller asked for, not a failure. forgetUnwanted
	// deletes a key it has just read from List and tolerates a missing file
	// with os.IsNotExist; the row behind it has to tolerate the same, or every
	// caller has to special-case a race it cannot avoid.
	if err := st.Feeds.Delete(ctx, "ghost"); err != nil {
		t.Errorf("Delete on a key nobody registered = %v, want nil", err)
	}
	// The three strict writers on a key that does exist are ordinary successes.
	if err := st.Feeds.Upsert(ctx, Feed{Key: "ghost", Kind: "adlist", URL: "https://a.example/l.txt"}); err != nil {
		t.Fatal(err)
	}
	for name, write := range writers {
		if err := write(); err != nil {
			t.Errorf("%s on a registered key = %v", name, err)
		}
	}
	// And deleting that row, then deleting it again, is twice not an error.
	if err := st.Feeds.Delete(ctx, "ghost"); err != nil {
		t.Errorf("Delete on a registered key = %v", err)
	}
	if err := st.Feeds.Delete(ctx, "ghost"); err != nil {
		t.Errorf("a second Delete of the same key = %v, want nil", err)
	}
	if _, ok, _ := st.Feeds.Get(ctx, "ghost"); ok {
		t.Error("Delete left the row behind")
	}
}
