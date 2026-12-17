package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Feed is one list Amberwall fetches on the host (spec §7). The names
// themselves are never in the database: they live in <data>/feeds/<key>.txt,
// and this row says whether that file can be trusted and how big it is.
//
// LastFetch is when a fetch was last attempted; LastOK is when one last
// succeeded. Both matter to the screen: "Last fetched <when>. Failing since
// <when>: <reason>." is built from the pair (spec §12).
type Feed struct {
	Key          string
	Kind         string
	URL          string
	LastFetch    time.Time
	LastOK       time.Time
	ETag         string
	LastModified string
	Entries      int
	Error        string
}

// FeedsRepo stores the fetcher's bookkeeping.
type FeedsRepo struct{ db *sql.DB }

// Upsert registers a list, or corrects its URL. It deliberately does not
// touch the counters: a catalogue whose URL moved still has the same names on
// disk until the next fetch replaces them.
func (r FeedsRepo) Upsert(ctx context.Context, f Feed) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO feeds (key, kind, url) VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET kind = excluded.kind, url = excluded.url`, f.Key, f.Kind, f.URL)
	return err
}

const feedCols = `key, kind, url, last_fetch, last_ok, etag, last_modified, entries, error`

func scanFeed(row interface{ Scan(...any) error }) (Feed, error) {
	var f Feed
	var lastFetch, lastOK sql.NullInt64
	var etag, lastMod, errText sql.NullString
	if err := row.Scan(&f.Key, &f.Kind, &f.URL, &lastFetch, &lastOK, &etag, &lastMod, &f.Entries, &errText); err != nil {
		return Feed{}, err
	}
	if lastFetch.Valid {
		f.LastFetch = time.Unix(lastFetch.Int64, 0).UTC()
	}
	if lastOK.Valid {
		f.LastOK = time.Unix(lastOK.Int64, 0).UTC()
	}
	f.ETag, f.LastModified, f.Error = etag.String, lastMod.String, errText.String
	return f, nil
}

// Get returns one row, reporting whether it exists.
func (r FeedsRepo) Get(ctx context.Context, key string) (Feed, bool, error) {
	f, err := scanFeed(r.db.QueryRowContext(ctx, `SELECT `+feedCols+` FROM feeds WHERE key = ?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return Feed{}, false, nil
	}
	if err != nil {
		return Feed{}, false, err
	}
	return f, true, nil
}

// List returns every row ordered by key, so the Protect screen's rows do not
// move around between reads.
func (r FeedsRepo) List(ctx context.Context) ([]Feed, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+feedCols+` FROM feeds ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Feed{}
	for rows.Next() {
		f, err := scanFeed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// touchedARow turns "that key is not in the table" into sql.ErrNoRows. The
// three UPDATE writers below work on a row Upsert must already have created,
// and an UPDATE whose WHERE matches nothing is a success in SQL: without this
// a mistyped or unregistered key would leave the fetcher believing it had
// recorded a fetch, and the screen calling a current list one that has never
// been fetched. Delete does not use it — see its own comment.
func touchedARow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetFetched records a successful fetch: both timestamps, the new count, the
// validators to send next time, and no error.
func (r FeedsRepo) SetFetched(ctx context.Context, key string, at time.Time, entries int, etag, lastModified string) error {
	return touchedARow(r.db.ExecContext(ctx, `
UPDATE feeds SET last_fetch = ?, last_ok = ?, entries = ?, etag = ?, last_modified = ?, error = ''
WHERE key = ?`, at.Unix(), at.Unix(), entries, etag, lastModified, key))
}

// Touch records a 304: the copy on disk is still current, so only the two
// timestamps move and any previous error is cleared (spec §4).
func (r FeedsRepo) Touch(ctx context.Context, key string, at time.Time) error {
	return touchedARow(r.db.ExecContext(ctx,
		`UPDATE feeds SET last_fetch = ?, last_ok = ?, error = '' WHERE key = ?`, at.Unix(), at.Unix(), key))
}

// SetError records a failed fetch. last_ok, entries and the file on disk are
// all left alone: the previous copy is still the one the router and the
// matcher use (spec §12).
func (r FeedsRepo) SetError(ctx context.Context, key string, at time.Time, msg string) error {
	return touchedARow(r.db.ExecContext(ctx,
		`UPDATE feeds SET last_fetch = ?, error = ? WHERE key = ?`, at.Unix(), msg, key))
}

// Delete removes a row (a custom list the household removed). Unlike the three
// writers above it is idempotent: a key that is not there is already in the
// state the caller asked for, so it is not an error (ruling R4). The fetcher's
// forgetUnwanted deletes a key it has just read from List and tolerates a
// missing file on disk with os.IsNotExist; the row behind that file tolerates
// the same, rather than making every caller special-case a race it cannot
// avoid.
func (r FeedsRepo) Delete(ctx context.Context, key string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM feeds WHERE key = ?`, key)
	return err
}
