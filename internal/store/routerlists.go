package store

import (
	"context"
	"database/sql"
	"time"
)

// RouterListRow is one owned address list as the last sync left it (spec §5,
// §8). It is derived state: the router is the truth and the next sync
// converges on it, which is why there is one row per list rather than a
// history.
//
// LastSync is when a sync last RAN and LastOK when one last succeeded. Both
// are on the wire because the card's sentence needs both: "Lists updated
// <when>" is LastOK's, and an error sitting beside a recent LastSync is what
// says the router is being retried rather than ignored.
type RouterListRow struct {
	Menu     string
	List     string
	Wanted   int
	Present  int
	LastSync time.Time
	LastOK   time.Time
	Method   string // "rest" | "import" | "none"
	Error    string
	// Failures is the number of consecutive syncs that recorded an error and
	// FailingSince is when that streak began (M3c spec §11); both are zero
	// after a success. Upsert maintains them in its own statement (P9).
	Failures     int
	FailingSince time.Time
}

// RouterListsRepo stores the list sync's own record.
type RouterListsRepo struct{ db *sql.DB }

// Upsert replaces the row for one (menu, list).
//
// last_ok is the one column that is not simply overwritten: a sync that failed
// has no success of its own and stores a zero time (SQL NULL, nullTime below),
// while the rows the last success put on the router are still there — so the
// earlier value stands until a sync actually succeeds. Without the COALESCE a
// router that went quiet would read "never succeeded" on the card while its
// lists were dropping packets.
//
// The streak is the same kind of state (P9): an error increments failures and
// stamps failing_since from the first failure of the run only (the COALESCE),
// a clean sync clears both, and a row inserted while failing starts at one.
func (r RouterListsRepo) Upsert(ctx context.Context, row RouterListRow) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO router_lists (menu, list, wanted, present, last_sync, last_ok, method, error, failures, failing_since)
VALUES (?, ?, ?, ?, ?, ?, ?, ?,
        CASE WHEN ? = '' THEN 0 ELSE 1 END,
        CASE WHEN ? = '' THEN NULL ELSE ? END)
ON CONFLICT(menu, list) DO UPDATE SET wanted = excluded.wanted, present = excluded.present,
    last_sync = excluded.last_sync, last_ok = COALESCE(excluded.last_ok, router_lists.last_ok),
    method = excluded.method, error = excluded.error,
    failures = CASE WHEN excluded.error = '' THEN 0 ELSE router_lists.failures + 1 END,
    failing_since = CASE WHEN excluded.error = '' THEN NULL
                         ELSE COALESCE(router_lists.failing_since, excluded.last_sync) END`,
		row.Menu, row.List, row.Wanted, row.Present,
		nullTime(row.LastSync), nullTime(row.LastOK), nullString(row.Method), row.Error,
		row.Error, row.Error, nullTime(row.LastSync))
	return err
}

// List returns every row, ordered by menu then list, so the Protect card's
// rows do not move around between reads.
func (r RouterListsRepo) List(ctx context.Context) ([]RouterListRow, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT menu, list, wanted, present, last_sync, last_ok, method, error, failures, failing_since
FROM router_lists ORDER BY menu, list`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RouterListRow{}
	for rows.Next() {
		var row RouterListRow
		var sync, ok, since sql.NullInt64
		var method, errText sql.NullString
		if err := rows.Scan(&row.Menu, &row.List, &row.Wanted, &row.Present,
			&sync, &ok, &method, &errText, &row.Failures, &since); err != nil {
			return nil, err
		}
		if sync.Valid {
			row.LastSync = time.Unix(sync.Int64, 0).UTC()
		}
		if ok.Valid {
			row.LastOK = time.Unix(ok.Int64, 0).UTC()
		}
		if since.Valid {
			row.FailingSince = time.Unix(since.Int64, 0).UTC()
		}
		row.Method, row.Error = method.String, errText.String
		out = append(out, row)
	}
	return out, rows.Err()
}

// nullTime maps a zero time.Time to SQL NULL, so "never" is absent rather
// than the first second of 1970.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}
