package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Pause is one paused subject. Until is nil for an open-ended pause.
type Pause struct {
	Kind  string     // "device" | "rule"
	Key   string     // the intent key
	Until *time.Time // nil = "until I say"
	At    time.Time
}

// PausesRepo stores the deadline behind each pause the router is holding
// (spec §6). The pause itself is rendered — a reject rule on the device's MAC,
// or a disabled filter rule — and a deadline renders to nothing, so it is host
// state and lives here rather than in the intent document (D6).
type PausesRepo struct{ db *sql.DB }

// Set writes or replaces the row for one subject. Pausing writes the row
// before it applies, and if the apply fails it deletes it again, or puts back
// the row it replaced (spec §6): a row with no apply behind it is cleared by
// the next resume tick, while an apply with no row behind it would pause a
// device for ever with nothing on screen to explain it.
func (r PausesRepo) Set(ctx context.Context, p Pause) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO pauses (kind, key, until, at) VALUES (?, ?, ?, ?)
ON CONFLICT(kind, key) DO UPDATE SET until = excluded.until, at = excluded.at`,
		p.Kind, p.Key, nullUnix(p.Until), p.At.Unix())
	return err
}

// Get returns one subject's pause. ok is false when it is not paused.
func (r PausesRepo) Get(ctx context.Context, kind, key string) (Pause, bool, error) {
	var until sql.NullInt64
	var at int64
	p := Pause{Kind: kind, Key: key}
	err := r.db.QueryRowContext(ctx,
		`SELECT until, at FROM pauses WHERE kind = ? AND key = ?`, kind, key).Scan(&until, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return Pause{}, false, nil
	}
	if err != nil {
		return Pause{}, false, err
	}
	p.At = time.Unix(at, 0).UTC()
	if until.Valid {
		t := time.Unix(until.Int64, 0).UTC()
		p.Until = &t
	}
	return p, true, nil
}

// Delete removes one subject's pause. Deleting a row that is not there is not
// an error: a human resume races the tick that would have resumed it anyway.
func (r PausesRepo) Delete(ctx context.Context, kind, key string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM pauses WHERE kind = ? AND key = ?`, kind, key)
	return err
}

// DeleteIfUnchanged removes one subject's pause only if the row is still the
// one p was read from — same kind, same key, same write time — and reports
// whether it removed anything.
//
// A caller that reads the table and issues its deletes some statements later
// cannot use Delete, because kind and key are not a row's identity in time:
// device keys are minted from a display name, so a household that replaces a
// device and reuses its name mints the key an orphan row still holds, and an
// unconditional delete would take away the deadline behind the brand-new
// pause that row had just become. Delete is the unconditional form, and a
// resume wants that one: there the caller is ending the pause it just read.
func (r PausesRepo) DeleteIfUnchanged(ctx context.Context, p Pause) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM pauses WHERE kind = ? AND key = ? AND at = ?`,
		p.Kind, p.Key, p.At.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// List returns every pause, soonest deadline first and open-ended pauses last,
// so a screen can read them in the order they will end.
func (r PausesRepo) List(ctx context.Context) ([]Pause, error) {
	return r.query(ctx, `SELECT kind, key, until, at FROM pauses
ORDER BY until IS NULL, until, kind, key`)
}

// Due returns every pause whose deadline has passed at now. An open-ended
// pause is never due — only a human ends one (D13).
func (r PausesRepo) Due(ctx context.Context, now time.Time) ([]Pause, error) {
	return r.query(ctx, `SELECT kind, key, until, at FROM pauses
WHERE until IS NOT NULL AND until <= ?
ORDER BY until, kind, key`, now.Unix())
}

func (r PausesRepo) query(ctx context.Context, q string, args ...any) ([]Pause, error) {
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Pause
	for rows.Next() {
		var p Pause
		var until sql.NullInt64
		var at int64
		if err := rows.Scan(&p.Kind, &p.Key, &until, &at); err != nil {
			return nil, err
		}
		p.At = time.Unix(at, 0).UTC()
		if until.Valid {
			t := time.Unix(until.Int64, 0).UTC()
			p.Until = &t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// nullUnix converts an optional deadline to a driver-friendly value: nil for
// "until I say", which is the NULL the table's until column holds. Its sibling
// nullTime (routerlists.go:103) takes a zero time instead, and a deadline is
// genuinely optional rather than merely unset.
func nullUnix(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Unix()
}
