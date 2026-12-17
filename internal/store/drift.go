package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// DriftRow is one stored drift finding. Detail is the reconcile-side JSON so
// store never has to know what a drift item means.
type DriftRow struct {
	Menu        string          `json:"menu"`
	Kind        string          `json:"kind"`
	Key         string          `json:"key"`
	Fingerprint string          `json:"fingerprint"`
	Summary     string          `json:"summary"`
	Detail      json.RawMessage `json:"detail"`
	Ignored     bool            `json:"ignored"`
}

// DriftIgnore whitelists one drift target.
type DriftIgnore struct {
	ID          int64     `json:"id"`
	Menu        string    `json:"menu"`
	Key         string    `json:"key"`
	Fingerprint string    `json:"fingerprint"`
	Note        string    `json:"note"`
	At          time.Time `json:"at"`
}

// DriftRepo stores the last drift check and the user's ignores.
type DriftRepo struct{ db *sql.DB }

// Replace swaps the whole drift list and records when it was computed and the
// hash the config_drift alarm dedupes on.
func (r DriftRepo) Replace(ctx context.Context, checkedAt time.Time, hash string, rows []DriftRow) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM drift_items`); err != nil {
		return err
	}
	for _, d := range rows {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO drift_items (menu, kind, aw_key, fingerprint, summary, detail, ignored) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			d.Menu, d.Kind, d.Key, d.Fingerprint, d.Summary, jsonOr(d.Detail, "{}"), boolInt(d.Ignored)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO drift_state (id, checked_at, hash) VALUES (1, ?, ?)
ON CONFLICT(id) DO UPDATE SET checked_at = excluded.checked_at, hash = excluded.hash`,
		checkedAt.Unix(), hash); err != nil {
		return err
	}
	return tx.Commit()
}

// List returns the stored drift, when it was computed and its hash.
func (r DriftRepo) List(ctx context.Context) ([]DriftRow, time.Time, string, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT menu, kind, aw_key, fingerprint, summary, detail, ignored FROM drift_items ORDER BY id`)
	if err != nil {
		return nil, time.Time{}, "", err
	}
	defer rows.Close()
	var out []DriftRow
	for rows.Next() {
		var d DriftRow
		var detail string
		var ignored int
		if err := rows.Scan(&d.Menu, &d.Kind, &d.Key, &d.Fingerprint, &d.Summary, &detail, &ignored); err != nil {
			return nil, time.Time{}, "", err
		}
		d.Detail = json.RawMessage(detail)
		d.Ignored = ignored == 1
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, time.Time{}, "", err
	}
	var at int64
	var hash string
	err = r.db.QueryRowContext(ctx, `SELECT checked_at, hash FROM drift_state WHERE id = 1`).Scan(&at, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return out, time.Time{}, "", nil
	}
	if err != nil {
		return nil, time.Time{}, "", err
	}
	return out, time.Unix(at, 0).UTC(), hash, nil
}

// AddIgnore whitelists a target; whitelisting the same target twice updates the note.
func (r DriftRepo) AddIgnore(ctx context.Context, ig DriftIgnore) (int64, error) {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO drift_ignores (menu, aw_key, fingerprint, note, at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(menu, aw_key, fingerprint) DO UPDATE SET note = excluded.note, at = excluded.at`,
		ig.Menu, ig.Key, ig.Fingerprint, ig.Note, ig.At.Unix())
	if err != nil {
		return 0, err
	}
	var id int64
	err = r.db.QueryRowContext(ctx,
		`SELECT id FROM drift_ignores WHERE menu = ? AND aw_key = ? AND fingerprint = ?`,
		ig.Menu, ig.Key, ig.Fingerprint).Scan(&id)
	return id, err
}

// DeleteIgnore removes one ignore.
func (r DriftRepo) DeleteIgnore(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM drift_ignores WHERE id = ?`, id)
	return err
}

// Ignores lists the whitelist.
func (r DriftRepo) Ignores(ctx context.Context) ([]DriftIgnore, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, menu, aw_key, fingerprint, note, at FROM drift_ignores ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DriftIgnore
	for rows.Next() {
		var ig DriftIgnore
		var at int64
		if err := rows.Scan(&ig.ID, &ig.Menu, &ig.Key, &ig.Fingerprint, &ig.Note, &at); err != nil {
			return nil, err
		}
		ig.At = time.Unix(at, 0).UTC()
		out = append(out, ig)
	}
	return out, rows.Err()
}
