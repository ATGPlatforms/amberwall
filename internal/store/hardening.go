package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// AuditRow is one hardening check's result as it is stored (spec §6). It is
// the store's own shape; reconcile.AuditItem is the same data on the wire.
type AuditRow struct{ ID, Title, Level, Reason, FixKind, Instruction string }

// HardeningRepo is the hardening audit's last run: the item list and when it
// was taken. It is not AuditRepo — that one is the who-did-what audit log.
type HardeningRepo struct {
	db *sql.DB
}

// Replace swaps in a whole run's worth of rows and records when it ran. A run
// is only ever replaced as a unit: a check that has stopped being reported has
// stopped applying, and leaving its previous row behind would show the user a
// finding the audit no longer makes.
func (r HardeningRepo) Replace(ctx context.Context, at time.Time, rows []AuditRow) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM audit_items`); err != nil {
		return err
	}
	for i, row := range rows {
		// ord is the slice index, so List returns the checks in the order the
		// audit reports them rather than alphabetically by id.
		if _, err := tx.ExecContext(ctx, `
INSERT INTO audit_items (id, ord, title, level, reason, fix_kind, instruction) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			row.ID, i, row.Title, row.Level, row.Reason, row.FixKind, row.Instruction); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_state (id, checked_at) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET checked_at = excluded.checked_at`,
		at.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// List returns the last run's rows in check order, and when it ran. The time
// is zero when no audit has run yet.
func (r HardeningRepo) List(ctx context.Context) ([]AuditRow, time.Time, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, title, level, reason, fix_kind, instruction FROM audit_items ORDER BY ord`)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var a AuditRow
		if err := rows.Scan(&a.ID, &a.Title, &a.Level, &a.Reason, &a.FixKind, &a.Instruction); err != nil {
			return nil, time.Time{}, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, time.Time{}, err
	}
	var at int64
	err = r.db.QueryRowContext(ctx, `SELECT checked_at FROM audit_state WHERE id = 1`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return out, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	return out, time.Unix(at, 0).UTC(), nil
}
