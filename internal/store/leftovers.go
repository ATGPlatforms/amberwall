package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// LeftoverRow is one earlier change that never reached the router (M5b spec
// §6.3): the operation that would finish it, and the review's sentence for
// it. Props is the reconcile-side JSON, so store never has to know what an
// operation means.
type LeftoverRow struct {
	Menu     string          `json:"menu"`
	Ref      string          `json:"ref"`
	Op       string          `json:"op"`
	Props    json.RawMessage `json:"props"`
	Sentence string          `json:"sentence"`
}

// LeftoversRepo stores what the leftovers pass last found.
type LeftoversRepo struct{ db *sql.DB }

// Replace swaps the whole list for rows, in their order. An empty rows
// clears it.
func (r LeftoversRepo) Replace(ctx context.Context, rows []LeftoverRow) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM leftovers`); err != nil {
		return err
	}
	for _, l := range rows {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO leftovers (menu, ref, op, props, sentence) VALUES (?, ?, ?, ?, ?)`,
			l.Menu, l.Ref, l.Op, jsonOr(l.Props, "{}"), l.Sentence); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// List returns the stored leftovers in the order Replace was given them.
func (r LeftoversRepo) List(ctx context.Context) ([]LeftoverRow, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT menu, ref, op, props, sentence FROM leftovers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LeftoverRow
	for rows.Next() {
		var l LeftoverRow
		var props string
		if err := rows.Scan(&l.Menu, &l.Ref, &l.Op, &props, &l.Sentence); err != nil {
			return nil, err
		}
		l.Props = json.RawMessage(props)
		out = append(out, l)
	}
	return out, rows.Err()
}
