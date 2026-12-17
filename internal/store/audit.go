package store

import (
	"context"
	"database/sql"
	"time"
)

// AuditEntry is one mutating API call (master §9: who, what, from where).
type AuditEntry struct {
	At     time.Time `json:"at"`
	User   string    `json:"user"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
	From   string    `json:"from"`
}

// AuditRepo stores the audit log.
type AuditRepo struct {
	db *sql.DB
}

// Append records one entry now.
func (r AuditRepo) Append(ctx context.Context, user, action, detail, from string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO audit_log (at, user, action, detail, from_ip) VALUES (?, ?, ?, ?, ?)`,
		time.Now().Unix(), user, action, detail, from)
	return err
}

// List returns up to limit entries, newest first.
func (r AuditRepo) List(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT at, user, action, detail, from_ip FROM audit_log ORDER BY rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&at, &e.User, &e.Action, &e.Detail, &e.From); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}
