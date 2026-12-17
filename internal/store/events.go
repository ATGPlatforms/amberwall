package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Event is one timeline entry (presence transitions, poll errors, alarms, …).
type Event struct {
	ID      int64           `json:"id"`
	At      time.Time       `json:"at"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// EventsRepo is the append-only event timeline.
type EventsRepo struct {
	db *sql.DB
}

// Append records an event now; payload is marshalled to JSON.
func (r EventsRepo) Append(ctx context.Context, typ string, payload any) error {
	b := []byte("{}")
	if payload != nil {
		var err error
		if b, err = json.Marshal(payload); err != nil {
			return err
		}
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO events (at, type, payload) VALUES (?, ?, ?)`, time.Now().Unix(), typ, string(b))
	return err
}

// List returns up to limit events with id < beforeID (0 = newest), newest first.
func (r EventsRepo) List(ctx context.Context, limit int, beforeID int64) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, at, type, payload FROM events`
	var args []any
	if beforeID > 0 {
		q += ` WHERE id < ?`
		args = append(args, beforeID)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at int64
		var payload string
		if err := rows.Scan(&e.ID, &at, &e.Type, &payload); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		e.Payload = json.RawMessage(payload)
		out = append(out, e)
	}
	return out, rows.Err()
}
