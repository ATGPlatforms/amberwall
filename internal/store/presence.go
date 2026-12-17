package store

import (
	"context"
	"database/sql"
	"time"
)

// PresenceEvent is one online/offline transition (master §8.4).
type PresenceEvent struct {
	DeviceID int64     `json:"deviceId"`
	State    string    `json:"state"` // "online" | "offline"
	At       time.Time `json:"at"`
}

// PresenceRepo stores presence transitions.
type PresenceRepo struct {
	db *sql.DB
}

// Record appends one transition.
func (r PresenceRepo) Record(ctx context.Context, deviceID int64, state string, at time.Time) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO presence_events (device_id, state, at) VALUES (?, ?, ?)`, deviceID, state, at.Unix())
	return err
}

// History returns up to limit transitions for a device, newest first.
func (r PresenceRepo) History(ctx context.Context, deviceID int64, limit int) ([]PresenceEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT device_id, state, at FROM presence_events WHERE device_id = ? ORDER BY at DESC, rowid DESC LIMIT ?`,
		deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PresenceEvent
	for rows.Next() {
		var e PresenceEvent
		var at int64
		if err := rows.Scan(&e.DeviceID, &e.State, &at); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}
