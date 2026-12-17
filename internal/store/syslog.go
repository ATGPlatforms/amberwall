package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// SyslogRow is one received line kept for M3's parsers (spec §7).
type SyslogRow struct {
	At       time.Time `json:"at"`
	Facility int       `json:"facility"`
	Severity int       `json:"severity"`
	Host     string    `json:"host"`
	Message  string    `json:"message"`
}

// SyslogRepo is the raw syslog ring.
type SyslogRepo struct{ db *sql.DB }

// Append stores one line.
func (r SyslogRepo) Append(ctx context.Context, row SyslogRow) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO syslog_raw (at, facility, severity, host, message) VALUES (?, ?, ?, ?, ?)`,
		row.At.Unix(), row.Facility, row.Severity, row.Host, row.Message)
	return err
}

// Prune keeps the newest keep rows (the 10 000-line ring of spec §7).
func (r SyslogRepo) Prune(ctx context.Context, keep int) error {
	if keep <= 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM syslog_raw WHERE id <= (SELECT MAX(id) FROM syslog_raw) - ?`, keep)
	return err
}

// List returns the newest lines first.
func (r SyslogRepo) List(ctx context.Context, limit int) ([]SyslogRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT at, facility, severity, host, message FROM syslog_raw ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyslogRow
	for rows.Next() {
		var row SyslogRow
		var at int64
		if err := rows.Scan(&at, &row.Facility, &row.Severity, &row.Host, &row.Message); err != nil {
			return nil, err
		}
		row.At = time.Unix(at, 0).UTC()
		out = append(out, row)
	}
	return out, rows.Err()
}

// MatchSince counts the syslog lines at or after since whose message starts
// with any of prefixes, and the newest one's time (zero when there is none).
//
// It is how the hardening audit and the Protect screen see the router's own
// DoH failures (D28): those lines are in this ring and nowhere else. The
// match is a prefix on the message because that is how RouterOS writes them
// — the two shapes differ after the colon, and either may carry the
// " [ignoring repeated messages]" suffix — and it is done here rather than in
// SQL because SQLite's LIKE is case-insensitive for ASCII, which would count
// a differently-cased line as the same failure.
func (r SyslogRepo) MatchSince(ctx context.Context, since time.Time, prefixes ...string) (int, time.Time, error) {
	if len(prefixes) == 0 {
		return 0, time.Time{}, nil
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT at, message FROM syslog_raw WHERE at >= ?`, since.Unix())
	if err != nil {
		return 0, time.Time{}, err
	}
	defer rows.Close()
	count := 0
	var last time.Time
	for rows.Next() {
		var at int64
		var message string
		if err := rows.Scan(&at, &message); err != nil {
			return 0, time.Time{}, err
		}
		matched := false
		for _, p := range prefixes {
			if strings.HasPrefix(message, p) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		count++
		if t := time.Unix(at, 0).UTC(); t.After(last) {
			last = t
		}
	}
	return count, last, rows.Err()
}
