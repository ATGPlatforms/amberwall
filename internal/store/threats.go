package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// ThreatHit is one line the router's firewall logged, attributed (spec §7,
// §8). DeviceID is nil for an inbound hit — nobody on the household's side
// was involved — and for an outbound one from an address no device owns,
// which is kept bare rather than dropped.
type ThreatHit struct {
	ID        int64
	At        time.Time
	DeviceID  *int64
	Kind      string // "threat" | "portscan" | "bypass"
	Direction string // "in" | "out"
	Src       string
	Dst       string
	DstPort   int
	Proto     string
	Feed      string // catalogue key for a threat; "dot"/"doh" for a bypass; "" for a scan
}

// ThreatHitFilter narrows List (spec §10's query parameters).
type ThreatHitFilter struct {
	DeviceID  *int64
	Kind      string
	Direction string
	Before    int64
	Limit     int
}

// ThreatSummary is the last day, as the Threats card's closing sentence and
// the device page's own line read it. Devices is how many devices had a hit
// and is left at zero for a single-device summary, because a count of one
// device is not a fact the device's own page needs.
type ThreatSummary struct {
	Outbound int
	Inbound  int
	Bypass   int
	Devices  int
	LastAt   time.Time
}

// ThreatHitsRepo is the per-device hit history.
type ThreatHitsRepo struct{ db *sql.DB }

const (
	threatDefaultLimit = 50
	threatMaxLimit     = 200
	// threatPruneChunk bounds ONE delete statement, for the same reason
	// dnsPruneChunk does: store.Open keeps a single SQLite connection, so a
	// delete of a whole retention window would hold it, and every reader
	// behind it, for the length of the statement. A var so the test can drive
	// the loop with a handful of rows.
	threatPruneChunkDefault = 5000
)

var threatPruneChunk = threatPruneChunkDefault

// InsertBatch writes one flush in one transaction (spec §7): either every hit
// in the buffer lands or none does, so a failure can be retried on the next
// tick without half of it being written twice.
func (r ThreatHitsRepo) InsertBatch(ctx context.Context, rows []ThreatHit) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO threat_hits (at, device_id, kind, direction, src, dst, dst_port, proto, feed)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, h := range rows {
		var port any
		if h.DstPort > 0 {
			port = h.DstPort
		}
		if _, err := stmt.ExecContext(ctx, h.At.Unix(), nullInt64(h.DeviceID), h.Kind, h.Direction,
			h.Src, h.Dst, port, nullString(h.Proto), nullString(h.Feed)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// List returns the newest rows first, with a cursor for the next page. next
// is 0 when this was the last page, so "Show more" can go away.
func (r ThreatHitsRepo) List(ctx context.Context, f ThreatHitFilter) ([]ThreatHit, int64, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = threatDefaultLimit
	} else if limit > threatMaxLimit {
		limit = threatMaxLimit
	}
	where := []string{"1 = 1"}
	args := []any{}
	if f.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, f.Before)
	}
	if f.DeviceID != nil {
		// 0 is the sentinel for "nobody owned that address", never a real id —
		// the same convention the query log uses (M3a decision P15).
		if *f.DeviceID == 0 {
			where = append(where, "device_id IS NULL")
		} else {
			where = append(where, "device_id = ?")
			args = append(args, *f.DeviceID)
		}
	}
	switch f.Kind {
	case "threat", "portscan", "bypass":
		where = append(where, "kind = ?")
		args = append(args, f.Kind)
	}
	switch f.Direction {
	case "in", "out":
		where = append(where, "direction = ?")
		args = append(args, f.Direction)
	}
	args = append(args, limit+1) // one extra row is how "is there more" is answered
	rows, err := r.db.QueryContext(ctx, `
SELECT id, at, device_id, kind, direction, src, dst, dst_port, proto, feed
FROM threat_hits WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ThreatHit{}
	for rows.Next() {
		var h ThreatHit
		var at int64
		var dev, port sql.NullInt64
		var proto, feed sql.NullString
		if err := rows.Scan(&h.ID, &at, &dev, &h.Kind, &h.Direction, &h.Src, &h.Dst,
			&port, &proto, &feed); err != nil {
			return nil, 0, err
		}
		h.At = time.Unix(at, 0).UTC()
		if dev.Valid {
			id := dev.Int64
			h.DeviceID = &id
		}
		h.DstPort, h.Proto, h.Feed = int(port.Int64), proto.String, feed.String
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) > limit {
		out = out[:limit]
		return out, out[len(out)-1].ID, nil
	}
	return out, 0, nil
}

// Summary is the last window's counts. With deviceID set it is that device's
// own and Devices is left at zero.
func (r ThreatHitsRepo) Summary(ctx context.Context, since time.Time, deviceID *int64) (ThreatSummary, error) {
	var s ThreatSummary
	where, args := "at >= ?", []any{since.Unix()}
	if deviceID != nil {
		if *deviceID == 0 {
			where += " AND device_id IS NULL"
		} else {
			where += " AND device_id = ?"
			args = append(args, *deviceID)
		}
	}
	var last sql.NullInt64
	if err := r.db.QueryRowContext(ctx, `
SELECT COALESCE(sum(kind = 'threat' AND direction = 'out'), 0),
       COALESCE(sum(kind = 'threat' AND direction = 'in'), 0),
       COALESCE(sum(kind = 'bypass'), 0),
       count(DISTINCT device_id),
       max(at)
FROM threat_hits WHERE `+where, args...).
		Scan(&s.Outbound, &s.Inbound, &s.Bypass, &s.Devices, &last); err != nil {
		return ThreatSummary{}, err
	}
	if last.Valid {
		s.LastAt = time.Unix(last.Int64, 0).UTC()
	}
	if deviceID != nil {
		// A table of one device is not a table (the same rule DNSRepo.Summary
		// follows), and the sentence on a device's own page never says
		// "across 1 device".
		s.Devices = 0
	}
	return s, nil
}

// Prune drops hits older than the retention window, a chunk at a time so the
// single SQLite connection is free between chunks.
func (r ThreatHitsRepo) Prune(ctx context.Context, before time.Time) error {
	q := `DELETE FROM threat_hits WHERE rowid IN (SELECT rowid FROM threat_hits WHERE at < ? LIMIT ?)`
	for {
		res, err := r.db.ExecContext(ctx, q, before.Unix(), threatPruneChunk)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
	}
}
