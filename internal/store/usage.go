package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// UsageMinute is one device's bytes in one UTC minute (spec §8). DeviceID 0
// is the bytes no device owned (D6).
type UsageMinute struct {
	DeviceID int64
	TS       time.Time
	Up, Down int64
}

// UsageDest is one device's bytes to one far end in one UTC hour. Name is the
// label the answer cache put on the tuple, "" for none; Port is the service
// port (spec §5); Conns counts tuples first seen under the key (P20).
type UsageDest struct {
	DeviceID int64
	TS       time.Time
	IP       string
	Port     int
	Proto    string
	Name     string
	Up, Down int64
	Conns    int
}

// WANMinute is the WAN interface's own bytes in one UTC minute (P2): Rx is
// the household's download, Tx its upload.
type WANMinute struct {
	TS     time.Time
	Rx, Tx int64
}

// Totals is a window's sum.
type Totals struct{ Up, Down int64 }

// Destination is one row of the device page's Destinations: grouped by name
// where the rows had one and by address otherwise, so exactly one of Name and
// Address is set. Port and Proto are the largest member's.
type Destination struct {
	Name, Address string
	Port          int
	Proto         string
	Up, Down      int64
	Conns         int
}

// UsageRepo stores the usage unit's buckets and answers the screens.
type UsageRepo struct{ db *sql.DB }

// AddBatch writes one flush in one transaction (spec §8): every row lands or
// none does. Every statement ADDS to the row it conflicts with — a restart
// inside a minute adds to the partial row rather than replacing it — which
// is why a flush must never be repeated: the writer keeps what it took
// only when this returns an error. A name fills an empty one and never
// replaces one that is there.
func (r UsageRepo) AddBatch(ctx context.Context, minutes []UsageMinute, dests []UsageDest, wan []WANMinute) error {
	if len(minutes) == 0 && len(dests) == 0 && len(wan) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if len(minutes) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
INSERT INTO usage_1m (device_id, ts, up, down) VALUES (?, ?, ?, ?)
ON CONFLICT(device_id, ts) DO UPDATE SET up = up + excluded.up, down = down + excluded.down`)
		if err != nil {
			return err
		}
		for _, m := range minutes {
			if _, err := stmt.ExecContext(ctx, m.DeviceID, m.TS.Unix(), m.Up, m.Down); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	if len(dests) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
INSERT INTO dest_1h (device_id, ts, dst_ip, dst_port, proto, name, up, down, conns)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(device_id, ts, dst_ip, dst_port, proto) DO UPDATE SET
    up = up + excluded.up, down = down + excluded.down, conns = conns + excluded.conns,
    name = CASE WHEN dest_1h.name = '' THEN excluded.name ELSE dest_1h.name END`)
		if err != nil {
			return err
		}
		for _, d := range dests {
			if _, err := stmt.ExecContext(ctx, d.DeviceID, d.TS.Unix(), d.IP, d.Port, d.Proto, d.Name,
				d.Up, d.Down, d.Conns); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	if len(wan) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
INSERT INTO wan_1m (ts, rx, tx) VALUES (?, ?, ?)
ON CONFLICT(ts) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx`)
		if err != nil {
			return err
		}
		for _, w := range wan {
			if _, err := stmt.ExecContext(ctx, w.TS.Unix(), w.Rx, w.Tx); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}
	return tx.Commit()
}

// totals sums one table's up and down over [from, to) for one device, or
// for every device when device is nil.
func (r UsageRepo) totals(ctx context.Context, table string, device *int64, from, to time.Time) (Totals, error) {
	q := `SELECT COALESCE(sum(up), 0), COALESCE(sum(down), 0) FROM ` + table + ` WHERE ts >= ? AND ts < ?`
	args := []any{from.Unix(), to.Unix()}
	if device != nil {
		q += ` AND device_id = ?`
		args = append(args, *device)
	}
	var t Totals
	err := r.db.QueryRowContext(ctx, q, args...).Scan(&t.Up, &t.Down)
	return t, err
}

// MinuteTotals sums usage_1m for one device over [from, to).
func (r UsageRepo) MinuteTotals(ctx context.Context, device int64, from, to time.Time) (Totals, error) {
	return r.totals(ctx, "usage_1m", &device, from, to)
}

// HourTotals sums usage_1h for one device over [from, to).
func (r UsageRepo) HourTotals(ctx context.Context, device int64, from, to time.Time) (Totals, error) {
	return r.totals(ctx, "usage_1h", &device, from, to)
}

// AllMinuteTotals sums usage_1m over every device, nobody's included: the
// whole-router figure today's cross-check is seeded from (spec §7, §10).
func (r UsageRepo) AllMinuteTotals(ctx context.Context, from, to time.Time) (Totals, error) {
	return r.totals(ctx, "usage_1m", nil, from, to)
}

// WANTotals sums wan_1m over [from, to), as the household reads it: Up is
// what the router sent out (tx), Down what came in (rx).
func (r UsageRepo) WANTotals(ctx context.Context, from, to time.Time) (Totals, error) {
	var t Totals
	err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(sum(tx), 0), COALESCE(sum(rx), 0) FROM wan_1m WHERE ts >= ? AND ts < ?`,
		from.Unix(), to.Unix()).Scan(&t.Up, &t.Down)
	return t, err
}

// Destinations is the device page's list (spec §6, §12): the top n by bytes
// over [from, to), grouped by name where the rows had one and by address
// otherwise. dst_port and proto are bare columns beside MAX(), which SQLite
// documents as taken from the row that holds the maximum — the largest
// member's, exactly as §12 asks.
func (r UsageRepo) Destinations(ctx context.Context, device int64, from, to time.Time, n int) ([]Destination, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT name,
       CASE WHEN name = '' THEN dst_ip ELSE '' END,
       dst_port, proto, MAX(up + down),
       SUM(up), SUM(down), SUM(conns)
FROM dest_1h
WHERE device_id = ? AND ts >= ? AND ts < ?
GROUP BY COALESCE(NULLIF(name, ''), dst_ip)
ORDER BY SUM(up) + SUM(down) DESC, COALESCE(NULLIF(name, ''), dst_ip)
LIMIT ?`, device, from.Unix(), to.Unix(), n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Destination{}
	for rows.Next() {
		var d Destination
		var biggest int64
		if err := rows.Scan(&d.Name, &d.Address, &d.Port, &d.Proto, &biggest, &d.Up, &d.Down, &d.Conns); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// The usage retention settings (spec §8). They live here for the reason the
// DNS ones do (decision P28, M3a): reconcile, engine, api and cmd read them
// and none may import another.
const (
	SettingUsageMinutesRetentionDays      = "usage.minutes_retention_days"
	SettingUsageHoursRetentionDays        = "usage.hours_retention_days"
	SettingUsageDaysRetentionDays         = "usage.days_retention_days" // 0 = forever
	SettingUsageDestinationsRetentionDays = "usage.destinations_retention_days"
)

// The defaults a fresh install starts with (master §8.5).
const (
	DefaultUsageMinutesRetentionDays      = 30
	DefaultUsageHoursRetentionDays        = 365
	DefaultUsageDaysRetentionDays         = 0
	DefaultUsageDestinationsRetentionDays = 90
)

// EarliestMinute is the oldest minute on record, for a job with no mark (P6).
func (r UsageRepo) EarliestMinute(ctx context.Context) (time.Time, bool, error) {
	return earliest(ctx, r.db, `SELECT min(ts) FROM usage_1m`)
}

// earliest runs a min() query whose answer is NULL on an empty table.
func earliest(ctx context.Context, db *sql.DB, q string) (time.Time, bool, error) {
	var ts sql.NullInt64
	if err := db.QueryRowContext(ctx, q).Scan(&ts); err != nil {
		return time.Time{}, false, err
	}
	if !ts.Valid {
		return time.Time{}, false, nil
	}
	return time.Unix(ts.Int64, 0).UTC(), true, nil
}

// RollupHours folds usage_1m rows with ts in [start, next) into one usage_1h
// row per device with ts = start. The fold is a complete sum and replaces on
// conflict, as DNSRepo.Rollup does, so running it twice is harmless.
func (r UsageRepo) RollupHours(ctx context.Context, start, next time.Time) error {
	return r.rollup(ctx, "usage_1h", start, next)
}

// RollupDays folds usage_1m rows with ts in [start, next) — a LOCAL day
// (P3, D13) — into one usage_1d row per device with ts = start.
func (r UsageRepo) RollupDays(ctx context.Context, start, next time.Time) error {
	return r.rollup(ctx, "usage_1d", start, next)
}

func (r UsageRepo) rollup(ctx context.Context, into string, start, next time.Time) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO `+into+` (device_id, ts, up, down)
SELECT device_id, ?, sum(up), sum(down) FROM usage_1m WHERE ts >= ? AND ts < ? GROUP BY device_id
ON CONFLICT(device_id, ts) DO UPDATE SET up = excluded.up, down = excluded.down`,
		start.Unix(), start.Unix(), next.Unix())
	return err
}

// PruneMinutes drops minute rows older than the retention setting (default 30
// days), a chunk of dnsPruneChunk rows at a time so the single SQLite
// connection is free between chunks (the lookup log's own argument).
func (r UsageRepo) PruneMinutes(ctx context.Context, before time.Time) error {
	return pruneChunked(ctx, r.db, "usage_1m", "ts", before)
}

// PruneHours drops hourly rows older than theirs (default 365 days), chunked
// like PruneMinutes.
func (r UsageRepo) PruneHours(ctx context.Context, before time.Time) error {
	return pruneChunked(ctx, r.db, "usage_1h", "ts", before)
}

// PruneDays drops daily rows older than theirs (default 0: the days are the
// long view and are kept for ever), chunked like PruneMinutes.
func (r UsageRepo) PruneDays(ctx context.Context, before time.Time) error {
	return pruneChunked(ctx, r.db, "usage_1d", "ts", before)
}

// PruneDestinations drops destination rows older than the retention setting
// (default 90 days), chunked like PruneMinutes.
func (r UsageRepo) PruneDestinations(ctx context.Context, before time.Time) error {
	return pruneChunked(ctx, r.db, "dest_1h", "ts", before)
}

// PruneWAN drops the WAN minutes older than the retention setting — the
// minutes setting, since wan_1m is a minute table (spec §8) — chunked like
// PruneMinutes.
func (r UsageRepo) PruneWAN(ctx context.Context, before time.Time) error {
	return pruneChunked(ctx, r.db, "wan_1m", "ts", before)
}

// BlankNames clears every destination's label, in chunks (spec §6): the
// names came from the lookups the household has just asked to delete.
func (r UsageRepo) BlankNames(ctx context.Context) error {
	q := `UPDATE dest_1h SET name = '' WHERE rowid IN (SELECT rowid FROM dest_1h WHERE name != '' LIMIT ?)`
	for {
		res, err := r.db.ExecContext(ctx, q, dnsPruneChunk)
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

// RollupMark is the start of the last period the named job folded (P6).
func (r UsageRepo) RollupMark(ctx context.Context, name string) (time.Time, bool, error) {
	var through int64
	err := r.db.QueryRowContext(ctx, `SELECT through FROM rollup_state WHERE name = ?`, name).Scan(&through)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.Unix(through, 0).UTC(), true, nil
}

// SetRollupMark records that the named job has folded through the period
// starting at through.
func (r UsageRepo) SetRollupMark(ctx context.Context, name string, through time.Time) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO rollup_state (name, through) VALUES (?, ?)
ON CONFLICT(name) DO UPDATE SET through = excluded.through`, name, through.Unix())
	return err
}

// DropUsageHoursForTest removes the hours table, so a caller outside this
// package can prove what the scheduler does when one job cannot fold.
// Test-only, like DropDNSRollupForTest.
func (s *Store) DropUsageHoursForTest(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DROP TABLE usage_1h`)
	return err
}

// UsageDayForTest reads one usage_1d row. Test-only: the daily table has no
// reader in this milestone (spec §12), and the day fold must be proved from
// outside the package rather than by trusting the INSERT.
func (s *Store) UsageDayForTest(ctx context.Context, device int64, day time.Time) (Totals, bool, error) {
	var t Totals
	err := s.db.QueryRowContext(ctx, `SELECT up, down FROM usage_1d WHERE device_id = ? AND ts = ?`, device, day.Unix()).Scan(&t.Up, &t.Down)
	if errors.Is(err, sql.ErrNoRows) {
		return Totals{}, false, nil
	}
	if err != nil {
		return Totals{}, false, err
	}
	return t, true, nil
}

// SetUsageDayForTest writes one usage_1d row. Test-only, beside
// UsageDayForTest: the day fold only ever writes rows whose minutes exist, so
// a caller proving what the retention does with an old row could not place
// one any other way.
func (s *Store) SetUsageDayForTest(ctx context.Context, device int64, day time.Time, up, down int64) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO usage_1d (device_id, ts, up, down) VALUES (?, ?, ?, ?)
ON CONFLICT(device_id, ts) DO UPDATE SET up = excluded.up, down = excluded.down`,
		device, day.Unix(), up, down)
	return err
}
