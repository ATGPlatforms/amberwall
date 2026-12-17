package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// IfacePoint is one interface throughput sample (bytes/second at TS).
type IfacePoint struct {
	TS    time.Time `json:"ts"`
	RxBps int64     `json:"rxBps"`
	TxBps int64     `json:"txBps"`
}

// RouterMetric is one router health sample (Task 3 adds its table).
type RouterMetric struct {
	TS          time.Time `json:"ts"`
	CPULoad     int       `json:"cpu"`
	MemFree     int64     `json:"memFree"`
	MemTotal    int64     `json:"memTotal"`
	Temperature *int      `json:"temperature"`
}

// MetricsRepo stores throughput and health series (7-day raw retention, M1
// design §6; Prune arrives with the maintenance loop in Task 3).
type MetricsRepo struct {
	db *sql.DB
}

// InsertIfaceRates records one per-interface rate sample.
func (r MetricsRepo) InsertIfaceRates(ctx context.Context, ts time.Time, iface string, rxBps, txBps int64) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO iface_metrics (ts, iface, rx, tx) VALUES (?, ?, ?, ?)`,
		ts.Unix(), iface, rxBps, txBps)
	return err
}

// IfaceSeries returns samples for iface since from, oldest first.
func (r MetricsRepo) IfaceSeries(ctx context.Context, iface string, from time.Time) ([]IfacePoint, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT ts, rx, tx FROM iface_metrics WHERE iface = ? AND ts >= ? ORDER BY ts`, iface, from.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IfacePoint
	for rows.Next() {
		var p IfacePoint
		var ts int64
		if err := rows.Scan(&ts, &p.RxBps, &p.TxBps); err != nil {
			return nil, err
		}
		p.TS = time.Unix(ts, 0).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// InsertRouter records one health sample.
func (r MetricsRepo) InsertRouter(ctx context.Context, m RouterMetric) error {
	var temp any
	if m.Temperature != nil {
		temp = *m.Temperature
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO router_metrics (ts, cpu, mem_free, mem_total, temp) VALUES (?, ?, ?, ?, ?)`,
		m.TS.Unix(), m.CPULoad, m.MemFree, m.MemTotal, temp)
	return err
}

// LatestRouter returns the newest health sample.
func (r MetricsRepo) LatestRouter(ctx context.Context) (RouterMetric, bool, error) {
	var m RouterMetric
	var ts int64
	var temp sql.NullInt64
	err := r.db.QueryRowContext(ctx,
		`SELECT ts, cpu, mem_free, mem_total, temp FROM router_metrics ORDER BY ts DESC LIMIT 1`).
		Scan(&ts, &m.CPULoad, &m.MemFree, &m.MemTotal, &temp)
	if errors.Is(err, sql.ErrNoRows) {
		return RouterMetric{}, false, nil
	}
	if err != nil {
		return RouterMetric{}, false, err
	}
	m.TS = time.Unix(ts, 0).UTC()
	if temp.Valid {
		v := int(temp.Int64)
		m.Temperature = &v
	}
	return m, true, nil
}

// Prune drops metric samples older than olderThan (7-day raw retention,
// M1 design §6).
func (r MetricsRepo) Prune(ctx context.Context, olderThan time.Time) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM iface_metrics WHERE ts < ?`, olderThan.Unix()); err != nil {
		return err
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM router_metrics WHERE ts < ?`, olderThan.Unix())
	return err
}
