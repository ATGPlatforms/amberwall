package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// The query log's three settings (spec §7). They live here, not in
// reconcile, because reconcile, engine and cmd/amberwalld all read them and
// none of the three may import another (decision P28).
const (
	SettingDNSQueryLog              = "dns.query_log"                // "on" | "off"
	SettingDNSQueryLogRetentionDays = "dns.query_log_retention_days" // raw rows
	SettingDNSRollupRetentionDays   = "dns.rollup_retention_days"    // hourly rollups
)

// The defaults a fresh install starts with: the log is on (D3).
const (
	DefaultQueryLogRetentionDays = 7
	DefaultRollupRetentionDays   = 90
)

// DNSQuery is one client lookup, classified (spec §7). DeviceID is nil when
// no device owned the address at that moment — the row is kept as a bare
// address rather than dropped. ListKey is the list that decided a blocked or
// rewritten verdict, and Outcome is what the router's "done query" line said,
// which never changes the verdict (spec §6).
type DNSQuery struct {
	ID       int64
	At       time.Time
	DeviceID *int64
	ClientIP string
	Name     string
	QType    string
	Verdict  string
	ListKey  string
	Outcome  string
}

// DNSFilter narrows List. Verdict is "blocked" or "allowed" as the screen
// means them: "allowed" is everything that was not blocked, because a
// household reading the filter means "did this get through".
type DNSFilter struct {
	DeviceID *int64
	Verdict  string
	Q        string
	Before   int64
	Limit    int
}

// DNSDeviceCount is one row of the summary's per-device table. DeviceID 0 is
// the aggregate of addresses no device owns, and its Name is empty.
type DNSDeviceCount struct {
	DeviceID int64
	Name     string
	Total    int
	Blocked  int
}

// DNSNameCount is one row of the summary's top-blocked table.
type DNSNameCount struct {
	Name    string
	ListKey string
	Count   int
}

// DNSSummary is GET /dns/summary's answer, and the Dashboard tile's numbers.
type DNSSummary struct {
	Total      int
	Blocked    int
	Devices    []DNSDeviceCount
	TopBlocked []DNSNameCount
}

// DNSRepo is the per-client query log and its hourly rollup.
type DNSRepo struct{ db *sql.DB }

const (
	dnsDefaultLimit = 50
	dnsMaxLimit     = 200
	dnsTopDevices   = 20
	dnsTopNames     = 10
)

// InsertBatch writes one flush in one transaction (spec §6): either every
// observation in the buffer lands or none does, so a failure can be retried
// on the next tick without half of it being written twice.
func (r DNSRepo) InsertBatch(ctx context.Context, rows []DNSQuery) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO dns_queries (at, device_id, client_ip, name, qtype, verdict, list_key, outcome)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, q := range rows {
		if _, err := stmt.ExecContext(ctx, q.At.Unix(), nullInt64(q.DeviceID), q.ClientIP, q.Name,
			q.QType, q.Verdict, nullString(q.ListKey), nullString(q.Outcome)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// nullString maps "" to SQL NULL, so list_key and outcome are absent rather
// than empty when there is nothing to say — which is what the outcome CHECK
// requires, since the empty string is not one of its three values.
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// escapeLike makes a caller's search string a literal: % and _ are wildcards
// in SQL LIKE, and a household typing one means the character.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// List returns the newest rows first, with a cursor for the next page. next
// is 0 when this was the last page, so "Show more" can go away.
func (r DNSRepo) List(ctx context.Context, f DNSFilter) ([]DNSQuery, int64, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = dnsDefaultLimit
	} else if limit > dnsMaxLimit {
		limit = dnsMaxLimit
	}
	where := []string{"1 = 1"}
	args := []any{}
	if f.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, f.Before)
	}
	if f.DeviceID != nil {
		// 0 is the sentinel the summary reports for addresses nobody owned
		// (decision P15), never a real id.
		if *f.DeviceID == 0 {
			where = append(where, "device_id IS NULL")
		} else {
			where = append(where, "device_id = ?")
			args = append(args, *f.DeviceID)
		}
	}
	switch f.Verdict {
	case "blocked":
		where = append(where, "verdict = 'blocked'")
	case "allowed":
		where = append(where, "verdict != 'blocked'")
	}
	if f.Q != "" {
		where = append(where, `name LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(f.Q)+"%")
	}
	args = append(args, limit+1) // one extra row is how "is there more" is answered
	rows, err := r.db.QueryContext(ctx, `
SELECT id, at, device_id, client_ip, name, qtype, verdict, list_key, outcome
FROM dns_queries WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []DNSQuery{}
	for rows.Next() {
		var q DNSQuery
		var at int64
		var dev sql.NullInt64
		var listKey, outcome sql.NullString
		if err := rows.Scan(&q.ID, &at, &dev, &q.ClientIP, &q.Name, &q.QType, &q.Verdict, &listKey, &outcome); err != nil {
			return nil, 0, err
		}
		q.At = time.Unix(at, 0).UTC()
		if dev.Valid {
			id := dev.Int64
			q.DeviceID = &id
		}
		q.ListKey, q.Outcome = listKey.String, outcome.String
		out = append(out, q)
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

// Summary is the last window's totals. With deviceID set it is that device's
// own — what the device page's Lookups section shows — and the per-device
// table is left empty, because a table of one device is not a table.
func (r DNSRepo) Summary(ctx context.Context, since time.Time, deviceID *int64) (DNSSummary, error) {
	var s DNSSummary
	where, args := "at >= ?", []any{since.Unix()}
	if deviceID != nil {
		// 0 is the sentinel the summary reports for addresses nobody owned
		// (decision P15), never a real id.
		if *deviceID == 0 {
			where += " AND device_id IS NULL"
		} else {
			where += " AND device_id = ?"
			args = append(args, *deviceID)
		}
	}
	if err := r.db.QueryRowContext(ctx, `
SELECT count(*), COALESCE(sum(verdict = 'blocked'), 0) FROM dns_queries WHERE `+where, args...).
		Scan(&s.Total, &s.Blocked); err != nil {
		return DNSSummary{}, err
	}
	s.Devices, s.TopBlocked = []DNSDeviceCount{}, []DNSNameCount{}
	if deviceID != nil {
		// The device page wants this device's own top blocked names.
		names, err := r.topBlocked(ctx, where, args)
		if err != nil {
			return DNSSummary{}, err
		}
		s.TopBlocked = names
		return s, nil
	}
	rows, err := r.db.QueryContext(ctx, `
SELECT COALESCE(q.device_id, 0) AS did, COALESCE(d.name, ''), count(*), COALESCE(sum(q.verdict = 'blocked'), 0)
FROM dns_queries q LEFT JOIN devices d ON d.id = q.device_id
WHERE q.at >= ? GROUP BY did ORDER BY count(*) DESC, did LIMIT ?`, since.Unix(), dnsTopDevices)
	if err != nil {
		return DNSSummary{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var d DNSDeviceCount
		if err := rows.Scan(&d.DeviceID, &d.Name, &d.Total, &d.Blocked); err != nil {
			return DNSSummary{}, err
		}
		s.Devices = append(s.Devices, d)
	}
	if err := rows.Err(); err != nil {
		return DNSSummary{}, err
	}
	names, err := r.topBlocked(ctx, where, args)
	if err != nil {
		return DNSSummary{}, err
	}
	s.TopBlocked = names
	return s, nil
}

// topBlocked names, per name, the list that blocked it most often in the
// window — ties to the smaller key (P8, m3a.md:451-455) — beside the name's
// total block count across every list. A plain MAX(list_key) picked the
// lexicographically largest key regardless of how many blocks it made; the
// correlated subquery instead ranks each name's own (list_key, count) pairs
// and takes the top one. where is applied twice — once to the outer
// per-name count, once inside the subquery scoping the same ranking to the
// same window — so its placeholders in args must be supplied twice too.
func (r DNSRepo) topBlocked(ctx context.Context, where string, args []any) ([]DNSNameCount, error) {
	full := append(append([]any{}, args...), args...)
	full = append(full, dnsTopNames)
	rows, err := r.db.QueryContext(ctx, `
SELECT d.name,
       COALESCE((
           SELECT b.list_key FROM dns_queries b
           WHERE b.name = d.name AND b.verdict = 'blocked' AND `+where+`
           GROUP BY b.list_key
           ORDER BY count(*) DESC, b.list_key ASC
           LIMIT 1
       ), ''),
       count(*)
FROM dns_queries d
WHERE `+where+` AND d.verdict = 'blocked'
GROUP BY d.name ORDER BY count(*) DESC, d.name LIMIT ?`, full...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DNSNameCount{}
	for rows.Next() {
		var n DNSNameCount
		if err := rows.Scan(&n.Name, &n.ListKey, &n.Count); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Count is how many raw rows are stored, for the Protect screen's log card.
func (r DNSRepo) Count(ctx context.Context) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM dns_queries`).Scan(&n)
	return n, err
}

// Rollup folds [from, to) into dns_1h under the hour `from` starts. ts is that
// hour's start, truncated here rather than trusted from the caller (P15): a
// first tick after a restart, or a catch-up pass, hands in a window that
// begins mid-hour, and a ts of 10:17 would be a mark nothing else in the table
// can be grouped with. Running the same hour twice — which is what a restart
// does — replaces the row rather than adding to it, so a rollup is safe to
// repeat.
func (r DNSRepo) Rollup(ctx context.Context, from, to time.Time) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO dns_1h (device_id, ts, name, count, blocked)
SELECT COALESCE(device_id, 0), ?, name, count(*), COALESCE(sum(verdict = 'blocked'), 0)
FROM dns_queries WHERE at >= ? AND at < ?
GROUP BY COALESCE(device_id, 0), name
ON CONFLICT(device_id, ts, name) DO UPDATE SET count = excluded.count, blocked = excluded.blocked`,
		from.Truncate(time.Hour).Unix(), from.Unix(), to.Unix())
	return err
}

// dnsPruneChunk bounds ONE delete statement, for the same reason
// engine.maxBatch bounds one insert transaction: store.Open keeps a single
// SQLite connection, so a delete of a whole retention window would hold it —
// and every reader behind it — for the length of the statement. A household
// can make that window enormous with one control: lowering the Protect
// screen's retention from seven days to one makes the next hourly prune
// delete six sevenths of the table. Retention's prunes (retention.go) keep to
// it too. A variable rather than a const so the test can drive the loop with
// a handful of rows.
var dnsPruneChunk = 5000

// pruneChunked deletes rows whose time column is past the cutoff, a chunk at
// a time, until nothing is left.
func pruneChunked(ctx context.Context, db *sql.DB, table, column string, before time.Time) error {
	return deleteChunked(ctx, db, table, column+" < ?", before.Unix())
}

// deleteChunked deletes the rows of table that match where, a chunk at a
// time, until nothing is left. Between chunks the connection is free: the
// flush, the poller and every screen read can slip in. The chunk is selected
// by rowid because every table it serves is a rowid table.
func deleteChunked(ctx context.Context, db *sql.DB, table, where string, args ...any) error {
	q := fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s WHERE %s LIMIT %d)`,
		table, table, where, dnsPruneChunk)
	for {
		res, err := db.ExecContext(ctx, q, args...)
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

func (r DNSRepo) pruneBefore(ctx context.Context, table, column string, before time.Time) error {
	return pruneChunked(ctx, r.db, table, column, before)
}

// EarliestQuery is the oldest raw lookup on record, for the lookup rollup's
// first mark (P6): an upgrading household has seven days of unfolded rows.
func (r DNSRepo) EarliestQuery(ctx context.Context) (time.Time, bool, error) {
	return earliest(ctx, r.db, `SELECT min(at) FROM dns_queries`)
}

// PruneRaw drops raw rows older than the retention setting (default 7 days).
func (r DNSRepo) PruneRaw(ctx context.Context, before time.Time) error {
	return r.pruneBefore(ctx, "dns_queries", "at", before)
}

// PruneRollups drops rollup rows older than theirs (default 90 days).
func (r DNSRepo) PruneRollups(ctx context.Context, before time.Time) error {
	return r.pruneBefore(ctx, "dns_1h", "ts", before)
}

// DNSRollupsForTest sums dns_1h by name. M3a writes this table and never
// reads it — M3b's top destinations is its first reader — so this exists so
// the rollup can be proved from outside the package rather than by trusting
// the INSERT.
func (s *Store) DNSRollupsForTest(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, sum(count) FROM dns_1h GROUP BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		out[name] = n
	}
	return out, rows.Err()
}

// DropDNSRollupForTest removes the rollup table, so a caller outside this
// package can prove what the hourly tick does when the fold fails and
// retention still has work to do. Test-only, like DNSRollupsForTest above; a
// closed store would fail every statement, which is not the case under test.
func (s *Store) DropDNSRollupForTest(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DROP TABLE dns_1h`)
	return err
}

// DeleteAll empties both tables. Switching the log off deletes what is
// stored (D3), and it must delete the rollup too — a household that turned
// the log off has not agreed to keep a year of hourly counts.
func (r DNSRepo) DeleteAll(ctx context.Context) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM dns_queries`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dns_1h`); err != nil {
		return err
	}
	return tx.Commit()
}
