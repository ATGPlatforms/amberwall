package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Retention (launch-safety spec S2). Nothing deleted events, alarms or audit
// entries, and a host on the LAN can make Amberwall write the first two with
// forged log lines. maintenance prunes all three every hour. The values are
// fixed, not settings [decisions DS3].
const (
	eventsMaxAge = 90 * 24 * time.Hour
	alarmsMaxAge = 90 * 24 * time.Hour
	auditMaxAge  = 365 * 24 * time.Hour
)

// eventsMaxRows and auditMaxRows are the most rows each table keeps, the
// newest. Variables rather than consts, so a test can reach the cap with a
// handful of rows.
var (
	eventsMaxRows = 200_000
	auditMaxRows  = 100_000
)

// Prune deletes the events older than 90 days at now, then the oldest past
// the newest 200 000.
func (r EventsRepo) Prune(ctx context.Context, now time.Time) error {
	if err := pruneOlder(ctx, r.db, "events", now.Add(-eventsMaxAge)); err != nil {
		return err
	}
	return pruneOverCap(ctx, r.db, "events", eventsMaxRows)
}

// Prune deletes the audit entries older than 365 days at now, then the
// oldest past the newest 100 000.
func (r AuditRepo) Prune(ctx context.Context, now time.Time) error {
	if err := pruneOlder(ctx, r.db, "audit_log", now.Add(-auditMaxAge)); err != nil {
		return err
	}
	return pruneOverCap(ctx, r.db, "audit_log", auditMaxRows)
}

// Prune deletes the alarms that are not "new" and are older than 90 days at
// now. It keeps the acknowledged alarms of the four types raised with
// RaiseUnlessSeen, unless their key is retired: such an alarm is what stops
// its cause from being raised, and pushed, again.
func (r AlarmsRepo) Prune(ctx context.Context, now time.Time) error {
	return deleteChunked(ctx, r.db, "alarms", `state != 'new' AND at < ? AND NOT (state = 'acknowledged'
  AND type IN ('config_drift', 'unfinished_changes', 'update_available', 'router_identity_unconfirmed')
  AND substr(dedupe_key, 1, ?) != ?)`,
		now.Add(-alarmsMaxAge).Unix(), len(retiredKeyPrefix), retiredKeyPrefix)
}

// pruneOlder deletes the rows of table written before cutoff. Rows are
// written with time.Now() (events.go, audit.go), so rowid order is time
// order: the old rows end at the first row written at or after cutoff.
// Finding it reads only the old rows, though the table has no index on at.
func pruneOlder(ctx context.Context, db *sql.DB, table string, cutoff time.Time) error {
	var end int64
	err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT rowid FROM %s WHERE at >= ? ORDER BY rowid LIMIT 1`, table),
		cutoff.Unix()).Scan(&end)
	if errors.Is(err, sql.ErrNoRows) { // every row is old
		err = db.QueryRowContext(ctx, fmt.Sprintf(`SELECT ifnull(max(rowid), 0) + 1 FROM %s`, table)).Scan(&end)
	}
	if err != nil {
		return err
	}
	return deleteChunked(ctx, db, table, "rowid < ?", end)
}

// pruneOverCap deletes the oldest rows of table past the newest keep. Rows
// go only from the oldest end, so the rowids left have no gaps, and the
// newest keep are those within keep of the largest.
func pruneOverCap(ctx context.Context, db *sql.DB, table string, keep int) error {
	var newest int64
	if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT ifnull(max(rowid), 0) FROM %s`, table)).Scan(&newest); err != nil {
		return err
	}
	return deleteChunked(ctx, db, table, "rowid <= ?", newest-int64(keep))
}
