package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NewAlarm is the input to Raise.
type NewAlarm struct {
	Type      string
	DedupeKey string
	DeviceID  *int64
	At        time.Time
	Payload   any
}

// Alarm is a raised alarm (states: new → acknowledged → archived; M1 exposes
// ack only, master §8.6).
type Alarm struct {
	ID        int64           `json:"id"`
	Type      string          `json:"type"`
	At        time.Time       `json:"at"`
	State     string          `json:"state"`
	DedupeKey string          `json:"dedupeKey"`
	DeviceID  *int64          `json:"deviceId"`
	Payload   json.RawMessage `json:"payload"`
}

// AlarmFilter narrows List.
type AlarmFilter struct {
	State    string
	Type     string
	DeviceID *int64
	Limit    int
	BeforeID int64
}

// AlarmsRepo stores alarms with master §8.6 dedupe semantics: a raise is
// suppressed while an alarm with the same (type, dedupe_key) is still "new".
// The alarms re-evaluated at every check use RaiseUnlessSeen and
// RetireExcept instead (M5c spec §5.1), so their acknowledgement lasts until
// the cause changes.
type AlarmsRepo struct {
	db *sql.DB
}

// Raise inserts the alarm unless an open duplicate exists; raised reports
// whether it was inserted.
func (r AlarmsRepo) Raise(ctx context.Context, a NewAlarm) (Alarm, bool, error) {
	return r.insertUnless(ctx, a, `state = 'new'`)
}

// RaiseUnlessSeen inserts the alarm unless an alarm with the same type and
// dedupe key is "new" or "acknowledged"; raised reports whether it was
// inserted. It is for the alarms re-evaluated at every check, whose
// acknowledgement lasts until the cause changes (M5c spec §5.1). An alarm
// raised once per event keeps Raise: this would swallow its genuine repeats.
// Prune keeps the acknowledged alarms of the four types raised here, and
// names each one: a new type raised here must be added to Prune's list.
func (r AlarmsRepo) RaiseUnlessSeen(ctx context.Context, a NewAlarm) (Alarm, bool, error) {
	return r.insertUnless(ctx, a, `state IN ('new', 'acknowledged')`)
}

// retiredKeyPrefix begins the dedupe key of every alarm RetireExcept has
// retired, so the API shows "retired:" and then the key the alarm had. No
// live key begins with it: config_drift and unfinished_changes are keyed by
// a hex digest, update_available by "update_available:<version>" and
// router_identity_unconfirmed by "<cause>:<fingerprint>", whose causes are
// fixed words and never "retired", and a type that later joins them must
// keep to keys that do not begin with it either. So a retired alarm never
// matches a raise again.
const retiredKeyPrefix = "retired:"

// Retired reports whether dedupeKey is one RetireExcept retired: the alarm
// under it is no longer open, though it stays "acknowledged".
func Retired(dedupeKey string) bool {
	return strings.HasPrefix(dedupeKey, retiredKeyPrefix)
}

// RetireExcept retires the alarms of alarmType whose dedupe key is not
// keepKey (M5c spec §5.1, ⚑1). It acknowledges each of them that is "new",
// then rewrites the key of each that is acknowledged to retiredKeyPrefix and
// the old key, so none can match a raise again: an acknowledged alarm under
// an old key would otherwise swallow the cause's return. Acknowledging first
// means every row that was "new" or "acknowledged" is retired. "archived"
// alarms are left alone, a key already retired is not retired twice, and an
// empty keepKey retires all of them. Acknowledging never pushes. It returns
// the number of "new" alarms it acknowledged.
func (r AlarmsRepo) RetireExcept(ctx context.Context, alarmType, keepKey string) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
UPDATE alarms SET state = 'acknowledged'
WHERE type = ? AND (? = '' OR dedupe_key != ?) AND state = 'new'`,
		alarmType, keepKey, keepKey)
	if err != nil {
		return 0, err
	}
	acked, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE alarms SET dedupe_key = ? || dedupe_key
WHERE type = ? AND (? = '' OR dedupe_key != ?) AND state = 'acknowledged'
  AND substr(dedupe_key, 1, ?) != ?`,
		retiredKeyPrefix, alarmType, keepKey, keepKey, len(retiredKeyPrefix), retiredKeyPrefix); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return acked, nil
}

// insertUnless inserts a as a "new" alarm unless an alarm with the same type
// and dedupe key matches seen, a condition on its state.
func (r AlarmsRepo) insertUnless(ctx context.Context, a NewAlarm, seen string) (Alarm, bool, error) {
	payload := []byte("{}")
	if a.Payload != nil {
		b, err := json.Marshal(a.Payload)
		if err != nil {
			return Alarm{}, false, err
		}
		payload = b
	}
	res, err := r.db.ExecContext(ctx, `
INSERT INTO alarms (type, at, state, dedupe_key, device_id, payload)
SELECT ?, ?, 'new', ?, ?, ?
WHERE NOT EXISTS (SELECT 1 FROM alarms WHERE type = ? AND dedupe_key = ? AND `+seen+`)`,
		a.Type, a.At.Unix(), a.DedupeKey, nullInt64(a.DeviceID), string(payload), a.Type, a.DedupeKey)
	if err != nil {
		return Alarm{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Alarm{}, false, err
	}
	if n == 0 {
		return Alarm{}, false, nil
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Alarm{}, false, err
	}
	return Alarm{ID: id, Type: a.Type, At: a.At.UTC(), State: "new", DedupeKey: a.DedupeKey,
		DeviceID: a.DeviceID, Payload: payload}, true, nil
}

func scanAlarm(sc interface{ Scan(...any) error }) (Alarm, error) {
	var a Alarm
	var at int64
	var device sql.NullInt64
	var payload string
	if err := sc.Scan(&a.ID, &a.Type, &at, &a.State, &a.DedupeKey, &device, &payload); err != nil {
		return Alarm{}, err
	}
	a.At = time.Unix(at, 0).UTC()
	if device.Valid {
		a.DeviceID = &device.Int64
	}
	a.Payload = json.RawMessage(payload)
	return a, nil
}

const alarmCols = `id, type, at, state, dedupe_key, device_id, payload`

// Get returns one alarm.
func (r AlarmsRepo) Get(ctx context.Context, id int64) (Alarm, bool, error) {
	a, err := scanAlarm(r.db.QueryRowContext(ctx, `SELECT `+alarmCols+` FROM alarms WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Alarm{}, false, nil
	}
	if err != nil {
		return Alarm{}, false, err
	}
	return a, true, nil
}

// List returns alarms matching f, newest first.
func (r AlarmsRepo) List(ctx context.Context, f AlarmFilter) ([]Alarm, error) {
	q := `SELECT ` + alarmCols + ` FROM alarms WHERE 1=1`
	var args []any
	if f.State != "" {
		q += ` AND state = ?`
		args = append(args, f.State)
	}
	if f.Type != "" {
		q += ` AND type = ?`
		args = append(args, f.Type)
	}
	if f.DeviceID != nil {
		q += ` AND device_id = ?`
		args = append(args, *f.DeviceID)
	}
	if f.BeforeID > 0 {
		q += ` AND id < ?`
		args = append(args, f.BeforeID)
	}
	q += ` ORDER BY id DESC`
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q += ` LIMIT ?`
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alarm
	for rows.Next() {
		a, err := scanAlarm(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Ack moves a "new" alarm to "acknowledged".
func (r AlarmsRepo) Ack(ctx context.Context, id int64) (Alarm, error) {
	if _, err := r.db.ExecContext(ctx,
		`UPDATE alarms SET state = 'acknowledged' WHERE id = ? AND state = 'new'`, id); err != nil {
		return Alarm{}, err
	}
	a, ok, err := r.Get(ctx, id)
	if err != nil {
		return Alarm{}, err
	}
	if !ok {
		return Alarm{}, fmt.Errorf("store: alarm %d: %w", id, ErrNotFound)
	}
	return a, nil
}

// AckOpen acknowledges the "new" alarm matching (type, dedupeKey), if any.
// The engine calls this for a paired state alarm (device_online/offline,
// wan_down/up) just before raising the counterpart, so that Raise's
// suppress-while-"new" dedupe rule can never silently swallow a later repeat
// of the same state (whole-branch review I1: master §8.6 says a paired
// state alarm acknowledges its open counterpart on raise; dedupe only
// suppresses repeats of the same state). Returns the number of rows
// acknowledged (0 if none were open — calling it with nothing to close is
// expected and not an error).
func (r AlarmsRepo) AckOpen(ctx context.Context, alarmType, dedupeKey string) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE alarms SET state = 'acknowledged' WHERE type = ? AND dedupe_key = ? AND state = 'new'`,
		alarmType, dedupeKey)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountNew counts un-acknowledged alarms.
func (r AlarmsRepo) CountNew(ctx context.Context) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alarms WHERE state = 'new'`).Scan(&n)
	return n, err
}
