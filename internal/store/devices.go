package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Device is one network client, keyed by MAC (master §8.3). A device whose
// MergedInto is set is an alias: observations for its MAC are attributed to
// the target device (M1 design §5, minimal manual merge).
type Device struct {
	ID               int64
	MAC              string
	Name             string
	Icon             string
	Vendor           string
	Hostname         string
	GroupID          *int64
	FirstSeen        time.Time
	LastSeen         time.Time
	Online           bool
	Randomized       bool
	MergedInto       *int64
	Notes            string
	NotifyPresence   bool
	PresenceOnlineS  *int
	PresenceOfflineS *int
}

// SeenDevice is one observation of a MAC, ready to upsert.
type SeenDevice struct {
	MAC        string
	Hostname   string
	Vendor     string
	Randomized bool
	At         time.Time
}

// DeviceFilter narrows List.
type DeviceFilter struct {
	Online        *bool
	NewSince      time.Time
	GroupID       *int64
	IncludeMerged bool
	Query         string
}

// DevicesRepo stores devices and their observation-derived state.
type DevicesRepo struct {
	db *sql.DB
}

const deviceCols = `id, mac, name, icon, vendor, hostname, group_id, first_seen, last_seen,
	online, randomized, merged_into, notes, notify_presence, presence_online_s, presence_offline_s`

type deviceScanner interface{ Scan(dest ...any) error }

func scanDevice(row deviceScanner) (Device, error) {
	var d Device
	var first, last int64
	var group, merged sql.NullInt64
	var onS, offS sql.NullInt64
	err := row.Scan(&d.ID, &d.MAC, &d.Name, &d.Icon, &d.Vendor, &d.Hostname, &group, &first, &last,
		&d.Online, &d.Randomized, &merged, &d.Notes, &d.NotifyPresence, &onS, &offS)
	if err != nil {
		return Device{}, err
	}
	d.FirstSeen, d.LastSeen = time.Unix(first, 0).UTC(), time.Unix(last, 0).UTC()
	if group.Valid {
		d.GroupID = &group.Int64
	}
	if merged.Valid {
		d.MergedInto = &merged.Int64
	}
	if onS.Valid {
		v := int(onS.Int64)
		d.PresenceOnlineS = &v
	}
	if offS.Valid {
		v := int(offS.Int64)
		d.PresenceOfflineS = &v
	}
	return d, nil
}

// Get returns the device with id.
func (r DevicesRepo) Get(ctx context.Context, id int64) (Device, bool, error) {
	d, err := scanDevice(r.db.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, err
	}
	return d, true, nil
}

// GetByMAC returns the device with the given (canonical, upper-case) MAC.
func (r DevicesRepo) GetByMAC(ctx context.Context, mac string) (Device, bool, error) {
	d, err := scanDevice(r.db.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE mac = ?`, mac))
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, err
	}
	return d, true, nil
}

// UpsertSeen records one observation of a MAC. New MACs create a device
// (created=true). Known MACs update last_seen and, when the observation
// carries one, the hostname; if the device is merged, the merge target is
// updated and returned instead (design §5: observations for B's MAC
// attribute to A). Callers pass canonical MACs (engine normalises).
func (r DevicesRepo) UpsertSeen(ctx context.Context, sd SeenDevice) (Device, bool, error) {
	existing, ok, err := r.GetByMAC(ctx, sd.MAC)
	if err != nil {
		return Device{}, false, err
	}
	if ok {
		target := existing
		if existing.MergedInto != nil {
			t, tok, err := r.Get(ctx, *existing.MergedInto)
			if err != nil {
				return Device{}, false, err
			}
			if tok {
				target = t
			}
		}
		host := sd.Hostname
		if host == "" {
			host = target.Hostname
		}
		// last_seen is the clock the offline sweep measures from, and this
		// sighting may be older than the one already recorded: a lease
		// carries the router's own last-seen, which is not presence (see
		// collect.Lease). A plain SET would wind a present device back by up
		// to half a lease and Tick would flap it offline, so the column takes
		// the later of the two — and the returned Device reports that same
		// value rather than the one that lost.
		if _, err := r.db.ExecContext(ctx,
			`UPDATE devices SET last_seen = MAX(last_seen, ?), hostname = ? WHERE id = ?`, sd.At.Unix(), host, target.ID); err != nil {
			return Device{}, false, err
		}
		seen := sd.At.UTC()
		if target.LastSeen.Unix() >= seen.Unix() {
			seen = target.LastSeen
		}
		target.LastSeen = seen
		// The caller acts on this Device — presence.go puts its hostname into
		// the device_online alarm and the devices SSE event — so it carries
		// the hostname the UPDATE above just wrote, not the one the row held.
		target.Hostname = host
		return target, false, nil
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO devices (mac, vendor, hostname, first_seen, last_seen, randomized) VALUES (?, ?, ?, ?, ?, ?)`,
		sd.MAC, sd.Vendor, sd.Hostname, sd.At.Unix(), sd.At.Unix(), boolInt(sd.Randomized))
	if err != nil {
		return Device{}, false, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Device{}, false, err
	}
	return Device{ID: id, MAC: sd.MAC, Vendor: sd.Vendor, Hostname: sd.Hostname,
		FirstSeen: sd.At.UTC(), LastSeen: sd.At.UTC(), Randomized: sd.Randomized}, true, nil
}

// List returns devices matching f, most recently seen first. Merged aliases
// are hidden unless IncludeMerged is set.
func (r DevicesRepo) List(ctx context.Context, f DeviceFilter) ([]Device, error) {
	q := `SELECT ` + deviceCols + ` FROM devices WHERE 1=1`
	var args []any
	if !f.IncludeMerged {
		q += ` AND merged_into IS NULL`
	}
	if f.Online != nil {
		q += ` AND online = ?`
		args = append(args, boolInt(*f.Online))
	}
	if !f.NewSince.IsZero() {
		q += ` AND first_seen >= ?`
		args = append(args, f.NewSince.Unix())
	}
	if f.GroupID != nil {
		q += ` AND group_id = ?`
		args = append(args, *f.GroupID)
	}
	if f.Query != "" {
		q += ` AND (name LIKE ? ESCAPE '\' OR hostname LIKE ? ESCAPE '\' OR mac LIKE ? ESCAPE '\')`
		pat := "%" + escapeLike(f.Query) + "%"
		args = append(args, pat, pat, pat)
	}
	q += ` ORDER BY last_seen DESC, id`
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Rename sets the user-visible name.
func (r DevicesRepo) Rename(ctx context.Context, id int64, name string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE devices SET name = ? WHERE id = ?`, name, id)
	return err
}

// SetGroup assigns (or clears, with nil) the device's group.
func (r DevicesRepo) SetGroup(ctx context.Context, id int64, groupID *int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE devices SET group_id = ? WHERE id = ?`, nullInt64(groupID), id)
	return err
}

// SetNotifyPresence toggles per-device presence notifications (design §5).
func (r DevicesRepo) SetNotifyPresence(ctx context.Context, id int64, on bool) error {
	_, err := r.db.ExecContext(ctx, `UPDATE devices SET notify_presence = ? WHERE id = ?`, boolInt(on), id)
	return err
}

// SetNotes replaces the free-form notes.
func (r DevicesRepo) SetNotes(ctx context.Context, id int64, notes string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE devices SET notes = ? WHERE id = ?`, notes, id)
	return err
}

// SetPresenceWindows overrides (nil = default) the per-device presence windows.
func (r DevicesRepo) SetPresenceWindows(ctx context.Context, id int64, onlineS, offlineS *int) error {
	var on, off any
	if onlineS != nil {
		on = *onlineS
	}
	if offlineS != nil {
		off = *offlineS
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE devices SET presence_online_s = ?, presence_offline_s = ? WHERE id = ?`, on, off, id)
	return err
}

// SetOnline flips the online flag.
func (r DevicesRepo) SetOnline(ctx context.Context, id int64, online bool) error {
	_, err := r.db.ExecContext(ctx, `UPDATE devices SET online = ? WHERE id = ?`, boolInt(online), id)
	return err
}

// Counts returns online and total device counts (merged aliases excluded).
func (r DevicesRepo) Counts(ctx context.Context) (online, total int, err error) {
	err = r.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(online), 0), COUNT(*) FROM devices WHERE merged_into IS NULL`).Scan(&online, &total)
	return online, total, err
}

// WifiState is a device's latest Wi-Fi association details (master §8.7
// wifi_state; one row per device — presence history lives elsewhere).
type WifiState struct {
	SSID   string    `json:"ssid"`
	Iface  string    `json:"iface"`
	Signal int       `json:"signal"`
	TxRate string    `json:"txRate"`
	RxRate string    `json:"rxRate"`
	SeenAt time.Time `json:"seenAt"`
}

// IPRange is one time-bounded device→IP claim (master §8.3: Amberwall's own
// mapping is the source of truth; spike S4).
type IPRange struct {
	IP        string     `json:"ip"`
	ValidFrom time.Time  `json:"validFrom"`
	ValidTo   *time.Time `json:"validTo"`
}

// Merge marks id as an alias of into. Chains are refused: neither side may
// already be merged (M1 design §5, minimal manual merge).
//
// All of it runs in one transaction, which is the point rather than a
// precaution. Open holds a single connection (SetMaxOpenConns(1)), so any one
// statement is serialised — but the connection goes back to the pool BETWEEN
// statements, so two concurrent merges could each read a world in which their
// own checks passed and then both write, building the chain those checks
// exist to refuse. Holding the connection for the whole sequence is what
// makes the check and the write one decision. Same reasoning as RecordIP
// above, reached the same way: by a review, not by a failure.
func (r DevicesRepo) Merge(ctx context.Context, id, into int64) error {
	if id == into {
		return errors.New("store: cannot merge a device into itself")
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	a, okA, err := txDevice(ctx, tx, id)
	if err != nil {
		return err
	}
	b, okB, err := txDevice(ctx, tx, into)
	if err != nil {
		return err
	}
	if !okA || !okB {
		return errors.New("store: merge: no such device")
	}
	if a.MergedInto != nil || b.MergedInto != nil {
		return errors.New("store: merge chains are not allowed — unmerge first")
	}
	// And id must not already have aliases of its own. The checks above catch
	// a row that is already somebody's alias; they do not catch a row that is
	// somebody's TARGET. Without this, Merge(A2, A) followed by Merge(A, S)
	// builds A2 -> A -> S, and Aliases(S) — which selects one level — never
	// sees A2. internal/reconcile depends on that one-level invariant to
	// pause, schedule and scope every one of a device's addresses.
	var chained int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM devices WHERE merged_into = ?`, id).Scan(&chained); err != nil {
		return err
	}
	if chained > 0 {
		return errors.New("store: that device has aliases of its own — unmerge them first")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET merged_into = ? WHERE id = ?`, into, id); err != nil {
		return err
	}
	return tx.Commit()
}

// txDevice is Get against an open transaction. Get itself reads r.db, which
// inside a transaction would block on the one connection the transaction is
// holding — a deadlock, not a wrong answer, so it would hang rather than fail
// a test loudly.
func txDevice(ctx context.Context, tx *sql.Tx, id int64) (Device, bool, error) {
	d, err := scanDevice(tx.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, err
	}
	return d, true, nil
}

// Unmerge clears an alias.
func (r DevicesRepo) Unmerge(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE devices SET merged_into = NULL WHERE id = ?`, id)
	return err
}

// Aliases returns every device merged INTO id, not including id itself.
// Merging says two rows are one physical device; it does not replace one
// MAC with another, and spike S10 confirmed a laptop can hold several
// permanently valid MACs at once, one per SSID.
//
// Ordered by id so the answer is stable across calls: the keys minted from it
// are written into the intent and never change afterwards, so two calls that
// disagreed about the order would mint them in a different order and the
// second save would look like a change nobody made.
//
// This answers ONE level, and that is now true of the data as well as of the
// write path. Merge refuses to build a chain (the guard above), and a
// database written before that guard existed can hold A2 -> A -> S, which
// this query — merged_into = S — answers without A2. flattenMergeChains
// repairs exactly that from Open, before anything reads an alias: it walks
// each row towards whichever row has no merged_into of its own, as far as
// mergeChainMaxDepth allows, and rewrites the alias to the root it reached.
//
// The repair is not instantaneous, and does not need to be. A merge happens
// through Merge, which cannot build a chain, so a chain can only arrive by
// some future bug writing one between two Opens; the next start flattens it —
// all of it, unless it is longer than one pass walks, in which case each start
// takes another bite and any residue is named in the log rather than left
// silent. Everything between those two starts is the bug's, not this query's.
//
// A CYCLE is not repaired at all, and that is deliberate. No row in one has a
// root, so flattenMergeChains has nowhere to point an alias and leaves the
// rows exactly as it found them — this query keeps answering one level of a
// cycle until somebody unmerges a row. The alternative was a walk that never
// terminates on such a database, and a daemon that never starts.
func (r DevicesRepo) Aliases(ctx context.Context, id int64) ([]Device, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE merged_into = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MergedTarget returns the row a device write is really about: a device that
// is not an alias answers with itself, and one that is answers with the device
// it is merged into.
//
// It exists because merging says two rows are one physical device, and a
// pause, a bedtime and a rule scope are facts about the DEVICE rather than
// about one of the ways it connects: a caller that acts on an alias row
// directly acts on one MAC, which is one SSID, which is how a paused device
// rejoins unpaused.
//
// ONE hop, deliberately, and that is not the same question as the end of the
// chain: Merge refuses to build a chain, so a row written through it is one
// hop from its target, and a deeper row could only come from a database
// written before that guard — which Open flattens before anything reads an
// alias (see Aliases). One hop terminates there by construction, including in
// the cyclic case the repair deliberately leaves alone.
func (r DevicesRepo) MergedTarget(ctx context.Context, d Device) (Device, bool, error) {
	if d.MergedInto == nil {
		return d, true, nil
	}
	return r.Get(ctx, *d.MergedInto)
}

// RecordIP maintains device_ips: closes stale claims (this device on another
// IP, another device on this IP) and opens one for (id, ip) if none is open.
// The three statements run in one transaction (P20): store.Open keeps a
// single SQLite connection (SetMaxOpenConns(1), store.go) and this is its
// only writer, so nothing else can interleave between them — but a failure
// partway through must still not commit a partial update (the second
// statement's close applied while the third statement's open never lands),
// which only a transaction guarantees.
func (r DevicesRepo) RecordIP(ctx context.Context, id int64, ip string, at time.Time) error {
	ts := at.Unix()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`UPDATE device_ips SET valid_to = ? WHERE device_id = ? AND valid_to IS NULL AND ip != ?`, ts, id, ip); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE device_ips SET valid_to = ? WHERE ip = ? AND valid_to IS NULL AND device_id != ?`, ts, ip, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO device_ips (device_id, ip, valid_from)
SELECT ?, ?, ?
WHERE NOT EXISTS (SELECT 1 FROM device_ips WHERE device_id = ? AND ip = ? AND valid_to IS NULL)`,
		id, ip, ts, id, ip); err != nil {
		return err
	}
	return tx.Commit()
}

// IPs returns the device's IP history, oldest first.
func (r DevicesRepo) IPs(ctx context.Context, id int64) ([]IPRange, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT ip, valid_from, valid_to FROM device_ips WHERE device_id = ? ORDER BY valid_from, ip`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IPRange
	for rows.Next() {
		var ipr IPRange
		var from int64
		var to sql.NullInt64
		if err := rows.Scan(&ipr.IP, &from, &to); err != nil {
			return nil, err
		}
		ipr.ValidFrom = time.Unix(from, 0).UTC()
		if to.Valid {
			t := time.Unix(to.Int64, 0).UTC()
			ipr.ValidTo = &t
		}
		out = append(out, ipr)
	}
	return out, rows.Err()
}

// CurrentIP is the address this device holds now — the open row in
// device_ips — or ("", false, nil) when it holds none. This is the only
// place that knows which network a device is really on.
//
// RecordIP keeps at most one open row per device (it closes every other one
// in the same transaction), so the ORDER BY is belt and braces rather than a
// tie-break that matters: it only makes the answer deterministic if a row
// ever escaped that invariant.
//
// A merged alias is a caveat worth knowing: after a merge, UpsertSeen
// attributes observations of the alias's MAC to the TARGET device, so
// RecordIP is only ever called with the target's id and the alias's own open
// row stops moving. CurrentIP(alias) is therefore the address that MAC was
// last seen on before the merge, which is still the right network for it —
// spike S10 found the two MACs are one per SSID and each stays on its own
// network — and ("", false, nil) for an alias merged before anything recorded
// one, which AllocateAddress reads as "fall back to the main network".
func (r DevicesRepo) CurrentIP(ctx context.Context, id int64) (string, bool, error) {
	var ip string
	err := r.db.QueryRowContext(ctx, `
SELECT ip FROM device_ips
WHERE device_id = ? AND valid_to IS NULL
ORDER BY valid_from DESC, ip LIMIT 1`, id).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return ip, true, nil
}

// OwnerOfIPAt is the query-log's attribution (spec §6): the device that held
// this address at that moment — a device_ips range whose valid_from is at or
// before it and whose valid_to is null or at or after it. The newest such
// range wins, so a lease that changed hands on the exact second is credited
// to whoever took it.
func (r DevicesRepo) OwnerOfIPAt(ctx context.Context, ip string, at time.Time) (int64, bool, error) {
	ts := at.Unix()
	var id int64
	err := r.db.QueryRowContext(ctx, `
SELECT device_id FROM device_ips
WHERE ip = ? AND valid_from <= ? AND (valid_to IS NULL OR valid_to >= ?)
ORDER BY valid_from DESC LIMIT 1`, ip, ts, ts).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// UpsertWifi replaces the device's latest Wi-Fi state.
func (r DevicesRepo) UpsertWifi(ctx context.Context, id int64, w WifiState) error {
	_, err := r.db.ExecContext(ctx, `
INSERT INTO wifi_state (device_id, ssid, iface, signal, tx_rate, rx_rate, seen_at) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(device_id) DO UPDATE SET ssid = excluded.ssid, iface = excluded.iface, signal = excluded.signal,
	tx_rate = excluded.tx_rate, rx_rate = excluded.rx_rate, seen_at = excluded.seen_at`,
		id, w.SSID, w.Iface, w.Signal, w.TxRate, w.RxRate, w.SeenAt.Unix())
	return err
}

// Wifi returns the device's latest Wi-Fi state.
func (r DevicesRepo) Wifi(ctx context.Context, id int64) (WifiState, bool, error) {
	var w WifiState
	var seen int64
	err := r.db.QueryRowContext(ctx,
		`SELECT ssid, iface, signal, tx_rate, rx_rate, seen_at FROM wifi_state WHERE device_id = ?`, id).
		Scan(&w.SSID, &w.Iface, &w.Signal, &w.TxRate, &w.RxRate, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return WifiState{}, false, nil
	}
	if err != nil {
		return WifiState{}, false, err
	}
	w.SeenAt = time.Unix(seen, 0).UTC()
	return w, true, nil
}

// WifiStation is a device seen on Wi-Fi: its ID, the name the Devices screen
// shows for it (its name, else its hostname, else its MAC, so never empty),
// and the router's interface it was last seen on.
type WifiStation struct {
	ID    int64
	Name  string
	Iface string
}

// OnWifiSince is every device whose Wi-Fi row was seen at or after since, in
// no set order. wifi_state rows are never cleared, so since is what keeps a
// device that has left from being named (M5c spec §4.4). A merged device is
// left out: what is seen of it lands on the device it was merged into
// (UpsertSeen), and the Devices screen does not list it.
func (r DevicesRepo) OnWifiSince(ctx context.Context, since time.Time) ([]WifiStation, error) {
	rows, err := r.db.QueryContext(ctx, `
SELECT d.id, d.name, d.hostname, d.mac, w.iface FROM wifi_state w JOIN devices d ON d.id = w.device_id
WHERE d.merged_into IS NULL AND w.seen_at >= ?`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WifiStation
	for rows.Next() {
		var s WifiStation
		var name, hostname, mac string
		if err := rows.Scan(&s.ID, &name, &hostname, &mac, &s.Iface); err != nil {
			return nil, err
		}
		switch {
		case name != "":
			s.Name = name
		case hostname != "":
			s.Name = hostname
		default:
			s.Name = mac
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DropWifiStateForTest removes the Wi-Fi table, so a caller outside this
// package can prove what the review does when the devices on Wi-Fi cannot be
// read. Test-only, like DropDNSRollupForTest.
func (s *Store) DropWifiStateForTest(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DROP TABLE wifi_state`)
	return err
}
