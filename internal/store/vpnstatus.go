package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// PeerStatus is what the router last said about one peer.
//
// Status only. Who the peers are, what they may reach and what they are
// called all live in the intent document, which is the single source of
// truth; this row holds the router's own observations and nothing else, so
// the poller can overwrite it wholesale without ever disagreeing with the
// configuration (M4b spec §8).
type PeerStatus struct {
	PublicKey       string
	PeerKey         string    // the intent key
	LastHandshake   time.Time // zero means never
	RX, TX          int64
	EndpointAddress string
	UpdatedAt       time.Time
}

// VPNStatusRepo reads and writes vpn_peer_status.
type VPNStatusRepo struct{ db *sql.DB }

// Upsert records one peer's status. LastHandshake never moves backwards, the
// same rule UpsertSeen follows for last_seen and for the same reason: a poll
// can be older than the row already stored, and a plain SET would wind a
// handshake that has happened into the past. rx/tx and the endpoint are not
// guarded — they are observations of right now, so the newest poll always
// wins them.
//
// last_handshake is NOT NULL DEFAULT 0, so SQLite's MAX(NULL, x) = NULL
// footgun cannot fire. One statement, and updated_at always takes the new
// poll's time: it says when the router last spoke, not when the peer did.
func (r VPNStatusRepo) Upsert(ctx context.Context, s PeerStatus) error {
	// A zero LastHandshake binds as 0, the column's "never" (spec §8), not
	// the first second of the year 1 that a bare .Unix() on a zero time
	// produces. nullTime (routerlists.go) does the same job where the column
	// is nullable; this one is NOT NULL, so it binds 0 instead of NULL.
	hs := int64(0)
	if !s.LastHandshake.IsZero() {
		hs = s.LastHandshake.Unix()
	}
	// On conflict the row becomes exactly what the router last said, with
	// one guarded column. peer_key follows the newest observation too: a
	// peer's (public_key, peer_key) pairing is fixed for its lifetime, so
	// the same public key arriving under a different intent key means a bad
	// parse or a hand-edited router, and this table's contract is to record
	// what the router last said rather than to validate it — trusting the
	// newest read self-heals on the next good poll, where freezing the first
	// value would let one bad parse stick forever.
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO vpn_peer_status (public_key, peer_key, last_handshake, rx, tx, endpoint_address, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(public_key) DO UPDATE SET
		   peer_key = excluded.peer_key,
		   last_handshake = MAX(last_handshake, excluded.last_handshake),
		   rx = excluded.rx,
		   tx = excluded.tx,
		   endpoint_address = excluded.endpoint_address,
		   updated_at = excluded.updated_at`,
		s.PublicKey, s.PeerKey, hs, s.RX, s.TX, s.EndpointAddress, s.UpdatedAt.Unix())
	return err
}

// List returns every recorded status keyed by public key.
func (r VPNStatusRepo) List(ctx context.Context) (map[string]PeerStatus, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT public_key, peer_key, last_handshake, rx, tx, endpoint_address, updated_at FROM vpn_peer_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]PeerStatus)
	for rows.Next() {
		var s PeerStatus
		var hs, at int64
		if err := rows.Scan(&s.PublicKey, &s.PeerKey, &hs, &s.RX, &s.TX, &s.EndpointAddress, &at); err != nil {
			return nil, err
		}
		// 0 stores "never", and reads back as a zero time rather than 1970,
		// so a caller's IsZero check means what the struct comment says.
		if hs != 0 {
			s.LastHandshake = time.Unix(hs, 0).UTC()
		}
		s.UpdatedAt = time.Unix(at, 0).UTC()
		out[s.PublicKey] = s
	}
	return out, rows.Err()
}

// DeleteMissing removes rows whose public key is not in keep. It is how a
// removed peer's status leaves the table. An empty keep removes every row —
// the router reports no peers, so the table should hold none — which is why
// the placeholder list is built rather than interpolated: "NOT IN ()" is a
// syntax error, and a fallback to matching nothing would strand the rows.
func (r VPNStatusRepo) DeleteMissing(ctx context.Context, keep []string) error {
	if len(keep) == 0 {
		_, err := r.db.ExecContext(ctx, `DELETE FROM vpn_peer_status`)
		return err
	}
	placeholders := strings.Repeat("?,", len(keep))
	args := make([]any, len(keep))
	for i, k := range keep {
		args[i] = k
	}
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM vpn_peer_status WHERE public_key NOT IN (`+placeholders[:len(placeholders)-1]+`)`,
		args...)
	return err
}
