package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Draft is the single pending change (spec §5: at most one).
type Draft struct {
	At          time.Time       `json:"at"`
	User        string          `json:"user"`
	Source      string          `json:"source"` // adopt-converge|finish|import|network|protect|reassert|rollback:<k>|rules|vpn
	BaseVersion int64           `json:"baseVersion"`
	Intent      json.RawMessage `json:"-"` // decrypted
}

// DraftsRepo stores the one draft.
type DraftsRepo struct {
	db     *sql.DB
	cipher *Cipher
}

// draftIntentLabel is the AAD label of drafts.intent_enc, shared with the
// migration 0004 re-encrypt sweep.
const draftIntentLabel = "drafts:intent_enc"

// Put replaces the draft. There is only ever the one row (id = 1), so the
// label binding the ciphertext to its column carries no id (decision P16).
func (r DraftsRepo) Put(ctx context.Context, d Draft) error {
	enc, err := r.cipher.SealAs(draftIntentLabel, string(d.Intent))
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `
INSERT INTO drafts (id, at, user, source, base_version, intent_enc) VALUES (1, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET at = excluded.at, user = excluded.user,
    source = excluded.source, base_version = excluded.base_version, intent_enc = excluded.intent_enc`,
		d.At.Unix(), d.User, d.Source, d.BaseVersion, enc)
	return err
}

// Get returns the draft, if any.
func (r DraftsRepo) Get(ctx context.Context) (Draft, bool, error) {
	var d Draft
	var at int64
	var enc string
	err := r.db.QueryRowContext(ctx,
		`SELECT at, user, source, base_version, intent_enc FROM drafts WHERE id = 1`).
		Scan(&at, &d.User, &d.Source, &d.BaseVersion, &enc)
	if errors.Is(err, sql.ErrNoRows) {
		return Draft{}, false, nil
	}
	if err != nil {
		return Draft{}, false, err
	}
	plain, err := r.cipher.OpenAs(draftIntentLabel, enc)
	if err != nil {
		return Draft{}, false, err
	}
	d.At = time.Unix(at, 0).UTC()
	d.Intent = json.RawMessage(plain)
	return d, true, nil
}

// Delete removes the draft (no error when absent).
func (r DraftsRepo) Delete(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM drafts WHERE id = 1`)
	return err
}
