package store

import (
	"context"
	"database/sql"
)

// settingCipherVersion records which envelope the sealed values in this
// database use, so the sweep runs once rather than on every open.
const settingCipherVersion = "store.cipher_version"

// reencryptV2 rewrites every sealed value into the v2, label-bound envelope in
// one transaction. It runs from Open, immediately after migrate(), because it
// needs the master key and a migration is only a SQL string.
//
// It is idempotent and interruption-safe: OpenAs reads both envelopes, so a
// crash halfway leaves a database where some values are v1 and some are v2 and
// everything still opens. Only the marker at the end makes the next Open skip
// it.
func reencryptV2(ctx context.Context, db *sql.DB, c *Cipher) error {
	var mark string
	_ = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingCipherVersion).Scan(&mark)
	if mark == "2" {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// settings.value — the secret keys are written through SetSecret and have
	// no _enc suffix, so they can only be found by trying to open each row. A
	// plain (non-secret) setting fails to authenticate and is skipped: GCM's
	// tag is what tells the two apart, not the key's name.
	if err := reseal(ctx, tx, c,
		`SELECT key, key, value FROM settings WHERE key != ?`,
		`UPDATE settings SET value = ? WHERE key = ?`,
		func(key string) string { return "settings:" + key }, settingCipherVersion); err != nil {
		return err
	}
	if err := reseal(ctx, tx, c,
		`SELECT id, id, totp_secret_enc FROM users WHERE totp_secret_enc IS NOT NULL AND totp_secret_enc != ''`,
		`UPDATE users SET totp_secret_enc = ? WHERE id = ?`,
		func(id string) string { return "users:totp_secret_enc:" + id }); err != nil {
		return err
	}
	for _, col := range []string{"intent_enc", "rendered_enc", "ops_enc", "export_enc"} {
		label := col
		if err := reseal(ctx, tx, c,
			`SELECT id, live_hash, `+col+` FROM versions WHERE `+col+` != ''`,
			`UPDATE versions SET `+col+` = ? WHERE id = ?`,
			func(h string) string { return versionLabel(label, h) }); err != nil {
			return err
		}
	}
	if err := reseal(ctx, tx, c,
		`SELECT id, id, intent_enc FROM drafts`,
		`UPDATE drafts SET intent_enc = ? WHERE id = ?`,
		func(string) string { return draftIntentLabel }); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, '2') ON CONFLICT(key) DO UPDATE SET value = '2'`, settingCipherVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// reseal re-encrypts one column: query yields (id, labelKey, ciphertext)
// triples, label turns labelKey into the AAD label, and update writes the new
// value back by id. The write is keyed on the id and not on the label key
// because a label key need not identify a row on its own — two versions can
// share a live_hash — and an UPDATE keyed on that would copy one row's
// plaintext over another's.
func reseal(ctx context.Context, tx *sql.Tx, c *Cipher, query, update string, label func(labelKey string) string, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	type row struct{ id, labelKey, enc string }
	var found []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.labelKey, &r.enc); err != nil {
			rows.Close()
			return err
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range found {
		plain, err := c.OpenAs(label(r.labelKey), r.enc)
		if err != nil {
			// Not a sealed value at all (a plain setting), or corrupt, or
			// written under a different master key. Rewriting it would destroy
			// the only copy, so it is left exactly as it is.
			continue
		}
		enc, err := c.SealAs(label(r.labelKey), plain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, update, enc, r.id); err != nil {
			return err
		}
	}
	return nil
}
