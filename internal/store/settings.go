package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// SettingsRepo is a string key/value table; Secret variants encrypt the value
// with the master-key Cipher before it touches disk.
type SettingsRepo struct {
	db     *sql.DB
	cipher *Cipher
}

// SettingUpdateCheckDaily is "1" once a household turned the daily RouterOS
// update check on (M4b spec §9), and "" — or simply absent — when it is off,
// which is the default: nothing contacts MikroTik until it is on. The engine's
// update check reads it and the API's settings routes write it, which is why
// it lives here and not in either package.
const SettingUpdateCheckDaily = "updates.check_daily"

// Get returns the value for key, reporting whether it exists.
func (r SettingsRepo) Get(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// Set inserts or replaces the value for key.
func (r SettingsRepo) Set(ctx context.Context, key, value string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Delete removes key (no error when absent).
func (r SettingsRepo) Delete(ctx context.Context, key string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// DeletePrefix removes every setting whose key starts with prefix (no error
// when none matches), secrets included: SetSecret stores a plain row under
// its key like any other setting, so a caller sweeping a namespace would
// otherwise leave the one credential in it behind.
//
// The prefix is matched literally — LIKE's own wildcards are escaped, and an
// empty prefix is a no-op rather than "every setting", so a caller that read
// the prefix out of the database cannot widen its own delete by accident.
func (r SettingsRepo) DeletePrefix(ctx context.Context, prefix string) error {
	if prefix == "" {
		return nil
	}
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM settings WHERE key LIKE ? ESCAPE '\'`, escapeLike(prefix)+"%")
	return err
}

// SetSecret encrypts value and stores it under key. The key is bound into the
// ciphertext as additional data, so a value moved to another settings row by
// editing the database no longer opens (decision P16).
func (r SettingsRepo) SetSecret(ctx context.Context, key, value string) error {
	enc, err := r.cipher.SealAs("settings:"+key, value)
	if err != nil {
		return err
	}
	return r.Set(ctx, key, enc)
}

// GetSecret returns the decrypted value. A decrypt failure returns the error
// with ok=false; callers that only check ok would otherwise read a corrupt or
// mislabelled secret as a missing one (M1 carry-forward, found while adding
// the AAD binding).
func (r SettingsRepo) GetSecret(ctx context.Context, key string) (string, bool, error) {
	enc, ok, err := r.Get(ctx, key)
	if err != nil || !ok {
		return "", ok, err
	}
	v, err := r.cipher.OpenAs("settings:"+key, enc)
	if err != nil {
		return "", true, fmt.Errorf("store: setting %q could not be decrypted: %w", key, err)
	}
	return v, true, nil
}

// DaysOr is a retention setting as an integer number of days: the stored
// value when it parses as an int of zero or more, else fallback. Zero is a
// real value here — "keep the daily table for ever" — which is why this is
// not the lookup log's own n > 0 rule.
func (r SettingsRepo) DaysOr(ctx context.Context, key string, fallback int) int {
	raw, ok, err := r.Get(ctx, key)
	if err != nil || !ok {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}
