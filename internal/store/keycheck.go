package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
)

// ErrKeyMismatch is Open's refusal of a master key that the database was not
// made with (launch-safety spec O8). Nothing is written before it is returned.
var ErrKeyMismatch = errors.New("store: the master key does not open this database")

// settingKeyCheck holds keyCheckPlain sealed under the master key, so that
// Open can tell a wrong key before it writes anything (launch-safety spec O8).
const settingKeyCheck = "store.key_check"

// keyCheckPlain is the value settingKeyCheck seals.
const keyCheckPlain = "amberwall"

// keyCheckCandidates are the sealed settings a database made before the key
// check can hold. The first one present tells whether the key opens the
// database.
var keyCheckCandidates = []string{"router.password", "router.ssh_key", "render.admin_password", "notify.channels"}

// checkKey tells whether c opens the database, at schema version have, and
// whether the check value still has to be written. A new database holds
// nothing sealed yet. A database from before the check is tried with its
// first sealed setting, and one with none takes the check value as it is.
func checkKey(ctx context.Context, db *sql.DB, c *Cipher, have int) (write bool, err error) {
	if have == 0 {
		return true, nil
	}
	var enc string
	err = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingKeyCheck).Scan(&enc)
	switch {
	case err == nil:
		if plain, err := c.OpenAs("settings:"+settingKeyCheck, enc); err != nil || plain != keyCheckPlain {
			return false, ErrKeyMismatch
		}
		return false, nil
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	for _, key := range keyCheckCandidates {
		err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&enc)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, err
		}
		if _, err := c.OpenAs("settings:"+key, enc); err != nil {
			return false, ErrKeyMismatch
		}
		return true, nil
	}
	return true, nil
}

// writeKeyCheck seals the check value under c.
func writeKeyCheck(ctx context.Context, db *sql.DB, c *Cipher) error {
	enc, err := c.SealAs("settings:"+settingKeyCheck, keyCheckPlain)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		settingKeyCheck, enc)
	return err
}

// CheckKey refuses the database in dir, writing nothing, when masterKey does
// not open it, with ErrKeyMismatch, and when it is newer than this binary,
// with a *NewerDatabaseError, as Open does. Unlike a ReadOnly Open, it takes a
// database with migrations pending: serve migrates it on its next start.
// `amberwalld restore` checks a backup's database with it before putting it
// in place (launch-safety spec O8).
func CheckKey(ctx context.Context, dir string, masterKey []byte) error {
	c, err := NewCipher(masterKey)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "amberwall.db")+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	have, err := schemaVersion(ctx, db)
	if err != nil {
		return err
	}
	if know := len(migrations); have > know {
		return &NewerDatabaseError{Have: have, Know: know, Binary: recordedBinary(ctx, db)}
	}
	_, err = checkKey(ctx, db, c, have)
	return err
}
