package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// User is a local Amberwall account. All M1 users are admins (master §1.1:
// no other roles); the role column exists for later milestones.
type User struct {
	ID           int64
	Name         string
	PasswordHash string
	Role         string
	TOTPEnabled  bool
	CreatedAt    time.Time
}

// UsersRepo stores local users; TOTP secrets are encrypted at rest.
type UsersRepo struct {
	db     *sql.DB
	cipher *Cipher
}

const userCols = `id, name, pw_hash, role, totp_secret_enc IS NOT NULL, created_at`

func scanUser(row *sql.Row) (User, bool, error) {
	var u User
	var created int64
	err := row.Scan(&u.ID, &u.Name, &u.PasswordHash, &u.Role, &u.TOTPEnabled, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	return u, true, nil
}

// Count returns the number of users (0 means first-run setup is pending).
func (r UsersRepo) Count(ctx context.Context) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// Create inserts a user with role admin.
func (r UsersRepo) Create(ctx context.Context, name, pwHash string) (User, error) {
	now := time.Now().Unix()
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO users (name, pw_hash, role, created_at) VALUES (?, ?, 'admin', ?)`, name, pwHash, now)
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return User{ID: id, Name: name, PasswordHash: pwHash, Role: "admin", CreatedAt: time.Unix(now, 0).UTC()}, nil
}

// GetByName looks a user up by name.
func (r UsersRepo) GetByName(ctx context.Context, name string) (User, bool, error) {
	return scanUser(r.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name = ?`, name))
}

// GetByID looks a user up by id.
func (r UsersRepo) GetByID(ctx context.Context, id int64) (User, bool, error) {
	return scanUser(r.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// List returns all users ordered by name.
func (r UsersRepo) List(ctx context.Context) ([]User, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var created int64
		if err := rows.Scan(&u.ID, &u.Name, &u.PasswordHash, &u.Role, &u.TOTPEnabled, &created); err != nil {
			return nil, err
		}
		u.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, u)
	}
	return out, rows.Err()
}

// Delete removes a user (sessions cascade) unless doing so would empty the
// table. The last-user guard is part of the DELETE statement itself, not a
// separate Go-side check: two concurrent deletes of two different users
// (e.g. the last two admins mutually deleting each other) must never both
// succeed, and a Count-then-Delete pair done in Go can't guarantee that —
// the count can go stale between the check and the write. Writes to this
// database are serialised (store.Open sets one connection), so the
// COUNT(*) subquery below always sees the effect of any delete that already
// committed, making at most one of any two racing deletes win. ok reports
// whether a row was actually removed, so callers can tell "blocked" and
// "never existed" apart without a second round trip changing the outcome.
func (r UsersRepo) Delete(ctx context.Context, id int64) (ok bool, err error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM users WHERE id = ? AND (SELECT COUNT(*) FROM users) > 1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// CreateFirst inserts the very first user (role admin) atomically: the
// INSERT only runs when the users table is still empty, evaluated as part of
// the single statement below rather than a separate Count check beforehand —
// the same atomic shape Delete's last-user guard uses, and for the same
// reason (M1 carry-forward, Task 28). A Count-then-Create pair done in Go
// (what auth.Service.Setup used to do) can't guarantee that: the count can
// go stale between the read and the write, and Argon2id hashing alone is
// slow enough to hold several concurrent first-run requests inside that gap
// together. Writes to this database are serialised (store.Open sets one
// connection), so the COUNT(*) subquery here always sees the effect of any
// insert that already committed, making at most one of any number of racing
// calls succeed. ok reports whether this call was the one that won.
func (r UsersRepo) CreateFirst(ctx context.Context, name, pwHash string) (User, bool, error) {
	now := time.Now().Unix()
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO users (name, pw_hash, role, created_at)
		 SELECT ?, ?, 'admin', ? WHERE (SELECT COUNT(*) FROM users) = 0`, name, pwHash, now)
	if err != nil {
		return User{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return User{}, false, err
	}
	if n == 0 {
		return User{}, false, nil
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, false, err
	}
	return User{ID: id, Name: name, PasswordHash: pwHash, Role: "admin", CreatedAt: time.Unix(now, 0).UTC()}, true, nil
}

// SetPassword replaces the password hash.
func (r UsersRepo) SetPassword(ctx context.Context, id int64, pwHash string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET pw_hash = ? WHERE id = ?`, pwHash, id)
	return err
}

// SetTOTPSecret encrypts and stores the TOTP secret, enabling TOTP. The row
// id is bound into the ciphertext, so one user's secret cannot be moved onto
// another user by editing the database (decision P16).
func (r UsersRepo) SetTOTPSecret(ctx context.Context, id int64, secret string) error {
	enc, err := r.cipher.SealAs("users:totp_secret_enc:"+itoa64(id), secret)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `UPDATE users SET totp_secret_enc = ? WHERE id = ?`, enc, id)
	return err
}

// TOTPSecret decrypts the stored TOTP secret; ok is false when TOTP is off.
func (r UsersRepo) TOTPSecret(ctx context.Context, id int64) (string, bool, error) {
	var enc sql.NullString
	err := r.db.QueryRowContext(ctx, `SELECT totp_secret_enc FROM users WHERE id = ?`, id).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enc.Valid) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	sec, err := r.cipher.OpenAs("users:totp_secret_enc:"+itoa64(id), enc.String)
	if err != nil {
		return "", false, err
	}
	return sec, true, nil
}

// ClearTOTP disables TOTP for the user.
func (r UsersRepo) ClearTOTP(ctx context.Context, id int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET totp_secret_enc = NULL WHERE id = ?`, id)
	return err
}
