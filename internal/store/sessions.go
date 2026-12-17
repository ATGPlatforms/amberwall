package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// Session is a logged-in browser session; only the token's SHA-256 is stored.
type Session struct {
	TokenHash string
	UserID    int64
	ExpiresAt time.Time
}

// SessionsRepo stores sessions keyed by hashed token.
type SessionsRepo struct {
	db *sql.DB
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Create mints a random 64-hex-char token valid for ttl and returns it.
func (r SessionsRepo) Create(ctx context.Context, userID int64, ttl time.Duration) (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf[:])
	now := time.Now()
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		hashToken(token), userID, now.Unix(), now.Add(ttl).Unix())
	if err != nil {
		return "", err
	}
	return token, nil
}

// Get resolves a raw token to its unexpired session.
func (r SessionsRepo) Get(ctx context.Context, token string) (Session, bool, error) {
	var s Session
	var exp int64
	err := r.db.QueryRowContext(ctx,
		`SELECT token_hash, user_id, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		hashToken(token), time.Now().Unix()).Scan(&s.TokenHash, &s.UserID, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	s.ExpiresAt = time.Unix(exp, 0).UTC()
	return s, true, nil
}

// Delete removes the session for a raw token.
func (r SessionsRepo) Delete(ctx context.Context, token string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

// DeleteForUser removes every session for a user: a full, disclosed
// invalidation used when a targeted "except current" delete isn't possible
// (Task 9 review / Task 10 controller addition).
func (r SessionsRepo) DeleteForUser(ctx context.Context, userID int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

// DeleteForUserExcept removes every session for a user other than the one
// identified by keepToken, returning how many rows were removed. A password
// change invalidates the account's other sessions but keeps the caller's own
// session alive (Task 9 review / Task 10 controller addition).
func (r SessionsRepo) DeleteForUserExcept(ctx context.Context, userID int64, keepToken string) (int64, error) {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`,
		userID, hashToken(keepToken))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpired prunes expired sessions.
func (r SessionsRepo) DeleteExpired(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, time.Now().Unix())
	return err
}
