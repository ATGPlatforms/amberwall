package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/pquerna/otp/totp"
)

// pendingTOTPTTL bounds how long a generated-but-unconfirmed TOTP secret
// stays usable: StartTOTP mints a secret before the operator has scanned
// anything, so an abandoned setup must not leave a live, guessable secret
// sitting in settings forever (M1 carry-forward, Task 28).
const pendingTOTPTTL = 10 * time.Minute

// pendingTOTPMaxAttempts bounds how many wrong codes ConfirmTOTP accepts
// against one pending secret before it is discarded outright, forcing
// StartTOTP to run again. ConfirmTOTP previously had no limit at all (M1
// carry-forward, Task 28).
const pendingTOTPMaxAttempts = 5

// totpNow is StartTOTP/ConfirmTOTP's clock seam: real time.Now in
// production, an injected fixed function in tests so the expiry above is
// deterministic instead of depending on an actual 10-minute sleep.
var totpNow = time.Now

// pendingTOTP is what StartTOTP stores under pendingKey, as JSON, inside the
// encryption Settings.SetSecret already gives every settings secret: the
// secret itself plus just enough bookkeeping to expire it and bound
// ConfirmTOTP's guesses. Never logged: nothing in this file writes it to a
// log line, and json.Marshal's own output never reaches one either.
type pendingTOTP struct {
	Secret    string    `json:"secret"`
	ExpiresAt time.Time `json:"expiresAt"`
	Attempts  int       `json:"attempts"`
}

// pendingKey holds a not-yet-confirmed TOTP secret in settings (encrypted).
func pendingKey(userID int64) string { return fmt.Sprintf("totp.pending.%d", userID) }

// StartTOTP generates a secret and provisioning URI; TOTP only turns on after
// ConfirmTOTP proves the authenticator was enrolled.
func (s *Service) StartTOTP(ctx context.Context, userID int64) (secret, uri string, err error) {
	u, ok, err := s.store.Users.GetByID(ctx, userID)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", ErrNoSuchUser
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Amberwall", AccountName: u.Name})
	if err != nil {
		return "", "", err
	}
	pending := pendingTOTP{Secret: key.Secret(), ExpiresAt: totpNow().Add(pendingTOTPTTL)}
	enc, err := json.Marshal(pending)
	if err != nil {
		return "", "", err
	}
	if err := s.store.Settings.SetSecret(ctx, pendingKey(userID), string(enc)); err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// ConfirmTOTP validates a code against the pending secret and enables TOTP.
// The pending secret expires pendingTOTPTTL after StartTOTP, and is
// discarded after pendingTOTPMaxAttempts wrong codes — both close what used
// to be an unbounded guessing window (M1 carry-forward, Task 28).
func (s *Service) ConfirmTOTP(ctx context.Context, userID int64, code string) error {
	// Serialises the whole read-modify-write below against a concurrent
	// ConfirmTOTP (M1 carry-forward, Task 28): see totpMu's own comment on
	// the Service struct.
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	raw, ok, err := s.store.Settings.GetSecret(ctx, pendingKey(userID))
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoTOTPInProgress
	}
	var pending pendingTOTP
	if err := json.Unmarshal([]byte(raw), &pending); err != nil {
		// A pre-Task-28 (M1-era) pending secret was a bare base32 string,
		// not this envelope; json.Unmarshal's own error text can quote a
		// fragment of the offending input (e.g. "invalid character 'J'
		// looking for beginning of value"), which must never reach a caller
		// (review round 1, minor 9). Treat it exactly like an expired
		// secret: discard it and ask for a fresh start, echoing none of it.
		if derr := s.store.Settings.Delete(ctx, pendingKey(userID)); derr != nil {
			return derr
		}
		return ErrTOTPExpired
	}
	if !totpNow().Before(pending.ExpiresAt) {
		if err := s.store.Settings.Delete(ctx, pendingKey(userID)); err != nil {
			return err
		}
		return ErrTOTPExpired
	}
	if !totp.Validate(code, pending.Secret) {
		pending.Attempts++
		if pending.Attempts >= pendingTOTPMaxAttempts {
			if err := s.store.Settings.Delete(ctx, pendingKey(userID)); err != nil {
				return err
			}
			return ErrTOTPTooManyAttempts
		}
		enc, err := json.Marshal(pending)
		if err != nil {
			return err
		}
		if err := s.store.Settings.SetSecret(ctx, pendingKey(userID), string(enc)); err != nil {
			return err
		}
		return ErrWrongCode
	}
	if err := s.store.Users.SetTOTPSecret(ctx, userID, pending.Secret); err != nil {
		return err
	}
	return s.store.Settings.Delete(ctx, pendingKey(userID))
}

// DisableTOTP turns TOTP off after re-proving the password.
func (s *Service) DisableTOTP(ctx context.Context, userID int64, password string) error {
	u, ok, err := s.store.Users.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoSuchUser
	}
	okPw, err := VerifyPassword(u.PasswordHash, password)
	if err != nil {
		return err
	}
	if !okPw {
		return ErrWrongPassword
	}
	return s.store.Users.ClearTOTP(ctx, userID)
}
