// Package auth implements local users: Argon2id passwords, sessions, TOTP,
// CSRF and login protection (master §9, minus API tokens — deferred to M3).
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3         // RFC 9106 / OWASP moderate profile
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
	argonKeyLen  = 32
	saltLen      = 16
)

// argonSlots holds a token for each Argon2id run under way: two at most in
// the whole process (launch-safety spec S6c). A run takes 64 MiB, so however
// many passwords arrive at once, checking them needs about 128 MiB.
var argonSlots = make(chan struct{}, 2)

// argonWait is how long a password waits for a slot. After it, HashPassword
// and VerifyPassword give up with ErrRateLimited, which every caller answers
// with a 429.
const argonWait = 5 * time.Second

// argonDerive is argon2.IDKey's function and argonAfter is time.After:
// variables so a test can keep a run under way, and end a wait without
// waiting 5 s.
var (
	argonDerive = argon2.IDKey
	argonAfter  = time.After
)

// argonKey is argon2.IDKey run in a slot. It waits up to argonWait for a
// free one, and then answers ErrRateLimited.
func argonKey(pw, salt []byte, t, m uint32, p uint8, keyLen uint32) ([]byte, error) {
	select {
	case argonSlots <- struct{}{}:
	default:
		select {
		case argonSlots <- struct{}{}:
		case <-argonAfter(argonWait):
			return nil, ErrRateLimited
		}
	}
	defer func() { <-argonSlots }()
	return argonDerive(pw, salt, t, m, p, keyLen), nil
}

// HashPassword returns a PHC-encoded Argon2id hash. It answers
// ErrRateLimited when no slot came free in 5 s.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := argonKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks pw against a PHC-encoded Argon2id hash in constant
// time. It answers ErrRateLimited when no slot came free in 5 s.
func VerifyPassword(hash, pw string) (bool, error) {
	parts := strings.Split(hash, "$") // "", "argon2id", "v=19", "m=…,t=…,p=…", salt, key
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("auth: not an argon2id hash")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, fmt.Errorf("auth: bad hash parameters: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got, err := argonKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
