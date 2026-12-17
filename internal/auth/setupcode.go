package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"strings"
	"unicode"
)

// crockford is Crockford's base32 alphabet: the digits and the capitals
// without I, L, O and U, so a code read off a terminal holds no look-alikes.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// newSetupCode makes the setup code (S1): 12 Crockford base32 characters
// from crypto/rand, which is 60 bits, shown in three groups of four, as
// K7QM-4X2D-9HTR.
func newSetupCode() string {
	var b [12]byte
	_, _ = rand.Read(b[:]) // never fails: since Go 1.24 crypto/rand crashes the program instead
	code := make([]byte, 0, 14)
	for i, c := range b {
		if i == 4 || i == 8 {
			code = append(code, '-')
		}
		code = append(code, crockford[c%32])
	}
	return string(code)
}

// normalizeSetupCode reads a code the way a person types it: upper case,
// with spaces and hyphens dropped, I and L read as 1, and O as 0.
func normalizeSetupCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == '-' || unicode.IsSpace(r):
		case r == 'I' || r == 'L':
			b.WriteByte('1')
		case r == 'O':
			b.WriteByte('0')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// setupCodeMatches compares what was typed with the code, both normalised,
// in constant time.
func setupCodeMatches(typed, code string) bool {
	return subtle.ConstantTimeCompare([]byte(normalizeSetupCode(typed)), []byte(normalizeSetupCode(code))) == 1
}
