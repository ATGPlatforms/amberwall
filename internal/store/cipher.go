package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
)

// Cipher encrypts secrets at rest with AES-256-GCM under the master key
// (master spec §12). The v2 wire format is base64(0x02 || nonce ||
// ciphertext) with the column label bound as additional data; the v1 format,
// base64(nonce || ciphertext) with no additional data, is still read.
type Cipher struct {
	aead cipher.AEAD
}

// CipherVersion is the envelope version SealAs writes. v1 (no version byte, no
// additional data) is still read, so a data directory part-way through
// migration 0004 stays fully readable.
const CipherVersion = 2

// NewCipher builds a Cipher from a 32-byte master key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("store: master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// SealAs encrypts plain, binding label as additional authenticated data. The
// wire format is base64(0x02 || nonce || ciphertext); label is the column the
// value belongs to ("settings:router.password", "versions:intent_enc:7"), so a
// ciphertext copied between columns by editing the database fails to open
// instead of silently decrypting as the wrong secret (master §12).
func (c *Cipher) SealAs(label, plain string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := make([]byte, 0, 1+len(nonce)+len(plain)+c.aead.Overhead())
	out = append(out, CipherVersion)
	out = append(out, nonce...)
	out = c.aead.Seal(out, nonce, []byte(plain), []byte(label))
	return base64.StdEncoding.EncodeToString(out), nil
}

// OpenAs decrypts a value produced by SealAs, or a legacy v1 value produced by
// Seal. v1 is distinguished by length: a v2 blob is exactly one byte longer
// than the v1 blob of the same plaintext, and its first byte is the version
// tag, so v2 is tried first and v1 is the fallback. A v1 blob whose nonce
// happens to begin 0x02 therefore costs one failed AEAD open, never a wrong
// answer — GCM's tag makes a mis-parse an error, not a plaintext.
func (c *Cipher) OpenAs(label, enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("store: decode secret: %w", err)
	}
	n := c.aead.NonceSize()
	if len(raw) > 1+n && raw[0] == CipherVersion {
		if plain, err := c.aead.Open(nil, raw[1:1+n], raw[1+n:], []byte(label)); err == nil {
			return string(plain), nil
		}
	}
	if len(raw) < n {
		return "", errors.New("store: ciphertext too short")
	}
	plain, err := c.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", fmt.Errorf("store: decrypt secret: %w", err)
	}
	return string(plain), nil
}

// Seal is SealAs with no label: the v1 format, kept for callers that have no
// column identity to bind (nothing in the product after migration 0004, but
// the tests for the legacy path need it).
func (c *Cipher) Seal(plain string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(c.aead.Seal(nonce, nonce, []byte(plain), nil)), nil
}

// Open reads either envelope with no label bound.
func (c *Cipher) Open(enc string) (string, error) { return c.OpenAs("", enc) }

// itoa64 renders a row id for use inside a cipher label.
func itoa64(id int64) string { return strconv.FormatInt(id, 10) }
