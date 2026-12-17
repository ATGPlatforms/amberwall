package store

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestCipherRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	copy(key, "0123456789abcdef0123456789abcdef")
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Seal("s3cret router password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, "s3cret") {
		t.Fatalf("ciphertext leaks plaintext: %q", enc)
	}
	got, err := c.Open(enc)
	if err != nil {
		t.Fatal(err)
	}
	if got != "s3cret router password" {
		t.Fatalf("Open = %q", got)
	}
	enc2, err := c.Seal("s3cret router password")
	if err != nil {
		t.Fatal(err)
	}
	if enc == enc2 {
		t.Fatal("two seals of the same value must differ (random nonce)")
	}
}

func TestCipherRejectsBadKeyAndCiphertext(t *testing.T) {
	if _, err := NewCipher([]byte("short")); err == nil {
		t.Fatal("want error for a non-32-byte key")
	}
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open("not base64!!"); err == nil {
		t.Fatal("want error for junk ciphertext")
	}
	if _, err := c.Open("AAAA"); err == nil {
		t.Fatal("want error for truncated ciphertext")
	}
}

func TestSealAsBindsItsLabel(t *testing.T) {
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.SealAs("settings:router.password", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.OpenAs("settings:router.password", enc)
	if err != nil || got != "hunter2" {
		t.Fatalf("round trip failed: err=%v, plaintext matched=%v", err, got == "hunter2")
	}
	// The whole point: moving the ciphertext to another column must fail.
	if _, err := c.OpenAs("settings:totp.pending.1", enc); err == nil {
		t.Fatal("a ciphertext moved to another column must not open")
	}
}

func TestSealAsIsVersionTagged(t *testing.T) {
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.SealAs("x", "value")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || raw[0] != CipherVersion {
		t.Fatalf("first byte = %v, want the version tag %d", raw[:1], CipherVersion)
	}
}

func TestOpenAsStillReadsVersionOneCiphertext(t *testing.T) {
	// A data directory that has not run migration 0004 yet, or one that was
	// half-migrated when the process died, must still be readable.
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := c.Seal("hunter2") // the v1 format: nonce || ciphertext, no AAD
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.OpenAs("settings:router.password", legacy)
	if err != nil || got != "hunter2" {
		t.Fatalf("legacy open failed: err=%v, plaintext matched=%v", err, got == "hunter2")
	}
}

func TestSealStaysVersionOneForCallersWithNoLabel(t *testing.T) {
	// Seal/Open keep the old behaviour so nothing that has not been given a
	// label yet changes shape mid-migration. The v1 shape is asserted by
	// length — nonce || ciphertext, with no version byte in front — rather
	// than by the first byte, which a random v1 nonce may legitimately equal.
	c, err := NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Seal("v")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	if want := c.aead.NonceSize() + len("v") + c.aead.Overhead(); len(raw) != want {
		t.Fatalf("v1 blob = %d bytes, want %d (nonce || ciphertext, no version byte)", len(raw), want)
	}
	if got, err := c.Open(enc); err != nil || got != "v" {
		t.Fatalf("open = %q %v", got, err)
	}
}
