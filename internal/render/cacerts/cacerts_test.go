package cacerts

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"
)

func TestBundleMatchesItsPinnedDigest(t *testing.T) {
	sum := sha256.Sum256(Bundle())
	if got := hex.EncodeToString(sum[:]); got != SHA256 {
		t.Fatalf("cacert.pem digest = %s, want %s — regenerate with `go generate ./internal/render/cacerts` "+
			"and update SHA256 in gencacerts/main.go deliberately, never to make this test pass", got, SHA256)
	}
}

func TestBundleParsesAndIsPlausiblyComplete(t *testing.T) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(Bundle()) {
		t.Fatal("the bundle does not parse as PEM certificates")
	}
	// Mozilla's root programme has carried well over a hundred roots for a
	// decade; a bundle that suddenly holds a handful is a truncated download,
	// not a shrinking trust store.
	if n := Count(); n < 100 {
		t.Fatalf("Count() = %d, want a plausible root bundle", n)
	}
}

func TestBundleContainsNoPrivateKeys(t *testing.T) {
	// A root bundle is public by definition; anything else in this file would
	// be a secret committed to the repository.
	if bytes.Contains(Bundle(), []byte("PRIVATE KEY")) {
		t.Fatal("cacert.pem must contain certificates only")
	}
}
