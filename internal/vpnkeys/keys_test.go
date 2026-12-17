package vpnkeys

import (
	"encoding/base64"
	"testing"
)

func TestGenerateKeypairProducesKeysTheValidatorAccepts(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	for name, key := range map[string]string{"private": priv, "public": pub} {
		raw, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			t.Fatalf("%s key is not base64: %v", name, err)
		}
		if len(raw) != 32 {
			t.Fatalf("%s key decodes to %d bytes, want 32", name, len(raw))
		}
	}
}

func TestPublicKeyOfMatchesTheGeneratedPublicKey(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	got, err := PublicKeyOf(priv)
	if err != nil {
		t.Fatalf("PublicKeyOf: %v", err)
	}
	if got != pub {
		t.Fatalf("PublicKeyOf(priv) = %q, want %q", got, pub)
	}
}

func TestTwoKeypairsDiffer(t *testing.T) {
	a, _, _ := GenerateKeypair()
	b, _, _ := GenerateKeypair()
	if a == b {
		t.Fatal("two generated private keys are identical")
	}
}

func TestPublicKeyOfRejectsRubbish(t *testing.T) {
	for _, in := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := PublicKeyOf(in); err == nil {
			t.Fatalf("PublicKeyOf(%q) = nil error, want an error", in)
		}
	}
}
