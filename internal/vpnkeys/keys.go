// Package vpnkeys generates WireGuard keys and renders the client
// configuration a QR code encodes. It is pure: no store, no router, no clock.
package vpnkeys

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// GenerateKeypair returns a fresh X25519 keypair, base64-encoded the way
// WireGuard and RouterOS both expect. The private key is the caller's to show
// once and discard: nothing in Amberwall stores it (spec decision 2).
func GenerateKeypair() (privateKey, publicKey string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("vpnkeys: generate: %w", err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()),
		base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// PublicKeyOf derives the public half of a base64 X25519 private key. It is how
// the router's own public key reaches a client config, since the intent
// document stores only the private one.
func PublicKeyOf(privateKey string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil {
		return "", fmt.Errorf("vpnkeys: private key is not base64: %w", err)
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("vpnkeys: private key is not an X25519 key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
