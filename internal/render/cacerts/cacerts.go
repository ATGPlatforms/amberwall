// Package cacerts vendors Mozilla's CA root bundle so a router Amberwall sets
// up can actually verify the DNS-over-HTTPS resolver it is told to use.
//
// Master §6.2 renders verify-doh-cert=yes, and a freshly reset RouterOS holds
// no roots at all — only the aw-rest certificate the take-over creates. The
// bench log filled with "DoH server connection error: SSL: internal error (6)"
// for exactly that reason. The take-over uploads this file
// before the reset (files survive it) and the rendered script imports it;
// the audit's ca-bundle fix uploads and imports the same file.
package cacerts

//go:generate go run ../gencacerts

import (
	"bytes"
	_ "embed"
	"sync"
)

//go:embed cacert.pem
var pem []byte

// SHA256 is the digest of the committed bundle, asserted by cacerts_test.go
// and pinned identically in gencacerts/main.go.
const SHA256 = "f66dff1bdf8f96060b8177976f8b7d9254bc89bc4db933d769f7384d28480bc9"

// FileName is what the bundle is called on the router. The rendered
// certificate section imports this exact name, so the two cannot drift.
const FileName = "aw-cacerts.pem"

// Bundle returns the PEM bytes.
func Bundle() []byte { return pem }

var count = sync.OnceValue(func() int { return bytes.Count(pem, []byte("-----BEGIN CERTIFICATE-----")) })

// Count is how many certificates the bundle holds. The CHR rig asserts the
// router ends up with at least this many, which is the only real proof that
// the /certificate import argument spelling below is right on this build.
func Count() int { return count() }
