// Command gencacerts downloads Mozilla's CA bundle, in curl's PEM
// distribution, and writes internal/render/cacerts/cacert.pem. Run it via
// `go generate ./internal/render/cacerts`.
//
// The expected digest is pinned below. A download that does not match it fails
// the generate rather than being written: this file becomes the trust anchor
// the router uses for DoH, so "whatever was at that URL today" is not good
// enough. Refreshing it is a deliberate act — bump wantSHA256 to the digest
// published alongside the new bundle, in the same commit that updates the file
// and cacerts.SHA256, and say in the commit message where the digest came from.
//
// Refresh procedure, once per release (the same cadence as the OUI snapshot):
//
//	curl -fsSLO https://curl.se/ca/cacert.pem.sha256
//	cat cacert.pem.sha256                 # -> put this in wantSHA256 below
//	go generate ./internal/render/cacerts
//	go test ./internal/render/...
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

const (
	bundleURL = "https://curl.se/ca/cacert.pem"
	// wantSHA256 is the digest published at https://curl.se/ca/cacert.pem.sha256
	// for the bundle this repository vendors.
	wantSHA256 = "f66dff1bdf8f96060b8177976f8b7d9254bc89bc4db933d769f7384d28480bc9"
	outPath    = "cacert.pem"
)

func main() {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(bundleURL)
	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close() // close on all paths without skipping due to Fatal, as genoui does
	if err != nil {
		log.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("%s: %s", bundleURL, resp.Status)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		log.Fatalf("%s digest = %s, want %s (published at %s.sha256) — refusing to write a bundle "+
			"that does not match; if this is a deliberate refresh, update wantSHA256 here and "+
			"cacerts.SHA256 together, and say in the commit message where the new digest came from",
			bundleURL, got, wantSHA256, bundleURL)
	}
	if err := os.WriteFile(outPath, body, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("wrote %s (%d certificates)\n", outPath, bytes.Count(body, []byte("-----BEGIN CERTIFICATE-----")))
}
