//go:build integration

package routeros

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// chrWWWSSLAnswer is the one shape the CHR's answer may have: the sentinel,
// 64 lower-case hex characters, the certificate the take-over made, and the
// console's CRLF.
var chrWWWSSLAnswer = regexp.MustCompile(`^aw-www-ssl fp=[0-9a-f]{64} name=aw-rest\r\n$`)

// TestManagedIntegrationWWWSSLCertificate asks the CHR the take-over left
// managed which certificate www-ssl serves, signed in as the service user
// with its key, as the trust check will (M5c spec §3.2 steps 4 and 5). The
// answer must name the take-over's certificate, and its fingerprint must be
// the one Fingerprint computes from a fresh Fetch of the certificate REST
// presents (§6.4). It asks while it holds a REST connection open, as
// Amberwall's pollers always hold one, and only once RouterOS lists a
// dynamic www-ssl row, so the question meets the rows its !dynamic has to
// skip (ruling PW-73). With AW_CHR_CAPTURE=1 it also writes the console's
// bytes to wwwSSLCapture, for the parser's table.
func TestManagedIntegrationWWWSSLCertificate(t *testing.T) {
	if os.Getenv("AW_CHR_MANAGED") != "1" {
		t.Skip("AW_CHR_MANAGED is not 1: this phase needs the CHR the take-over left managed (make integration-managed)")
	}
	key, err := os.ReadFile(env("AW_CHR_KEY", "/tmp/aw-chr-amberwall"))
	if err != nil {
		t.Fatalf("the service user's key: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := signInWaitingOutRefusals(t, SSHConfig{Host: env("AW_CHR_SSH", "127.0.0.1:2222"), User: "amberwall", PrivateKey: key})
	if err != nil {
		// Not a skip: with AW_CHR_MANAGED=1 the CHR must be there, and a
		// stopped one behind a stale env file must fail the phase, as it
		// fails every other test in it.
		t.Fatalf("signing in to the CHR as amberwall with its key: %v", err)
	}
	defer func() { _ = s.Close() }()

	host := env("AW_CHR_HOST", "127.0.0.1:8443")
	rest, err := NewREST(RESTConfig{Host: host, User: "amberwall"})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := rest.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	presented := Fingerprint(cert)
	release := chrHoldREST(ctx, t, host, cert)
	defer release()
	chrDynamicWWWSSLRows(ctx, t, s, "before the question")

	raw := chrWWWSSLRaw(t, s)
	if !chrWWWSSLAnswer.MatchString(raw) {
		t.Fatalf("the CHR answered %q; want one line: the sentinel, 64 lower-case hex characters, name=aw-rest, then CRLF", raw)
	}
	if os.Getenv("AW_CHR_CAPTURE") == "1" {
		if err := os.MkdirAll(filepath.Dir(wwwSSLCapture), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wwwSSLCapture, []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("captured the CHR's answer, %d bytes, to %s", len(raw), wwwSSLCapture)
	}

	name, fp, err := WWWSSLCertificate(ctx, s)
	if err != nil {
		t.Fatalf("WWWSSLCertificate: %v", err)
	}
	chrDynamicWWWSSLRows(ctx, t, s, "after the question")
	if name != "aw-rest" {
		t.Errorf("www-ssl serves %q, want aw-rest, the certificate the take-over made", name)
	}
	if rawName, rawFP, err := parseWWWSSLCertificate(raw); err != nil || rawName != name || rawFP != fp {
		t.Errorf("the console's own bytes parse as %q, %q, %v; WWWSSLCertificate read %q, %q", rawName, rawFP, err, name, fp)
	}
	if presented != fp {
		t.Errorf("the router says www-ssl serves %s, but REST presents %s", fp, presented)
	} else {
		t.Logf("www-ssl serves %s, fingerprint %s, the certificate REST presents", name, fp)
	}
}

// chrHoldREST signs in to REST as the service user, pinned to the
// certificate Fetch returned, and leaves that connection open in the client's
// pool, as a poller's stays open between its reads. RouterOS drops an idle
// one after about 30 s, far longer than the question takes. The pin is the
// test's own SHA-256 of the certificate's bytes, not Fingerprint's: a
// Fingerprint that hashed the wrong bytes still signs in here, and the test
// fails where it compares Fingerprint with the router's fp, the claim §6.4
// makes (ruling PW-74). The func it returns closes the connection.
func chrHoldREST(ctx context.Context, t *testing.T, host string, cert *x509.Certificate) func() {
	t.Helper()
	sum := sha256.Sum256(cert.Raw)
	r, err := NewREST(RESTConfig{Host: host, User: "amberwall", Password: os.Getenv("AW_CHR_AW_PASSWORD"), Fingerprint: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Print(ctx, "/system/identity", nil); err != nil {
		t.Fatalf("signing in to REST as amberwall: %v", err)
	}
	return r.http.CloseIdleConnections
}

// chrDynamicWWWSSLRows waits until RouterOS lists at least one dynamic
// www-ssl row, and fails the test if none is listed within 5 s: with none,
// the question would pass whether or not it skips them. RouterOS 7.24.1
// lists a new connection within about a second of its opening (at most
// 1.08 s over twenty connections on the CHR), so the one chrHoldREST holds
// is listed well within 5 s, and it drops an idle one only after about 30 s.
func chrDynamicWWWSSLRows(ctx context.Context, t *testing.T, s *SSH, when string) {
	t.Helper()
	start := time.Now()
	for {
		out, err := s.Exec(ctx, `:put [:len [/ip/service find name="www-ssl" dynamic]]`)
		if err != nil {
			t.Fatalf("counting the dynamic www-ssl rows %s: %v", when, err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(out))
		if err == nil && n >= 1 {
			t.Logf("dynamic www-ssl rows %s: %d, listed after %v", when, n, time.Since(start).Round(100*time.Millisecond))
			return
		}
		if time.Since(start) >= 5*time.Second {
			t.Fatalf("RouterOS lists %q dynamic www-ssl rows %s, after 5s; want at least one, the REST connection this test holds open", strings.TrimSpace(out), when)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// chrWWWSSLRaw runs wwwSSLCertificateCmd on a session of its own and returns
// what the console printed, byte for byte: ExecRaw would normalise its CRLF.
// Anything but a clean exit with nothing on stderr fails the test.
func chrWWWSSLRaw(t *testing.T, s *SSH) string {
	t.Helper()
	sess, err := s.client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	if err := sess.Run(wwwSSLCertificateCmd); err != nil {
		t.Fatalf("the question ended in %v; stdout %q, stderr %q", err, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("the CHR wrote %q to stderr", stderr.String())
	}
	return stdout.String()
}
