package routeros

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// specWWWSSLQuery is M5c spec §3.2's query, copied here by hand, so a change
// to wwwSSLCertificateCmd has to be made twice to pass.
const specWWWSSLQuery = `:local n [/ip/service get [find name="www-ssl" !dynamic] certificate]; :put ("aw-www-ssl fp=" . [/certificate get [find name=$n] fingerprint] . " name=" . $n)`

// wwwSSLCapture is the CHR rig's own answer to the query, byte for byte:
// TestManagedIntegrationWWWSSLCertificate wrote it with AW_CHR_CAPTURE=1,
// signed in as the service user with its key, after the take-over.
var wwwSSLCapture = filepath.Join("testdata", "cert-ssh", "chr", "www-ssl-certificate.txt")

func readWWWSSLCapture(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(wwwSSLCapture)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// What RouterOS 7.24.1 printed on the CHR while this was written, each on
// stdout with nothing on stderr.
const (
	// www-ssl serving a certificate named "aw probe spaced": the name is not
	// quoted, and runs to the end of the line.
	spacedAnswer = "aw-www-ssl fp=120158795f32c33aa5b861e3526a43dbefb71f55664a1599b3af4df23fb93e5a name=aw probe spaced\r\n"
	spacedFP     = "120158795f32c33aa5b861e3526a43dbefb71f55664a1599b3af4df23fb93e5a"
	// The query itself, with www-ssl serving no certificate, and with www-ssl
	// pointing at a certificate that was removed: no CR.
	noSuchItemAnswer = "no such item (/certificate/get; line 1)\n"
	// A certificate property that does not exist.
	noSuchPropertyAnswer = "input does not match any value of value-name (/certificate/get (value-name); line 1)\n"
)

func TestParseWWWSSLCertificate(t *testing.T) {
	chr := readWWWSSLCapture(t)
	fields := strings.Fields(chr)
	if len(fields) != 3 {
		t.Fatalf("the capture %q is not one answer line", chr)
	}
	// The capture's own fingerprint, found without the parser.
	chrFP := strings.TrimPrefix(fields[1], "fp=")
	var pairs []string
	for i := 0; i < len(spacedFP); i += 2 {
		pairs = append(pairs, spacedFP[i:i+2])
	}
	colonFP := strings.Join(pairs, ":")

	for _, c := range []struct{ name, out, wantName, wantFP string }{
		{"the CHR's own answer, as captured", chr, "aw-rest", chrFP},
		{"a name with spaces is the rest of the line", spacedAnswer, "aw probe spaced", spacedFP},
		{"upper-case hex is lower-cased", "aw-www-ssl fp=" + strings.ToUpper(spacedFP) + " name=aw-rest\n", "aw-rest", spacedFP},
		{"surrounding whitespace is trimmed", " \t\r\naw-www-ssl fp=" + spacedFP + " name=aw-rest \r\n\r\n", "aw-rest", spacedFP},
	} {
		t.Run("accept/"+c.name, func(t *testing.T) {
			name, fp, err := parseWWWSSLCertificate(c.out)
			if err != nil {
				t.Fatalf("parse(%q) = %v", c.out, err)
			}
			if name != c.wantName || fp != c.wantFP {
				t.Errorf("parse(%q) = %q, %q; want %q, %q", c.out, name, fp, c.wantName, c.wantFP)
			}
		})
	}

	for _, c := range []struct{ name, out string }{
		{"colons in the fingerprint", "aw-www-ssl fp=" + colonFP + " name=aw-rest\n"},
		// 63 and 65 are odd counts, which the hex check refuses as well. 62 and
		// 66 decode as hex, so only the length check refuses them.
		{"63 hex characters", "aw-www-ssl fp=" + spacedFP[:63] + " name=aw-rest\n"},
		{"65 hex characters", "aw-www-ssl fp=" + spacedFP + "a name=aw-rest\n"},
		{"62 hex characters", "aw-www-ssl fp=" + spacedFP[:62] + " name=aw-rest\n"},
		{"66 hex characters", "aw-www-ssl fp=" + spacedFP + "aa name=aw-rest\n"},
		{"64 characters that are not all hex", "aw-www-ssl fp=" + spacedFP[:63] + "g name=aw-rest\n"},
		{"no sentinel", spacedFP + " name=aw-rest\n"},
		{"leading garbage", "x aw-www-ssl fp=" + spacedFP + " name=aw-rest\n"},
		{"two lines", "aw-www-ssl fp=" + spacedFP + " name=aw-rest\naw-www-ssl fp=" + spacedFP + " name=aw-rest\n"},
		{"a carriage return inside the line", "aw-www-ssl fp=" + spacedFP + " name=aw-rest\rno such item\n"},
		{"an empty name", "aw-www-ssl fp=" + spacedFP + " name=\n"},
		{"no name at all", "aw-www-ssl fp=" + spacedFP + "\n"},
		{"the console's error for a missing certificate", noSuchItemAnswer},
		{"the console's error for a missing property", noSuchPropertyAnswer},
		{"nothing", ""},
	} {
		t.Run("refuse/"+c.name, func(t *testing.T) {
			name, fp, err := parseWWWSSLCertificate(c.out)
			var ans *CertificateAnswerError
			if !errors.As(err, &ans) {
				t.Fatalf("parse(%q) = %q, %q, %v; want a *CertificateAnswerError", c.out, name, fp, err)
			}
			if ans.Output != c.out {
				t.Errorf("Output = %q, want the router's own bytes %q", ans.Output, c.out)
			}
			if name != "" || fp != "" {
				t.Errorf("a refused answer still returned %q, %q", name, fp)
			}
		})
	}
}

// TestWWWSSLCertificateReadsTheCHRsAnswer: signed in with a key and a pinned
// host key, as the trust check signs in (M5c spec §3.2 step 4),
// WWWSSLCertificate sends the spec's query and nothing else, and reads the
// CHR's own captured answer.
func TestWWWSSLCertificateReadsTheCHRsAnswer(t *testing.T) {
	chr := readWWWSSLCapture(t)
	srv := sshtest.Start(t, "secret")
	srv.Exec = func(string) (string, int) { return chr, 0 }
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", PrivateKey: testKeyPEM(t), HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	name, fp, err := WWWSSLCertificate(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.Commands(); len(got) != 1 || got[0] != specWWWSSLQuery {
		t.Errorf("the router was asked %q, want exactly the spec's query %q", got, specWWWSSLQuery)
	}
	if name != "aw-rest" {
		t.Errorf("name = %q, want aw-rest, the certificate the take-over made", name)
	}
	if len(fp) != 64 || !strings.Contains(chr, "aw-www-ssl fp="+fp+" name=aw-rest") {
		t.Errorf("fingerprint = %q, want the 64 characters the router printed in %q", fp, chr)
	}
}

// TestWWWSSLCertificateConsoleErrorsAreAnswers: a console error is the
// router's answer, one that does not say which certificate www-ssl serves.
// RouterOS 7.24.1 ends the same console error with exit status 0 on one run
// and 1 on the next (measured on the CHR), so each status is a
// *CertificateAnswerError: never a pass, and never the session's own error.
// A command that ended with a non-zero status is not believed, even when what
// it printed would parse.
func TestWWWSSLCertificateConsoleErrorsAreAnswers(t *testing.T) {
	for _, c := range []struct {
		name, out string
		status    int
	}{
		{"no such item, exit status 0", noSuchItemAnswer, 0},
		{"no such item, exit status 1", noSuchItemAnswer, 1},
		{"no such property, exit status 1", noSuchPropertyAnswer, 1},
		// Never seen on the CHR, where a good answer exited 0 every time.
		{"an answer that would parse, exit status 1", "aw-www-ssl fp=" + spacedFP + " name=aw-rest\n", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := execServer(t, c.out, c.status)
			name, fp, err := WWWSSLCertificate(context.Background(), s)
			var ans *CertificateAnswerError
			if !errors.As(err, &ans) {
				t.Fatalf("WWWSSLCertificate = %q, %q, %v; want a *CertificateAnswerError", name, fp, err)
			}
			if ans.Output != c.out {
				t.Errorf("Output = %q, want the router's own words %q", ans.Output, c.out)
			}
			if name != "" || fp != "" {
				t.Errorf("an unreadable answer still returned %q, %q", name, fp)
			}
		})
	}
}

// TestWWWSSLCertificateSessionErrorsAreNotAnswers: a router that never
// answers gave no answer at all. The error is the session's own, wrapped so
// the caller finds its deadline with errors.Is, and it is not a
// *CertificateAnswerError.
func TestWWWSSLCertificateSessionErrorsAreNotAnswers(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv.Exec = func(string) (string, int) { <-release; return "", 0 }
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", Password: "secret", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _, err = WWWSSLCertificate(ctx, s)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the session's own deadline", err)
	}
	var ans *CertificateAnswerError
	if errors.As(err, &ans) {
		t.Errorf("a router that never answered read as an unreadable answer: %v", err)
	}
}
