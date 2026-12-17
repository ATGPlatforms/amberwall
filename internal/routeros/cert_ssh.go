package routeros

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// wwwSSLCertificateCmd asks the router which certificate /ip/service www-ssl
// serves, and that certificate's fingerprint, in one console line (M5c spec
// §3.2, verbatim). The answer starts with a sentinel, so a console error line
// can never parse as an answer; the name comes last because it is the one
// value that can contain spaces. !dynamic keeps to the service's own row:
// with reverse-proxy disabled, as on every router Amberwall manages, RouterOS
// 7.24.1 also lists each open connection to www-ssl as a dynamic row of that
// name, and get refuses the several ids find would return (ruling PW-73).
const wwwSSLCertificateCmd = `:local n [/ip/service get [find name="www-ssl" !dynamic] certificate]; :put ("aw-www-ssl fp=" . [/certificate get [find name=$n] fingerprint] . " name=" . $n)`

// wwwSSLAnswerPrefix is the sentinel every answer to wwwSSLCertificateCmd
// starts with.
const wwwSSLAnswerPrefix = "aw-www-ssl fp="

// CertificateAnswerError is an answer to the www-ssl question that is not
// exactly the one line the question prints: a console error, a command that
// ended with a non-zero exit status, an empty answer, or anything else the
// parser refuses. Output is what the router printed. It is never a pass: the
// caller cannot tell which certificate the router serves.
type CertificateAnswerError struct {
	Output string
}

func (e *CertificateAnswerError) Error() string {
	return fmt.Sprintf("routeros: the router's answer about the certificate www-ssl serves could not be read: %q", strings.TrimSpace(e.Output))
}

// WWWSSLCertificate asks the router, over s, which certificate www-ssl
// serves. It returns the certificate's name, and its fingerprint in
// lower-case hex, the form Fingerprint gives for the certificate the router
// presents.
//
// A console error, and any answer the parser refuses, is a
// *CertificateAnswerError. Any other error is the session's own, such as a
// deadline or a broken connection, wrapped so errors.Is and errors.As still
// find it.
func WWWSSLCertificate(ctx context.Context, s *SSH) (name, fingerprint string, err error) {
	out, err := s.Exec(ctx, wwwSSLCertificateCmd)
	var script *ScriptError
	var exit *ExitStatusError
	if errors.As(err, &script) || errors.As(err, &exit) {
		// The router answered, just not with the line the question prints:
		// a console error, whatever its exit status, or a non-zero exit
		// status with no console error in the output. What a failed command
		// printed is never parsed.
		return "", "", &CertificateAnswerError{Output: out}
	}
	if err != nil {
		return "", "", fmt.Errorf("routeros: asking which certificate www-ssl serves: %w", err)
	}
	return parseWWWSSLCertificate(out)
}

// parseWWWSSLCertificate reads wwwSSLCertificateCmd's answer. After
// TrimSpace it accepts exactly one line: the sentinel, then 64 hex characters
// in either case, which it lower-cases, then " name=" and the rest of the
// line, which is the certificate's name. A fingerprint written with colons is
// refused, like anything else.
func parseWWWSSLCertificate(out string) (name, fingerprint string, err error) {
	line := strings.TrimSpace(out)
	rest, ok := strings.CutPrefix(line, wwwSSLAnswerPrefix)
	if !ok || strings.ContainsAny(line, "\r\n") {
		return "", "", &CertificateAnswerError{Output: out}
	}
	// Without the separator the name comes back empty, and is refused below.
	fp, name, _ := strings.Cut(rest, " name=")
	if len(fp) != 64 || name == "" {
		return "", "", &CertificateAnswerError{Output: out}
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return "", "", &CertificateAnswerError{Output: out}
	}
	return name, strings.ToLower(fp), nil
}
