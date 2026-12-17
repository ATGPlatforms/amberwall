package notify

import (
	"errors"
	"strings"
	"testing"
)

// TestSanitizeSendErrorRedactsRealisticChannels is a scoped re-review
// follow-up to I2: the closed-port integration tests in shoutrrr_test.go
// proved the redaction against one real transport error shape (generic+http
// dialing a refused port), but a reviewer running sanitizeSendError as a
// pure function against synthetic error strings shaped like other
// shoutrrr services' real output found two more leaks:
//
//  1. ntfy: the topic is the capability (anyone who knows
//     ntfy.sh/<topic> can publish to and read it), and it leaked because
//     redactionNeedles added the bare host needle *and* the host+path
//     needle in append order — once the shorter host needle redacted
//     "ntfy.sh" first, "ntfy.sh/<topic>" could never match as a substring
//     again, leaving "<redacted>/<topic>" in the error.
//  2. Slack: shoutrrr's slack service rewrites userinfo
//     "token:B-part-joined-by-hyphens" into a slash-joined REST path
//     (hooks.slack.com/services/T.../B.../X...), so the single
//     dash-joined password string was never a substring of the real
//     error text.
//
// These are pure-function tests (no network) against error strings shaped
// like real shoutrrr/url.Error output, run directly against
// sanitizeSendError -- no closed port, no httptest server needed.
func TestSanitizeSendErrorRedactsRealisticChannels(t *testing.T) {
	t.Run("ntfy topic never survives, whether in host+path or standing alone", func(t *testing.T) {
		chURL := "ntfy://ntfy.sh/my-private-topic"
		err := errors.New(`ntfy: failed to send notification: Post "https://ntfy.sh/my-private-topic": dial tcp: lookup ntfy.sh: no such host`)
		got := sanitizeSendError(chURL, err).Error()
		if strings.Contains(got, "my-private-topic") {
			t.Fatalf("leaked the ntfy topic: %q", got)
		}
		if strings.Contains(got, "ntfy.sh") {
			t.Fatalf("leaked the ntfy host: %q", got)
		}
	})

	t.Run("Slack token components never survive, even rewritten into path segments", func(t *testing.T) {
		chURL := "slack://hook:T00000000-B00000000-XXXXXXXXXXXXXXXXXXXXXXXX@webhook"
		// shoutrrr's slack service rewrites the dash-joined userinfo secret
		// into a slash-joined REST path when it builds the real request.
		// Assemble the path: secret scanners take Slack's documented placeholder for a live webhook.
		slackPath := "T00000000" + "/" + "B00000000" + "/" + "XXXXXXXXXXXXXXXXXXXXXXXX"
		err := errors.New(`slack: failed to send notification: Post "https://hooks.slack.com/services/` + slackPath + `": dial tcp: lookup hooks.slack.com: no such host`)
		got := sanitizeSendError(chURL, err).Error()
		for _, secret := range []string{"T00000000", "B00000000", "XXXXXXXXXXXXXXXXXXXXXXXX", "T00000000/B00000000"} {
			if strings.Contains(got, secret) {
				t.Fatalf("leaked Slack token component %q: %q", secret, got)
			}
		}
	})

	t.Run("Discord webhook id and token never survive", func(t *testing.T) {
		token := "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
		id := "123456789012345678"
		chURL := "discord://" + token + "@" + id
		err := errors.New(`discord: failed to send notification: Post "https://discord.com/api/webhooks/` + id + `/` + token + `": dial tcp: lookup discord.com: no such host`)
		got := sanitizeSendError(chURL, err).Error()
		if strings.Contains(got, token) {
			t.Fatalf("leaked the Discord token: %q", got)
		}
		if strings.Contains(got, id) {
			t.Fatalf("leaked the Discord webhook id: %q", got)
		}
	})

	t.Run("generic+http query token never survives (closed-port shape)", func(t *testing.T) {
		chURL := "generic+http://127.0.0.1:54321/hook?token=SECRETTOKEN123&template=json"
		err := errors.New(`generic: failed to send notification to generic webhook: sending HTTP request: Post "http://127.0.0.1:54321/hook?token=SECRETTOKEN123": dial tcp 127.0.0.1:54321: connect: connection refused`)
		got := sanitizeSendError(chURL, err).Error()
		if strings.Contains(got, "SECRETTOKEN123") {
			t.Fatalf("leaked the token: %q", got)
		}
		if strings.Contains(got, "127.0.0.1:54321") {
			t.Fatalf("leaked the host: %q", got)
		}
	})

	// Over-redaction guard: an error that has nothing to do with the
	// channel URL must survive byte-for-byte, for every realistic channel
	// shape above -- proving the length floor on split fragments actually
	// keeps short scheme words (e.g. "hook") out of the needle set instead
	// of mangling unrelated text.
	channels := []string{
		"ntfy://ntfy.sh/my-private-topic",
		"slack://hook:T00000000-B00000000-XXXXXXXXXXXXXXXXXXXXXXXX@webhook",
		"discord://XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX@123456789012345678",
		"generic+http://127.0.0.1:54321/hook?token=SECRETTOKEN123&template=json",
	}
	unrelated := []string{
		"generic: unexpected status: 503 Service Unavailable",
		"context deadline exceeded",
	}
	for _, chURL := range channels {
		for _, msg := range unrelated {
			t.Run("over-redaction guard/"+chURL+"/"+msg, func(t *testing.T) {
				got := sanitizeSendError(chURL, errors.New(msg)).Error()
				if got != msg {
					t.Fatalf("unrelated message was mangled: got %q, want unchanged %q", got, msg)
				}
			})
		}
	}
}

func TestSanitizeSendErrorNilIsNil(t *testing.T) {
	if err := sanitizeSendError("ntfy://ntfy.sh/x", nil); err != nil {
		t.Fatalf("sanitizeSendError(url, nil) = %v, want nil", err)
	}
}

// TestSanitizeSendErrorRedactsEveryEncodingOfASecret is S5 of the
// launch-safety spec. The needles held each query value and path segment
// decoded only, and a service that rebuilds the request URL writes them
// encoded. Measured against a closed port, shoutrrr's generic service fails
// with `Post "http://127.0.0.1:<port>/hook?token=abc%2Bdef%2Fghi": dial tcp
// ...` for a token given as "abc%2Bdef%2Fghi" (that is, "abc+def/ghi"), and
// with ".../hook/abc%20def%3Bghi" for that path segment; the second and third
// rows copy those shapes. The last row stands for a service that forwards the
// query string exactly as written. Each row's error carries the secret in one
// form only.
func TestSanitizeSendErrorRedactsEveryEncodingOfASecret(t *testing.T) {
	const token = "generic+https://hooks.example.com/hook?token=abc%2Bdef%2Fghi&template=json"
	cases := []struct {
		name, chURL, err, secret string
	}{
		{"a query token, decoded", token,
			`generic: the webhook refused the token abc+def/ghi`, "abc+def/ghi"},
		{"a query token, encoded as the request carries it", token,
			`generic: failed to send notification to generic webhook: sending HTTP request: Post "https://hooks.example.com/hook?token=abc%2Bdef%2Fghi": dial tcp: lookup hooks.example.com: no such host`,
			"abc%2Bdef%2Fghi"},
		{"a path segment, encoded as the request carries it",
			"generic+https://hooks.example.com/hook/abc%20def%3Bghi?template=json",
			`generic: failed to send notification to generic webhook: sending HTTP request: Post "https://hooks.example.com/hook/abc%20def%3Bghi": dial tcp: lookup hooks.example.com: no such host`,
			"abc%20def%3Bghi"},
		// Lower-case escapes, so the query string as written is the only
		// needle that matches: re-encoding writes them upper-case.
		{"the query string as written, forwarded unchanged",
			"generic+https://hooks.example.com/hook?token=abc%2bdef%2fghi&template=json",
			`Post "https://relay.example.net/hook?token=abc%2bdef%2fghi&template=json": dial tcp: lookup relay.example.net: no such host`,
			"abc%2bdef%2fghi"},
		// The same for a path segment (final review, M5): neither the decoded
		// segment nor PathEscape's upper-case escape matches it.
		{"a path segment as written, forwarded unchanged",
			"generic+https://hooks.example.com/hook/abc%20def%3bghi?template=json",
			`Post "https://relay.example.net/hook/abc%20def%3bghi": dial tcp: lookup relay.example.net: no such host`,
			"abc%20def%3bghi"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeSendError(tc.chURL, errors.New(tc.err)).Error()
			if strings.Contains(got, tc.secret) {
				t.Errorf("leaked %q: %q", tc.secret, got)
			}
			if !strings.Contains(got, "<redacted>") {
				t.Errorf("redacted nothing: %q", got)
			}
		})
	}
}
