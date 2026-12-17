package api

import (
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestARefusalOnTheRoutersPinsAnswersInPlainWords is ruling PW-65 at the API:
// a review, an apply or an audit fix that one of the router's pins refused
// answers the words an apply's result reads, never the error's own, which
// carry both fingerprints and a URL. Each error is the chain a real Manager
// returned over a real routeros client (Task 27b, Step 1): the review's read
// and the apply's first look wrap a certificate refusal in *url.Error, and the
// fix's secure shell wraps a host-key refusal in "ssh: handshake failed". An
// ordinary failure keeps its own words.
func TestARefusalOnTheRoutersPinsAnswersInPlainWords(t *testing.T) {
	const certificateWords = "Amberwall was shown a different web certificate from the one it trusts for your router. It will check with the router over its secure connection before sending anything more."
	const hostKeyWords = "Amberwall couldn't confirm your router's identity. Its secure connection answered with a different key from the one Amberwall trusts, as if the router was reset or replaced."
	certificate := &routeros.CertificateMismatchError{Pinned: strings.Repeat("a", 64), Presented: strings.Repeat("c", 64)}
	hostKey := &routeros.HostKeyMismatchError{Pinned: strings.Repeat("b", 64), Presented: strings.Repeat("d", 64)}
	leaks := []struct{ what, text string }{
		{"the fingerprint presented", certificate.Presented},
		{"the fingerprint pinned", certificate.Pinned},
		{"the host key presented", hostKey.Presented},
		{"the host key pinned", hostKey.Pinned},
		{"a URL", "https://"},
		{"the secure shell's own words", "ssh:"},
	}
	for _, tc := range []struct {
		name, route string
		rec         *fakeReconciler
		want        string
	}{
		{"a review", "/api/v1/draft/preview", &fakeReconciler{previewErr: fmt.Errorf("reconcile: read interface/list: %w",
			&neturl.Error{Op: "Post", URL: "https://192.0.2.1/rest/interface/list/print", Err: certificate})},
			certificateWords},
		{"an apply", "/api/v1/draft/apply", &fakeReconciler{applyErr: &neturl.Error{Op: "Post",
			URL: "https://192.0.2.1/rest/system/scheduler/print", Err: certificate}},
			certificateWords},
		{"an audit fix", "/api/v1/audit/fix/ca-bundle", &fakeReconciler{fixErr: fmt.Errorf(
			"reconcile: this fix needs an SSH connection to the router: %w", fmt.Errorf("ssh: handshake failed: %w", hostKey))},
			hostKeyWords},
		{"an ordinary failure", "/api/v1/draft/apply",
			&fakeReconciler{applyErr: errors.New("reconcile: read interface/list: connection refused")},
			"read interface/list: connection refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, _ := testServerWithReconciler(t, tc.rec)
			setupAndLogin(t, c, ts.URL)
			resp, body := doJSON(t, c, "POST", ts.URL+tc.route, "")
			got, _ := body["error"].(string)
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("POST %s = %d %q, want 502", tc.route, resp.StatusCode, got)
			}
			var leaked []string
			for _, l := range leaks {
				if strings.Contains(got, l.text) {
					leaked = append(leaked, l.what)
				}
			}
			if len(leaked) > 0 {
				t.Errorf("POST %s's error carries %s: %q", tc.route, strings.Join(leaked, ", "), got)
				return
			}
			if got != tc.want {
				t.Errorf("POST %s's error = %q, want %q", tc.route, got, tc.want)
			}
		})
	}
}
