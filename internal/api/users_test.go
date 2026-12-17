package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	neturl "net/url"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/auth"
)

func TestUsersAPIAndTOTPRoutes(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	// Admin creates a second user.
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/users", `{"username":"sam","password":"another-long-pw"}`)
	if resp.StatusCode != http.StatusCreated || body["name"] != "sam" {
		t.Fatalf("create user = %d %v", resp.StatusCode, body)
	}
	samID := int64(body["id"].(float64))
	r2, err := c.Get(ts.URL + "/api/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	var users []map[string]any
	if err := json.NewDecoder(r2.Body).Decode(&users); err != nil || len(users) != 2 {
		t.Fatalf("users = %v %v", users, err)
	}
	_ = r2.Body.Close()
	// Password change: wrong old password refused.
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/users/self/password", `{"old":"nope","new":"changed-long-pw"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong old pw = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/users/self/password", `{"old":"a-long-password","new":"changed-long-pw"}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("password change = %d", resp.StatusCode)
	}
	// TOTP setup/verify round trip over HTTP.
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/setup", "")
	if resp.StatusCode != http.StatusOK || body["secret"] == "" || body["uri"] == "" {
		t.Fatalf("totp setup = %d %v", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/verify", `{"code":"000000"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad code = %d", resp.StatusCode)
	}
	// Deleting the second user works; deleting yourself is refused.
	resp, _ = doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/users/%d", ts.URL, samID), "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete user = %d", resp.StatusCode)
	}
	me, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/auth/me", "")
	_ = me
	var meBody map[string]any
	_, meBody = doJSON(t, c, "GET", ts.URL+"/api/v1/auth/me", "")
	myID := int64(meBody["id"].(float64))
	resp, _ = doJSON(t, c, "DELETE", fmt.Sprintf("%s/api/v1/users/%d", ts.URL, myID), "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("self delete = %d (must refuse: last user / self)", resp.StatusCode)
	}
}

// TestUserDeleteUnknownIDIsIdempotent exercises handleUserDelete's post-hoc
// disambiguation (review fix): once the guarded store Delete reports no row
// removed, an id that was never a user gets the same idempotent 204 other
// deletes in this API give for an unknown id — and, unlike the pre-fix
// handler, is never audited as a deletion that didn't happen.
func TestUserDeleteUnknownIDIsIdempotent(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	// A second user exists so the last-user guard can't engage here — this
	// isolates the "id never existed" branch from the "blocked" branch.
	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/users", `{"username":"sam","password":"another-long-pw"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, c, "DELETE", ts.URL+"/api/v1/users/999999", "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete unknown id = %d, want 204 (idempotent)", resp.StatusCode)
	}
	entries, err := st.Audit.List(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == "user.delete" {
			t.Fatalf("a no-op delete must not be audited, got %+v", e)
		}
	}
}

// TestPasswordChangeInvalidatesOtherSessions is the Task 9 review's routed
// addition: a password change must not leave the account's other sessions
// alive, but it also must not silently log the caller out of the tab they
// acted from.
func TestPasswordChangeInvalidatesOtherSessions(t *testing.T) {
	ts, c1, st := testServer(t)
	setupAndLogin(t, c1, ts.URL)

	// A second, independent session for the same user (e.g. another tab).
	jar2, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c2 := &http.Client{Jar: jar2}
	resp, _ := doJSON(t, c2, "POST", ts.URL+"/api/v1/auth/login", `{"username":"ajay","password":"a-long-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second login = %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, c2, "GET", ts.URL+"/api/v1/auth/me", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("session 2 before password change = %d", resp.StatusCode)
	}

	// Change the password via session 1.
	resp, _ = doJSON(t, c1, "POST", ts.URL+"/api/v1/users/self/password",
		`{"old":"a-long-password","new":"changed-long-pw"}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("password change = %d", resp.StatusCode)
	}

	// Session 2 is dead...
	resp, _ = doJSON(t, c2, "GET", ts.URL+"/api/v1/auth/me", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session 2 after password change = %d, want 401", resp.StatusCode)
	}
	// ...but session 1 — the one that made the change — is still alive.
	resp, _ = doJSON(t, c1, "GET", ts.URL+"/api/v1/auth/me", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session 1 after password change = %d, want 200", resp.StatusCode)
	}

	// The invalidation is disclosed in the existing user.password audit entry.
	entries, err := st.Audit.List(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range entries {
		if e.Action == "user.password" {
			found = true
			if !strings.Contains(e.Detail, "sessions_invalidated=1") {
				t.Fatalf("audit detail = %q, want it to record the one invalidated session", e.Detail)
			}
		}
	}
	if !found {
		t.Fatal("password change must be audited")
	}
}

// cookieValue returns the named cookie's current value from c's jar for u,
// or "" if it is not set.
func cookieValue(t *testing.T, c *http.Client, u *neturl.URL, name string) string {
	t.Helper()
	if c.Jar == nil {
		return ""
	}
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

// TestPasswordChangeRotatesTheCallersOwnSession is the other half of the
// Task 9 review finding TestPasswordChangeInvalidatesOtherSessions covers:
// sibling sessions were already invalidated, but the caller's own session
// and CSRF token survived a password change completely unchanged. A password
// is changed because it might be known, so the caller's own prior token
// must not still work afterwards either (M1 carry-forward, Task 28).
func TestPasswordChangeRotatesTheCallersOwnSession(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)

	u, err := neturl.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	before := cookieValue(t, c, u, auth.SessionCookie)
	beforeCSRF := cookieValue(t, c, u, auth.CSRFCookie)
	if before == "" || beforeCSRF == "" {
		t.Fatalf("expected both cookies set after login: session=%q csrf=%q", before, beforeCSRF)
	}

	resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/users/self/password",
		`{"old":"a-long-password","new":"changed-long-pw"}`)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("password change = %d", resp.StatusCode)
	}

	after := cookieValue(t, c, u, auth.SessionCookie)
	afterCSRF := cookieValue(t, c, u, auth.CSRFCookie)
	if after == "" || after == before {
		t.Fatalf("password change must rotate the session cookie: before=%q after=%q", before, after)
	}
	if afterCSRF == "" || afterCSRF == beforeCSRF {
		t.Fatalf("password change must rotate the CSRF cookie: before=%q after=%q", beforeCSRF, afterCSRF)
	}

	// The pre-rotation session must be dead outright, not merely superseded
	// in this client's own cookie jar.
	req, err := http.NewRequest("GET", ts.URL+"/api/v1/auth/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: before})
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the pre-rotation session must no longer authenticate, got %d", resp2.StatusCode)
	}

	// The new cookies the response set actually work.
	resp3, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/auth/me", "")
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("the rotated session must authenticate, got %d", resp3.StatusCode)
	}
}

// TestSelfPasswordRotationFragmentNeverClaimsARotationThatDidNotHappen is
// review round 1, important 2 and 3: handleSelfPassword used to append
// "own_session=rotated" to the audit detail unconditionally, even when
// deleting the caller's own pre-change session had failed (still logged,
// but the old cookie then still authenticates — the audit must not say
// "rotated" either), and a RotateSession failure returned 500 before
// s.audit ran at all, leaving a completed password change with no audit
// row. selfPasswordRotationFragment is the decision extracted out of
// handleSelfPassword so both are unit-testable without forcing a genuine
// database or crypto/rand failure (Config.Store and Config.Auth are
// concrete types here, not interfaces, so there is no seam to inject a
// failure through the real HTTP path for either).
func TestSelfPasswordRotationFragmentNeverClaimsARotationThatDidNotHappen(t *testing.T) {
	someErr := errors.New("boom")
	cases := []struct {
		name                    string
		ownDeleteErr, rotateErr error
		wantFragment            string
		wantOK                  bool
	}{
		{"clean rotation", nil, nil, "own_session=rotated", true},
		{"old session delete failed but a new one was minted", someErr, nil, "own_session=rotation-failed", true},
		{"minting the new session failed outright", nil, someErr, "own_session=rotation-failed", false},
		{"both failed", someErr, someErr, "own_session=rotation-failed", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fragment, ok := selfPasswordRotationFragment(c.ownDeleteErr, c.rotateErr)
			if fragment != c.wantFragment || ok != c.wantOK {
				t.Fatalf("selfPasswordRotationFragment(%v, %v) = (%q, %v), want (%q, %v)",
					c.ownDeleteErr, c.rotateErr, fragment, ok, c.wantFragment, c.wantOK)
			}
		})
	}
}

// TestSetupRefusesAWeakPasswordWithAPlainSentence: handleAuthSetup mapped
// every non-ErrSetupComplete failure to 400 with err.Error() attached, so a
// store that could not write read as the caller's own mistake — and the
// sentence it showed carried the package prefix a Go error is written with.
// The refusal a caller really can cause is a sentinel now, worded exactly as
// POST /users words the identical rule; anything else is this server's
// problem rather than theirs.
func TestSetupRefusesAWeakPasswordWithAPlainSentence(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/setup",
		fmt.Sprintf(`{"username":"ajay","password":"short","setupCode":%q}`, setupCodeAt(t, ts.URL)))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("weak password = %d, want 400", resp.StatusCode)
	}
	msg := fmt.Sprint(body["error"])
	if strings.Contains(msg, "auth:") {
		t.Errorf("error = %q, want a plain sentence with no package prefix in it", msg)
	}
	if msg != "username and a password of at least 8 characters are required" {
		t.Errorf("error = %q, want the same words POST /users uses for the same rule", msg)
	}
}
