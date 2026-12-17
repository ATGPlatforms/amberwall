package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// recorderError is the sentence out of a response a handler wrote directly,
// rather than through the http.Client the other tests use.
func recorderError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return body.Error
}

// pendingTOTPKey is the settings key auth.StartTOTP keeps a not-yet-confirmed
// secret under (auth.pendingKey, not visible from here): where the tests below
// put a value it cannot read.
func pendingTOTPKey(userID int64) string { return fmt.Sprintf("totp.pending.%d", userID) }

// TestTOTPVerifyAnswersEachFailureOnItsOwnTerms is the M4a sweep's fix for
// POST /auth/totp/verify: every ConfirmTOTP failure used to reach the caller
// as a 400 with the Go error's own text attached, so a wrong code, an
// enrolment that was never started, one that lapsed or ran out of attempts,
// and a store that could not read its own row all read as the household's
// mistake — and the last of them carried the store's sentence into the page.
// Each case answers on its own terms now.
func TestTOTPVerifyAnswersEachFailureOnItsOwnTerms(t *testing.T) {
	ctx := context.Background()
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	u, ok, err := st.Users.GetByName(ctx, "ajay")
	if err != nil || !ok {
		t.Fatalf("user = %v %v", ok, err)
	}

	// Nothing pending: a step the caller skipped, and the sentence is the
	// API's own — never the sentinel's "auth: " Go-ism.
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/verify", `{"code":"000000"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("verify with no setup in progress = %d %v, want 400", resp.StatusCode, body)
	}
	if msg, _ := body["error"].(string); msg != "no TOTP setup in progress — call setup first" {
		t.Fatalf("error = %q, want the plain sentence", msg)
	}

	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/setup", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp setup = %d %v", resp.StatusCode, body)
	}
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/verify", `{"code":"000000"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong code = %d %v, want 400", resp.StatusCode, body)
	}
	if msg, _ := body["error"].(string); msg != "wrong code" {
		t.Fatalf("error = %q, want %q", msg, "wrong code")
	}

	// ConfirmTOTP discards the pending secret on the fifth wrong code
	// (auth.pendingTOTPMaxAttempts, not visible from here); the one above was
	// the first of them, so the remaining four end in that sentence rather
	// than "wrong code" for ever.
	const maxAttempts = 5
	for attempt := 2; attempt <= maxAttempts; attempt++ {
		resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/verify", `{"code":"000000"}`)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("wrong code #%d = %d %v, want 400", attempt, resp.StatusCode, body)
		}
		msg, _ := body["error"].(string)
		want := "wrong code"
		if attempt == maxAttempts {
			want = "too many wrong codes — start TOTP setup again"
		}
		if msg != want {
			t.Fatalf("code #%d = %q, want %q", attempt, msg, want)
		}
	}

	// A pending secret from before the JSON envelope — a bare base32 string,
	// what a start that pre-dates it left behind — is expired rather than
	// unreadable: the sentence asks for a fresh start and names neither the
	// store nor the input.
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/setup", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second totp setup = %d %v", resp.StatusCode, body)
	}
	if err := st.Settings.SetSecret(ctx, pendingTOTPKey(u.ID), "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/verify", `{"code":"000000"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("verify over a lapsed pending secret = %d %v, want 400", resp.StatusCode, body)
	}
	if msg, _ := body["error"].(string); msg != "TOTP setup expired — start again" {
		t.Fatalf("error = %q, want the expired sentence", msg)
	}

	// A pending secret the store cannot open is this server failing, not
	// something the caller can fix. Settings.Set writes the column raw, so
	// this is the real store refusing to decrypt a row — the failure a
	// truncated or mislabelled one gives in production — and the answer must
	// carry none of its sentence.
	if err := st.Settings.Set(ctx, pendingTOTPKey(u.ID), "not-ciphertext"); err != nil {
		t.Fatal(err)
	}
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/auth/totp/verify", `{"code":"000000"}`)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("verify over an unreadable pending secret = %d %v, want 500", resp.StatusCode, body)
	}
	if msg, _ := body["error"].(string); msg != "internal error" {
		t.Fatalf("error = %q, want the generic sentence with nothing of the store in it", msg)
	}
}

// TestTOTPDisableAnswersEachFailureOnItsOwnTerms is the same fix for
// DELETE /auth/totp: a wrong password is the caller's to correct, an absent
// row is a 404 like every other absent row in this package, and a stored hash
// this server cannot verify is this server failing — it used to read as the
// household's bad password, with "auth: not an argon2id hash" in the body.
func TestTOTPDisableAnswersEachFailureOnItsOwnTerms(t *testing.T) {
	ctx := context.Background()
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)

	resp, body := doJSON(t, c, "DELETE", ts.URL+"/api/v1/auth/totp", `{"password":"not-the-password"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disable with a wrong password = %d %v, want 400", resp.StatusCode, body)
	}
	if msg, _ := body["error"].(string); msg != "wrong password" {
		t.Fatalf("error = %q, want %q", msg, "wrong password")
	}

	// A hash the store cannot parse — a corrupt row, not a mistyped password.
	u, ok, err := st.Users.GetByName(ctx, "ajay")
	if err != nil || !ok {
		t.Fatalf("user = %v %v", ok, err)
	}
	if err := st.Users.SetPassword(ctx, u.ID, "not-an-argon2id-hash"); err != nil {
		t.Fatal(err)
	}
	resp, body = doJSON(t, c, "DELETE", ts.URL+"/api/v1/auth/totp", `{"password":"a-long-password"}`)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("disable over an unparseable hash = %d %v, want 500", resp.StatusCode, body)
	}
	if msg, _ := body["error"].(string); msg != "internal error" {
		t.Fatalf("error = %q, want the generic sentence with nothing of the hash in it", msg)
	}

	// The absent-row half (auth.ErrNoSuchUser), called on the handler
	// directly: the session middleware proves the caller's row exists before
	// any route runs, so no live request can reach this branch — what is
	// under test is the mapping, and it is this package's own 404 sentence
	// for an absent row.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("DELETE", "/api/v1/auth/totp", strings.NewReader(`{"password":"a-long-password"}`))
	req.Header.Set("Content-Type", "application/json")
	serverOf(t, ts).handleTOTPDisable(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disable for a user the store does not have = %d, want 404", rec.Code)
	}
	if msg := recorderError(t, rec); msg != "no such user" {
		t.Fatalf("error = %q, want %q", msg, "no such user")
	}
}

// TestTOTPSetupAnswersAnAbsentUserAsNotFound covers the third handler of the
// family: POST /auth/totp/setup answered 500 "internal error" for StartTOTP's
// own no-such-user, which is the same absent row every other route in this
// package answers 404 for. Called on the handler directly, for the reason
// above: the middleware already proves the row exists, so only a handler
// called without one can reach it.
func TestTOTPSetupAnswersAnAbsentUserAsNotFound(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	rec := httptest.NewRecorder()
	serverOf(t, ts).handleTOTPSetup(rec, httptest.NewRequest("POST", "/api/v1/auth/totp/setup", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("setup for a user the store does not have = %d, want 404", rec.Code)
	}
	if msg := recorderError(t, rec); msg != "no such user" {
		t.Fatalf("error = %q, want %q", msg, "no such user")
	}
}

// sendJSON is doJSON answering the status and the raw body, so a test can
// quote an answer exactly.
func sendJSON(t *testing.T, c *http.Client, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if u, err := neturl.Parse(url); err == nil && c.Jar != nil {
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == auth.CSRFCookie {
				req.Header.Set("X-CSRF-Token", ck.Value)
			}
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(raw))
}

// auditRows is the audit rows with the given action, oldest first, each as
// "<user> from <address>", with " <detail>" after it when the row has one.
func auditRows(t *testing.T, st *store.Store, action string) []string {
	t.Helper()
	rows, err := st.Audit.List(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, row := range slices.Backward(rows) {
		if row.Action == action {
			s := row.User + " from " + row.From
			if row.Detail != "" {
				s += " " + row.Detail
			}
			out = append(out, s)
		}
	}
	return out
}

// TestASignInWritesAnAuthLoginAuditRow is S6c's failing first test: a
// sign-in was neither audited nor logged, so nothing said who signed in, or
// from where. Every sign-in writes a row and an Info line now.
func TestASignInWritesAnAuthLoginAuditRow(t *testing.T) {
	logs := captureLog(t)
	ts, c, st := testServer(t)
	createAccount(t, st, "ajay", "a-long-password")
	for i := 1; i <= 2; i++ {
		if resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", rightLogin); resp.StatusCode != http.StatusOK {
			t.Fatalf("sign-in %d = %d %v, want 200", i, resp.StatusCode, body)
		}
	}
	if got, want := auditRows(t, st, "auth.login"), []string{"ajay from 127.0.0.1", "ajay from 127.0.0.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("auth.login audit rows after two sign-ins = %q, want %q", got, want)
	}
	const line = `level=INFO msg="signed in" user=ajay from=127.0.0.1` + "\n"
	if n := strings.Count(logs.String(), line); n != 2 {
		t.Errorf("%d lines saying ajay signed in after two sign-ins, want 2:\n%s", n, logs.String())
	}
}

// TestLoginAnswersItsRefusalsInSentences (S6c): Login answered a bare word,
// and the Login screen showed it as it was. Each refusal is a sentence now,
// with the old word as its code. A refused sign-in that carried a code names
// the code too, because the password may have been right (final review, M2).
func TestLoginAnswersItsRefusalsInSentences(t *testing.T) {
	captureLog(t) // the refusals' Warns belong to their own test
	ctx := context.Background()
	ts, c, st := testServer(t)
	createAccount(t, st, "ajay", "a-long-password")
	u, _, err := st.Users.GetByName(ctx, "ajay")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Users.SetTOTPSecret(ctx, u.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	login := func(body string) (int, string) { return sendJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", body) }
	const (
		bad     = `{"error":"That user name and password don't match.","code":"bad_credentials"}`
		badCode = `{"error":"That user name, password or code doesn't match.","code":"bad_credentials"}`
		askCode = `{"error":"Enter the 6-digit code from your authenticator app.","code":"totp_required"}`
		limited = `{"error":"Too many sign-in attempts. Wait a minute, then try again.","code":"rate_limited"}`
	)
	if status, body := login(wrongLogin); status != http.StatusUnauthorized || body != bad {
		t.Errorf("a wrong password = %d %s, want 401 %s", status, body, bad)
	}
	if status, body := login(rightLogin); status != http.StatusUnauthorized || body != askCode {
		t.Errorf("the right password without the code = %d %s, want 401 %s", status, body, askCode)
	}
	if status, body := login(`{"username":"ajay","password":"a-long-password","totp":"abcdef"}`); status != http.StatusUnauthorized || body != badCode {
		t.Errorf("the right password with a wrong code = %d %s, want 401 %s", status, body, badCode)
	}
	if status, body := login(`{"username":"ajay","password":"not-the-password","totp":"abcdef"}`); status != http.StatusUnauthorized || body != badCode {
		t.Errorf("a wrong password with a code = %d %s, want 401 %s", status, body, badCode)
	}
	login(wrongLogin)
	if status, body := login(rightLogin); status != http.StatusTooManyRequests || body != limited {
		t.Errorf("a sixth attempt in the minute = %d %s, want 429 %s", status, body, limited)
	}
}

// TestASignOutWritesAnAuthLogoutAuditRow (S6c): signing out is audited too,
// under the account that signed out.
func TestASignOutWritesAnAuthLogoutAuditRow(t *testing.T) {
	captureLog(t)
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	if resp, _ := doJSON(t, c, "POST", ts.URL+"/api/v1/auth/logout", ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("sign-out = %d, want 204", resp.StatusCode)
	}
	if got, want := auditRows(t, st, "auth.logout"), []string{"ajay from 127.0.0.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("auth.logout audit rows = %q, want %q", got, want)
	}
}

// TestAFailedSignInIsAuditedOnceAMinuteAnAddress (S6c): a failed sign-in
// writes an auth.login.failed row and a Warn, naming the user name tried, cut
// to 32 characters, and the code Login answered with; one a limit refused
// writes auth.login.limited. Each is kept to the first a minute for each
// limiter key, so a guesser fills neither the audit log nor the log. The Warn
// names the client's own address.
func TestAFailedSignInIsAuditedOnceAMinuteAnAddress(t *testing.T) {
	logs := captureLog(t)
	ctx := context.Background()
	ts, _, st := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	createAccount(t, st, "ajay", "a-long-password")
	hash, err := auth.HashPassword("another-password")
	if err != nil {
		t.Fatal(err)
	}
	ada, err := st.Users.Create(ctx, "ada", hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Users.SetTOTPSecret(ctx, ada.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	srv := serverOf(t, ts)
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	srv.failedLogin.now = func() time.Time { return now }
	srv.limitedLogin.now = func() time.Time { return now }
	long, short := strings.Repeat("é", 40), strings.Repeat("é", 32)
	try := func(from, user, password string) {
		sendJSON(t, clientFor(t, from), "POST", ts.URL+"/api/v1/auth/login",
			fmt.Sprintf(`{"username":%q,"password":%q}`, user, password))
	}
	try("203.0.113.1", "ajay", "not-the-password")     // a row
	try("203.0.113.1", "ajay", "not-the-password")     // the same minute: none
	try("203.0.113.2", long, "not-the-password")       // another address: a row, the name cut
	try("203.0.113.3", "ada", "another-password")      // the code asked for: a row
	try("2001:db8:1:2::1", "ajay", "not-the-password") // a row
	try("2001:db8:1:2::2", "ajay", "not-the-password") // the same /64: none
	for range 3 {
		try("203.0.113.1", "ajay", "not-the-password") // 203.0.113.1's third to fifth: none
	}
	try("203.0.113.1", "ajay", "a-long-password") // its limit refuses: a limited row
	try("203.0.113.1", "ajay", "a-long-password") // the same minute: none
	now = now.Add(time.Minute)
	try("203.0.113.1", "ajay", "a-long-password") // still refused, in a new minute: a row
	try("203.0.113.2", long, "not-the-password")  // a new minute: a row

	wantFailed := []string{
		"ajay from 203.0.113.1 reason=bad_credentials",
		short + " from 203.0.113.2 reason=bad_credentials",
		"ada from 203.0.113.3 reason=totp_required",
		"ajay from 2001:db8:1:2::1 reason=bad_credentials",
		short + " from 203.0.113.2 reason=bad_credentials",
	}
	if got := auditRows(t, st, "auth.login.failed"); !reflect.DeepEqual(got, wantFailed) {
		t.Errorf("auth.login.failed rows =\n%q\nwant\n%q", got, wantFailed)
	}
	wantLimited := []string{"ajay from 203.0.113.1 reason=rate_limited", "ajay from 203.0.113.1 reason=rate_limited"}
	if got := auditRows(t, st, "auth.login.limited"); !reflect.DeepEqual(got, wantLimited) {
		t.Errorf("auth.login.limited rows =\n%q\nwant\n%q", got, wantLimited)
	}
	const msg = `level=WARN msg="a sign-in failed" `
	var got []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if i := strings.Index(line, msg); i >= 0 {
			got = append(got, line[i+len(msg):])
		}
	}
	want := []string{
		"user=ajay from=203.0.113.1 reason=bad_credentials",
		"user=" + short + " from=203.0.113.2 reason=bad_credentials",
		"user=ada from=203.0.113.3 reason=totp_required",
		"user=ajay from=2001:db8:1:2::1 reason=bad_credentials",
		"user=ajay from=203.0.113.1 reason=rate_limited",
		"user=ajay from=203.0.113.1 reason=rate_limited",
		"user=" + short + " from=203.0.113.2 reason=bad_credentials",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Warns saying a sign-in failed =\n%q\nwant\n%q\nlog:\n%s", got, want, logs.String())
	}
}

// TestThePasswordRoutesAnswerBusySlotsWith429 (S6c): adding a user,
// changing a password and turning TOTP off hash or check a password, so each
// answers a 429 with the busy sentence when the Argon2id slots stayed busy
// for 5 s, not the 500 of a server that failed.
func TestThePasswordRoutesAnswerBusySlotsWith429(t *testing.T) {
	captureLog(t)
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	srv := serverOf(t, ts)
	hash, verify, disable := srv.hashPassword, srv.verifyPassword, srv.disableTOTP
	busyHash := func(string) (string, error) { return "", auth.ErrRateLimited }
	busyVerify := func(string, string) (bool, error) { return false, auth.ErrRateLimited }
	busyDisable := func(context.Context, int64, string) error { return auth.ErrRateLimited }
	const want = `{"error":"Amberwall is busy checking other passwords. Try again in a few seconds.","code":"rate_limited"}`
	for _, tc := range []struct {
		name, method, path, body string
		busy                     func()
	}{
		{"adding a user", "POST", "/api/v1/users", `{"username":"ada","password":"another-password"}`,
			func() { srv.hashPassword = busyHash }},
		{"changing a password, checking the old one", "POST", "/api/v1/users/self/password", `{"old":"a-long-password","new":"a-newer-password"}`,
			func() { srv.verifyPassword = busyVerify }},
		{"changing a password, hashing the new one", "POST", "/api/v1/users/self/password", `{"old":"a-long-password","new":"a-newer-password"}`,
			func() { srv.hashPassword = busyHash }},
		{"turning TOTP off", "DELETE", "/api/v1/auth/totp", `{"password":"a-long-password"}`,
			func() { srv.disableTOTP = busyDisable }},
	} {
		srv.hashPassword, srv.verifyPassword, srv.disableTOTP = hash, verify, disable
		tc.busy()
		if status, body := sendJSON(t, c, tc.method, ts.URL+tc.path, tc.body); status != http.StatusTooManyRequests || body != want {
			t.Errorf("%s with the slots busy = %d %s, want 429 %s", tc.name, status, body, want)
		}
	}
}

// TestNoPasswordOrCodeReachesTheLogOrTheAudit (S6c): setup, each kind of
// sign-in and sign-out leave no password, no setup code and no authenticator
// code in the log or in any audit row.
func TestNoPasswordOrCodeReachesTheLogOrTheAudit(t *testing.T) {
	logs := captureLog(t)
	ctx := context.Background()
	ts, _, st := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	code := setupCodeAt(t, ts.URL)
	home := clientFor(t, "203.0.113.1")
	if status, body := postSetup(t, home, ts.URL, "application/json",
		fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, code)); status != http.StatusCreated {
		t.Fatalf("setup = %d %s, want 201", status, body)
	}
	login := func(c *http.Client, body string) { sendJSON(t, c, "POST", ts.URL+"/api/v1/auth/login", body) }
	login(home, rightLogin)
	sendJSON(t, home, "POST", ts.URL+"/api/v1/auth/logout", "")
	guesser := clientFor(t, "203.0.113.2")
	for range 6 {
		login(guesser, wrongLogin) // five failures, then the limit
	}
	u, _, err := st.Users.GetByName(ctx, "ajay")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Users.SetTOTPSecret(ctx, u.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	login(clientFor(t, "203.0.113.3"), rightLogin) // the code asked for
	login(clientFor(t, "203.0.113.4"), `{"username":"ajay","password":"a-long-password","totp":"731904"}`)
	for _, action := range []string{"auth.setup", "auth.login", "auth.logout", "auth.login.failed", "auth.login.limited"} {
		if len(auditRows(t, st, action)) == 0 {
			t.Errorf("no %s row: the test never reached the path that writes it", action)
		}
	}
	rows, err := st.Audit.List(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	var audit strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&audit, "%s %s %s %s\n", row.User, row.Action, row.Detail, row.From)
	}
	for _, secret := range []string{"a-long-password", "not-the-password", code, strings.ReplaceAll(code, "-", ""), "731904"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("%q is in the log:\n%s", secret, logs.String())
		}
		if strings.Contains(audit.String(), secret) {
			t.Errorf("%q is in an audit row:\n%s", secret, audit.String())
		}
	}
}
