package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// postSetup posts body to POST /auth/setup with the given Content-Type and
// answers the status and the raw body, so a test can quote the refusal
// exactly.
func postSetup(t *testing.T, c *http.Client, base, contentType, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("POST", base+"/api/v1/auth/setup", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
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

// setupStillOpen reads GET /auth/state: true while no account exists.
func setupStillOpen(t *testing.T, c *http.Client, base string) bool {
	t.Helper()
	resp, body := doJSON(t, c, "GET", base+"/api/v1/auth/state", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth/state = %d", resp.StatusCode)
	}
	return body["setupDone"] == false
}

// TestSetupWithNoCodeIsRefusedWith403 is S1's first failing test: whoever
// reached the port first could create the first account with a name and a
// password alone, and own the instance.
func TestSetupWithNoCodeIsRefusedWith403(t *testing.T) {
	captureLog(t) // the wrong-code Warn belongs to its own test
	ts, c, _ := testServer(t)
	status, body := postSetup(t, c, ts.URL, "application/json", `{"username":"mallory","password":"a-long-password"}`)
	const want = `{"error":"That setup code is not right. Use the code Amberwall printed when it started.","code":"setup-code"}`
	if status != http.StatusForbidden || body != want {
		t.Errorf("setup with no code = %d %s, want 403 %s", status, body, want)
	}
	if !setupStillOpen(t, c, ts.URL) {
		t.Error("an account was created without the setup code")
	}
}

// TestATextPlainBodyIsRefusedWith415 is S1's second failing test: a page on
// another website can post a text/plain body, which browsers send without a
// preflight, and the API used to read it as JSON all the same.
func TestATextPlainBodyIsRefusedWith415(t *testing.T) {
	ts, c, _ := testServer(t)
	status, body := postSetup(t, c, ts.URL, "text/plain", `{"username":"mallory","password":"a-long-password"}`)
	const want = `{"error":"Amberwall only accepts JSON here.","code":"content-type"}`
	if status != http.StatusUnsupportedMediaType || body != want {
		t.Errorf("a text/plain setup = %d %s, want 415 %s", status, body, want)
	}
	if !setupStillOpen(t, c, ts.URL) {
		t.Error("a text/plain body created an account")
	}
}

// TestSetupWithTheCodeCreatesTheAccountAndAuditsIt (S1): the right code
// creates the account, an audit row auth.setup names it, and one log line
// says so. Neither the code nor the password reaches a log line or the
// answer.
func TestSetupWithTheCodeCreatesTheAccountAndAuditsIt(t *testing.T) {
	logs := captureLog(t)
	ts, c, st := testServer(t)
	code := setupCodeAt(t, ts.URL)
	status, body := postSetup(t, c, ts.URL, "application/json",
		fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, code))
	if status != http.StatusCreated {
		t.Fatalf("setup = %d %s, want 201", status, body)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range rows {
		if row.Action == "auth.setup" {
			got = append(got, row.User+" from "+row.From)
		}
	}
	if want := []string{"ajay from 127.0.0.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("auth.setup audit rows = %q, want %q", got, want)
	}
	const line = `level=INFO msg="the first account was created" user=ajay from=127.0.0.1` + "\n"
	if n := strings.Count(logs.String(), line); n != 1 {
		t.Errorf("%d lines saying the first account was created, want 1:\n%s", n, logs.String())
	}
	for _, secret := range []string{code, strings.ReplaceAll(code, "-", ""), "a-long-password"} {
		if strings.Contains(logs.String(), secret) || strings.Contains(body, secret) {
			t.Errorf("%q is in the log or the answer", secret)
		}
	}
}

// TestASixthSetupAttemptInAMinuteIsRefusedWith429 (S1): five attempts a
// minute from one address; the sixth is refused, even with the right code.
func TestASixthSetupAttemptInAMinuteIsRefusedWith429(t *testing.T) {
	captureLog(t)
	ts, c, _ := testServer(t)
	for i := 1; i <= 5; i++ {
		status, body := postSetup(t, c, ts.URL, "application/json",
			`{"username":"ajay","password":"a-long-password","setupCode":"WRONG-CODE-0000"}`)
		if status != http.StatusForbidden {
			t.Fatalf("wrong code %d = %d %s, want 403", i, status, body)
		}
	}
	status, body := postSetup(t, c, ts.URL, "application/json",
		fmt.Sprintf(`{"username":"ajay","password":"a-long-password","setupCode":%q}`, setupCodeAt(t, ts.URL)))
	const want = `{"error":"Too many setup attempts. Wait a minute, then try again.","code":"rate_limited"}`
	if status != http.StatusTooManyRequests || body != want {
		t.Errorf("a sixth attempt = %d %s, want 429 %s", status, body, want)
	}
}

// TestSetupCountsAttemptsByLimiterKey (S1, S7): the setup limit counts what
// limiterKey answers, so behind a trusted proxy a host that steps through
// the addresses of its IPv6 /64 gets no fresh attempts.
func TestSetupCountsAttemptsByLimiterKey(t *testing.T) {
	captureLog(t)
	ts, _, _ := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	const wrong = `{"username":"ajay","password":"a-long-password","setupCode":"WRONG-CODE-0000"}`
	for i := 1; i <= 5; i++ {
		if status, body := postSetup(t, clientFor(t, fmt.Sprintf("2001:db8:1:2::%d", i)), ts.URL, "application/json", wrong); status != http.StatusForbidden {
			t.Fatalf("wrong code %d = %d %s, want 403", i, status, body)
		}
	}
	if status, body := postSetup(t, clientFor(t, "2001:db8:1:2::99"), ts.URL, "application/json", wrong); status != http.StatusTooManyRequests {
		t.Errorf("a sixth attempt from the same /64 = %d %s, want 429", status, body)
	}
}

// TestAWrongSetupCodeIsLoggedOnceAMinuteAnAddress (S1): the Warn names the
// address that tried, at most once a minute for each address.
func TestAWrongSetupCodeIsLoggedOnceAMinuteAnAddress(t *testing.T) {
	logs := captureLog(t)
	ts, _, _ := testServerWithConfig(t, func(cfg *Config) { cfg.TrustedProxies = loopbackProxy })
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	serverOf(t, ts).wrongCode.now = func() time.Time { return now }
	a, b := clientFor(t, "203.0.113.1"), clientFor(t, "203.0.113.2")
	const wrong = `{"username":"ajay","password":"a-long-password","setupCode":"WRONG-CODE-0000"}`
	warnings := func(from string) int {
		return strings.Count(logs.String(), `level=WARN msg="a setup attempt used the wrong setup code" from=`+from+"\n")
	}
	postSetup(t, a, ts.URL, "application/json", wrong)
	postSetup(t, a, ts.URL, "application/json", wrong)
	if n := warnings("203.0.113.1"); n != 1 {
		t.Fatalf("%d warnings for two wrong codes from one address in a minute, want 1:\n%s", n, logs.String())
	}
	postSetup(t, b, ts.URL, "application/json", wrong)
	if n := warnings("203.0.113.2"); n != 1 {
		t.Fatalf("%d warnings for a second address in the same minute, want 1:\n%s", n, logs.String())
	}
	now = now.Add(time.Minute)
	postSetup(t, a, ts.URL, "application/json", wrong)
	if n := warnings("203.0.113.1"); n != 2 {
		t.Fatalf("%d warnings for the first address a minute later, want 2:\n%s", n, logs.String())
	}
}

// TestAPostFromAnotherWebsiteIsRefused (S1): Go's own cross-origin check, in
// front of every route. A request that gets past it here answers 401:
// logout needs a session, and none of these has one.
func TestAPostFromAnotherWebsiteIsRefused(t *testing.T) {
	ts, c, _ := testServer(t)
	const refused = `{"error":"This request came from another website, so Amberwall refused it.","code":"cross-origin"}`
	for _, tc := range []struct {
		name, method, path string
		header             map[string]string
		want               int
	}{
		{"Sec-Fetch-Site: cross-site", "POST", "/api/v1/auth/logout", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"Sec-Fetch-Site: same-site", "POST", "/api/v1/auth/logout", map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"another website's Origin, no Sec-Fetch-Site", "POST", "/api/v1/auth/logout", map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		{"Sec-Fetch-Site: same-origin", "POST", "/api/v1/auth/logout", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusUnauthorized},
		{"its own Origin", "POST", "/api/v1/auth/logout", map[string]string{"Origin": ts.URL}, http.StatusUnauthorized},
		{"neither header, as from Go's client", "POST", "/api/v1/auth/logout", nil, http.StatusUnauthorized},
		{"a GET from another website", "GET", "/api/v1/auth/state", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, ts.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range tc.header {
				req.Header.Set(k, v)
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
			if resp.StatusCode != tc.want {
				t.Errorf("%s %s = %d %s, want %d", tc.method, tc.path, resp.StatusCode, raw, tc.want)
			}
			if tc.want == http.StatusForbidden && strings.TrimSpace(string(raw)) != refused {
				t.Errorf("refusal = %s, want %s", raw, refused)
			}
		})
	}
}

// TestOnlyAJSONBodyIsRead (S1): readJSON reads a body that says it is
// application/json, parameters and letter case aside, and answers anything
// else 415 without reading it.
func TestOnlyAJSONBodyIsRead(t *testing.T) {
	for _, tc := range []struct {
		contentType string
		ok          bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON", true},
		{"", false},
		{"text/plain", false},
		{"application/x-www-form-urlencoded", false},
	} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"ajay"}`))
		if tc.contentType != "" {
			r.Header.Set("Content-Type", tc.contentType)
		}
		var dst struct{ Name string }
		if ok := readJSON(rec, r, &dst); ok != tc.ok {
			t.Errorf("Content-Type %q: readJSON = %v, want %v", tc.contentType, ok, tc.ok)
			continue
		}
		if tc.ok && dst.Name != "ajay" {
			t.Errorf("Content-Type %q: read %+v", tc.contentType, dst)
		}
		if !tc.ok && (rec.Code != http.StatusUnsupportedMediaType || strings.TrimSpace(rec.Body.String()) != `{"error":"Amberwall only accepts JSON here.","code":"content-type"}`) {
			t.Errorf("Content-Type %q: %d %s, want the 415", tc.contentType, rec.Code, rec.Body)
		}
	}
}

// TestReadOptionalJSONChecksTheTypeOnlyWhenABodyWasSent (S1): no body needs
// no Content-Type; a body that was sent must say it is JSON.
func TestReadOptionalJSONChecksTheTypeOnlyWhenABodyWasSent(t *testing.T) {
	for _, tc := range []struct {
		name, body, contentType string
		ok                      bool
	}{
		{"no body and no type", "", "", true},
		{"a JSON body", `{"name":"ajay"}`, "application/json", true},
		{"a text/plain body", `{"name":"ajay"}`, "text/plain", false},
		{"a body with no type", `{"name":"ajay"}`, "", false},
	} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/", strings.NewReader(tc.body))
		if tc.contentType != "" {
			r.Header.Set("Content-Type", tc.contentType)
		}
		var dst struct{ Name string }
		if ok := readOptionalJSON(rec, r, &dst); ok != tc.ok {
			t.Errorf("%s: readOptionalJSON = %v, want %v (%d %s)", tc.name, ok, tc.ok, rec.Code, rec.Body)
			continue
		}
		if !tc.ok && rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s: %d, want 415", tc.name, rec.Code)
		}
	}
}

// TestTheSkeletonPageAsksForTheSetupCode (S1): the page served when no UI is
// built has the setup code field and sends it. It reads GET /auth/state to
// choose its form: its old probe, a POST to /auth/setup with no code, now
// spends one of setup's five attempts a minute and logs a wrong code.
func TestTheSkeletonPageAsksForTheSetupCode(t *testing.T) {
	ts, c, _ := testServer(t)
	get := func(path string) string {
		t.Helper()
		resp, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d %v", path, resp.StatusCode, err)
		}
		return string(raw)
	}
	page, script := get("/"), get("/skeleton.js")
	for _, want := range []string{
		`<input id="setup-code" placeholder="Setup code" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" aria-describedby="setup-code-help">`,
		`<small id="setup-code-help">Amberwall printed it when it started. On the computer running Amberwall, run <code>docker logs amberwall</code>.</small>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the skeleton page lacks %s", want)
		}
	}
	for _, want := range []string{
		`setupCode: $("setup-code").value`,
		`const state = await api("/auth/state");`,
		`if (state.ok && (await state.json()).setupDone) $("login-form").classList.remove("hidden");`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("skeleton.js lacks %s", want)
		}
	}
	if strings.Contains(script, `body: "{}"`) {
		t.Error(`skeleton.js still probes POST /auth/setup with an empty body`)
	}
}
