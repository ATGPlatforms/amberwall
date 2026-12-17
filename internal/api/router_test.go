package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
)

type recordingRouterManager struct {
	fakeRouterManager
	connected []string
	// confirmed records the confirmNotSetUp flag of every Connect, in the
	// same order as connected: "Connect anyway" is only real if the flag
	// reaches the manager, which is the one thing that skips the D21 check.
	confirmed []bool
	// fingerprints records the fingerprint of every Connect, in the same
	// order, as the route read it.
	fingerprints []string
	repins       int
}

func (m *recordingRouterManager) Connect(_ context.Context, req ConnectRequest) (RouterInfo, error) {
	m.connected = append(m.connected, req.Host+"/"+req.User+"/"+req.Password)
	m.confirmed = append(m.confirmed, req.ConfirmNotSetUp)
	m.fingerprints = append(m.fingerprints, req.Fingerprint)
	m.info = RouterInfo{Configured: true, Host: req.Host, User: "amberwall",
		RESTFingerprint: "aa11", SSHFingerprint: "bb22", Reachable: true}
	return m.info, nil
}

func (m *recordingRouterManager) CheckAgain(context.Context) (TrustCheck, error) {
	m.repins++
	return TrustCheck{State: CheckMatches}, nil
}

func TestRouterConnectAndRepin(t *testing.T) {
	rm := &recordingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "GET", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusOK || body["configured"] != false {
		t.Fatalf("router info = %d %v", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect", `{"host":"","username":"admin","password":"x"}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty host = %d", resp.StatusCode)
	}
	resp, body = doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect",
		`{"host":"192.168.88.1","username":"admin","password":"defadmin"}`)
	if resp.StatusCode != http.StatusOK || body["restFingerprint"] != "aa11" || body["sshFingerprint"] != "bb22" {
		t.Fatalf("connect = %d %v", resp.StatusCode, body)
	}
	if len(rm.connected) != 1 || rm.connected[0] != "192.168.88.1/admin/defadmin" {
		t.Fatalf("manager saw %v", rm.connected)
	}
	resp, _ = doJSON(t, c, "POST", ts.URL+"/api/v1/router/repin", "")
	if resp.StatusCode != http.StatusOK || rm.repins != 1 {
		t.Fatalf("repin = %d (%d repins)", resp.StatusCode, rm.repins)
	}
}

// TestRouterConnectNamesEachEmptyField: Connect refuses an empty field in
// the household's words before the router manager hears of it. One sentence
// names every field that is missing, with a 400 and the code missing-fields.
// An address of spaces only counts as empty; the other fields are taken as
// typed.
func TestRouterConnectNamesEachEmptyField(t *testing.T) {
	rm := &recordingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct{ host, user, password, want string }{
		{"", "admin", "pw", "Type the router's address."},
		{"   ", "admin", "pw", "Type the router's address."},
		{"192.168.88.1", "", "pw", "Type the router's user name."},
		{"192.168.88.1", "admin", "", "Type the router's password."},
		{"", "", "pw", "Type the router's address and user name."},
		{"", "admin", "", "Type the router's address and password."},
		{"192.168.88.1", "", "", "Type the router's user name and password."},
		{"", "", "", "Type the router's address, user name and password."},
	} {
		body, err := json.Marshal(map[string]string{"host": tc.host, "username": tc.user, "password": tc.password})
		if err != nil {
			t.Fatal(err)
		}
		resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect", string(body))
		if resp.StatusCode != http.StatusBadRequest || len(out) != 2 || out["error"] != tc.want || out["code"] != "missing-fields" {
			t.Errorf("connect %q/%q/%q = %d %v, want 400 {error: %q, code: missing-fields}",
				tc.host, tc.user, tc.password, resp.StatusCode, out, tc.want)
		}
	}
	if len(rm.connected) != 0 {
		t.Errorf("the router manager was asked to connect %v; an empty field must stop the request first", rm.connected)
	}
}

// TestRouterConnectTakesTheUserAndPasswordAsTyped: only the address is
// trimmed. A user name and password of spaces are what the household typed,
// and reach the router manager as they are.
func TestRouterConnectTakesTheUserAndPasswordAsTyped(t *testing.T) {
	rm := &recordingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect", `{"host":"192.168.88.1","username":" ","password":" "}`)
	if resp.StatusCode != http.StatusOK || len(rm.connected) != 1 || rm.connected[0] != "192.168.88.1/ / " {
		t.Errorf(`connect with a user name and password of " " = %d %v, and the router manager was asked to connect %q; want 200 and ["192.168.88.1/ / "]`,
			resp.StatusCode, out, rm.connected)
	}
}

// failingRouterManager fails Connect, Check again and Disconnect with err.
type failingRouterManager struct {
	fakeRouterManager
	err error
}

func (m *failingRouterManager) Connect(context.Context, ConnectRequest) (RouterInfo, error) {
	return RouterInfo{}, m.err
}

func (m *failingRouterManager) CheckAgain(context.Context) (TrustCheck, error) {
	return TrustCheck{}, m.err
}

func (m *failingRouterManager) Disconnect(context.Context) error { return m.err }

// TestConnectAndCheckAgainWordEveryFailure is launch-safety spec T8 at Connect
// and at the Router screen's Check again, one row per shape of failure in T8's
// table: each answers its row's status, sentence and code, with the error's
// own words, masked, as the detail. Check again says its own sentence where
// the row has one. The log line names the route's op.
func TestConnectAndCheckAgainWordEveryFailure(t *testing.T) {
	rm := &failingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	logs := captureLogs(t)
	routes := []struct{ path, body, op string }{
		{"/api/v1/router/connect", `{"host":"192.168.88.1","username":"admin","password":"defadmin"}`, opConnect},
		{"/api/v1/router/repin", "", opRepin},
	}
	n := 0
	for _, row := range builtRouterFailures() {
		rm.err = row.err
		for _, rt := range routes {
			sentence := row.sentence
			if rt.op == opRepin && row.repin != "" {
				sentence = row.repin
			}
			resp, body := doJSON(t, c, "POST", ts.URL+rt.path, rt.body)
			want := map[string]any{"error": sentence, "code": row.code, "detail": row.detail}
			if resp.StatusCode != row.status || !maps.Equal(body, want) {
				t.Errorf("%s: POST %s = %d %v, want %d %v", row.name, rt.path, resp.StatusCode, body, row.status, want)
			}
			n++
			lines := logs.matching("a router operation failed")
			if len(lines) != n || !strings.Contains(lines[n-1], " op="+rt.op+" code="+row.code+" ") {
				t.Fatalf("%s: after POST %s the log says %q, want a new line for op=%s", row.name, rt.path, lines, rt.op)
			}
		}
	}
	if n < 32 {
		t.Errorf("%d failures were sent, want T8's nine shapes, Connect's four refusals, the two stopped-answering rows and the reset through both routes", n)
	}
}

// alreadyConnectingRouterManager is a RouterManager whose Connect and
// Disconnect always report a Connect already in flight — router.go's own
// error-mapping switch is what
// TestRouterConnectAndDisconnectMapAlreadyConnectingTo409 exercises,
// independently of cmd/amberwalld's actual single-flight mutex (which
// cmd/amberwalld's own TestConnectAndDisconnectAreSingleFlighted covers).
// Check again never answers it: the trust worker takes connectMu without
// waiting, and a taken lock is its "busy" (M5c §3.6).
type alreadyConnectingRouterManager struct{ fakeRouterManager }

func (alreadyConnectingRouterManager) Connect(context.Context, ConnectRequest) (RouterInfo, error) {
	return RouterInfo{}, ErrAlreadyConnecting
}

func (alreadyConnectingRouterManager) Disconnect(context.Context) error { return ErrAlreadyConnecting }

// TestRouterConnectAndDisconnectMapAlreadyConnectingTo409 is the M1
// carry-forward (Task 28): a Connect or a Disconnect that finds a connect
// already in flight must answer 409, through the same errors.Is-based
// mapping every other API-facing sentinel in this package uses, not the
// default 502 (which reads as the router refusing to answer, not this
// server's own state).
func TestRouterConnectAndDisconnectMapAlreadyConnectingTo409(t *testing.T) {
	ts, c, _ := testServerWith(t, &alreadyConnectingRouterManager{})
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect",
		`{"host":"192.168.88.1","username":"admin","password":"defadmin"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("connect while already connecting = %d %v, want 409", resp.StatusCode, body)
	}
	// D21: Disconnect shares the same single flight (connectMu), so it
	// answers the same 409 rather than deleting settings out from under a
	// connect that is still writing them.
	resp, body = doJSON(t, c, "DELETE", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("disconnect while already connecting = %d %v, want 409", resp.StatusCode, body)
	}
}

// notSetUpRouterManager is a RouterManager that refuses a connect the way
// cmd/amberwalld's does when the router holds none of Amberwall's own rows
// (D21) — the one refusal the Router screen answers with a question instead
// of an error line.
type notSetUpRouterManager struct{ fakeRouterManager }

func (notSetUpRouterManager) Connect(context.Context, ConnectRequest) (RouterInfo, error) {
	return RouterInfo{}, ErrNotSetUpByAmberwall
}

// TestRouterConnectNotSetUpAnswers409WithItsCode pins both halves of that
// refusal: the sentence the household reads, and the code Connect.tsx
// branches on to offer the wizard door. Without the code the screen could not
// tell this 409 from "a connect is already in progress", which it must show
// as an ordinary error.
func TestRouterConnectNotSetUpAnswers409WithItsCode(t *testing.T) {
	ts, c, _ := testServerWith(t, &notSetUpRouterManager{})
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect",
		`{"host":"192.168.88.1","username":"admin","password":"defadmin"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("connect to a router Amberwall never set up = %d %v, want 409", resp.StatusCode, body)
	}
	if body["code"] != "not-set-up" {
		t.Fatalf("code = %v, want not-set-up", body["code"])
	}
	if body["error"] != "This router has not been set up by Amberwall." {
		t.Fatalf("error = %v, want the sentence the screen shows", body["error"])
	}
}

// TestRouterConnectCarriesTheConfirmation is the other side of that 409:
// "Connect anyway" is the same request with confirmNotSetUp set, and the flag
// has to reach the manager, which is what skips the aw:-row check and runs
// the bootstrap.
func TestRouterConnectCarriesTheConfirmation(t *testing.T) {
	rm := &recordingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect",
		`{"host":"192.168.88.1","username":"admin","password":"defadmin","confirmNotSetUp":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("connect = %d %v", resp.StatusCode, body)
	}
	if len(rm.confirmed) != 1 || !rm.confirmed[0] {
		t.Fatalf("manager saw confirmNotSetUp = %v, want [true]", rm.confirmed)
	}
}

// disconnectingRouterManager records Disconnect and answers whatever the test
// seeded.
type disconnectingRouterManager struct {
	fakeRouterManager
	err   error
	calls int
}

func (m *disconnectingRouterManager) Disconnect(context.Context) error {
	m.calls++
	return m.err
}

// TestRouterDisconnectForgetsAndMapsBusyTo409 covers D21's second route: a
// disconnect reaches the manager (204, audited), a busy router is refused
// with the sentence the card shows, and the refused call never reaches the
// manager — nothing may be deleted while an apply or a set-up is running.
func TestRouterDisconnectForgetsAndMapsBusyTo409(t *testing.T) {
	rm := &disconnectingRouterManager{}
	ts, c, st := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "DELETE", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusNoContent || rm.calls != 1 {
		t.Fatalf("disconnect = %d, manager calls %d %v, want 204", resp.StatusCode, rm.calls, body)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Action != "router.disconnect" {
		t.Fatalf("audit rows = %+v, want a router.disconnect row", rows)
	}

	rm.err = ErrRouterBusy
	resp, body = doJSON(t, c, "DELETE", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("disconnect while busy = %d %v, want 409", resp.StatusCode, body)
	}
	if body["error"] != "A change or a set-up is running on this router; wait for it to finish." {
		t.Fatalf("busy error = %v, want the sentence the card shows", body["error"])
	}
	if rm.calls != 2 {
		t.Fatalf("manager calls = %d, want 2 (the refused disconnect must still have reached the manager's own check)", rm.calls)
	}
}

// TestRouterDisconnectThatCouldNotSaveIs500 is launch-safety spec T8's
// Disconnect. It never contacts the router, so a failure that is none of its
// three refusals is the store's: it answers 500 with the sentence and nothing
// of the error, and the error goes to the log.
func TestRouterDisconnectThatCouldNotSaveIs500(t *testing.T) {
	rm := &disconnectingRouterManager{err: errors.New("store: delete router settings: database is locked")}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	logs := captureLogs(t)
	resp, body := doJSON(t, c, "DELETE", ts.URL+"/api/v1/router", "")
	want := map[string]any{"error": "Amberwall could not save that change. Nothing on the router changed. Try again."}
	if resp.StatusCode != http.StatusInternalServerError || !maps.Equal(body, want) {
		t.Errorf("disconnect that could not save = %d %v, want 500 %v", resp.StatusCode, body, want)
	}
	lines := logs.matching("the router could not be disconnected")
	if len(lines) != 1 || !strings.Contains(lines[0], "level=ERROR ") || !strings.Contains(lines[0], "database is locked") {
		t.Errorf("the log says %q, want one error line with the store's words", lines)
	}
}

// environmentRouterManager refuses a disconnect the way cmd/amberwalld's does
// when the router's host comes from AW_ROUTER_HOST rather than the store: the
// settings it would delete are not where that host lives, so forgetting them
// would leave Info still reporting configured, the runner stopped and the
// syslog allow-list empty (finding 4 of the whole-branch review).
type environmentRouterManager struct{ fakeRouterManager }

func (environmentRouterManager) Disconnect(context.Context) error { return ErrRouterFromEnvironment }

// TestRouterDisconnectRefusesARouterFromTheEnvironment pins both halves of
// that refusal: the 409, and the sentence that says what the household has to
// change — the settings are not Amberwall's to edit, so "remove that setting
// and restart Amberwall" is the only true thing to say.
func TestRouterDisconnectRefusesARouterFromTheEnvironment(t *testing.T) {
	ts, c, _ := testServerWith(t, &environmentRouterManager{})
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "DELETE", ts.URL+"/api/v1/router", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("disconnect of a router from the environment = %d %v, want 409", resp.StatusCode, body)
	}
	const want = "This router was set by AW_ROUTER_HOST, so Amberwall cannot forget it here. " +
		"Remove that setting and restart Amberwall."
	if body["error"] != want {
		t.Fatalf("error = %v, want %q", body["error"], want)
	}
}

// notVouchedRouterManager refuses a connect the way cmd/amberwalld's does when
// the router, asked over its secure shell, names a certificate other than the
// one Amberwall was shown (M5c spec §3.8). The error arrives wrapped, as one
// from further down the connect would.
type notVouchedRouterManager struct{ fakeRouterManager }

func (notVouchedRouterManager) Connect(context.Context, ConnectRequest) (RouterInfo, error) {
	return RouterInfo{}, fmt.Errorf("bootstrap: %w", ErrCertificateNotVouched)
}

// TestRouterConnectNotVouchedAnswersInPlainWords pins the sentence the Router
// screen shows for that refusal: the household's words, whole, with nothing of
// the error behind them appended.
func TestRouterConnectNotVouchedAnswersInPlainWords(t *testing.T) {
	ts, c, _ := testServerWith(t, &notVouchedRouterManager{})
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect",
		`{"host":"192.168.88.1","username":"admin","password":"defadmin"}`)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("connect to a router that did not vouch for its certificate = %d %v, want 502", resp.StatusCode, body)
	}
	const want = "Your router says it is using a different certificate from the one Amberwall was shown. " +
		"Something on your network may be answering in its place. Amberwall has stopped sending anything to it. " +
		"Try again once your network is back to normal."
	if body["error"] != want {
		t.Fatalf("error = %v, want %q", body["error"], want)
	}
}

// connectFingerprint is a web certificate fingerprint, as `router
// credentials` prints it after AW_ROUTER_FINGERPRINT=.
const connectFingerprint = "b8827a88ffed2e09d39a24f62a45d4fd0c46ef3118cf9063878707e08f74244d"

// connectBody is a connect request's body, from the details a household saved.
func connectBody(t *testing.T, fingerprint string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"host": "192.168.88.1", "username": "amberwall", "password": "saved-pw",
		"fingerprint": fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestConnectNormalisesTheFingerprint: the fingerprint is read the way a
// household is likely to paste it, the line `router credentials` printed,
// quoted or not, with colons, spaces or capitals, and reaches the manager as
// the 64 lower-case hex digits Connect pins. With none, it reaches the
// manager empty.
func TestConnectNormalisesTheFingerprint(t *testing.T) {
	var pairs []string
	for i := 0; i < len(connectFingerprint); i += 2 {
		pairs = append(pairs, strings.ToUpper(connectFingerprint[i:i+2]))
	}
	rm := &recordingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct{ name, sent, want string }{
		{"the value", connectFingerprint, connectFingerprint},
		{"the line, with spaces before it", "  AW_ROUTER_FINGERPRINT=" + connectFingerprint, connectFingerprint},
		{"the line, quoted, in capitals with colons, and a newline after it",
			`AW_ROUTER_FINGERPRINT="` + strings.Join(pairs, ":") + "\"\n", connectFingerprint},
		{"in single quotes", "'" + connectFingerprint + "'", connectFingerprint},
		{"in pairs with spaces between them", strings.Join(pairs, " "), connectFingerprint},
		{"none", "", ""},
	} {
		before := len(rm.fingerprints)
		resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect", connectBody(t, tc.sent))
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: connect = %d %v, want 200", tc.name, resp.StatusCode, body)
			continue
		}
		if len(rm.fingerprints) != before+1 || rm.fingerprints[before] != tc.want {
			t.Errorf("%s: the manager saw %q, want %q last", tc.name, rm.fingerprints, tc.want)
		}
	}
}

// TestConnectRefusesAnUnreadableFingerprint: a value that can't be a web
// certificate fingerprint is refused before anything reaches the router, and
// the SSH key's fingerprint, the line beside it in the saved details, is
// named for what it is.
func TestConnectRefusesAnUnreadableFingerprint(t *testing.T) {
	const sshLine = "That is the router's SSH key fingerprint. Paste the AW_ROUTER_FINGERPRINT line instead."
	const unreadable = "That isn't a web certificate fingerprint. " +
		"Paste the value after AW_ROUTER_FINGERPRINT= from the sign-in details you saved."
	rm := &recordingRouterManager{}
	ts, c, _ := testServerWith(t, rm)
	setupAndLogin(t, c, ts.URL)
	for _, tc := range []struct{ name, sent, want string }{
		{"the SSH line", "AW_ROUTER_SSH_FINGERPRINT=" + connectFingerprint, sshLine},
		{"a word", "fingerprint", unreadable},
		{"a byte short", connectFingerprint[:62], unreadable},
		{"a letter that is not hex", connectFingerprint[:63] + "g", unreadable},
		{"quotes that don't match", `"` + connectFingerprint + "'", unreadable},
		{"a lone quote", `"`, unreadable},
		{"only spaces", "   ", unreadable},
	} {
		resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect", connectBody(t, tc.sent))
		want := map[string]any{"error": tc.want, "code": "fingerprint-unreadable"}
		if resp.StatusCode != http.StatusBadRequest || !maps.Equal(body, want) {
			t.Errorf("%s: connect = %d %v, want 400 %v", tc.name, resp.StatusCode, body, want)
		}
	}
	if len(rm.connected) != 0 {
		t.Errorf("the manager was asked to connect %q; an unreadable fingerprint reaches no router", rm.connected)
	}
}

// fingerprintNeededRouterManager refuses a connect the way cmd/amberwalld's
// does when the router takes only a key for Amberwall's account and the
// request carried no fingerprint.
type fingerprintNeededRouterManager struct{ fakeRouterManager }

func (fingerprintNeededRouterManager) Connect(context.Context, ConnectRequest) (RouterInfo, error) {
	return RouterInfo{}, ErrFingerprintNeeded
}

// TestConnectFingerprintNeededIsAQuestion: like not-set-up, the answer is a
// question the screen asks, so it carries a code, and its sentence says where
// the fingerprint is.
func TestConnectFingerprintNeededIsAQuestion(t *testing.T) {
	ts, c, _ := testServerWith(t, &fingerprintNeededRouterManager{})
	setupAndLogin(t, c, ts.URL)
	resp, body := doJSON(t, c, "POST", ts.URL+"/api/v1/router/connect", connectBody(t, ""))
	want := map[string]any{"code": "fingerprint-needed",
		"error": "This router lets Amberwall's account in only with the key Amberwall put there before. " +
			"To clear that key, Amberwall needs the web certificate fingerprint from the sign-in details you saved, " +
			"the AW_ROUTER_FINGERPRINT line. Paste it in, then choose Connect again."}
	if resp.StatusCode != http.StatusConflict || !maps.Equal(body, want) {
		t.Errorf("connect = %d %v, want 409 %v", resp.StatusCode, body, want)
	}
}
