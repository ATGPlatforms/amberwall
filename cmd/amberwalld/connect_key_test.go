package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// savedFingerprint is the web certificate fingerprint in the sign-in details
// the household saved.
const savedFingerprint = "b8827a88ffed2e09d39a24f62a45d4fd0c46ef3118cf9063878707e08f74244d"

// keyOnlyRefusal is DialSSH's refusal when the router never asked for the
// password: what RouterOS answers for an account that holds a key.
func keyOnlyRefusal() error {
	return fmt.Errorf("ssh: %w", &routeros.AuthRefusedError{PasswordNotOffered: true, Err: errors.New(
		"ssh: handshake failed: ssh: unable to authenticate, attempted methods [none], no supported methods remain")})
}

// wrongPasswordRefusal is DialSSH's refusal when the router asked for the
// password and refused it.
func wrongPasswordRefusal() error {
	return fmt.Errorf("ssh: %w", &routeros.AuthRefusedError{Err: errors.New(
		"ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")})
}

// clearCall is one call to the key clear's double.
type clearCall struct {
	host, password, fingerprint string
	count                       bool
	left                        time.Duration // what its context had left; 0 for no deadline
}

// keyRig is a Connect whose two sign-ins and key clear answer as each test
// chooses: countErr is the count's answer, bootErrs the bootstrap's in turn
// (nil is a bootstrap that works, and the last repeats), and clearErr the
// clear's. It records who signed in and what the clear was asked.
type keyRig struct {
	st       *store.Store
	m        *routerManager
	countErr error
	bootErrs []error
	clearErr error
	counts   int
	boots    []string // the user each bootstrap signed in as
	clears   []clearCall
}

func newKeyRig(t *testing.T) *keyRig {
	t.Helper()
	st, eng := openTestStore(t)
	r := &keyRig{st: st, m: newRouterManager(st, eng)}
	stubConnectFakes(t, 3, routeros.NewFake())
	succeed := bootstrapRouter
	oldClear := clearKeyOverREST
	t.Cleanup(func() { clearKeyOverREST = oldClear })
	countAmberwallRows = func(context.Context, string, string, string) (int, error) {
		r.counts++
		if r.countErr != nil {
			return 0, r.countErr
		}
		return 3, nil
	}
	bootstrapRouter = func(ctx context.Context, host, user, password string) (bootstrapOutcome, error) {
		r.boots = append(r.boots, user)
		if len(r.bootErrs) > 0 {
			if err := r.bootErrs[min(len(r.boots), len(r.bootErrs))-1]; err != nil {
				return bootstrapOutcome{}, err
			}
		}
		return succeed(ctx, host, user, password)
	}
	clearKeyOverREST = func(ctx context.Context, host, password, fingerprint string, count bool) (int, error) {
		c := clearCall{host: host, password: password, fingerprint: fingerprint, count: count}
		if dl, ok := ctx.Deadline(); ok {
			c.left = time.Until(dl)
		}
		r.clears = append(r.clears, c)
		if r.clearErr != nil {
			return 0, r.clearErr
		}
		return 1, nil
	}
	return r
}

// saved is the request a household sends with the details it saved.
func (r *keyRig) saved() api.ConnectRequest {
	return api.ConnectRequest{Host: "192.168.88.1", User: "amberwall", Password: "saved-pw",
		Fingerprint: savedFingerprint}
}

// keyClears is every router.connect.key_cleared row in the audit log.
func keyClears(t *testing.T, st *store.Store) []store.AuditEntry {
	t.Helper()
	rows, err := st.Audit.List(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditEntry
	for _, row := range rows {
		if row.Action == "router.connect.key_cleared" {
			out = append(out, row)
		}
	}
	return out
}

// TestConnectClearsAmberwallsKeyOverRESTThenSignsIn: the router takes only a
// key for Amberwall's account, so the count's sign-in is refused without the
// password ever being asked for. With the saved fingerprint, Connect clears
// the old key over the web service, within connectUnlockBound, records that,
// and the bootstrap signs in as amberwall and stores the new password it set.
func TestConnectClearsAmberwallsKeyOverRESTThenSignsIn(t *testing.T) {
	ctx := context.Background()
	logs := captureTrustLog(t)
	r := newKeyRig(t)
	r.countErr = keyOnlyRefusal()
	if _, err := r.m.Connect(ctx, r.saved()); err != nil {
		t.Fatalf("Connect = %v, want the key cleared and the router connected", err)
	}
	if len(r.clears) != 1 {
		t.Fatalf("the key clear ran %d times, want once", len(r.clears))
	}
	if c := r.clears[0]; c.host != "192.168.88.1" || c.password != "saved-pw" || c.fingerprint != savedFingerprint ||
		!c.count {
		t.Errorf("the clear was asked %+v, want the typed host, password and fingerprint, and the question first", c)
	}
	if left := r.clears[0].left; left <= 25*time.Second || left > 30*time.Second {
		t.Errorf("the clear had %v left, want 30s of its own", left)
	}
	if got := strings.Join(r.boots, " "); got != "amberwall" {
		t.Errorf("the bootstrap signed in as %q, want once, as amberwall", got)
	}
	if pw, _, _ := r.st.Settings.GetSecret(ctx, "router.password"); pw != "generated-pw" {
		t.Errorf("router.password = %q, want the bootstrap's new one", pw)
	}
	if rows := keyClears(t, r.st); len(rows) != 1 || rows[0].User != "amberwall" ||
		rows[0].Detail != "host=192.168.88.1 keys=1" {
		t.Errorf("router.connect.key_cleared rows = %+v, want one by amberwall, host=192.168.88.1 keys=1", rows)
	}
	want := `level=INFO msg="connect cleared Amberwall's old SSH key over the router's web service" ` +
		"host=192.168.88.1 removed=1"
	if !strings.Contains(logs.String(), want) {
		t.Errorf("the log does not say %s:\n%s", want, logs.String())
	}
}

// TestConnectAsksForTheFingerprint: the same router, with no fingerprint.
// Connect asks for it, and nothing goes to the web service or into the store.
func TestConnectAsksForTheFingerprint(t *testing.T) {
	ctx := context.Background()
	r := newKeyRig(t)
	r.countErr = keyOnlyRefusal()
	req := r.saved()
	req.Fingerprint = ""
	if _, err := r.m.Connect(ctx, req); !errors.Is(err, api.ErrFingerprintNeeded) {
		t.Fatalf("Connect = %v, want api.ErrFingerprintNeeded", err)
	}
	if len(r.clears) != 0 || len(r.boots) != 0 {
		t.Errorf("Connect cleared %d times and bootstrapped %d times, want neither", len(r.clears), len(r.boots))
	}
	if v, ok, _ := r.st.Settings.Get(ctx, "router.host"); ok {
		t.Errorf("router.host = %q was stored", v)
	}
}

// TestConnectDoesNotFallBackForAnotherUser: only Amberwall's own account holds
// Amberwall's key. Any other user's refusal, from either sign-in, is answered
// as it is, which routerFailure words with the label's sentence (a router
// fresh from a reset does take its label's password for admin), and nothing
// goes to the web service, though a fingerprint came with the request.
func TestConnectDoesNotFallBackForAnotherUser(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refusal error
		confirm bool
	}{
		{"the count, the password never asked for", keyOnlyRefusal(), false},
		{"the count, the password refused", wrongPasswordRefusal(), false},
		{"the bootstrap, the password never asked for", keyOnlyRefusal(), true},
		{"the bootstrap, the password refused", wrongPasswordRefusal(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newKeyRig(t)
			if tc.confirm {
				r.bootErrs = []error{tc.refusal}
			} else {
				r.countErr = tc.refusal
			}
			req := r.saved()
			req.User, req.Password, req.ConfirmNotSetUp = "admin", "label-pw", tc.confirm
			// The very error, not wrapped.
			if _, err := r.m.Connect(context.Background(), req); err != tc.refusal {
				t.Errorf("Connect = %v, want the sign-in's refusal as it is", err)
			}
			if len(r.clears) != 0 {
				t.Errorf("the key clear ran %d times for admin, want never", len(r.clears))
			}
		})
	}
}

// TestConnectAWrongAmberwallPasswordIsNotKeyOnly: the router asked for
// Amberwall's password and refused it. That is a wrong password, which the
// web service would refuse too, so nothing goes there. From either sign-in,
// the answer is api.ErrServicePasswordRefused with the refusal kept under it.
// A router that can't be reached has refused nothing.
func TestConnectAWrongAmberwallPasswordIsNotKeyOnly(t *testing.T) {
	unreachable := fmt.Errorf("ssh: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("i/o timeout")})
	for _, tc := range []struct {
		name    string
		err     error
		confirm bool
		refused bool
	}{
		{"the count", wrongPasswordRefusal(), false, true},
		{"the bootstrap", wrongPasswordRefusal(), true, true},
		{"an unreachable router", unreachable, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newKeyRig(t)
			if tc.confirm {
				r.bootErrs = []error{tc.err}
			} else {
				r.countErr = tc.err
			}
			req := r.saved()
			req.ConfirmNotSetUp = tc.confirm
			_, err := r.m.Connect(context.Background(), req)
			if got := errors.Is(err, api.ErrServicePasswordRefused); got != tc.refused {
				t.Errorf("Connect = %v: api.ErrServicePasswordRefused %v, want %v", err, got, tc.refused)
			}
			if !errors.Is(err, tc.err) {
				t.Errorf("Connect = %v, want the sign-in's own error kept under it", err)
			}
			if len(r.clears) != 0 {
				t.Errorf("the key clear ran %d times, want never", len(r.clears))
			}
		})
	}
}

// TestConnectStillKeyOnlyAfterTheKeyIsCleared: the clear worked, and the
// bootstrap is still refused without the password asked for: a key of
// someone else's, or SSH set to keys only. Connect says so, with the refusal
// kept under it, and doesn't clear again.
func TestConnectStillKeyOnlyAfterTheKeyIsCleared(t *testing.T) {
	r := newKeyRig(t)
	r.countErr = keyOnlyRefusal()
	still := keyOnlyRefusal()
	r.bootErrs = []error{still}
	_, err := r.m.Connect(context.Background(), r.saved())
	if !errors.Is(err, api.ErrStillKeyOnly) || !errors.Is(err, still) {
		t.Fatalf("Connect = %v, want api.ErrStillKeyOnly over the bootstrap's refusal", err)
	}
	if len(r.clears) != 1 || len(r.boots) != 1 {
		t.Errorf("Connect cleared %d times and bootstrapped %d times, want once each", len(r.clears), len(r.boots))
	}
}

// TestConnectAnywayClearsTheKeyWithoutCounting: Connect anyway asks no
// question, so the bootstrap's sign-in is the first to find the router takes
// only a key. The clear runs without the question, and the bootstrap signs in
// again. A key put back between the count and the bootstrap is cleared the
// same way.
func TestConnectAnywayClearsTheKeyWithoutCounting(t *testing.T) {
	for _, tc := range []struct {
		name    string
		confirm bool
		counts  int
	}{
		{"Connect anyway", true, 0},
		{"a key put back after the count", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newKeyRig(t)
			r.bootErrs = []error{keyOnlyRefusal(), nil}
			req := r.saved()
			req.ConfirmNotSetUp = tc.confirm
			if _, err := r.m.Connect(context.Background(), req); err != nil {
				t.Fatalf("Connect = %v, want the key cleared and the router connected", err)
			}
			if r.counts != tc.counts {
				t.Errorf("the count ran %d times, want %d", r.counts, tc.counts)
			}
			if len(r.clears) != 1 || r.clears[0].count {
				t.Errorf("the clear was asked %+v, want once, without the question", r.clears)
			}
			if got := strings.Join(r.boots, " "); got != "amberwall amberwall" {
				t.Errorf("the bootstrap signed in as %q, want twice, as amberwall", got)
			}
			if pw, _, _ := r.st.Settings.GetSecret(context.Background(), "router.password"); pw != "generated-pw" {
				t.Errorf("router.password = %q, want the second bootstrap's new one", pw)
			}
		})
	}
}

// TestConnectAnywayStillKeyOnlyAfterTheClear: after Connect anyway's clear,
// a second refusal without the password asked for is said, not cleared again.
func TestConnectAnywayStillKeyOnlyAfterTheClear(t *testing.T) {
	r := newKeyRig(t)
	still := keyOnlyRefusal()
	r.bootErrs = []error{still}
	req := r.saved()
	req.ConfirmNotSetUp = true
	if _, err := r.m.Connect(context.Background(), req); !errors.Is(err, api.ErrStillKeyOnly) || !errors.Is(err, still) {
		t.Fatalf("Connect = %v, want api.ErrStillKeyOnly over the second bootstrap's refusal", err)
	}
	if len(r.clears) != 1 || len(r.boots) != 2 {
		t.Errorf("Connect cleared %d times and bootstrapped %d times, want once and twice", len(r.clears), len(r.boots))
	}
}

// TestConnectAnywayAsksForTheFingerprint: Connect anyway on a router that
// takes only a key, with no fingerprint, asks for it and clears nothing.
func TestConnectAnywayAsksForTheFingerprint(t *testing.T) {
	r := newKeyRig(t)
	r.bootErrs = []error{keyOnlyRefusal()}
	req := r.saved()
	req.Fingerprint, req.ConfirmNotSetUp = "", true
	if _, err := r.m.Connect(context.Background(), req); !errors.Is(err, api.ErrFingerprintNeeded) {
		t.Fatalf("Connect = %v, want api.ErrFingerprintNeeded", err)
	}
	if len(r.clears) != 0 || len(r.boots) != 1 {
		t.Errorf("Connect cleared %d times and bootstrapped %d times, want never and once", len(r.clears), len(r.boots))
	}
}

// TestConnectStopsWhenTheKeyClearFails: a clear that fails ends the Connect
// with its error: no bootstrap, nothing stored and no audit row. So does the
// clear's own answer that Amberwall never set the router up.
func TestConnectStopsWhenTheKeyClearFails(t *testing.T) {
	for _, clearErr := range []error{
		fmt.Errorf("%w: %v", api.ErrUnlockREST, "dial tcp 192.0.2.1:443: connect: connection refused"),
		api.ErrNotSetUpByAmberwall,
	} {
		t.Run(clearErr.Error(), func(t *testing.T) {
			ctx := context.Background()
			r := newKeyRig(t)
			r.countErr, r.clearErr = keyOnlyRefusal(), clearErr
			if _, err := r.m.Connect(ctx, r.saved()); !errors.Is(err, clearErr) {
				t.Fatalf("Connect = %v, want the clear's own error", err)
			}
			if len(r.boots) != 0 {
				t.Errorf("the bootstrap ran %d times after a failed clear, want never", len(r.boots))
			}
			if v, ok, _ := r.st.Settings.Get(ctx, "router.host"); ok {
				t.Errorf("router.host = %q was stored", v)
			}
			if rows := keyClears(t, r.st); len(rows) != 0 {
				t.Errorf("router.connect.key_cleared rows = %+v after a failed clear, want none", rows)
			}
		})
	}
}

// vouched makes stubConnectFakes' bootstrap say the router vouched for name.
func vouched(name string) {
	boot := bootstrapRouter
	bootstrapRouter = func(ctx context.Context, host, user, password string) (bootstrapOutcome, error) {
		out, err := boot(ctx, host, user, password)
		out.certName = name
		return out, err
	}
}

// storedSetting is key's value in the store, "" when unset.
func storedSetting(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	v, _, err := st.Settings.Get(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestConnectAdoptsTheCertificateTheRouterVouchedFor: on a router Amberwall
// manages, the render follows the pin. Bootstrap points www-ssl back at
// aw-rest, so Connect adopts aw-rest, and the renewed certificate the settings
// named before becomes the previous one. The name is the one the router gave,
// so another is adopted the same way.
func TestConnectAdoptsTheCertificateTheRouterVouchedFor(t *testing.T) {
	for _, tc := range []struct{ vouched, stored string }{
		{"aw-rest", "aw-rest-20261025"},
		{"home-cert", "aw-rest"},
	} {
		t.Run(tc.vouched, func(t *testing.T) {
			st, eng := openTestStore(t)
			stubConnectFakes(t, 3, routeros.NewFake())
			vouched(tc.vouched)
			seedManaged(t, st)
			setAll(t, st, map[string]string{reconcile.SettingCertName: tc.stored})
			info, err := newRouterManager(st, eng).Connect(context.Background(),
				api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
			if err != nil || !info.Managed {
				t.Fatalf("Connect = managed %v, %v; want the router Amberwall manages", info.Managed, err)
			}
			if got := storedSetting(t, st, reconcile.SettingCertName); got != tc.vouched {
				t.Errorf("render.cert_name = %q, want %s, which the router vouched for", got, tc.vouched)
			}
			if got := storedSetting(t, st, reconcile.SettingPrevCertName); got != tc.stored {
				t.Errorf("render.prev_cert_name = %q, want %s", got, tc.stored)
			}
		})
	}
}

// TestConnectToAnotherRouterAdoptsNothing: Amberwall only reads from a router
// it doesn't manage, so the settings' certificate name is left alone. The
// adoption comes after RecordConnect, which has cleared router.managed by
// then.
func TestConnectToAnotherRouterAdoptsNothing(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	vouched("aw-rest")
	seedManaged(t, st)
	setAll(t, st, map[string]string{reconcile.SettingCertName: "aw-rest-20261025",
		reconcile.SettingBoundRouterID: "serial:OTHER0000001"})
	info, err := newRouterManager(st, eng).Connect(ctx,
		api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
	if err != nil || info.Managed {
		t.Fatalf("Connect = managed %v, %v; want another router, only read from", info.Managed, err)
	}
	if got := storedSetting(t, st, reconcile.SettingCertName); got != "aw-rest-20261025" {
		t.Errorf("render.cert_name = %q, want aw-rest-20261025 left alone", got)
	}
	if v, ok, _ := st.Settings.Get(ctx, reconcile.SettingPrevCertName); ok {
		t.Errorf("render.prev_cert_name = %q was written", v)
	}
}

// TestConnectFailsWhenItCannotStoreTheCertificateName: the adoption is one of
// Connect's writes, and a failed one fails the Connect, as the others do.
func TestConnectFailsWhenItCannotStoreTheCertificateName(t *testing.T) {
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	refused := errors.New("the store refused the write")
	old := adoptCertName
	t.Cleanup(func() { adoptCertName = old })
	adoptCertName = func(context.Context, *store.Store, string) (bool, error) { return false, refused }
	if _, err := newRouterManager(st, eng).Connect(context.Background(),
		api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); !errors.Is(err, refused) {
		t.Fatalf("Connect = %v, want the adoption's error", err)
	}
}

// TestTheBootstrapReportsTheCertificateTheRouterVouchedFor: the name Connect
// adopts is the one the router gave when it vouched for the certificate the
// handshake showed.
func TestTheBootstrapReportsTheCertificateTheRouterVouchedFor(t *testing.T) {
	r := newVouchRig(t, func() (string, int) { return "aw-www-ssl fp=" + vouchPresented + " name=home-cert\n", 0 })
	out, err := defaultBootstrapRouter(context.Background(), r.host, "admin", "adminpw")
	if err != nil {
		t.Fatal(err)
	}
	if out.certName != "home-cert" {
		t.Errorf("certName = %q, want home-cert, the name the router vouched for", out.certName)
	}
}

// keyRouter is a router's web service for the key clear: one aw: row in each
// menu the question reads, and three keys, of which only *1 is Amberwall's
// own. *2 is a person's on Amberwall's account, and *3 the admin's.
func keyRouter() *routeros.Fake {
	f := routeros.NewFake()
	f.Tables["ip/firewall/filter"] = []routeros.Object{{".id": "*a", "comment": "aw:filter:drop-invalid"}}
	f.Tables["interface/list"] = []routeros.Object{{".id": "*b", "name": "LAN", "comment": "aw:list:lan"}}
	f.Tables["user/ssh-keys"] = []routeros.Object{
		{".id": "*1", "user": "amberwall", "info": "amberwall"},
		{".id": "*2", "user": "amberwall", "info": "ajay@laptop"},
		{".id": "*3", "user": "admin", "info": "amberwall"},
	}
	return f
}

// stubKeyClient hands c out as the clear's REST client, and records the
// configurations it was built with.
func stubKeyClient(t *testing.T, c routeros.Client) *[]routeros.RESTConfig {
	t.Helper()
	var cfgs []routeros.RESTConfig
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(cfg routeros.RESTConfig) (routeros.Client, error) {
		cfgs = append(cfgs, cfg)
		return c, nil
	}
	return &cfgs
}

// removes is every remove call f was asked to make.
func removes(f *routeros.Fake) []string {
	var out []string
	for _, c := range f.Calls {
		if strings.HasPrefix(c, "remove ") {
			out = append(out, c)
		}
	}
	return out
}

// TestClearKeyOverRESTRemovesOnlyAmberwallsOwnKey: the clear signs in as
// amberwall with the typed password, pinned to the fingerprint, and removes
// only the key Bootstrap imported: Amberwall's account, Amberwall's comment.
func TestClearKeyOverRESTRemovesOnlyAmberwallsOwnKey(t *testing.T) {
	f := keyRouter()
	cfgs := stubKeyClient(t, f)
	removed, err := defaultClearKeyOverREST(context.Background(), "192.168.88.1", "saved-pw", savedFingerprint, true)
	if err != nil || removed != 1 {
		t.Fatalf("clear = %d, %v; want one key removed", removed, err)
	}
	want := routeros.RESTConfig{Host: "192.168.88.1", User: "amberwall", Password: "saved-pw", Fingerprint: savedFingerprint}
	if len(*cfgs) != 1 || (*cfgs)[0] != want {
		t.Errorf("the client was built with %+v, want once with %+v", *cfgs, want)
	}
	if got := strings.Join(removes(f), "; "); got != "remove user/ssh-keys *1" {
		t.Errorf("the clear removed %q, want only Amberwall's own key, *1", got)
	}
}

// TestClearKeyOverRESTAsksBeforeItWrites: with count, the clear first asks
// whether Amberwall set the router up, by amberwallRowCountCmd's rule (a
// comment that starts aw:, in either menu), and a router with no such row is
// not written to. Without count, the router isn't asked.
func TestClearKeyOverRESTAsksBeforeItWrites(t *testing.T) {
	plain := []routeros.Object{{".id": "*a", "comment": "drop invalid, not aw: ours"}}
	plainLists := []routeros.Object{{".id": "*b", "name": "LAN"}}
	aw := []routeros.Object{{".id": "*a", "comment": "aw:filter:drop-invalid"}}
	awLists := []routeros.Object{{".id": "*b", "name": "LAN", "comment": "aw:list:lan"}}
	for _, tc := range []struct {
		name          string
		filter, lists []routeros.Object
		count         bool
		want          error // nil: Amberwall's key removed
	}{
		{"no aw: row", plain, plainLists, true, api.ErrNotSetUpByAmberwall},
		{"no aw: row, and no question", plain, plainLists, false, nil},
		{"an aw: row in the filter only", aw, plainLists, true, nil},
		{"an aw: row in the interface lists only", plain, awLists, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := keyRouter()
			f.Tables["ip/firewall/filter"], f.Tables["interface/list"] = tc.filter, tc.lists
			stubKeyClient(t, f)
			removed, err := defaultClearKeyOverREST(context.Background(), "192.168.88.1", "saved-pw", savedFingerprint, tc.count)
			if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
				t.Fatalf("clear = %v, want %v", err, tc.want)
			}
			wantRemoves := "remove user/ssh-keys *1"
			if tc.want != nil {
				wantRemoves = ""
			}
			if got := strings.Join(removes(f), "; "); got != wantRemoves || (tc.want == nil) != (removed == 1) {
				t.Errorf("the clear removed %d: %q, want %q", removed, got, wantRemoves)
			}
			if !tc.count && strings.Contains(strings.Join(f.Calls, "; "), "print ip/firewall/filter") {
				t.Errorf("the clear asked the question without count: %q", f.Calls)
			}
		})
	}
}

// TestClearKeyOverRESTStopsWithoutAClient: a REST client that can't be made
// ends the clear with its error, before anything is sent.
func TestClearKeyOverRESTStopsWithoutAClient(t *testing.T) {
	refused := errors.New("no client for that address")
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return nil, refused }
	if _, err := defaultClearKeyOverREST(context.Background(), "192.168.88.1", "saved-pw", savedFingerprint,
		true); !errors.Is(err, refused) {
		t.Fatalf("clear = %v, want the client's own error", err)
	}
}

// flakyClient is a router's web service whose reads or removes fail.
type flakyClient struct {
	*routeros.Fake
	printErr, removeErr error
}

func (c flakyClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if c.printErr != nil {
		return nil, c.printErr
	}
	return c.Fake.Print(ctx, path, opts)
}

func (c flakyClient) Remove(ctx context.Context, path, id string) error {
	if c.removeErr != nil {
		return c.removeErr
	}
	return c.Fake.Remove(ctx, path, id)
}

// TestClearKeyOverRESTWordsEachFailure: each failure reaches routerFailure as
// its own row. A refused password keeps its chain. A certificate other than
// the fingerprint's, and a web service that refused the connection, keep
// their words and drop their chains, so a refused port 443 never reads as SSH
// switched off. Anything else is wrapped plainly.
func TestClearKeyOverRESTWordsEachFailure(t *testing.T) {
	refused := &url.Error{Op: "Get", URL: "https://192.0.2.1/rest/user/ssh-keys", Err: &net.OpError{Op: "dial",
		Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, Err: syscall.ECONNREFUSED}}
	mismatch := pinFailingClient{pinned: savedFingerprint, presented: strings.Repeat("d", 64)}.fail("user/ssh-keys")
	sentinels := []error{api.ErrServicePasswordRefused, api.ErrFingerprintMismatch, api.ErrUnlockREST}
	for _, tc := range []struct {
		name                string
		printErr, removeErr error
		want                error // the sentinel; nil for none
		keeps               bool  // the failure is still in the chain
	}{
		{"a 401", &routeros.Error{Status: 401, Message: "Unauthorized"}, nil, api.ErrServicePasswordRefused, true},
		{"another certificate", mismatch, nil, api.ErrFingerprintMismatch, false},
		{"a refused connection", refused, nil, api.ErrUnlockREST, false},
		{"a refused connection, at the remove", nil, refused, api.ErrUnlockREST, false},
		{"anything else", &routeros.Error{Status: 500, Message: "Internal Server Error"}, nil, nil, true},
	} {
		for _, count := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, count %v", tc.name, count), func(t *testing.T) {
				stubKeyClient(t, flakyClient{Fake: keyRouter(), printErr: tc.printErr, removeErr: tc.removeErr})
				_, err := defaultClearKeyOverREST(context.Background(), "192.0.2.1", "saved-pw", savedFingerprint, count)
				failure := tc.printErr
				if failure == nil {
					failure = tc.removeErr
				}
				if err == nil || !strings.Contains(err.Error(), failure.Error()) {
					t.Fatalf("clear = %v, want the failure's own words in it", err)
				}
				for _, s := range sentinels {
					if got := errors.Is(err, s); got != (s == tc.want) {
						t.Errorf("clear = %v: errors.Is %q = %v, want %v", err, s, got, s == tc.want)
					}
				}
				if got := errors.Is(err, failure); got != tc.keeps {
					t.Errorf("clear = %v: the failure kept in the chain = %v, want %v", err, got, tc.keeps)
				}
				if errors.Is(err, syscall.ECONNREFUSED) {
					t.Errorf("clear = %v reads as a refused connection, which routerFailure words as SSH switched off", err)
				}
			})
		}
	}
}
