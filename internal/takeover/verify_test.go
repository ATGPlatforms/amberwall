package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// verifyResetAt is when the reset went out in these tests: a minute before the
// job row was last written, which is the relationship a real take-over has
// (the reset, then the wait, then the verify step's own persist).
var verifyResetAt = time.Date(2026, 9, 4, 10, 14, 0, 0, time.UTC)

// verifyRouter runs step 6 against a fake REST router and a fake console, with
// everything else healthy: exactly one thing is broken per test.
//
// The job row is a real one — preflighted against the ax3 and stored — because
// the checks read the very configuration the script was rendered from: the
// interface an internet address must appear on comes out of it, not out of a
// constant here.
func verifyRouter(t *testing.T, c routeros.Client, opts ...func(*Job, *conn)) reconcile.ProbeResult {
	t.Helper()
	return verifyRouterWithWAN(t, c, nil, opts...)
}

// verifyRouterWithWAN is verifyRouter with the internet connection of the
// job's document changed by edit first (nil changes nothing). The change is
// made to the row the checks read, after the stored one was preflighted:
// check 3 reads the interface an internet address must appear on out of it.
func verifyRouterWithWAN(t *testing.T, c routeros.Client, edit func(*intent.WAN), opts ...func(*Job, *conn)) reconcile.ProbeResult {
	t.Helper()
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, takenOverFake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	job := mustActive(t, j)
	if edit != nil {
		doc, err := intent.Load(job.Intent)
		if err != nil {
			t.Fatal(err)
		}
		edit(&doc.WAN)
		if job.Intent, err = doc.YAML(); err != nil {
			t.Fatal(err)
		}
	}
	j.wifiOn, _ = wifiOf(t, j, job)
	j.resolve = func(context.Context, string, string) error { return nil }
	cn := &conn{client: c, ssh: dialJobSSH(t, srv), host: srv.Addr,
		restFP: testRESTFingerprint, sshFP: srv.HostKeyFingerprint}
	for _, o := range opts {
		o(j, cn)
	}
	return j.verify(ctx, cn, &job, verifyResetAt)
}

func TestVerifyPassesAHealthyTakeover(t *testing.T) {
	res := verifyRouter(t, takenOverFake())
	if !res.OK || res.Failed != "" {
		t.Fatalf("verify = %+v", res)
	}
	for _, want := range []string{
		"Amberwall can sign in to the router",
		"the router ran every line of its new settings",
		"addresses are being handed out",
		"the router has an internet address",
		"name lookups",
		"the router is sending its log",
		"Wi-Fi is switched on",
	} {
		if !checkPassed(res, want) {
			t.Errorf("check %q did not pass: %+v", want, res.Checks)
		}
	}
	if len(res.Checks) != 7 {
		t.Errorf("checks = %d, want step 6's seven and nothing else: %+v", len(res.Checks), res.Checks)
	}
}

func TestVerifyFailsWithoutTheServiceUser(t *testing.T) {
	// A REST client that will not answer is what an amberwall user the script
	// never created looks like from here.
	res := verifyRouter(t, routeros.NewFake()) // nothing seeded: every print 404s
	if res.OK || res.Failed != "Amberwall can sign in to the router" {
		t.Fatalf("verify = %+v", res)
	}
	if len(res.Checks) != 1 {
		t.Errorf("a router that will not answer must short-circuit: %+v", res.Checks)
	}
}

func TestVerifyFailsWhenTheServiceUsersKeyIsNotAccepted(t *testing.T) {
	// The REST half can pass while the SSH half fails: the script created the
	// user but never imported the key, which is what happens when
	// amberwall.pub was not uploaded. The safe-mode guard would then never
	// open, so this is a failure, not a warning.
	res := verifyRouter(t, takenOverFake(), func(_ *Job, c *conn) {
		c.ssh, c.sshErr = nil, errors.New("ssh: unable to authenticate")
	})
	if res.OK || res.Failed != "Amberwall can sign in to the router" {
		t.Fatalf("verify = %+v", res)
	}
	detail := detailOf(res, "Amberwall can sign in to the router")
	if !strings.Contains(detail, "key") {
		t.Errorf("detail = %q, want it to name the key", detail)
	}
	if !strings.Contains(detail, "unable to authenticate") {
		t.Errorf("detail = %q, want the reason the connection was refused: there is nowhere else to see it", detail)
	}
}

// certificateWords and hostKeyWords are the usual sentences for a refusal on
// the router's web certificate and on its SSH host key, word for word.
const (
	certificateWords = "Amberwall was shown a different web certificate from the one it trusts for your router. It will check with the router over its secure connection before sending anything more."
	hostKeyWords     = "Amberwall couldn't confirm your router's identity. Its secure connection answered with a different key from the one Amberwall trusts, as if the router was reset or replaced."
)

// pinRefusal is a call refused on one of the router's pins: err is what the
// call returned, and leaks are the pieces of its own words that no check's
// detail may carry.
type pinRefusal struct {
	err   error
	leaks []string
}

// assertNoLeak fails for each check whose detail carries one of the leaks.
func (r pinRefusal) assertNoLeak(t *testing.T, res reconcile.ProbeResult) {
	t.Helper()
	for _, check := range res.Checks {
		for _, leak := range r.leaks {
			if strings.Contains(check.Detail, leak) {
				t.Errorf("%s: detail %q carries %q", check.Name, check.Detail, leak)
			}
		}
	}
}

// refusedCertificate is a real REST client to a router whose web certificate
// is not the one pinned: every call fails the pin check, as a call to a router
// whose certificate changed does. Its refusal's own words carry both
// fingerprints and the request's address.
func refusedCertificate(t *testing.T) (routeros.Client, pinRefusal) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // each refused handshake logs a line
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	c, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: "amberwall", Password: "pw",
		Fingerprint: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Print(context.Background(), "system/resource", nil)
	var mismatch *routeros.CertificateMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("a call to the router = %v, want it refused on the pin", err)
	}
	return c, pinRefusal{err: err, leaks: []string{mismatch.Presented, mismatch.Pinned, "https://" + host}}
}

// refusedHostKey is what a real dial returns from a router whose SSH host key
// is not the one pinned. Its own words carry both fingerprints and the secure
// shell's own words.
func refusedHostKey(t *testing.T) pinRefusal {
	t.Helper()
	srv := sshtest.Start(t, "pw")
	s, err := routeros.DialSSH(context.Background(), routeros.SSHConfig{Host: srv.Addr, User: "amberwall", Password: "pw",
		HostKeyFingerprint: strings.Repeat("b", 64)})
	var mismatch *routeros.HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("a dial to the router = %v, want it refused on the pin", err)
	}
	return pinRefusal{err: err, leaks: []string{mismatch.Presented, mismatch.Pinned, "ssh:"}}
}

// refusedAfterSignIn answers the sign-in's read from the fake and sends every
// other read to router: the router's certificate changed between the two.
type refusedAfterSignIn struct {
	*routeros.Fake
	router routeros.Client
}

func (c refusedAfterSignIn) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "system/resource" {
		return c.Fake.Print(ctx, path, opts)
	}
	return c.router.Print(ctx, path, opts)
}

// TestVerifySaysTheUsualWordsForARefusedCertificate: the router's web
// certificate is not the one Amberwall trusts, at the sign-in or after it.
// Each check the refusal fails says the usual sentence, and no check's detail
// carries a fingerprint or the request's address.
func TestVerifySaysTheUsualWordsForARefusedCertificate(t *testing.T) {
	shrinkAddressWait(t, 50*time.Millisecond, time.Millisecond)
	router, refusal := refusedCertificate(t)
	for _, c := range []struct {
		name    string
		client  routeros.Client
		refused []string
	}{
		{"at the sign-in", router, []string{"Amberwall can sign in to the router"}},
		{"after the sign-in", refusedAfterSignIn{Fake: takenOverFake(), router: router},
			[]string{"addresses are being handed out", "the router has an internet address", "Wi-Fi is switched on"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := verifyRouter(t, c.client)
			if res.OK || res.Failed != c.refused[0] {
				t.Fatalf("verify = %+v, want %q to fail", res, c.refused[0])
			}
			for _, name := range c.refused {
				if got := detailOf(res, name); got != certificateWords {
					t.Errorf("%s: detail = %q, want %q", name, got, certificateWords)
				}
			}
			refusal.assertNoLeak(t, res)
		})
	}
}

// TestVerifySaysTheUsualWordsForARefusedHostKey: the router's SSH host key is
// not the one Amberwall trusts, so the wait kept no session. The sign-in's
// detail is the usual sentence, with neither fingerprint nor the secure
// shell's own words.
func TestVerifySaysTheUsualWordsForARefusedHostKey(t *testing.T) {
	refusal := refusedHostKey(t)
	res := verifyRouter(t, takenOverFake(), func(_ *Job, c *conn) {
		c.ssh, c.sshErr = nil, refusal.err
	})
	const check = "Amberwall can sign in to the router"
	if res.OK || res.Failed != check {
		t.Fatalf("verify = %+v, want %q to fail", res, check)
	}
	if got := detailOf(res, check); got != hostKeyWords {
		t.Errorf("detail = %q, want %q", got, hostKeyWords)
	}
	refusal.assertNoLeak(t, res)
}

// The router's admin row and the critical topic of its log as a CHR running
// RouterOS 7.24.1 printed them after the take-over script stopped near its
// end: admin still switched on (no X among its flags), then switched off (X)
// once the router was put right, and the log of a script refused at line 97
// at run time, its dry run having passed, wrapped and with the stray r
// RouterOS leaves where a message broke. stoppedAtLine134 is the same header
// as a hAP ax3 on the bench logged it, with RouterOS's own "failure:" before
// the line it refused. cleanRun is the critical topic of a router whose
// script ran to its end: lines RouterOS logs there for reasons of its own,
// none of them the script's. adminUnreadable makes the admin read fail.
const (
	everyLineCheck   = "the router ran every line of its new settings"
	adminStillOn     = "0 E comment=system default user name=admin group=full inactivity-timeout=10m inactivity-policy=none address=\r\n\r\n"
	adminSwitchedOff = "0 EX comment=system default user name=admin group=full inactivity-timeout=10m inactivity-policy=none address=\r\n\r\n"
	adminUnreadable  = "(the admin read fails)"
	stoppedAtLine97  = "19:05:24 system,error,critical error while running run-after-reset script:   progress: |r\r\n" +
		"19:05:24 system,error,critical r\r\n" +
		"19:05:24 system,error,critical   progress: doner\r\n" +
		"19:05:24 system,error,critical invalid value for argument interface:r\r\n" +
		"19:05:24 system,error,critical     input does not match any value of interface " +
		"(/interface/bridge/port/add (interface); line 97)r\r\n"
	refusedAt97      = "input does not match any value of interface (/interface/bridge/port/add (interface); line 97)"
	stoppedAtLine134 = "22:04:31 system,error,critical error while running run-after-reset script: \n" +
		"22:04:31 system,error,critical failure: invalid private key (/interface/wireguard/add; line 134)\n"
	refusedAt134 = "failure: invalid private key (/interface/wireguard/add; line 134)"
	cleanRun     = "19:05:01 system,error,critical router was rebooted without proper shutdown\r\n" +
		"19:05:30 system,clock,critical,info ntp change time Oct/25/2026 19:05:30 => Oct/25/2026 19:05:29\r\n"
)

// verifyAfterTheRun runs step 6 against a healthy router whose console
// answers the admin read with admin and the critical topic of its log with
// logged. before sets what the preflight found about admin, on the row the
// checks read, after the stored one was preflighted.
func verifyAfterTheRun(t *testing.T, before func(*testing.T, *store.TakeoverJob), admin, logged string) reconcile.ProbeResult {
	t.Helper()
	ctx := context.Background()
	srv, _ := routerConsole(t)
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		switch {
		case cmd == adminCommand && admin == adminUnreadable:
			return "", 1
		case cmd == adminCommand:
			return admin, 0
		case cmd == criticalLogCommand:
			return logged, 0
		}
		return inner(cmd)
	}
	j, _ := testJob(t, takenOverFake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	job := mustActive(t, j)
	before(t, &job)
	j.wifiOn, _ = wifiOf(t, j, job)
	j.resolve = func(context.Context, string, string) error { return nil }
	cn := &conn{client: takenOverFake(), ssh: dialJobSSH(t, srv), host: srv.Addr,
		restFP: testRESTFingerprint, sshFP: srv.HostKeyFingerprint}
	return j.verify(ctx, cn, &job, verifyResetAt)
}

// adminOnBefore, adminOffBefore and factsUnreadable are what the preflight
// found about the router's admin user, written into the job's facts as a
// preflight would have written them.
func adminOnBefore(t *testing.T, job *store.TakeoverJob)   { adminBefore(t, job, false) }
func adminOffBefore(t *testing.T, job *store.TakeoverJob)  { adminBefore(t, job, true) }
func factsUnreadable(_ *testing.T, job *store.TakeoverJob) { job.Facts = []byte("{") }

func adminBefore(t *testing.T, job *store.TakeoverJob, off bool) {
	t.Helper()
	pf, ok := preflightOf(job)
	if !ok {
		t.Fatal("the job's preflight facts cannot be read")
	}
	pf.AdminOffBefore = off
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
}

// TestVerifyFailsWhenAdminIsStillOn is a refusal in the script's last
// stretch, after the line that switches the router's web service on: the
// router answers the sign-in and every check below it, but its admin user is
// still on and the lines after the refusal never ran. The preflight found
// admin on, so the admin row decides, and the router's log names the line.
func TestVerifyFailsWhenAdminIsStillOn(t *testing.T) {
	res := verifyAfterTheRun(t, adminOnBefore, adminStillOn, stoppedAtLine97)
	if res.OK || res.Failed != everyLineCheck {
		t.Fatalf("verify OK %t, failed at %q; want it to fail at %q", res.OK, res.Failed, everyLineCheck)
	}
	if detail := detailOf(res, everyLineCheck); !strings.HasSuffix(detail, refusedAt97) {
		t.Errorf("detail = %q, want the line the router refused, ending at its citation", detail)
	}
	if len(res.Checks) != 2 {
		t.Errorf("%d checks ran; a script that stopped must end step 6 there, the checks below would only add noise", len(res.Checks))
	}
}

// TestVerifyFailsWhenAdminIsStillOnAndNothingIsLogged is the same router with
// a log that names no line: admin still on is enough, and the detail says so.
func TestVerifyFailsWhenAdminIsStillOnAndNothingIsLogged(t *testing.T) {
	res := verifyAfterTheRun(t, adminOnBefore, adminStillOn, "")
	if res.OK || res.Failed != everyLineCheck {
		t.Fatalf("verify OK %t, failed at %q; want it to fail at %q", res.OK, res.Failed, everyLineCheck)
	}
	if detail := detailOf(res, everyLineCheck); detail != "the router's admin account is still switched on" {
		t.Errorf("detail = %q, want it to say the admin account is still on", detail)
	}
}

// TestVerifyPassesWhenAdminIsSwitchedOff is the router once its script has
// run every line: admin reads switched off, which the script's last line
// does, so the critical lines RouterOS logs for its own reasons don't matter.
func TestVerifyPassesWhenAdminIsSwitchedOff(t *testing.T) {
	res := verifyAfterTheRun(t, adminOnBefore, adminSwitchedOff, cleanRun)
	if !res.OK || !checkPassed(res, everyLineCheck) {
		t.Fatalf("verify failed at %q (%q); want it to pass, %q among its checks", res.Failed, detailOf(res, res.Failed), everyLineCheck)
	}
	if len(res.Checks) != 7 {
		t.Errorf("%d checks ran, want all seven", len(res.Checks))
	}
}

// TestVerifyFallsBackToTheLogWhenAdminWasOffBefore is a household whose
// admin was already off before the take-over. A disabled admin proves
// nothing there, so the log decides. Admin reads on in both cases, which the
// admin row alone would call a stopped script.
func TestVerifyFallsBackToTheLogWhenAdminWasOffBefore(t *testing.T) {
	theLogDecides(t, adminOffBefore, adminStillOn)
}

// TestVerifyFallsBackToTheLogWhenTheAdminRowCannotBeRead: a read the router
// fails, or one that lists no admin user, says nothing about the script, so
// the log decides.
func TestVerifyFallsBackToTheLogWhenTheAdminRowCannotBeRead(t *testing.T) {
	for _, tc := range []struct{ name, admin string }{
		{"the read fails", adminUnreadable},
		{"the router lists no admin user", ""},
	} {
		t.Run(tc.name, func(t *testing.T) { theLogDecides(t, adminOnBefore, tc.admin) })
	}
}

// TestVerifyFallsBackToTheLogWhenThePreflightCannotBeRead: with no facts to
// say admin was on, the admin row proves nothing, so the log decides.
func TestVerifyFallsBackToTheLogWhenThePreflightCannotBeRead(t *testing.T) {
	theLogDecides(t, factsUnreadable, adminStillOn)
}

// theLogDecides is the log's cases for a router admin can't speak for:
// RouterOS's header for a stopped run-after-reset script, in either shape it
// has been seen in, fails the check with the line the router refused, and a
// log without it passes.
func theLogDecides(t *testing.T, before func(*testing.T, *store.TakeoverJob), admin string) {
	t.Helper()
	for _, tc := range []struct{ name, logged, refused string }{
		{"the CHR shape is logged", stoppedAtLine97, refusedAt97},
		{"the hAP ax3 shape is logged", stoppedAtLine134, refusedAt134},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := verifyAfterTheRun(t, before, admin, tc.logged)
			if res.OK || res.Failed != everyLineCheck {
				t.Fatalf("verify OK %t, failed at %q; want it to fail at %q", res.OK, res.Failed, everyLineCheck)
			}
			if detail := detailOf(res, everyLineCheck); !strings.HasSuffix(detail, tc.refused) {
				t.Errorf("detail = %q, want the line the router refused", detail)
			}
		})
	}
	t.Run("no header", func(t *testing.T) {
		if res := verifyAfterTheRun(t, before, admin, cleanRun); !res.OK || !checkPassed(res, everyLineCheck) {
			t.Errorf("verify failed at %q (%q); want it to pass, %q among its checks", res.Failed, detailOf(res, res.Failed), everyLineCheck)
		}
	})
}

func TestVerifyFailsWithoutADhcpServer(t *testing.T) {
	f := takenOverFake()
	f.Tables["ip/dhcp-server"] = []routeros.Object{{".id": "*d1", "name": "aw-dhcp-main", "disabled": "true"}}
	res := verifyRouter(t, f)
	if res.OK || res.Failed != "addresses are being handed out" {
		t.Fatalf("verify = %+v", res)
	}
}

func TestVerifyFailsWithoutAWanAddress(t *testing.T) {
	shrinkAddressWait(t, time.Millisecond, time.Millisecond)
	f := takenOverFake()
	f.Tables["ip/address"] = []routeros.Object{}
	res := verifyRouter(t, f)
	if res.OK || res.Failed != "the router has an internet address" {
		t.Fatalf("verify = %+v", res)
	}
}

func TestVerifyReadsTheInternetPortFromTheConfigurationItApplied(t *testing.T) {
	// An address on some other port is not an internet address: the check
	// asks about the interface the wizard's own document calls the WAN.
	shrinkAddressWait(t, time.Millisecond, time.Millisecond)
	f := takenOverFake()
	f.Tables["ip/address"] = []routeros.Object{{".id": "*a1", "interface": "bridge", "address": "192.168.88.1/24"}}
	res := verifyRouter(t, f)
	if res.OK || res.Failed != "the router has an internet address" {
		t.Fatalf("verify = %+v", res)
	}
}

// TestVerifyAsksForTheAddressWhereItArrives is launch-safety spec T5's
// failing-first test: a PPPoE job's check 3 asks for interface=pppoe-wan, the
// interface the PPPoE client creates and the session's address arrives on,
// not the physical port it dials over. A DHCP or a static job's still asks
// for its port. Each row puts an address on the interface it must not ask
// about first, so a check that asked about that one, or about every address,
// would find that one and pass with it.
func TestVerifyAsksForTheAddressWhereItArrives(t *testing.T) {
	for _, c := range []struct {
		name      string
		edit      func(*intent.WAN)
		want, not string
	}{
		{"pppoe", func(w *intent.WAN) {
			w.Type, w.PPPoE = "pppoe", &intent.PPPoE{Username: "someone@isp", Password: "pw"}
		}, "pppoe-wan", "ether1"},
		{"dhcp", func(w *intent.WAN) { w.Type = "dhcp" }, "ether1", "pppoe-wan"},
		{"static", func(w *intent.WAN) {
			w.Type, w.Static = "static", &intent.StaticWAN{Address: "203.0.113.5/29", Gateway: "203.0.113.1"}
		}, "ether1", "pppoe-wan"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := takenOverFake()
			f.Tables["ip/address"] = []routeros.Object{
				{".id": "*a1", "interface": c.not, "address": "192.0.2.1/32"},
				{".id": "*a2", "interface": c.want, "address": "198.51.100.7/32"},
			}
			res := verifyRouterWithWAN(t, f, c.edit)
			const check = "the router has an internet address"
			if !checkPassed(res, check) || detailOf(res, check) != "198.51.100.7/32" {
				t.Errorf("check 3 passed=%t with %q; want it to ask for interface=%s and pass with 198.51.100.7/32, the address there",
					checkPassed(res, check), detailOf(res, check), c.want)
			}
		})
	}
}

// lateAddress is a router whose internet address comes up after its REST
// answers: the first misses reads of /ip/address find no address, or fail
// with err when it is set, and every read after them finds what the fake
// holds (launch-safety spec T5). reads counts the reads of /ip/address.
type lateAddress struct {
	*routeros.Fake
	misses int
	err    error
	reads  atomic.Int64
}

func (c *lateAddress) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "ip/address" && c.reads.Add(1) <= int64(c.misses) {
		return nil, c.err
	}
	return c.Fake.Print(ctx, path, opts)
}

// TestVerifyWaitsForTheInternetAddress is launch-safety spec T5's retry, and
// this task's failing-first test: check 3 reads /ip/address again, every
// ProbeInterval, until the address appears, whatever the kind of internet
// connection. A PPPoE session or a slow DHCP lease can come up after the
// router's REST answers. A read that fails is read again too.
func TestVerifyWaitsForTheInternetAddress(t *testing.T) {
	old := ProbeInterval
	ProbeInterval = time.Millisecond
	t.Cleanup(func() { ProbeInterval = old })
	for _, c := range []struct {
		name  string
		edit  func(*intent.WAN)
		iface string
		err   error
	}{
		{"dhcp", func(w *intent.WAN) { w.Type = "dhcp" }, "ether1", nil},
		{"static", func(w *intent.WAN) {
			w.Type, w.Static = "static", &intent.StaticWAN{Address: "203.0.113.5/29", Gateway: "203.0.113.1"}
		}, "ether1", nil},
		{"pppoe", func(w *intent.WAN) {
			w.Type, w.PPPoE = "pppoe", &intent.PPPoE{Username: "someone@isp", Password: "pw"}
		}, "pppoe-wan", nil},
		{"a read that fails", func(w *intent.WAN) { w.Type = "dhcp" }, "ether1",
			errors.New("read: connection reset by peer")},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := takenOverFake()
			f.Tables["ip/address"] = []routeros.Object{{".id": "*a1", "interface": c.iface, "address": "198.51.100.7/32"}}
			late := &lateAddress{Fake: f, misses: 3, err: c.err}
			res := verifyRouterWithWAN(t, late, c.edit)
			const check = "the router has an internet address"
			if !checkPassed(res, check) || detailOf(res, check) != "198.51.100.7/32" {
				t.Errorf("check 3 passed=%t with %q after %d reads; want it to read again until the address appears, and pass with it",
					checkPassed(res, check), detailOf(res, check), late.reads.Load())
			}
			if n := late.reads.Load(); n != 4 {
				t.Errorf("check 3 read /ip/address %d times, want 4: three that found no address and the one that found it", n)
			}
		})
	}
}

// TestVerifyGivesUpOnTheInternetAddressAtTheBound is the other half of T5's
// wait: an address that never appears fails check 3 with the words it always
// had, once WANAddressWait has run out and not before, and a read that fails
// every time fails it with the read's own error.
func TestVerifyGivesUpOnTheInternetAddressAtTheBound(t *testing.T) {
	shrinkAddressWait(t, 50*time.Millisecond, time.Millisecond)
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"no address", nil, "the internet port has no address yet — check the cable and try again"},
		{"a read that fails", errors.New("read: connection reset by peer"), "read: connection reset by peer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			late := &lateAddress{Fake: takenOverFake(), misses: math.MaxInt, err: c.err} // never there
			var began time.Time
			res := verifyRouter(t, late, func(*Job, *conn) { began = time.Now() })
			took := time.Since(began)
			const check = "the router has an internet address"
			if res.OK || res.Failed != check || detailOf(res, check) != c.want {
				t.Errorf("check 3 failed=%q with %q; want it to fail with %q", res.Failed, detailOf(res, check), c.want)
			}
			if took < WANAddressWait {
				t.Errorf("check 3 gave up after %s, want it to read for the whole %s", took, WANAddressWait)
			}
			if n := late.reads.Load(); n < 2 {
				t.Errorf("check 3 read /ip/address %d times, want it to read again until the time was up", n)
			}
		})
	}
}

func TestVerifyFailsWhenNamesDoNotResolve(t *testing.T) {
	res := verifyRouter(t, takenOverFake(), func(j *Job, _ *conn) {
		j.resolve = func(context.Context, string, string) error { return errors.New("i/o timeout") }
	})
	if res.OK || res.Failed != "name lookups" {
		t.Fatalf("verify = %+v", res)
	}
	if detailOf(res, "name lookups") != "i/o timeout" {
		t.Errorf("detail = %q, want the resolver's own error", detailOf(res, "name lookups"))
	}
}

func TestVerifySkipsNameLookupsItCannotMake(t *testing.T) {
	// Amberwall outside the network it just built cannot query the router's
	// resolver at all: the rendered management rule opens tcp/22 and tcp/443
	// to it and nothing else. A check that cannot be made is skipped, not
	// failed.
	res := verifyRouter(t, takenOverFake(), func(j *Job, _ *conn) { j.resolve = nil })
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	if detailOf(res, "name lookups") != "skipped" {
		t.Errorf("detail = %q, want it to say the check was skipped", detailOf(res, "name lookups"))
	}
}

func TestVerifyCountsALineThatArrivedSinceTheReset(t *testing.T) {
	// The question is "has anything arrived since the reset", not "since the
	// last time the row was written": step re-stamps updated_at on every
	// persist, including the one immediately before this check runs, so
	// measuring from the row would warn on every healthy take-over.
	//
	// verifyRouter's reset instant is a minute before the row's stamp; this
	// line arrived between the two, which is exactly where a real one does.
	res := verifyRouter(t, takenOverFake(), func(j *Job, _ *conn) {
		j.cfg.LastSyslogAt = func() time.Time { return verifyResetAt.Add(30 * time.Second) }
	})
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	if warned(res, "log") {
		t.Errorf("warnings = %v, want none: a line arrived after the reset", res.Warnings)
	}
	if detailOf(res, "the router is sending its log") == "nothing has arrived yet" {
		t.Error("a line that arrived after the reset was counted as nothing")
	}
}

func TestVerifyWarnsWhenTheOnlyLineIsOlderThanTheReset(t *testing.T) {
	// A line from before the reset says nothing about the configuration the
	// reset installed.
	res := verifyRouter(t, takenOverFake(), func(j *Job, _ *conn) {
		j.cfg.LastSyslogAt = func() time.Time { return verifyResetAt.Add(-time.Minute) }
	})
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	if !warned(res, "log") {
		t.Errorf("warnings = %v, want a note that nothing has arrived yet", res.Warnings)
	}
}

func TestVerifyWarnsButPassesWhenNoSyslogHasArrivedYet(t *testing.T) {
	// A router that has been up for a minute may genuinely not have logged
	// anything worth forwarding. The syslog receiver is also the one check
	// whose failure says nothing about the router itself, so it is a warning.
	res := verifyRouter(t, takenOverFake(), func(j *Job, _ *conn) {
		j.cfg.LastSyslogAt = func() time.Time { return time.Time{} }
	})
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	if !warned(res, "log") {
		t.Errorf("warnings = %v, want a note that nothing has arrived yet", res.Warnings)
	}
}

func TestVerifyWarnsWhenWifiIsNotRunningButIsEnabled(t *testing.T) {
	// C1, measured on the bench: /interface/wifi's running
	// flag is true only while a client is associated. An enabled, beaconing
	// radio with nobody on it reads false, so a false reading is a warning and
	// never a failure.
	f := takenOverFake()
	f.Tables["interface/wifi"] = wifiRows(map[string]string{"running": "false", "disabled": "false"})
	res := verifyRouter(t, f)
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	if !warned(res, "Wi-Fi") {
		t.Errorf("warnings = %v, want a Wi-Fi note", res.Warnings)
	}
}

func TestVerifyFailsWhenAWifiInterfaceIsDisabled(t *testing.T) {
	// A row the settings leave on the air that reads disabled is a script that
	// stopped half-way or a router that switched it off; either way the network
	// the user just named is not on the air.
	f := takenOverFake()
	f.Tables["interface/wifi"] = wifiRows(map[string]string{"running": "false", "disabled": "true"})
	res := verifyRouter(t, f)
	if res.OK || res.Failed != "Wi-Fi is switched on" {
		t.Fatalf("verify = %+v", res)
	}
}

func TestVerifySkipsWifiOnARadiolessProfile(t *testing.T) {
	f := takenOverFake()
	delete(f.Tables, "interface/wifi")
	res := verifyRouter(t, f, func(j *Job, _ *conn) { j.wifiOn = nil })
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	for _, c := range res.Checks {
		if strings.Contains(c.Name, "Wi-Fi") {
			t.Errorf("a wired router has no Wi-Fi check at all: %+v", res.Checks)
		}
	}
}

// hasRow reports whether rows holds a row with the given name and disabled
// flag.
func hasRow(rows []routeros.Object, name, disabled string) bool {
	for _, row := range rows {
		if row["name"] == name && row["disabled"] == disabled {
			return true
		}
	}
	return false
}

// S9-1, bench 2: a take-over with the guest Wi-Fi unticked must pass step 6.
// The renderer switches the guest rows off on purpose; a row the render never
// made is ignored.
func TestVerifyPassesWithTheGuestWifiSwitchedOff(t *testing.T) {
	onAir, rows := renderedWifi(t, guestWifiOff)
	if !hasRow(rows, "wifi1-guest", "true") {
		t.Fatalf("the premise fails: no guest row is switched off: %v", rows)
	}
	rows = append(rows, routeros.Object{"name": "wifi9", "disabled": "true"})
	f := takenOverFake()
	f.Tables["interface/wifi"] = rows
	res := verifyRouter(t, f, func(j *Job, _ *conn) { j.wifiOn = onAir })
	if !res.OK || !checkPassed(res, "Wi-Fi is switched on") {
		t.Fatalf("verify = %+v", res)
	}
}

func TestVerifyPassesWithARadioSwitchedOff(t *testing.T) {
	onAir, rows := renderedWifi(t, radio5gOff)
	if !hasRow(rows, "wifi1", "true") {
		t.Fatalf("the premise fails: the 5 GHz radio is not switched off: %v", rows)
	}
	f := takenOverFake()
	f.Tables["interface/wifi"] = rows
	res := verifyRouter(t, f, func(j *Job, _ *conn) { j.wifiOn = onAir })
	if !res.OK || !checkPassed(res, "Wi-Fi is switched on") {
		t.Fatalf("verify = %+v", res)
	}
}

func TestVerifyPassesWithABandNoNetworkUses(t *testing.T) {
	onAir, rows := renderedWifi(t, band5gUnused)
	if !hasRow(rows, "wifi1", "true") {
		t.Fatalf("the premise fails: the idle 5 GHz radio is not switched off: %v", rows)
	}
	f := takenOverFake()
	f.Tables["interface/wifi"] = rows
	res := verifyRouter(t, f, func(j *Job, _ *conn) { j.wifiOn = onAir })
	if !res.OK || !checkPassed(res, "Wi-Fi is switched on") {
		t.Fatalf("verify = %+v", res)
	}
}

func TestVerifySkipsWifiWhenEveryNetworkIsOff(t *testing.T) {
	onAir, rows := renderedWifi(t, everyNetworkOff)
	if len(onAir) != 0 {
		t.Fatalf("the premise fails: %d rows are on the air, want none: %v", len(onAir), onAir)
	}
	f := takenOverFake()
	f.Tables["interface/wifi"] = rows
	res := verifyRouter(t, f, func(j *Job, _ *conn) { j.wifiOn = onAir })
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	for _, c := range res.Checks {
		if strings.Contains(c.Name, "Wi-Fi") {
			t.Errorf("a profile with every network off has no Wi-Fi check at all: %+v", res.Checks)
		}
	}
	if warned(res, "Wi-Fi") {
		t.Errorf("warnings = %v, want no Wi-Fi note: no network is meant to be on the air", res.Warnings)
	}
}

func TestVerifyNamesTheRowsThatAreNotOnTheAir(t *testing.T) {
	onAir, rows := renderedWifi(t, nil)
	if len(onAir) != 4 {
		t.Fatalf("the premise fails: the default settings leave %d rows on the air, want 4: %v", len(onAir), onAir)
	}
	off := func(r routeros.Object) routeros.Object {
		c := routeros.Object{}
		for k, v := range r {
			c[k] = v
		}
		c["disabled"] = "true"
		c["running"] = "false"
		return c
	}
	drop := func(rs []routeros.Object, i int) []routeros.Object {
		return append(rs[:i], rs[i+1:]...)
	}
	for _, tc := range []struct {
		name string
		edit func([]routeros.Object) []routeros.Object
		want string
	}{
		{"one off", func(rs []routeros.Object) []routeros.Object {
			rs[3] = off(rs[3])
			return rs
		}, onAir[3] + " is switched off"},
		{"two off", func(rs []routeros.Object) []routeros.Object {
			rs[0] = off(rs[0])
			rs[1] = off(rs[1])
			return rs
		}, onAir[0] + " and " + onAir[1] + " are switched off"},
		{"three off", func(rs []routeros.Object) []routeros.Object {
			rs[0] = off(rs[0])
			rs[1] = off(rs[1])
			rs[2] = off(rs[2])
			return rs
		}, onAir[0] + ", " + onAir[1] + " and " + onAir[2] + " are switched off"},
		{"one missing", func(rs []routeros.Object) []routeros.Object {
			return drop(rs, 2)
		}, onAir[2] + " is not on the router"},
		{"off and missing", func(rs []routeros.Object) []routeros.Object {
			rs[0] = off(rs[0])
			return drop(rs, 3)
		}, onAir[0] + " is switched off; " + onAir[3] + " is not on the router"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := make([]routeros.Object, len(rows))
			copy(rs, rows)
			rs = tc.edit(rs)
			f := takenOverFake()
			f.Tables["interface/wifi"] = rs
			res := verifyRouter(t, f, func(j *Job, _ *conn) { j.wifiOn = onAir })
			if res.OK || res.Failed != "Wi-Fi is switched on" {
				t.Fatalf("verify = %+v", res)
			}
			if got := detailOf(res, "Wi-Fi is switched on"); got != tc.want {
				t.Errorf("detail = %q, want %q", got, tc.want)
			}
		})
	}
}

// wifiRows is the fixture other tests reach for; it must be the rows the
// default settings render, in the same order.
func TestWifiRowsAreTheRowsTheDefaultSettingsRender(t *testing.T) {
	_, rendered := renderedWifi(t, nil)
	fixture := wifiRows(nil)
	if len(rendered) != len(fixture) {
		t.Fatalf("rendered %d Wi-Fi rows, fixture has %d", len(rendered), len(fixture))
	}
	for i := range fixture {
		if rendered[i]["name"] != fixture[i]["name"] {
			t.Errorf("row %d: rendered name %q, fixture %q", i, rendered[i]["name"], fixture[i]["name"])
		}
	}
}

func TestVerifyAcceptsTheConsoleSpellingOfATrueFlag(t *testing.T) {
	// REST answers "true"/"false" on these menus and the console answers
	// "yes"/"no"; a check that knew only one spelling would read an enabled
	// radio as disabled (or worse, the other way round).
	f := takenOverFake()
	f.Tables["interface/wifi"] = wifiRows(map[string]string{"running": "yes", "disabled": "no"})
	f.Tables["ip/dhcp-server"] = []routeros.Object{{".id": "*d1", "name": "aw-dhcp-main", "disabled": "no"}}
	res := verifyRouter(t, f)
	if !res.OK {
		t.Fatalf("verify = %+v", res)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v, want none: the radios report running", res.Warnings)
	}
}

// checkPassed and detailOf read one named check out of a result; warned looks
// for a substring in the warnings.
func checkPassed(res reconcile.ProbeResult, name string) bool {
	for _, c := range res.Checks {
		if c.Name == name {
			return c.OK
		}
	}
	return false
}

func detailOf(res reconcile.ProbeResult, name string) string {
	for _, c := range res.Checks {
		if c.Name == name {
			return c.Detail
		}
	}
	return ""
}

func warned(res reconcile.ProbeResult, want string) bool {
	return strings.Contains(strings.Join(res.Warnings, " "), want)
}
