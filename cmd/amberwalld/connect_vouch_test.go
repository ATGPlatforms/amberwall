package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// vouchPresented is the certificate the connect rig's handshake shows: what
// fetchRESTFingerprint learns.
const vouchPresented = "4be8a1c0d3f2e5b7a9c1e3f5a7b9d1c3e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5"

// vouchOther is a certificate the router can name that is not that one.
const vouchOther = "9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e"

// vouches is the router's answer naming fp as the certificate its web
// service serves.
func vouches(fp string) func() (string, int) {
	return func() (string, int) { return "aw-www-ssl fp=" + fp + " name=aw-rest\n", 0 }
}

// vouchREST is the REST side of a router that passes Connect's check: the
// three tables routeros.GetFacts cannot do without.
func vouchREST() *routeros.Fake {
	f := routeros.NewFake()
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "version": "7.24.1 (stable)", "board-name": "hAP ax^3"}}
	f.Tables["system/package"] = []routeros.Object{{".id": "*1", "name": "routeros"}}
	f.Tables["interface"] = []routeros.Object{{".id": "*2", "name": "ether1", "type": "ether"}}
	return f
}

// vouchRig runs the real bootstrap against a console that answers the
// version read and the certificate question as the test chooses. The fetch
// and the REST client are stubbed, and record what they were handed and in
// which order. The REST client is the only thing the service password is
// handed to, so "the password travelled" is exactly "a client was built".
type vouchRig struct {
	st   *store.Store
	m    *routerManager
	srv  *sshtest.Server
	host string // where Connect signs in: srv.Addr, or a proxy in front of it

	mu        sync.Mutex
	presented string               // what the fetch learns
	answer    func() (string, int) // the certificate question's answer
	events    []string             // "fetch", "asked" and "client", in order
	fetched   []string             // the password each fetch was handed
	clients   []routeros.RESTConfig
}

func newVouchRig(t *testing.T, answer func() (string, int)) *vouchRig {
	t.Helper()
	st, eng := openTestStore(t)
	r := &vouchRig{st: st, m: newRouterManager(st, eng), srv: sshtest.Start(t, "adminpw"),
		presented: vouchPresented, answer: answer}
	r.host = r.srv.Addr
	r.srv.Exec = func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, "/system/resource/print"):
			return "                  version: 7.24.1 (stable)\n", 0
		case strings.Contains(cmd, "aw-www-ssl fp="):
			r.mu.Lock()
			r.events = append(r.events, "asked")
			answer := r.answer
			r.mu.Unlock()
			return answer()
		}
		return "", 0
	}
	oldCount, oldFetch, oldClient := countAmberwallRows, fetchRESTFingerprint, newClient
	t.Cleanup(func() { countAmberwallRows, fetchRESTFingerprint, newClient = oldCount, oldFetch, oldClient })
	countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
	fetchRESTFingerprint = func(_ context.Context, _, _, password string) (string, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.events = append(r.events, "fetch")
		r.fetched = append(r.fetched, password)
		return r.presented, nil
	}
	newClient = func(cfg routeros.RESTConfig) (routeros.Client, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.events = append(r.events, "client")
		r.clients = append(r.clients, cfg)
		return vouchREST(), nil
	}
	return r
}

// seen is what the rig recorded, copied out under its lock.
func (r *vouchRig) seen() (events, fetched []string, clients []routeros.RESTConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...), append([]string(nil), r.fetched...),
		append([]routeros.RESTConfig(nil), r.clients...)
}

// assertNothingStored fails for every router setting a refused connect left
// behind.
func (r *vouchRig) assertNothingStored(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, k := range []string{"router.host", "router.user", "router.rest_fingerprint", "router.ssh_fingerprint"} {
		if v, ok, _ := r.st.Settings.Get(ctx, k); ok {
			t.Errorf("%s = %q was stored by a refused connect", k, v)
		}
	}
	for _, k := range []string{"router.password", "router.ssh_key"} {
		if _, ok, _ := r.st.Settings.GetSecret(ctx, k); ok {
			t.Errorf("%s was stored by a refused connect", k)
		}
	}
	if info, err := r.m.Info(ctx); err != nil || info.Configured {
		t.Errorf("after a refused connect Info = %+v %v, want not configured", info, err)
	}
}

// TestConnectAsksTheRouterBeforeItsPasswordTravels is M5c spec §3.8 for
// Connect. After the bootstrap, the session the household's admin password
// opened is asked which certificate the router's web service serves, and
// only an answer naming the one the handshake showed lets the new service
// password go out, to the REST check. The fetch before the question is
// handed no password at all. The handshake's fingerprint in capitals is the
// same certificate: the comparison ignores case.
func TestConnectAsksTheRouterBeforeItsPasswordTravels(t *testing.T) {
	for _, tc := range []struct{ name, presented string }{
		{"the router names the certificate the handshake showed", vouchPresented},
		{"the handshake's fingerprint in capitals", strings.ToUpper(vouchPresented)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r := newVouchRig(t, vouches(vouchPresented))
			r.presented = tc.presented
			info, err := r.m.Connect(ctx, api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"})
			if err != nil {
				t.Fatal(err)
			}
			if !info.Configured || info.RESTFingerprint != tc.presented {
				t.Fatalf("info = %+v, want connected, pinned to the certificate the router vouched for", info)
			}
			pw, _, _ := r.st.Settings.GetSecret(ctx, "router.password")
			events, fetched, clients := r.seen()
			// The fetch, the question, then the REST check. launch builds the
			// runner's own client after those, from what Connect stored.
			if len(events) < 3 || events[0] != "fetch" || events[1] != "asked" || events[2] != "client" {
				t.Fatalf("Connect ran %v, want the fetch, then the question, then the REST check", events)
			}
			if strings.Count(strings.Join(events, " "), "asked") != 1 {
				t.Errorf("Connect ran %v, want the router asked once", events)
			}
			if fetched[0] != "" {
				t.Error("the fetch was handed the service password: nothing may carry it before the router vouches")
			}
			if pw == "" || clients[0].Password != pw || clients[0].Fingerprint != tc.presented {
				t.Errorf("the REST check was built with the certificate %q, want the stored service password and the certificate the router vouched for",
					clients[0].Fingerprint)
			}
		})
	}
}

// TestConnectRecordsTheRoutersID is launch-safety spec O1's ID as the real
// bootstrap makes it: from the serial in the facts the REST check reads, or,
// for a router with no serial (a CHR has none), from the host key its session
// found. Connect records it as router.id.
func TestConnectRecordsTheRoutersID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		serial string // the routerboard's serial; "" is a router with no routerboard
	}{
		{"a router with a serial", "TESTSERIAL013"},
		{"a router with no serial", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r := newVouchRig(t, vouches(vouchPresented))
			want := "hostkey:" + r.srv.HostKeyFingerprint
			if tc.serial != "" {
				want = "serial:" + tc.serial
				newClient = func(routeros.RESTConfig) (routeros.Client, error) {
					f := vouchREST()
					f.Tables["system/routerboard"] = []routeros.Object{{"model": "C53UiG+5HPaxD2HPaxD", "serial-number": tc.serial}}
					return f, nil
				}
			}
			if _, err := r.m.Connect(ctx, api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"}); err != nil {
				t.Fatal(err)
			}
			if got, _, _ := r.st.Settings.Get(ctx, reconcile.SettingRouterID); got != want {
				t.Errorf("router.id = %q, want %q", got, want)
			}
		})
	}
}

// TestConnectRefusesACertificateTheRouterDoesNotVouchFor is the refusal. The
// router names another certificate, so no REST client is ever built — the
// service password never leaves — and nothing is stored. What the bootstrap
// already put on the router stays there, as it does after any failure that
// comes after the bootstrap. The operator's log says what was refused (ruling
// PW-50).
func TestConnectRefusesACertificateTheRouterDoesNotVouchFor(t *testing.T) {
	ctx := context.Background()
	log := captureTrustLog(t)
	r := newVouchRig(t, vouches(vouchOther))
	_, err := r.m.Connect(ctx, api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"})
	if !errors.Is(err, api.ErrCertificateNotVouched) {
		t.Fatalf("err = %v, want api.ErrCertificateNotVouched", err)
	}
	events, fetched, _ := r.seen()
	if got := strings.Join(events, " "); got != "fetch asked" {
		t.Errorf("Connect ran %q, want the fetch and the question and nothing after them", got)
	}
	if len(fetched) != 1 || fetched[0] != "" {
		t.Error("the fetch was handed the service password: nothing may carry it before the router vouches")
	}
	r.assertNothingStored(t)
	assertRefusalLogged(t, log.String(), "connect refused", r.host, vouchPresented, vouchOther, "aw-rest")
}

// TestConnectDoesNotReadAnUnreadableAnswerAsADisagreement: an answer that
// cannot be read — a console error with exit status 0 or 1, or a session that
// breaks under the question — fails the connect with its own error, as any
// other failure after the bootstrap does: wrapped with api.ConnectRESTError
// (launch-safety spec T8), its own words kept. It is not the refusal, and the
// password still never goes out.
func TestConnectDoesNotReadAnUnreadableAnswerAsADisagreement(t *testing.T) {
	const unreadable = "the router's answer about the certificate www-ssl serves could not be read"
	for _, tc := range []struct {
		name   string
		out    string
		status int
		cut    bool   // the network goes away while the question is asked
		words  string // what the error's own words say
	}{
		{name: "a console error, exit status 0", out: "no such item\n", status: 0, words: unreadable},
		{name: "a console error, exit status 1", out: "no such item\n", status: 1, words: unreadable},
		{name: "the session breaks under the question", cut: true, words: "asking which certificate www-ssl serves"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r := newVouchRig(t, func() (string, int) { return tc.out, tc.status })
			if tc.cut {
				p := startCutProxy(t, r.srv.Addr)
				r.host = p.addr
				r.answer = func() (string, int) { p.cut(); return "", 0 }
			}
			_, err := r.m.Connect(ctx, api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"})
			if err == nil || errors.Is(err, api.ErrCertificateNotVouched) {
				t.Fatalf("err = %v, want the answer's own failure, not the refusal", err)
			}
			if !errors.Is(err, api.ErrConnectREST) || !strings.Contains(err.Error(), tc.words) {
				t.Errorf("err = %v, want api.ErrConnectREST with %q in its words", err, tc.words)
			}
			events, _, _ := r.seen()
			if got := strings.Join(events, " "); got != "fetch asked" {
				t.Errorf("Connect ran %q, want the fetch and the question and nothing after them", got)
			}
			r.assertNothingStored(t)
		})
	}
}

// TestConnectWrapsItsWebServiceFailuresInErrConnectREST is launch-safety spec
// T8 at the bootstrap's other web-service steps: the fetch of the certificate,
// building the REST client and the REST read. Each failure, which comes after
// the sign-in worked, is wrapped with api.ConnectRESTError: errors.Is finds
// api.ErrConnectREST, the failure's own words stay for the detail, and its
// chain goes. The fetch here is the real one, against a port nothing listens
// on: with its chain kept, that refusal would read as an SSH service switched
// off. The question's failures are TestConnectDoesNotReadAnUnreadableAnswerAsADisagreement's.
func TestConnectWrapsItsWebServiceFailuresInErrConnectREST(t *testing.T) {
	closed := freePort(t)
	for _, tc := range []struct {
		name  string
		fail  func()
		words string
	}{
		{"the fetch, refused", func() {
			fetchRESTFingerprint = func(ctx context.Context, _, user, password string) (string, error) {
				return defaultFetchRESTFingerprint(ctx, closed, user, password)
			}
		}, "connection refused"},
		{"the REST client", func() {
			newClient = func(routeros.RESTConfig) (routeros.Client, error) {
				return nil, errors.New("no client for this router")
			}
		}, "no client for this router"},
		{"the REST read", func() {
			newClient = func(routeros.RESTConfig) (routeros.Client, error) { return routeros.NewFake(), nil }
		}, "REST verification failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newVouchRig(t, vouches(vouchPresented))
			tc.fail()
			_, err := r.m.Connect(context.Background(), api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"})
			if !errors.Is(err, api.ErrConnectREST) || !strings.Contains(err.Error(), tc.words) {
				t.Fatalf("err = %v, want api.ErrConnectREST with %q in its words", err, tc.words)
			}
			if errors.Is(err, syscall.ECONNREFUSED) {
				t.Errorf("err = %v still carries the refused connection in its chain", err)
			}
			r.assertNothingStored(t)
		})
	}
}

// assertRefusalLogged fails unless logs holds exactly one line for the
// refusal: a warning for the operator whose message starts with msg. It names
// host, the certificate the handshake showed and the one the router named,
// each by the first twelve characters of its fingerprint and never whole, and
// the name the router gave its certificate.
func assertRefusalLogged(t *testing.T, logs, msg, host, presented, named, certificate string) {
	t.Helper()
	var lines []string
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, `msg="`+msg) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("the log has %d lines for the refusal, want one: %q", len(lines), logs)
	}
	for _, want := range []string{"level=WARN", "host=" + host, "presented=" + presented[:12] + "…",
		"named=" + named[:12] + "…", "certificate=" + certificate} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("the refusal's log line is %q, want %q in it", lines[0], want)
		}
	}
	if strings.Contains(logs, presented) || strings.Contains(logs, named) {
		t.Errorf("the log carries a whole fingerprint, want its first twelve characters only: %q", logs)
	}
}

// TestConnectDoesNotWaitOnAQuestionTheRouterNeverAnswers: the question has a
// bound of its own, connectQuestionBound (ruling PW-50). A router that never
// answers it fails the connect when that bound runs out, not when the
// bootstrap's two minutes do, so connectMu is not held for them. The failure
// is the question's own, not the refusal, and nothing is stored.
func TestConnectDoesNotWaitOnAQuestionTheRouterNeverAnswers(t *testing.T) {
	stall := make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(stall) }) })
	r := newVouchRig(t, func() (string, int) { <-stall; return "", 0 })
	old := connectQuestionBound
	connectQuestionBound = 100 * time.Millisecond
	t.Cleanup(func() { connectQuestionBound = old })
	done := make(chan error, 1)
	go func() {
		_, err := r.m.Connect(context.Background(), api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"})
		done <- err
	}()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		release.Do(func() { close(stall) })
		<-done
		t.Fatal("Connect was still waiting on the question after 5 s, want it ended by the question's own bound")
	}
	release.Do(func() { close(stall) })
	// The question's deadline comes wrapped with api.ConnectRESTError
	// (launch-safety spec T8), its words kept.
	if !errors.Is(err, api.ErrConnectREST) || !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) ||
		errors.Is(err, api.ErrCertificateNotVouched) {
		t.Fatalf("err = %v, want the question's own deadline, not the refusal", err)
	}
	events, _, _ := r.seen()
	if got := strings.Join(events, " "); got != "fetch asked" {
		t.Errorf("Connect ran %q, want the fetch and the question and nothing after them", got)
	}
	r.assertNothingStored(t)
}
