package takeover

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// wantNotVouched is what the wizard shows when the router names a certificate
// other than the one Amberwall was shown: M5c spec §3.3's interception
// sentence, its last sentence changed because the wizard has no Check again
// button for it.
const wantNotVouched = "Your router says it is using a different certificate from the one Amberwall was shown. " +
	"Something on your network may be answering in its place. Amberwall has stopped sending anything to it. " +
	"Try again once your network is back to normal."

// otherRESTFingerprint is a certificate the router can name that is not the
// one the handshake showed.
const otherRESTFingerprint = "9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e"

// vouches is the router's answer naming fp as the certificate its web service
// serves.
func vouches(fp string) (string, int) {
	return "aw-www-ssl fp=" + fp + " name=" + CertName + "\n", 0
}

// vouchRecorder records, in one order, every time the router is asked which
// certificate it serves and every REST client the job builds. After the reset
// the service password is handed to nothing but that client, so "the password
// travelled" is exactly "a client was built".
type vouchRecorder struct {
	mu      sync.Mutex
	events  []string // "asked" or "client"
	asked   int
	clients []routeros.RESTConfig
}

// wire is the Config tweak: the handshake shows presented, and every REST
// client is recorded before it is built.
func (r *vouchRecorder) wire(presented string) func(*Config) {
	return func(c *Config) {
		c.RESTFingerprint = func(context.Context, string) (string, error) { return presented, nil }
		inner := c.DialREST
		c.DialREST = func(rc routeros.RESTConfig) (routeros.Client, error) {
			r.mu.Lock()
			r.events = append(r.events, "client")
			r.clients = append(r.clients, rc)
			r.mu.Unlock()
			return inner(rc)
		}
	}
}

// answering is a console that answers the certificate question with answer,
// handed how many times it has been asked (1 the first time), and everything
// else as inner does.
func (r *vouchRecorder) answering(inner func(string) (string, int), answer func(n int) (string, int)) func(string) (string, int) {
	return func(cmd string) (string, int) {
		if !strings.Contains(cmd, "aw-www-ssl fp=") {
			return inner(cmd)
		}
		r.mu.Lock()
		r.asked++
		n := r.asked
		r.events = append(r.events, "asked")
		r.mu.Unlock()
		return answer(n)
	}
}

// seen is what the recorder holds, copied out under its lock.
func (r *vouchRecorder) seen() ([]string, []routeros.RESTConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...), append([]routeros.RESTConfig(nil), r.clients...)
}

// assertNotTakenOver fails for everything step 8 writes that a take-over which
// never got past the wait wrote anyway.
func assertNotTakenOver(t *testing.T, j *Job) {
	t.Helper()
	ctx := context.Background()
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); ok {
		t.Error("a take-over that never got past the wait recorded a version")
	}
	for _, k := range []string{"router.managed", "router.host", "router.rest_fingerprint", "router.ssh_fingerprint"} {
		if v, ok, _ := j.cfg.Store.Settings.Get(ctx, k); ok {
			t.Errorf("%s = %q was written by a take-over that never got past the wait", k, v)
		}
	}
	for _, k := range []string{"router.password", "router.ssh_key"} {
		if _, ok, _ := j.cfg.Store.Settings.GetSecret(ctx, k); ok {
			t.Errorf("%s was written by a take-over that never got past the wait", k)
		}
	}
}

// unreadableAnswer is one way the certificate question fails without the
// router naming a certificate, and what the wait's sentence then carries.
type unreadableAnswer struct {
	name   string
	answer func() (string, int)
	shows  string
}

// unreadableAnswers are the three: a console error printed with exit status 0,
// the same with exit status 1 (RouterOS uses either), and a question the
// session never finishes. The last one blocks until the test ends, so the
// probe's own bound is what ends it.
func unreadableAnswers(t *testing.T) []unreadableAnswer {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	return []unreadableAnswer{
		{"a console error, exit status 0", func() (string, int) { return "no such item\n", 0 }, "could not be read"},
		{"a console error, exit status 1", func() (string, int) { return "no such item\n", 1 }, "could not be read"},
		{"the session never finishes the question", func() (string, int) { <-done; return "", 0 }, "asking which certificate"},
	}
}

// TestTheTakeOverAsksTheRouterBeforeTheServicePasswordTravels is M5c spec
// §3.8 for the take-over. After the reset, the router's own shell, signed in
// with the key the script imported, is asked which certificate its web
// service serves, and only an answer naming the one the handshake showed lets
// the service password go out, once. The handshake's fingerprint in capitals
// is the same certificate: the comparison ignores case.
func TestTheTakeOverAsksTheRouterBeforeTheServicePasswordTravels(t *testing.T) {
	for _, tc := range []struct{ name, presented string }{
		{"the router names the certificate the handshake showed", testRESTFingerprint},
		{"the handshake's fingerprint in capitals", strings.ToUpper(testRESTFingerprint)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rec := &vouchRecorder{}
			j, srv, _ := reviewedJobWith(t, rec.wire(tc.presented))
			srv.Exec = rec.answering(afterResetConsole(srv), func(int) (string, int) { return vouches(testRESTFingerprint) })
			sealed := mustActive(t, j).Creds
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForFinish(t, j, StateDone)
			events, clients := rec.seen()
			if got := strings.Join(events, " "); got != "asked client" {
				t.Fatalf("after the reset the job ran %q, want the router asked once and then one REST client", got)
			}
			if clients[0].User != serviceUser || clients[0].Password != sealed.ServicePassword ||
				clients[0].Fingerprint != tc.presented {
				t.Errorf("the REST client was built for %q with the certificate %q, want the service user, its password and the certificate the router vouched for",
					clients[0].User, clients[0].Fingerprint)
			}
		})
	}
}

// TestTheTakeOverRefusesACertificateTheRouterDoesNotVouchFor is the refusal.
// The router's shell names another certificate, so the service password never
// goes out, the job ends at once with the interception sentence — whole, with
// nothing appended — and nothing records the router as taken over. The
// refusal is an outcome of its own, not-vouched, and the operator's log says
// what was refused (ruling PW-50).
//
// The router's log names a failed line here, so a failure that went through
// classify would show that line in place of the sentence. The reconnect
// window is left at five minutes, so a job that went on probing is still
// waiting when this gives up.
func TestTheTakeOverRefusesACertificateTheRouterDoesNotVouchFor(t *testing.T) {
	ctx := context.Background()
	log := captureLog(t)
	rec := &vouchRecorder{}
	j, srv, _ := reviewedJobWith(t, rec.wire(testRESTFingerprint))
	// Beside the router, on its WAN side, so the one address probed, and
	// logged, is the one the wizard found it at (launch-safety spec T1).
	onSide(t, j.cfg.Store, sideWAN)
	srv.Exec = rec.answering(partialTakeoverConsole(srv), func(int) (string, int) { return vouches(otherRESTFingerprint) })
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Step != StepWait || st.Classification != ClassNotVouched {
		t.Errorf("job = step %s, classification %q; want the wait step and not-vouched", st.Step, st.Classification)
	}
	if st.Error != wantNotVouched {
		t.Errorf("the wizard shows %q, want exactly %q", st.Error, wantNotVouched)
	}
	events, _ := rec.seen()
	if got := strings.Join(events, " "); got != "asked" {
		t.Errorf("after the reset the job ran %q, want the router asked once and no REST client: the service password must never travel", got)
	}
	assertNotTakenOver(t, j)
	assertRefusalLogged(t, log.String(), "the take-over stopped", srv.Addr, testRESTFingerprint, otherRESTFingerprint, CertName)
}

// TestTheTakeOverAsksAgainAfterAnAnswerItCannotRead: an answer that cannot be
// read is not a disagreement. A router still setting itself up gives one —
// its web service has no certificate yet — so the probe fails, the next one
// asks again, and the password goes out only after an answer that names the
// certificate the handshake showed.
func TestTheTakeOverAsksAgainAfterAnAnswerItCannotRead(t *testing.T) {
	for _, tc := range unreadableAnswers(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			shrinkReconnect(t, 5*time.Second, 5*time.Millisecond)
			shrinkProbeTimeout(t, 200*time.Millisecond)
			rec := &vouchRecorder{}
			j, srv, _ := reviewedJobWith(t, rec.wire(testRESTFingerprint))
			srv.Exec = rec.answering(afterResetConsole(srv), func(n int) (string, int) {
				if n <= 2 {
					return tc.answer()
				}
				return vouches(testRESTFingerprint)
			})
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForFinish(t, j, StateDone)
			events, _ := rec.seen()
			if got := strings.Join(events, " "); got != "asked asked asked client" {
				t.Errorf("after the reset the job ran %q, want two answers it could not read, a third it could, and then one REST client", got)
			}
		})
	}
}

// TestTheTakeOverNeverSendsThePasswordOnAnAnswerItCannotRead: a router whose
// answer never becomes readable ends the wait as a router that never answered
// does, through classify, with the password never sent and the answer's own
// error in the wait's sentence. It is not the interception sentence: nothing
// said something else was answering in the router's place.
func TestTheTakeOverNeverSendsThePasswordOnAnAnswerItCannotRead(t *testing.T) {
	for _, tc := range unreadableAnswers(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			shrinkReconnect(t, 300*time.Millisecond, 5*time.Millisecond)
			shrinkProbeTimeout(t, 100*time.Millisecond)
			rec := &vouchRecorder{}
			j, srv, _ := reviewedJobWith(t, rec.wire(testRESTFingerprint))
			srv.Exec = rec.answering(afterResetConsole(srv), func(int) (string, int) { return tc.answer() })
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			st := waitForFinish(t, j, StateFailed)
			if st.Step != StepWait {
				t.Errorf("job failed at step %s, want the wait", st.Step)
			}
			if strings.Contains(st.Error, "different certificate") || !strings.Contains(st.Error, tc.shows) {
				t.Errorf("the wizard shows %q, want the answer's own error (%q), not the interception sentence", st.Error, tc.shows)
			}
			events, _ := rec.seen()
			if strings.Contains(strings.Join(events, " "), "client") || !strings.Contains(strings.Join(events, " "), "asked") {
				t.Errorf("after the reset the job ran %v, want the router asked and no REST client: the service password must never travel", events)
			}
			assertNotTakenOver(t, j)
		})
	}
}

// TestTheTakeOverNeverSendsThePasswordWithoutTheKeysSession: with no session
// signed in with Amberwall's own key, nothing can vouch for the certificate,
// so the router is not asked, the password never goes out and the probe fails.
// A router that never gives the job that session ends the wait without ever
// being taken as back. The wait's sentence leads with the key only when the
// router refused it (ruling PW-50). Nothing answering, or something that
// hangs up before it shows a host key, is passed on as it is, as a down
// router's probe always was.
//
// In the first row the probes run as a real wait's can. The first finds the
// router still restarting, the second is refused the key, and the third goes
// unanswered until the window ends. The sentence is the second one's: a later
// failure replaces an earlier one, but a probe the window's end cut short
// replaces nothing. ProbeTimeout stays at ten seconds, so the window's end is
// what ends the third probe. In the other rows the first probe is the real
// one and the second goes unanswered the same way, so every row's window ends
// on a probe it cut short, and the sentence is still the real probe's.
//
// Once the wait has failed, classify's dials reach a router that takes the
// key, so classify finds nothing in its log and leaves the wait's sentence
// standing. A router that refused the key at every address would read as
// factory defaults, with a sentence of its own (launch-safety spec T1).
//
// Every row's job ends only when the window does, so the window is two
// seconds: long enough for a slow run to get the probes it needs in.
func TestTheTakeOverNeverSendsThePasswordWithoutTheKeysSession(t *testing.T) {
	hangsUp := hangsUpAt(t)
	refuses := refusingAt(t)
	type sshDial = func(context.Context, routeros.SSHConfig) (*routeros.SSH, error)
	// unanswered is a probe that goes unanswered until the window ends.
	unanswered := func(ctx context.Context) (*routeros.SSH, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, tc := range []struct {
		name string
		// dial stands in for the service user's nth dial, 1 the first
		// time. It is handed the job's own dial, which reaches the test
		// router whatever the address; routeros.DialSSH goes where it is
		// sent.
		dial         func(ctx context.Context, n int32, sc routeros.SSHConfig, dial sshDial) (*routeros.SSH, error)
		minDials     int32 // fewer, and the row proves nothing
		shows, hides string
	}{
		{"the router never takes the key", func(ctx context.Context, n int32, sc routeros.SSHConfig, dial sshDial) (*routeros.SSH, error) {
			switch n {
			case 1:
				return nil, errors.New("dial tcp: connect: connection refused")
			case 2:
				return refuses(ctx, sc)
			case 3:
				return unanswered(ctx)
			}
			return dial(ctx, sc)
		}, 3, "Amberwall's own key", "connection refused"},
		{"nothing answers where the router was", func(ctx context.Context, n int32, sc routeros.SSHConfig, dial sshDial) (*routeros.SSH, error) {
			if n == 2 {
				return unanswered(ctx)
			}
			if n > 2 {
				return dial(ctx, sc)
			}
			addr, err := nobodyAt()
			if err != nil {
				return nil, err
			}
			sc.Host = addr
			return routeros.DialSSH(ctx, sc)
		}, 2, "connection refused", "Amberwall's own key"},
		{"something hangs up before it shows a host key", func(ctx context.Context, n int32, sc routeros.SSHConfig, dial sshDial) (*routeros.SSH, error) {
			if n == 2 {
				return unanswered(ctx)
			}
			if n > 2 {
				return dial(ctx, sc)
			}
			sc.Host = hangsUp
			return routeros.DialSSH(ctx, sc)
		}, 2, "handshake failed", "Amberwall's own key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			shrinkReconnect(t, 2*time.Second, 50*time.Millisecond)
			rec := &vouchRecorder{}
			var dials atomic.Int32
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				rec.wire(testRESTFingerprint)(c)
				dial := c.DialSSH
				c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
					if sc.User == serviceUser {
						return tc.dial(ctx, dials.Add(1), sc, dial)
					}
					return dial(ctx, sc)
				}
			})
			srv.Exec = rec.answering(afterResetConsole(srv), func(int) (string, int) { return vouches(testRESTFingerprint) })
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			st := waitForFinish(t, j, StateFailed)
			if dials.Load() < tc.minDials {
				t.Fatal("the probes this row needs never ran, so it proves nothing")
			}
			if st.Step != StepWait {
				t.Errorf("job failed at step %s, want the wait", st.Step)
			}
			if !strings.Contains(st.Error, tc.shows) || strings.Contains(st.Error, tc.hides) {
				t.Errorf("the wizard shows %q, want %q in it and not %q", st.Error, tc.shows, tc.hides)
			}
			if events, _ := rec.seen(); len(events) != 0 {
				t.Errorf("after the reset the job ran %v, want nothing asked and no REST client: without the key's session the service password must never travel", events)
			}
			assertNotTakenOver(t, j)
		})
	}
}

// TestTheWaitReportsItsOnlyProbeEvenWhenTheWindowCutItShort: a probe the
// window's end cut short replaces nothing, but when it is the only probe the
// wait ran, what it ran into is all the wait has to say.
func TestTheWaitReportsItsOnlyProbeEvenWhenTheWindowCutItShort(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 50*time.Millisecond, 5*time.Millisecond)
	var dials atomic.Int32
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if sc.User == serviceUser && dials.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return dial(ctx, sc)
		}
	})
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Step != StepWait || !strings.Contains(st.Error, context.DeadlineExceeded.Error()) {
		t.Errorf("job = step %s, the wizard shows %q; want the wait, and the probe's own failure", st.Step, st.Error)
	}
}

// TestTheWaitJudgesItsWindowsEndByTheClockAndByItsContext: the wait reads its
// window's end off the clock as well as off its context (ruling PW-55). A dial
// reads its deadline off the clock, so one the window's end cuts short fails
// with a timeout of its own about a millisecond before the window's context
// says it has ended. Each row's first probe is refused the key, and that must
// stay the sentence. Every dial after the row's own reaches a router that
// takes the key, so classify, once the wait has failed, finds nothing in its
// log and leaves the wait's sentence standing (launch-safety spec T1).
//
//   - The clock has passed the window's end while its context is still live:
//     the second probe moves the wait's clock an hour on and times out at once,
//     as a dial the window's end cut short does. The third goes unanswered
//     until the window ends.
//   - The window's context has ended while the clock is short of its end: the
//     second probe moves the wait's clock an hour back and goes unanswered
//     until the window ends.
//
// The web service never answers either, so a wait that let a probe past a
// refused key would still fail here, at the wait, rather than set the router
// up.
func TestTheWaitJudgesItsWindowsEndByTheClockAndByItsContext(t *testing.T) {
	timesOut := func(context.Context) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	unanswered := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	for _, tc := range []struct {
		name  string
		shift time.Duration                 // the wait's clock, from the second probe on
		dials []func(context.Context) error // the second probe's dial, and any after it
	}{
		{"the clock has passed the window's end while its context is still live",
			time.Hour, []func(context.Context) error{timesOut, unanswered}},
		{"the window's context has ended while the clock is short of its end",
			-time.Hour, []func(context.Context) error{unanswered}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			shrinkReconnect(t, 2*time.Second, 5*time.Millisecond)
			var shift atomic.Int64
			old := waitClock
			waitClock = func() time.Time { return time.Now().Add(time.Duration(shift.Load())) }
			t.Cleanup(func() { waitClock = old })
			var dials atomic.Int32
			refuses := refusingAt(t)
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				c.RESTFingerprint = func(context.Context, string) (string, error) {
					return "", errors.New("the web service is not up yet")
				}
				dial := c.DialSSH
				c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
					if sc.User == serviceUser {
						n := int(dials.Add(1))
						if n == 1 {
							return refuses(ctx, sc)
						}
						if n == 2 {
							shift.Store(int64(tc.shift))
						}
						if n >= 2 && n-2 < len(tc.dials) {
							return nil, tc.dials[n-2](ctx)
						}
					}
					return dial(ctx, sc)
				}
			})
			srv.Exec = afterResetConsole(srv)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			st := waitForFinish(t, j, StateFailed)
			if int(dials.Load()) < 1+len(tc.dials) {
				t.Fatal("the window's last probe never ran, so this proves nothing about it")
			}
			if !strings.Contains(st.Error, "Amberwall's own key") || strings.Contains(st.Error, "i/o timeout") {
				t.Errorf("job = step %s, the wizard shows %q; want the first probe's refused key, not a probe the window's end cut short", st.Step, st.Error)
			}
		})
	}
}

// lockedLog is the default logger's output, captured for one test. The job's
// own goroutine writes it, so it is read under the same lock.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// captureLog sends the default logger to a lockedLog until the test ends.
func captureLog(t *testing.T) *lockedLog {
	t.Helper()
	l := &lockedLog{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return l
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

// nobodyAt is an address nothing listens on, as a router that is down
// leaves: a dial there is refused at once. The port stays free only until
// another listener is given it, so ask for it just before the dial.
func nobodyAt() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	return addr, ln.Close()
}

// hangsUpAt is an address where something takes the connection and hangs up
// before it shows a host key, as a service that is not the router's shell
// can.
func hangsUpAt(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				// Read the client's version line first, so that nothing
				// unread turns the close into a reset, then hang up
				// without a word.
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_ = conn.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// refusingAt is a dial to a router that answers and refuses every key, as a
// router the reset cleared does, whatever address the dial is handed.
func refusingAt(t *testing.T) func(context.Context, routeros.SSHConfig) (*routeros.SSH, error) {
	t.Helper()
	srv := sshtest.Start(t, "pw")
	srv.RejectKeys = true
	return func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		sc.Host, sc.HostKeyFingerprint = srv.Addr, srv.HostKeyFingerprint
		return routeros.DialSSH(ctx, sc)
	}
}

// shrinkQuestionTimeout bounds the certificate question, for the tests that
// stall one.
func shrinkQuestionTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := QuestionTimeout
	QuestionTimeout = d
	t.Cleanup(func() { QuestionTimeout = old })
}

// TestTheTakeOverDoesNotWaitOnAQuestionTheRouterNeverAnswers: the question
// has a bound of its own, QuestionTimeout (ruling PW-50). A router that takes
// Amberwall's key and then never answers the question fails the probe when
// that bound runs out, and the next probe asks again. ProbeTimeout stays at
// ten seconds and the window at five, so nothing but the question's own bound
// can end the first question in time: without it the window ends first, and
// the job fails. The bound here is a second, long enough for the question the
// router does answer even in a slow run.
func TestTheTakeOverDoesNotWaitOnAQuestionTheRouterNeverAnswers(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 5*time.Second, 5*time.Millisecond)
	shrinkQuestionTimeout(t, time.Second)
	rec := &vouchRecorder{}
	j, srv, _ := reviewedJobWith(t, rec.wire(testRESTFingerprint))
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })
	srv.Exec = rec.answering(afterResetConsole(srv), func(n int) (string, int) {
		if n == 1 {
			<-stall
			return "", 0
		}
		return vouches(testRESTFingerprint)
	})
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	events, _ := rec.seen()
	if got := strings.Join(events, " "); got != "asked asked client" {
		t.Errorf("after the reset the job ran %q, want a question the router never answered, a second it did, and then one REST client", got)
	}
}

// TestARefusedCertificateOffersOnlyAnotherTry is the refusal's way on (ruling
// PW-50). "Put back what you had" is refused: it signs in over the shell to
// whatever answers, with passwords among its ways in, and the sentence has
// just said that Amberwall stopped sending anything to it. So is a check,
// asked first here: its sign-ins offer passwords too, and its classify would
// put its own class in place of the refusal's and let "Put back what you had"
// through. "Try again" signs in with Amberwall's own key alone, which proves
// itself without being handed over, so the wizard asks for no password.
func TestARefusedCertificateOffersOnlyAnotherTry(t *testing.T) {
	ctx := context.Background()
	rec := &vouchRecorder{}
	var mu sync.Mutex
	var signIns []routeros.SSHConfig
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		rec.wire(testRESTFingerprint)(c)
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			mu.Lock()
			signIns = append(signIns, sc)
			mu.Unlock()
			return dial(ctx, sc)
		}
	})
	srv.Exec = rec.answering(afterResetConsole(srv), func(int) (string, int) { return vouches(otherRESTFingerprint) })
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	if st := waitForFinish(t, j, StateFailed); st.NeedsPassword {
		t.Error("the wizard asks for the admin password, want no field: another try signs in with Amberwall's own key")
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "check", ""); !errors.Is(err, ErrWrongState) {
		t.Errorf("check = %v, want ErrWrongState", err)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); !errors.Is(err, ErrWrongState) {
		t.Errorf("restore = %v, want ErrWrongState", err)
	}
	mu.Lock()
	signIns = nil
	mu.Unlock()
	srv.Exec = routerConsoleExec(srv) // the console answers normally again
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatalf("retry = %v, want another try with Amberwall's own key", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(signIns) == 0 {
		t.Fatal("the retry never signed in, so this proves nothing about how it does")
	}
	for _, sc := range signIns {
		if sc.User != serviceUser || sc.Password != "" || len(sc.PrivateKey) == 0 {
			t.Errorf("the retry signed in as %q (with a password: %v), want Amberwall's own user with its key alone", sc.User, sc.Password != "")
		}
	}
}
