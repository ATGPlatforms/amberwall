package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// flushState marks the report trustPipe.flush queues behind the rest. It is
// none of the watch's states, and only the pipe acts on it.
const flushState = "flush"

// trustPipe stands in for runServe's engine goroutine: it hands each of the
// manager's reports to the engine, in order, the trust watch's and the REST
// failures' (M5c §3.4), and drops every other observation, the pollers'.
type trustPipe struct {
	r       *trustRig
	eng     *engine.Engine
	flushed chan struct{}
	done    chan struct{}
	seen    []store.Alarm // what pushed has drained from the engine so far

	mu   sync.Mutex
	errs []error
}

// startTrustPipe starts the rig's manager as r.start does, with the pipe in
// place of drainObservations.
func startTrustPipe(r *trustRig) *trustPipe {
	r.t.Helper()
	p := &trustPipe{r: r, eng: r.m.eng, flushed: make(chan struct{}), done: make(chan struct{})}
	runCtx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go p.run(runCtx, r.out)
	r.t.Cleanup(func() { <-p.done }) // runs after r.stop, which ends runCtx
	r.t.Cleanup(r.stop)
	startWithin(r.t, func() { r.m.start(runCtx, r.out) })
	return p
}

func (p *trustPipe) run(ctx context.Context, out <-chan collect.Observation) {
	defer close(p.done)
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-out:
			switch {
			case o.Kind != collect.KindRouterTrust && o.Kind != collect.KindRESTFailure:
			case o.RouterTrust != nil && o.RouterTrust.State == flushState:
				select {
				case p.flushed <- struct{}{}:
				case <-ctx.Done():
					return
				}
			default:
				if err := p.eng.Process(ctx, o); err != nil {
					p.mu.Lock()
					p.errs = append(p.errs, err)
					p.mu.Unlock()
				}
			}
		}
	}
}

// flush waits until the engine has processed every report the watch has
// made so far: the worker's, once settle has seen it finish with every
// mismatch handed to it, and Connect's and Disconnect's, made before they
// return.
func (p *trustPipe) flush() {
	r := p.r
	r.t.Helper()
	r.settle()
	r.m.reportTrust(collect.RouterTrust{State: flushState}, time.Now())
	select {
	case <-p.flushed:
	case <-time.After(5 * time.Second):
		r.t.Fatal("the watch's reports never reached the engine")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, err := range p.errs {
		r.t.Errorf("the engine could not process a report: %v", err)
	}
	p.errs = nil
}

// pushed is every alarm of typ the engine has pushed so far: each "alarms"
// event, which internal/api publishes to the household's phones.
func (p *trustPipe) pushed(typ string) []store.Alarm {
drain:
	for {
		select {
		case ev := <-p.eng.Events():
			if a, ok := ev.Data.(store.Alarm); ok && ev.Name == "alarms" {
				p.seen = append(p.seen, a)
			}
		default:
			break drain
		}
	}
	var out []store.Alarm
	for _, a := range p.seen {
		if a.Type == typ {
			out = append(out, a)
		}
	}
	return out
}

// restart stops the rig's manager and the pipe, as a daemon that stops does,
// and starts a new engine and a new manager on the same store, as the
// daemon's next start does. The router, its secure shell and the rig's
// timers stay as they were.
func (p *trustPipe) restart() *trustPipe {
	r := p.r
	r.t.Helper()
	r.stop()
	<-p.done
	old := r.m
	m := newRouterManager(r.st, engine.New(r.st, engine.Config{}))
	m.trustAfter, m.trustBound, m.busy = old.trustAfter, old.trustBound, old.busy
	r.m = m
	// The shell's Exec reads r.m. Commands takes the lock Exec runs under, so
	// the write above happens before the next question reads it.
	r.srv.Commands()
	return startTrustPipe(r)
}

// routerAlarms is every alarm of typ, newest first.
func routerAlarms(t *testing.T, st *store.Store, typ string) []store.Alarm {
	t.Helper()
	alarms, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: typ})
	if err != nil {
		t.Fatal(err)
	}
	return alarms
}

// openIdentityAlarms is every router_identity_unconfirmed alarm still open:
// new or acknowledged, and not retired.
func openIdentityAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	var open []store.Alarm
	for _, a := range routerAlarms(t, st, "router_identity_unconfirmed") {
		if (a.State == "new" || a.State == "acknowledged") && !strings.HasPrefix(a.DedupeKey, "retired:") {
			open = append(open, a)
		}
	}
	return open
}

func trustPayload(t *testing.T, a store.Alarm) map[string]string {
	t.Helper()
	var p map[string]string
	if err := json.Unmarshal(a.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// alarmTimeline is how many "alarm" events the timeline holds for typ.
func alarmTimeline(t *testing.T, st *store.Store, typ string) int {
	t.Helper()
	evs, err := st.Events.List(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		var a struct{ Type string }
		if ev.Type == "alarm" && json.Unmarshal(ev.Payload, &a) == nil && a.Type == typ {
			n++
		}
	}
	return n
}

// unreadableAnswer makes the router's shell answer the question with a
// console error, so the check concludes answer_unreadable.
func unreadableAnswer(r *trustRig) {
	r.answer.Store(func() (string, int) { return "no such item (/certificate/get; line 1)\n", 0 })
}

// closedAddr is an address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// identityAlarmOpen concludes the certificate's episode answer_unreadable
// through the real check, and waits for its identity alarm.
func identityAlarmOpen(t *testing.T, r *trustRig, p *trustPipe) store.Alarm {
	t.Helper()
	unreadableAnswer(r)
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	r.conclusion(certificateEpisode)
	p.flush()
	open := openIdentityAlarms(t, r.st)
	if len(open) != 1 {
		t.Fatalf("open identity alarms %+v, want the check's", open)
	}
	return open[0]
}

// TestAReportSaysWhichPinAndWhereItsEpisodeStands: each conclusion reaches
// the engine in the engine's words, for the pin its episode is about. An
// outcome that saw no fingerprint of its own reports the one its episode saw.
func TestAReportSaysWhichPinAndWhereItsEpisodeStands(t *testing.T) {
	cert := rigCertEpisode(trustPresented)
	key := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: strings.Repeat("1", 64), presented: strings.Repeat("2", 64)}
	for _, tc := range []struct {
		name string
		c    trustConclusion
		want collect.RouterTrust
	}{
		{"a certificate the router confirmed",
			trustConclusion{episode: cert, outcome: trustOutcome{state: trustConfirmed, presented: trustPresented,
				certificate: "aw-rest", previous: trustPinned}},
			collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustConfirmed, Host: trustRigHost,
				Pinned: trustPinned, Presented: trustPresented, Certificate: "aw-rest", Previous: trustPinned}},
		{"a certificate the router could not confirm",
			trustConclusion{episode: cert, outcome: trustOutcome{state: trustUnconfirmed, cause: causeDisagrees,
				presented: trustPresented, certificate: "aw-rest"}},
			collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustUnconfirmed, Cause: "disagrees",
				Host: trustRigHost, Pinned: trustPinned, Presented: trustPresented, Certificate: "aw-rest"}},
		{"the pinned certificate again",
			trustConclusion{episode: cert, outcome: trustOutcome{state: trustMatches, presented: trustPinned}},
			collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustMatches, Host: trustRigHost,
				Pinned: trustPinned, Presented: trustPinned}},
		{"a router set from the environment",
			trustConclusion{episode: cert, outcome: trustOutcome{state: trustUnconfirmed, cause: causeEnvConfigured}},
			collect.RouterTrust{Kind: collect.TrustCertificate, State: collect.TrustUnconfirmed, Cause: "env_configured",
				Host: trustRigHost, Pinned: trustPinned, Presented: trustPresented}},
		{"a host key's sign-in refused",
			trustConclusion{episode: key, outcome: trustOutcome{state: trustUnconfirmed, cause: causeAuthRefused}},
			collect.RouterTrust{Kind: collect.TrustHostKey, State: collect.TrustUnconfirmed, Cause: "auth_refused",
				Host: trustRigHost, Pinned: key.pinned, Presented: key.presented}},
		{"the pinned host key again",
			trustConclusion{episode: key, outcome: trustOutcome{state: trustMatches}},
			collect.RouterTrust{Kind: collect.TrustHostKey, State: collect.TrustMatches, Host: trustRigHost,
				Pinned: key.pinned, Presented: key.presented}},
	} {
		if got := trustReportOf(tc.c); got != tc.want {
			t.Errorf("%s: reported %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestAConfirmedCheckRaisesTheCertificateAlarm is M5c §3.4's route, from the
// worker to the engine: the real check confirms a new certificate, the
// manager reports it into the pipeline, and the engine raises
// router_certificate_changed, pushed once, keyed by the new fingerprint, with
// the old pin and the new one. The router's next new certificate raises its
// own. No identity alarm is raised.
func TestAConfirmedCheckRaisesTheCertificateAlarm(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", c.outcome)
	}
	p.flush()
	got := routerAlarms(t, r.st, "router_certificate_changed")
	if len(got) != 1 || got[0].DedupeKey != trustPresented || got[0].State != "new" {
		t.Fatalf("router_certificate_changed alarms %+v, want one, new, keyed by the new fingerprint", got)
	}
	want := map[string]string{"previous": trustPinned, "current": trustPresented, "certificate": "aw-rest", "confirmedBy": "ssh"}
	if pl := trustPayload(t, got[0]); !maps.Equal(pl, want) {
		t.Errorf("payload %v, want %v", pl, want)
	}
	if n := len(p.pushed("router_certificate_changed")); n != 1 {
		t.Errorf("router_certificate_changed pushed %d times, want once", n)
	}

	// The router moves on to a third certificate, and vouches for it first.
	third := strings.Repeat("c", 64)
	r.vouch(third)
	r.presented.Store(third)
	noteWithin(t, r.m, trustEpisode{kind: certificateEpisode, host: trustRigHost, pinned: trustPresented, presented: third})
	waitForCond(t, 5*time.Second, "the third certificate's confirmation", func() bool {
		c, _ := r.m.lastTrust(certificateEpisode)
		return c.outcome.state == trustConfirmed && c.outcome.presented == third
	})
	p.flush()
	got = routerAlarms(t, r.st, "router_certificate_changed")
	if len(got) != 2 || got[0].DedupeKey != third || trustPayload(t, got[0])["previous"] != trustPresented {
		t.Errorf("router_certificate_changed alarms %+v, want a second, keyed by the third certificate, after the second", got)
	}
	if n := len(p.pushed("router_certificate_changed")); n != 2 {
		t.Errorf("router_certificate_changed pushed %d times, want twice", n)
	}
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v, want none: the router confirmed", open)
	}
}

// TestEachUnconfirmedOutcomeRaisesOneIdentityAlarm is M5c §3.4's second
// alarm, from the worker to the engine, once for each way §3.3 says a check
// can fail to confirm: router_identity_unconfirmed, pushed once, keyed by the
// cause, a colon and the presented fingerprint, with the cause, the presented
// fingerprint, the pin and the host. A router set from the environment, and a
// host key's sign-in refused for a reason other than the host key, see no
// fingerprint of their own: the alarm carries the one the episode saw.
func TestEachUnconfirmedOutcomeRaisesOneIdentityAlarm(t *testing.T) {
	zeros, twos := strings.Repeat("0", 64), strings.Repeat("2", 64)
	for _, tc := range []struct {
		name  string
		setup func(r *trustRig) (ep trustEpisode, cause, presented string)
	}{
		{"the router's shell names another certificate", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			r.vouch(strings.Repeat("c", 64))
			return rigCertEpisode(trustPresented), "disagrees", trustPresented
		}},
		{"the shell presents another host key", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			storeTrustSSH(r.t, r.st, zeros)
			return rigCertEpisode(trustPresented), "hostkey_changed", trustPresented
		}},
		{"the shell refuses Amberwall's key", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			r.srv.RejectKeys = true
			return rigCertEpisode(trustPresented), "auth_refused", trustPresented
		}},
		{"nothing answers", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			r.sshAddr.Store(closedAddr(r.t))
			return rigCertEpisode(trustPresented), "ssh_unreachable", trustPresented
		}},
		{"the answer is unreadable", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			unreadableAnswer(r)
			return rigCertEpisode(trustPresented), "answer_unreadable", trustPresented
		}},
		{"a router set from the environment", func(r *trustRig) (trustEpisode, string, string) {
			r.t.Setenv("AW_ROUTER_HOST", trustRigHost)
			r.t.Setenv("AW_ROUTER_FINGERPRINT", trustPinned)
			r.t.Setenv("AW_ROUTER_PASSWORD", "pw")
			return rigCertEpisode(trustPresented), "env_configured", trustPresented
		}},
		{"a host key's episode: the shell presents another host key", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			storeTrustSSH(r.t, r.st, zeros)
			ep := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: zeros, presented: r.srv.HostKeyFingerprint}
			return ep, "hostkey_changed", r.srv.HostKeyFingerprint
		}},
		{"a host key's episode: the shell refuses Amberwall's key", func(r *trustRig) (trustEpisode, string, string) {
			r.connect()
			r.srv.RejectKeys = true
			ep := trustEpisode{kind: hostKeyEpisode, host: trustRigHost, pinned: r.srv.HostKeyFingerprint, presented: twos}
			return ep, "auth_refused", twos
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			p := startTrustPipe(r)
			ep, cause, presented := tc.setup(r)
			noteWithin(t, r.m, ep)
			if c := r.conclusion(ep.kind); c.outcome.state != trustUnconfirmed || string(c.outcome.cause) != cause {
				t.Fatalf("concluded %+v, want unconfirmed, %s", c.outcome, cause)
			}
			p.flush()
			got := routerAlarms(t, r.st, "router_identity_unconfirmed")
			if len(got) != 1 || got[0].DedupeKey != cause+":"+presented || got[0].State != "new" {
				t.Fatalf("router_identity_unconfirmed alarms %+v, want one, new, keyed %s:%s", got, cause, presented)
			}
			want := map[string]string{"cause": cause, "presented": presented, "pinned": ep.pinned, "host": trustRigHost}
			if pl := trustPayload(t, got[0]); !maps.Equal(pl, want) {
				t.Errorf("payload %v, want %v", pl, want)
			}
			if n := len(p.pushed("router_identity_unconfirmed")); n != 1 {
				t.Errorf("router_identity_unconfirmed pushed %d times, want once", n)
			}
			if got := routerAlarms(t, r.st, "router_certificate_changed"); len(got) != 0 {
				t.Errorf("router_certificate_changed alarms %+v, want none", got)
			}
		})
	}
}

// TestARestartKeepsAnAcknowledgedIdentityAlarmQuiet is M5c §3.5's "after a
// restart" with §5.1's lasting acknowledgement. The household acknowledges
// the identity alarm; the 30-minute recheck concludes the same, and pushes
// nothing. The daemon restarts, and the first mismatch after it starts a new
// episode, whose check concludes the same again: nothing is pushed a second
// time, and the alarm stays open and acknowledged.
func TestARestartKeepsAnAcknowledgedIdentityAlarmQuiet(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	first := identityAlarmOpen(t, r, p)
	if _, err := r.st.Alarms.Ack(context.Background(), first.ID); err != nil {
		t.Fatal(err)
	}

	r.timers.waitArmed(t, trustRecheckEvery, 1)
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the recheck's question", func() bool { return r.queries() == 2 })
	p.flush()
	if n := len(p.pushed("router_identity_unconfirmed")); n != 1 {
		t.Fatalf("the first check and the recheck pushed %d times, want once", n)
	}

	p = p.restart()
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	if c := r.conclusion(certificateEpisode); c.outcome.cause != causeAnswerUnreadable {
		t.Fatalf("the first check after the restart concluded %+v, want answer_unreadable again", c.outcome)
	}
	p.flush()
	if n := r.queries(); n != 3 {
		t.Fatalf("the router's shell was asked %d times, want 3: the restart's check never ran", n)
	}
	if n := len(p.pushed("router_identity_unconfirmed")); n != 0 {
		t.Errorf("pushed %d times after the restart, want none: the household acknowledged the alarm", n)
	}
	got := routerAlarms(t, r.st, "router_identity_unconfirmed")
	if len(got) != 1 || got[0].ID != first.ID || got[0].State != "acknowledged" || got[0].DedupeKey != first.DedupeKey {
		t.Errorf("router_identity_unconfirmed alarms %+v after the restart, want %+v alone, still open and acknowledged", got, first)
	}
	if n := alarmTimeline(t, r.st, "router_identity_unconfirmed"); n != 1 {
		t.Errorf("%d identity alarms in the timeline, want the first alone", n)
	}
}

// TestACertificateThatChangesDuringAnApplyRaisesOneAlarmAfterIt is the alarm
// half of the review focus of M5c's plan: the router's certificate changes
// while an apply runs, and the apply's call fails on the pin. Nothing is
// raised while the apply runs. After it, with the pollers failing on the pin
// every few milliseconds, the one check confirms, and exactly one
// router_certificate_changed alarm is raised and pushed.
func TestACertificateThatChangesDuringAnApplyRaisesOneAlarmAfterIt(t *testing.T) {
	t.Setenv("AW_DEV_FAST_POLL", "1")
	r := newTrustRig(t)
	rec := reconcile.NewManager(reconcile.ManagerConfig{Store: r.st, Client: r.m.currentClient,
		SSH: r.m.dialSSH, Pause: r.m.pausePollers, Resume: r.m.resumePollers})
	r.m.busy = routerBusy(func() bool { return rec.ApplyState().Running }, r.st.Takeover.Active)
	r.connect()
	r.presented.Store(trustPinned)
	p := startTrustPipe(r)

	release, err := rec.HoldApply("a change to the router")
	if err != nil {
		t.Fatal(err)
	}
	r.m.pausePollers()
	r.presented.Store(trustPresented)
	c, err := r.m.currentClient()
	if err != nil {
		t.Fatal(err)
	}
	opErr := c.Set(context.Background(), "ip/dns", "*1", map[string]string{"servers": "192.0.2.53"})
	var mismatch *routeros.CertificateMismatchError
	if !errors.As(opErr, &mismatch) {
		t.Fatalf("the apply's call = %v, want it refused on the pin", opErr)
	}
	p.flush()
	if got := routerAlarms(t, r.st, "router_certificate_changed"); len(got) != 0 {
		t.Fatalf("router_certificate_changed alarms %+v while the apply ran, want none", got)
	}
	release(reconcile.Result{Error: opErr.Error()})
	r.m.resumePollers()

	if got := r.conclusion(certificateEpisode); got.outcome.state != trustConfirmed {
		t.Fatalf("concluded %+v, want confirmed", got.outcome)
	}
	waitForCond(t, 5*time.Second, "the pollers relaunched on the new pin", func() bool {
		pins := r.clientPins()
		return pins[len(pins)-1] == trustPresented
	})
	p.flush()
	got := routerAlarms(t, r.st, "router_certificate_changed")
	if len(got) != 1 || got[0].DedupeKey != trustPresented {
		t.Errorf("router_certificate_changed alarms %+v, want exactly one, for the new certificate", got)
	}
	if n := len(p.pushed("router_certificate_changed")); n != 1 {
		t.Errorf("router_certificate_changed pushed %d times, want once", n)
	}
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v, want none", open)
	}
}

// TestADisconnectDuringTheCheckRaisesNoIdentityAlarm is ruling PW-47: a
// check that cannot confirm concludes without step 8's compare-and-swap, so
// it looks at the router's settings once more before it reports. Here the
// household disconnects the router while its shell answers, and the answer
// is unreadable. The episode ends without a word: no identity alarm, and
// nothing left to recheck.
func TestADisconnectDuringTheCheckRaisesNoIdentityAlarm(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	unreadableAnswer(r)
	asking, answer := make(chan struct{}), make(chan struct{})
	r.onQuery.Store(func() {
		close(asking)
		<-answer
	})
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	select {
	case <-asking:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never asked the router's shell")
	}
	err := r.m.Disconnect(context.Background())
	close(answer)
	if err != nil {
		t.Fatalf("Disconnect during the check = %v, want nil", err)
	}
	p.flush()
	if got := routerAlarms(t, r.st, "router_identity_unconfirmed"); len(got) != 0 {
		t.Errorf("router_identity_unconfirmed alarms %+v, want none: the router was forgotten before the check concluded", got)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the check concluded %+v for a router forgotten under it", c)
	}
}

// TestAConnectDuringTheCheckRaisesNoIdentityAlarm is ruling PW-47's other
// half: the household connects the router afresh while its shell answers, so
// it is pinned to new fingerprints before the check concludes. The episode
// ends without a word.
func TestAConnectDuringTheCheckRaisesNoIdentityAlarm(t *testing.T) {
	r := newTrustRig(t)
	stubConnectFakes(t, 1, cannedClient{})
	p := startTrustPipe(r)
	r.connect()
	unreadableAnswer(r)
	asking, answer := make(chan struct{}), make(chan struct{})
	r.onQuery.Store(func() {
		close(asking)
		<-answer
	})
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	select {
	case <-asking:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never asked the router's shell")
	}
	_, err := r.m.Connect(context.Background(), api.ConnectRequest{Host: trustRigHost, User: "admin", Password: "pw"})
	close(answer)
	if err != nil {
		t.Fatalf("Connect during the check = %v, want nil", err)
	}
	p.flush()
	if pin := r.setting("router.rest_fingerprint"); pin != "aa11" {
		t.Fatalf("router.rest_fingerprint = %q, want the Connect's aa11", pin)
	}
	if got := routerAlarms(t, r.st, "router_identity_unconfirmed"); len(got) != 0 {
		t.Errorf("router_identity_unconfirmed alarms %+v, want none: the router was pinned afresh before the check concluded", got)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the check concluded %+v for pins replaced under it", c)
	}
}

// TestADisconnectAfterTheLastLookStillClosesTheAlarm is ruling PW-47's seam:
// the household disconnects the router just after the check's last look at
// its settings, which found the episode current. Whatever the order of the
// two reports that follow, the alarm the check raised ends closed, and
// nothing is left to recheck.
func TestADisconnectAfterTheLastLookStillClosesTheAlarm(t *testing.T) {
	r := newTrustRig(t)
	looked, report := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.m.beforeReport = func() {
		once.Do(func() {
			close(looked)
			<-report
		})
	}
	p := startTrustPipe(r)
	r.connect()
	unreadableAnswer(r)
	noteWithin(t, r.m, rigCertEpisode(trustPresented))
	select {
	case <-looked:
	case <-time.After(5 * time.Second):
		t.Fatal("the check never reached its report")
	}
	disconnected := make(chan error, 1)
	go func() { disconnected <- r.m.Disconnect(context.Background()) }()
	// A Disconnect that does not wait for the check's report returns now.
	var err error
	returned := false
	select {
	case err = <-disconnected:
		returned = true
	case <-time.After(500 * time.Millisecond):
	}
	close(report)
	if !returned {
		select {
		case err = <-disconnected:
		case <-time.After(5 * time.Second):
			t.Fatal("Disconnect never returned")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v, want the check's closed by the Disconnect", open)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the episode is still unconfirmed after the Disconnect: %+v", c)
	}
}

// TestDisconnectClosesTheIdentityAlarmAtOnce is M5c §3.3, "When an
// unconfirmed episode ends": the router is disconnected while its identity
// alarm is open. The alarm is closed when Disconnect returns, not at the
// next recheck; closing it pushes nothing, and nothing is left to recheck.
func TestDisconnectClosesTheIdentityAlarmAtOnce(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	if err := r.m.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v after the Disconnect, want none", open)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the episode is still unconfirmed after the Disconnect: %+v", c)
	}
	if n := len(p.pushed("router_identity_unconfirmed")); n != 1 {
		t.Errorf("pushed %d times, want the alarm's own push alone", n)
	}
}

// TestConnectClosesTheIdentityAlarmAtOnce: the router is connected afresh
// while its identity alarm is open. The alarm is closed when Connect
// returns, and nothing is left to recheck.
func TestConnectClosesTheIdentityAlarmAtOnce(t *testing.T) {
	r := newTrustRig(t)
	stubConnectFakes(t, 1, cannedClient{})
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	if _, err := r.m.Connect(context.Background(), api.ConnectRequest{Host: trustRigHost, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v after the Connect, want none", open)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the episode is still unconfirmed after the Connect: %+v", c)
	}
}

// TestATakeOverClosesTheIdentityAlarmAtOnce: a take-over pins the router
// afresh while its identity alarm is open, and reconnects. The alarm is
// closed when the reconnect returns, and nothing is left to recheck.
func TestATakeOverClosesTheIdentityAlarmAtOnce(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	// RecordTakeover pins the certificate the router presents, and the
	// take-over then reconnects.
	storeTrustRouter(t, r.st, trustRigHost, trustPresented)
	if err := r.m.reconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v after the take-over's reconnect, want none", open)
	}
	if c, ok := r.m.lastTrust(certificateEpisode); ok {
		t.Errorf("the episode is still unconfirmed after the take-over's reconnect: %+v", c)
	}
}

// TestAnUnconfirmedEpisodeTheRouterMovedPastClosesItsAlarm: a take-over pins
// the router afresh while its identity alarm is open, and its reconnect
// fails, so nothing ends the episode at once. The next recheck finds the
// episode stale, and asks the router nothing; the episode ends, and its
// alarm closes.
func TestAnUnconfirmedEpisodeTheRouterMovedPastClosesItsAlarm(t *testing.T) {
	r := newTrustRig(t)
	p := startTrustPipe(r)
	r.connect()
	identityAlarmOpen(t, r, p)
	if err := r.st.Settings.Set(context.Background(), "router.rest_fingerprint", strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	r.timers.waitArmed(t, trustRecheckEvery, 1)
	r.timers.fire(t, trustRecheckEvery)
	waitForCond(t, 5*time.Second, "the recheck to end the episode", func() bool {
		_, ok := r.m.lastTrust(certificateEpisode)
		return !ok
	})
	p.flush()
	if open := openIdentityAlarms(t, r.st); len(open) != 0 {
		t.Errorf("open identity alarms %+v, want none once the episode ended", open)
	}
	if n := r.queries(); n != 1 {
		t.Errorf("the router's shell was asked %d times, want once: the recheck found the episode stale", n)
	}
}

// TestAMatchOrAConfirmationClosesTheIdentityAlarm is M5c §3.3's other two
// ways an unconfirmed episode ends, each found by the 30-minute recheck: the
// router presents the pinned certificate again, or its shell answers again
// and confirms the certificate it presents.
func TestAMatchOrAConfirmationClosesTheIdentityAlarm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		heal  func(r *trustRig)
		state trustState
	}{
		{"the router presents the pinned certificate again", func(r *trustRig) { r.presented.Store(trustPinned) }, trustMatches},
		{"the router's shell answers again, and confirms", func(r *trustRig) { r.vouch(trustPresented) }, trustConfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTrustRig(t)
			p := startTrustPipe(r)
			r.connect()
			identityAlarmOpen(t, r, p)
			tc.heal(r)
			r.timers.waitArmed(t, trustRecheckEvery, 1)
			r.timers.fire(t, trustRecheckEvery)
			waitForCond(t, 5*time.Second, "the recheck's conclusion", func() bool {
				c, _ := r.m.lastTrust(certificateEpisode)
				return c.outcome.state == tc.state
			})
			p.flush()
			if open := openIdentityAlarms(t, r.st); len(open) != 0 {
				t.Errorf("open identity alarms %+v, want none once the episode ended", open)
			}
		})
	}
}

// TestAReportNeverHoldsUpTheWorker: the pipeline is the engine's, and the
// worker never waits on it. Here nothing reads the pipeline at all, and the
// worker concludes three episodes in a row all the same.
func TestAReportNeverHoldsUpTheWorker(t *testing.T) {
	r := newTrustRig(t)
	sc := newScriptedCheck()
	r.m.check = sc.check
	runCtx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	t.Cleanup(r.stop)
	startWithin(t, func() { r.m.start(runCtx, make(chan collect.Observation)) })
	r.connect()
	for _, c := range []string{"b", "c", "e"} {
		ep := rigCertEpisode(strings.Repeat(c, 64))
		sc.set(ep, sshUnreachableOutcome)
		noteWithin(t, r.m, ep)
		r.settle() // fails if the worker is still waiting on its report
		if got := r.conclusion(certificateEpisode); got.episode != ep {
			t.Fatalf("the last conclusion is %+v, want %+v's", got.episode, ep)
		}
	}
}
