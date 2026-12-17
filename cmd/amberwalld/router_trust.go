package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// routerSSHAddr is where dialSSH reaches the router's secure shell, given the
// router's host as load read it. Tests swap it (M5c §3.10).
var routerSSHAddr = defaultRouterSSHAddr

// defaultRouterSSHAddr strips any port from host, so routeros.DialSSH adds
// 22: a REST host carries a :443-style port, and SSH has its own. The
// dev-only AW_ROUTER_SSH_ADDR replaces the whole address, for the CHR rig,
// whose SSH is on 2222. Production stays on 22.
func defaultRouterSSHAddr(host string) string {
	if addr := os.Getenv("AW_ROUTER_SSH_ADDR"); addr != "" {
		return addr
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

const (
	// trustMovedAfter is §3.2's "the whole check runs once more after about
	// 10 s", when the check's two Fetches saw different certificates.
	trustMovedAfter = 10 * time.Second
	// trustRecheckEvery is §3.5's "every 30 minutes while an episode is
	// unconfirmed, to recover from a passing SSH outage".
	trustRecheckEvery = 30 * time.Minute
	// trustStepBound bounds each network step of a check: each Fetch, the
	// sign-in (§3.2 step 4, "bounded at 15 s") and the question. It is
	// routerManager.trustBound's value outside tests.
	trustStepBound = 15 * time.Second
	// checkAgainBound is how long Check again waits for its check, M5c
	// §3.6's "bounded at 45 s". It is routerManager.checkBound's value
	// outside tests.
	checkAgainBound = 45 * time.Second

	// closedRecheckEvery is how often, at most, a router whose web port
	// keeps refusing connections has its host key checked again.
	closedRecheckEvery = 5 * time.Minute
)

// trustEpisodeKind says which pin an episode is about.
type trustEpisodeKind string

const (
	// certificateEpisode: the router's web certificate, as REST saw it.
	certificateEpisode trustEpisodeKind = "certificate"
	// hostKeyEpisode: the router's SSH host key, as dialSSH saw it (M5c
	// §3.2, "A host-key episode").
	hostKeyEpisode trustEpisodeKind = "host key"
)

// trustEpisode is one mismatch, identified as M5c §3.2 identifies it: the
// host, the pinned fingerprint and the presented one. kind keeps a
// certificate's episode apart from a host key's.
type trustEpisode struct {
	kind      trustEpisodeKind
	host      string
	pinned    string
	presented string
	// refused marks a host key's episode that began with the router's web
	// service refusing Amberwall's password, not with a host key. Its check
	// signs in with the key, then asks the web service once more.
	refused bool
	// closed marks a host key's episode that began with the router's web
	// port refusing connections for the engine's gap, as a router reset to
	// its defaults does. Its check concludes only another host key: any
	// other result concludes nothing, so a router that is still starting
	// raises no card.
	closed bool
}

// trustState is where one check left its episode.
type trustState string

const (
	// trustUnchecked is the zero value: nothing was concluded (the store
	// could not be read, or shutdown cut the check short), so the next
	// mismatch starts the check again.
	trustUnchecked trustState = ""
	// trustUnconfirmed: the router could not confirm; the cause says why.
	// The episode is not checked again on the next mismatch (§3.5).
	trustUnconfirmed trustState = "unconfirmed"
	// trustMatches: the router presents the pinned certificate, or the
	// pinned host key, again. The episode ended (§3.3).
	trustMatches trustState = "matches"
	// trustConfirmed: the router's secure shell vouched for the certificate
	// it presents. The pin was swapped, and the pollers relaunched on it.
	trustConfirmed trustState = "confirmed"
	// trustStale: the router's configuration is no longer the one the
	// episode saw (§3.2 step 2, or the compare-and-swap at step 8). Nothing
	// is concluded and nothing is raised (ruling PW-12).
	trustStale trustState = "stale"
	// trustMoved: the check's two Fetches saw different certificates. Not a
	// conclusion: the worker runs the whole check once more after about
	// 10 s, and if they differ again the outcome is disagrees (§3.2).
	trustMoved trustState = "moved"
	// trustBusy: an apply or a take-over is running (§3.2 step 1), or
	// connectMu was taken at step 8. Nothing was concluded: the next
	// mismatch starts the check again, and Check again answers "busy"
	// (§3.6).
	trustBusy trustState = "busy"
	// trustUnreachable: the router didn't answer the check: a Fetch of its
	// web certificate, the refused password's one question to its web
	// service, or a closed web port's secure shell. There is nothing to
	// compare. Nothing was concluded: the next failing call brings the
	// episode back.
	trustUnreachable trustState = "unreachable"
)

// trustRequest is one Check again (M5c §3.6), waiting for the worker's
// answer. reply has room for it, so the worker never waits on a Check again
// that has stopped waiting.
type trustRequest struct {
	reply chan trustOutcome
}

// trustChecked is one check the worker ran on its own, which a Check again
// that came meanwhile can join.
type trustChecked struct {
	ep  trustEpisode
	out trustOutcome
}

// checkAgainError is a Check again that could not answer, in the
// household's words: the Router screen shows it as it is. A type, as
// internal/takeover's sentences are, since an error string may not begin
// with a capital.
type checkAgainError string

func (e checkAgainError) Error() string { return string(e) }

const (
	// errTrustUnchecked: the check concluded nothing. The store could not be
	// read, or Amberwall is stopping.
	errTrustUnchecked checkAgainError = "Amberwall couldn't finish the check. Press Check again."
	// errTrustStopped: the trust watch is not running.
	errTrustStopped checkAgainError = "Amberwall is stopping."
)

// trustCheckOf is Check again's answer (M5c §3.6, ruling PW-48) to out, the
// check it ran or joined, given where the router's identity stands now. A
// check that found the router busy, or found its episode moved past by a
// change to the router's connection, says "busy": nothing was checked, and
// a press in a moment will. The pinned certificate, or a confirmation, while
// another episode is still unconfirmed, says that one's cause: the Router
// screen shows it. A check that concluded nothing is an error.
func trustCheckOf(out trustOutcome, now api.TrustInfo) (api.TrustCheck, error) {
	switch out.state {
	case trustBusy, trustStale:
		return api.TrustCheck{State: api.CheckBusy}, nil
	case trustUnreachable:
		return api.TrustCheck{State: api.CheckUnreachable}, nil
	case trustUnconfirmed:
		return api.TrustCheck{State: api.CheckUnconfirmed, Cause: string(out.cause)}, nil
	case trustMatches, trustConfirmed:
		if now.State == api.TrustUnconfirmed {
			return api.TrustCheck{State: api.CheckUnconfirmed, Cause: now.Cause}, nil
		}
		if out.state == trustConfirmed {
			return api.TrustCheck{State: api.CheckConfirmed}, nil
		}
		return api.TrustCheck{State: api.CheckMatches}, nil
	}
	return api.TrustCheck{}, errTrustUnchecked
}

// trustInfo is where the router's identity stands, as RouterInfo reports it
// (M5c §3.4): the screen's episode, unconfirmed, with its cause, the
// fingerprint its check saw presented (its episode's, when the outcome saw
// none) and when it was concluded; otherwise ok, as of the latest
// conclusion.
func (m *routerManager) trustInfo() api.TrustInfo {
	if c, ok := m.cardEpisode(); ok {
		presented := c.outcome.presented
		if presented == "" {
			presented = c.episode.presented
		}
		at := c.at
		return api.TrustInfo{State: api.TrustUnconfirmed, Cause: string(c.outcome.cause),
			Presented: presented, CheckedAt: &at}
	}
	info := api.TrustInfo{State: api.TrustOK}
	for _, kind := range trustKinds {
		if c, ok := m.lastTrust(kind); ok && (info.CheckedAt == nil || c.at.After(*info.CheckedAt)) {
			at := c.at
			info.CheckedAt = &at
		}
	}
	return info
}

// cardEpisode is the unconfirmed episode the Router screen shows: the
// certificate's before the host key's, as the household's one identity
// alarm follows (M5c §3.4).
func (m *routerManager) cardEpisode() (trustConclusion, bool) {
	for _, kind := range trustKinds {
		if c, ok := m.lastTrust(kind); ok && c.outcome.state == trustUnconfirmed {
			return c, true
		}
	}
	return trustConclusion{}, false
}

// cardKind is the kind of episode Check again checks: the screen's, or, with
// none unconfirmed, the certificate's.
func (m *routerManager) cardKind() trustEpisodeKind {
	if c, ok := m.cardEpisode(); ok {
		return c.episode.kind
	}
	return certificateEpisode
}

// busyOutcome is the outcome of a check told err when it asked whether the
// router is busy (M5c §3.2 step 1): busy while an apply or a take-over is
// running. The store's own error, which says neither, leaves the episode
// unchecked.
func busyOutcome(err error) trustOutcome {
	if errors.Is(err, api.ErrRouterBusy) {
		return trustOutcome{state: trustBusy}
	}
	return trustOutcome{}
}

// trustCause is an unconfirmed episode's cause, as M5c §3.3 names it.
type trustCause string

const (
	// causeEnvConfigured: a router set from AW_ROUTER_* has no SSH key to
	// check with, so it never confirms (M5c §3.10).
	causeEnvConfigured trustCause = "env_configured"
	// causeDisagrees: the router's secure shell names another certificate
	// than the one presented, or the presented one kept changing.
	causeDisagrees trustCause = "disagrees"
	// causeHostKeyChanged: the secure shell presents another host key.
	causeHostKeyChanged trustCause = "hostkey_changed"
	// causeAuthRefused: the router no longer accepts Amberwall's key.
	causeAuthRefused trustCause = "auth_refused"
	// causeSSHUnreachable: the secure shell could not be reached, the
	// sign-in failed in any other way (ruling PW-11), or the session broke
	// after it (ruling PW-27).
	causeSSHUnreachable trustCause = "ssh_unreachable"
	// causeAnswerUnreadable: the router answered the question with
	// something other than its one line.
	causeAnswerUnreadable trustCause = "answer_unreadable"
	// causePasswordRefused: the router still accepts Amberwall's key, but
	// its web service no longer accepts Amberwall's password.
	causePasswordRefused trustCause = "password_refused"
)

// trustOutcome is how one check of an episode ended, and what it saw.
type trustOutcome struct {
	state trustState
	cause trustCause // set when state is trustUnconfirmed
	// presented is the fingerprint the check itself saw presented: its last
	// Fetch's, for a certificate episode, or for a host-key episode the host
	// key the router presented instead of the pinned one.
	presented string
	// certificate is the name the router's secure shell gave for the
	// certificate www-ssl serves, when it answered.
	certificate string
	// previous is the pin a confirmed check replaced.
	previous string
	// restored: the confirmed pin is the one the audit fix began with, put
	// back by the fix's rollback (ruling PW-67). Only repinREST sets it.
	restored bool
}

// trustConclusion is an episode's last concluded check.
type trustConclusion struct {
	episode trustEpisode
	outcome trustOutcome
	at      time.Time
}

// watchedClient is the one hook on the REST side (M5c §3.1). launch and
// currentClient hand it out, so every REST call passes through it: the
// pollers, reconcile and the engine's update check.
type watchedClient struct {
	c     routeros.Client
	host  string
	sshFP string
	m     *routerManager
}

// watch wraps c, the client for the router at host.
// sshFP is the router's pinned SSH host key, or "" when it has none.
func (m *routerManager) watch(host, sshFP string, c routeros.Client) routeros.Client {
	return &watchedClient{c: c, host: host, sshFP: sshFP, m: m}
}

func (w *watchedClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	rows, err := w.c.Print(ctx, path, opts)
	w.m.noteREST(w.host, w.sshFP, err)
	return rows, err
}

func (w *watchedClient) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	id, err := w.c.Add(ctx, path, props)
	w.m.noteREST(w.host, w.sshFP, err)
	return id, err
}

func (w *watchedClient) Set(ctx context.Context, path, id string, props map[string]string) error {
	err := w.c.Set(ctx, path, id, props)
	w.m.noteREST(w.host, w.sshFP, err)
	return err
}

func (w *watchedClient) Remove(ctx context.Context, path, id string) error {
	err := w.c.Remove(ctx, path, id)
	w.m.noteREST(w.host, w.sshFP, err)
	return err
}

func (w *watchedClient) Move(ctx context.Context, path, id, before string) error {
	err := w.c.Move(ctx, path, id, before)
	w.m.noteREST(w.host, w.sshFP, err)
	return err
}

func (w *watchedClient) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	rows, err := w.c.Command(ctx, path, args)
	w.m.noteREST(w.host, w.sshFP, err)
	return rows, err
}

// noteREST sees the result of every REST call, a nil error included. A
// certificate mismatch starts an episode, and every failure tells the engine
// its kind, when that changes (M5c §3.4, ⚑6). A success is no failure. It
// runs on the caller's goroutine, often a poller's, so it never blocks and
// never takes m.mu: launch holds m.mu while it waits for the pollers to stop.
// A refused password starts a host-key episode marked refused, when sshFP,
// the pinned SSH host key, gives the check a key to sign in with: a router
// set from the environment has none. noteREST never reads the store for it.
// A web port that keeps refusing connections starts one marked closed
// (noteClosed).
func (m *routerManager) noteREST(host, sshFP string, err error) {
	m.noteClosed(host, sshFP, err)
	if err == nil {
		return
	}
	kind := restFailureOther
	var mismatch *routeros.CertificateMismatchError
	switch {
	case errors.As(err, &mismatch):
		kind = restFailureMismatch
		m.noteMismatch(trustEpisode{kind: certificateEpisode, host: host,
			pinned: mismatch.Pinned, presented: mismatch.Presented})
	case routeros.IsUnauthorized(err) && sshFP != "":
		kind = restFailureRefused
		m.noteMismatch(trustEpisode{kind: hostKeyEpisode, host: host, pinned: sshFP, refused: true})
	}
	m.noteFailure(kind, time.Now())
}

// noteMismatch hands ep to the worker without blocking, and says whether it
// did. A full slot means the worker has a mismatch to look at already; this
// one comes again with the next failing call.
func (m *routerManager) noteMismatch(ep trustEpisode) bool {
	select {
	case m.mismatches <- ep:
		return true
	default:
		return false
	}
}

// noteClosed watches for a router whose web port refuses every connection,
// as a router reset to its defaults does. Once REST calls have been refused
// a connection for the engine's gap, it hands the worker a host-key episode
// marked closed, and again at most every closedRecheckEvery while the
// refusals last. Any other result, a success included, ends the run. A
// router set from the environment has no pinned host key to check. Like
// noteREST, it never blocks: a check the full slot drops is handed with the
// next refusal.
func (m *routerManager) noteClosed(host, sshFP string, err error) {
	m.closedMu.Lock()
	defer m.closedMu.Unlock()
	if !errors.Is(err, syscall.ECONNREFUSED) {
		m.closedSince = time.Time{}
		return
	}
	now := m.now()
	if m.closedSince.IsZero() {
		m.closedSince = now
	}
	if sshFP == "" || now.Sub(m.closedSince) < m.eng.GapAfter() || now.Sub(m.closedChecked) < closedRecheckEvery {
		return
	}
	if m.noteMismatch(trustEpisode{kind: hostKeyEpisode, host: host, pinned: sshFP, closed: true}) {
		m.closedChecked = now
	}
}

// restFailureKind is the kind of a failed REST call, as the engine is told
// of it.
type restFailureKind int

const (
	// restFailureOther: any failure but the two below, the router not
	// answering at all among them.
	restFailureOther restFailureKind = iota
	// restFailureMismatch: the router presented another certificate than
	// the pinned one.
	restFailureMismatch
	// restFailureRefused: the router refused Amberwall's password, and
	// Amberwall holds its pinned SSH host key to check it with.
	restFailureRefused
)

// noteFailure tells the engine whenever the kind of the latest failed REST
// call changes (M5c §3.4, ⚑6): "Lost contact" is held back while the
// router's identity alarm is open and the latest failure is a certificate
// mismatch or a refused password. The engine starts at neither, and
// restFailure at restFailureOther.
// The report is queued as reportTrust queues one, under the lock that
// guards the change, so the reports keep the order of the failures, and
// nothing waits.
func (m *routerManager) noteFailure(kind restFailureKind, at time.Time) {
	m.reportsMu.Lock()
	if m.restFailure == kind {
		m.reportsMu.Unlock()
		return
	}
	m.restFailure = kind
	m.reports = append(m.reports, collect.Observation{Kind: collect.KindRESTFailure, At: at,
		RESTFailure: &collect.RESTFailure{Mismatch: kind == restFailureMismatch, Refused: kind == restFailureRefused}})
	m.reportsMu.Unlock()
	select {
	case m.reportsReady <- struct{}{}:
	default: // forwardTrust is woken already, and takes this with the rest
	}
}

// startTrustWatch starts the one worker goroutine that runs every check (M5c
// §3.1), and the one that forwards its reports into the pipeline (§3.4). m.mu
// is held: shutdown sets closed under the same lock, so this Add never races
// shutdown's Wait (the rule runnerWG follows).
func (m *routerManager) startTrustWatch(ctx context.Context) {
	if m.closed {
		return
	}
	wctx, cancel := context.WithCancel(ctx)
	m.trustDone = wctx.Done()
	m.trustCancel = cancel
	out := m.out
	m.trustWG.Add(2)
	go func() {
		defer m.trustWG.Done()
		m.watchTrust(wctx)
	}()
	go func() {
		defer m.trustWG.Done()
		m.forwardTrust(wctx, out)
	}()
}

// seedTrust hands the worker the episode of the identity alarm the last run
// left open, if one is (ruling PW-53). Episodes live in memory, so after a
// restart no check would look at it until the next mismatch, and one that
// ended while Amberwall was down would keep its alarm open. The alarm's
// payload names the pin: the host key's episode, when it is the pinned host
// key, else the certificate's. It never waits: start calls it.
func (m *routerManager) seedTrust(ctx context.Context) {
	alarms, err := m.st.Alarms.List(ctx, store.AlarmFilter{Type: "router_identity_unconfirmed"})
	if err != nil {
		slog.Warn("the router's identity alarm could not be read", "err", err)
		return
	}
	for _, a := range alarms { // newest first: the open one is the newest
		if (a.State != "new" && a.State != "acknowledged") || store.Retired(a.DedupeKey) {
			continue
		}
		var p struct{ Cause, Presented, Pinned, Host string }
		if err := json.Unmarshal(a.Payload, &p); err != nil {
			slog.Warn("the router's identity alarm could not be read", "alarm", a.ID, "err", err)
			return
		}
		kind := certificateEpisode
		if key, _, _ := m.st.Settings.Get(ctx, "router.ssh_fingerprint"); strings.EqualFold(key, p.Pinned) {
			kind = hostKeyEpisode
		}
		// A host key's alarm for a refused key or password is seeded as the
		// episode a refused REST call starts, so the next refusal is not
		// checked twice. One that a changed host key began costs one more
		// check.
		ep := trustEpisode{kind: kind, host: p.Host, pinned: p.Pinned, presented: p.Presented,
			refused: kind == hostKeyEpisode && (p.Cause == string(causeAuthRefused) || p.Cause == string(causePasswordRefused))}
		c := trustConclusion{episode: ep,
			outcome: trustOutcome{state: trustUnconfirmed, cause: trustCause(p.Cause), presented: p.Presented}, at: a.At}
		select {
		case m.trustSeed <- c:
		default:
		}
		return
	}
}

// reportTrust hands r to the engine, through the pipeline, without waiting:
// it queues r for forwardTrust. The worker calls it, and so do Connect,
// Disconnect and the audit fix's re-pin, which must not wait on the pipeline
// either. The queue has no bound, and needs none: each report is a concluded
// check, an ended episode or, from noteFailure, a change in the kind of the
// latest REST failure, and 100 polls that fail the same way cost one check
// and one report.
func (m *routerManager) reportTrust(r collect.RouterTrust, at time.Time) {
	m.reportsMu.Lock()
	m.reports = append(m.reports, collect.Observation{Kind: collect.KindRouterTrust, At: at, RouterTrust: &r})
	m.reportsMu.Unlock()
	select {
	case m.reportsReady <- struct{}{}:
	default: // forwardTrust is woken already, and takes r with the rest
	}
}

// forwardTrust sends the watch's reports into the pipeline, in the order they
// were queued, until ctx ends. It is the one goroutine that waits on the
// pipeline for them, so a slow pipeline holds up nothing but the reports.
func (m *routerManager) forwardTrust(ctx context.Context, out chan<- collect.Observation) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.reportsReady:
		}
		m.reportsMu.Lock()
		batch := m.reports
		m.reports = nil
		m.reportsMu.Unlock()
		for _, o := range batch {
			select {
			case out <- o:
			case <-ctx.Done():
				return
			}
		}
	}
}

// trustReportOf is the engine's report of a concluded check. An outcome that
// saw no fingerprint of its own reports the one its episode saw: a router set
// from the environment concludes before any look, and a host-key sign-in
// that fails for a reason other than the host key sees none.
func trustReportOf(c trustConclusion) collect.RouterTrust {
	r := collect.RouterTrust{Kind: trustKindOf(c.episode.kind), Cause: string(c.outcome.cause),
		Host: c.episode.host, Pinned: c.episode.pinned, Presented: c.outcome.presented,
		Certificate: c.outcome.certificate, Previous: c.outcome.previous, Restored: c.outcome.restored}
	if r.Presented == "" {
		r.Presented = c.episode.presented
	}
	switch c.outcome.state {
	case trustConfirmed:
		r.State = collect.TrustConfirmed
	case trustUnconfirmed:
		r.State = collect.TrustUnconfirmed
	case trustMatches:
		r.State = collect.TrustMatches
	}
	return r
}

// trustKindOf is kind in the engine's words.
func trustKindOf(kind trustEpisodeKind) string {
	if kind == hostKeyEpisode {
		return collect.TrustHostKey
	}
	return collect.TrustCertificate
}

// trustKinds is the order the 30-minute recheck looks at each kind in.
var trustKinds = []trustEpisodeKind{certificateEpisode, hostKeyEpisode}

// trustWorker is the worker's own state. Only the worker's goroutine touches
// it.
type trustWorker struct {
	m *routerManager
	// moved is the certificate episode whose two Fetches differed, and
	// movedC its recheck, 10 s later. While it waits, a certificate mismatch
	// starts nothing: the recheck looks at the certificate.
	moved  *trustEpisode
	movedC <-chan time.Time
	// recheckC is the 30-minute recheck. It is armed while a kind's last
	// conclusion is unconfirmed, and only then (M5c §3.5).
	recheckC <-chan time.Time
	// retry marks a kind whose unconfirmed episode was looked at again
	// without concluding: the router was busy, connectMu was taken, or a
	// Fetch failed. Its next mismatch starts the check again, as §3.2 steps
	// 1 and 8 say.
	retry map[trustEpisodeKind]bool
	// pending is every Check again the worker has taken and not answered.
	pending []trustRequest
}

// watchTrust is the worker. A check never runs on a poller's goroutine: it
// can end in launch, which waits for the current runner's pollers to stop.
// The rechecks, Check again and start's seed come through the same select,
// so checks stay one at a time, and a Check again that comes during one of
// the worker's own checks joins it.
func (m *routerManager) watchTrust(ctx context.Context) {
	w := &trustWorker{m: m, retry: map[trustEpisodeKind]bool{}}
	for {
		select {
		case <-ctx.Done():
			return
		case ep := <-m.mismatches:
			// While the recheck 10 s after a move waits, it is what looks at
			// the certificate: a certificate mismatch starts nothing.
			if ep.kind != certificateEpisode || w.moved == nil {
				if out, ran := w.consider(ctx, ep, false, false); ran {
					w.joined(ctx, trustChecked{ep, out})
				}
			}
		case req := <-m.trustRequests:
			w.request(ctx, req)
		case c := <-m.trustSeed:
			w.seed(ctx, c)
		case <-w.movedC:
			ep := *w.moved
			w.moved, w.movedC = nil, nil
			out, _ := w.consider(ctx, ep, true, true)
			w.joined(ctx, trustChecked{ep, out})
		case <-w.recheckC:
			w.recheckC = nil
			var checked []trustChecked
			for _, kind := range trustKinds {
				if kind == certificateEpisode && w.moved != nil {
					continue
				}
				if c, ok := m.lastTrust(kind); ok && c.outcome.state == trustUnconfirmed {
					out, _ := w.consider(ctx, c.episode, true, false)
					checked = append(checked, trustChecked{c.episode, out})
				}
			}
			w.joined(ctx, checked...)
		}
		w.armRecheck()
	}
}

// request is one Check again (M5c §3.6). It is answered with the check
// checkAgain runs now, or, while the recheck after a move waits, with that
// recheck's.
func (w *trustWorker) request(ctx context.Context, req trustRequest) {
	w.pending = append(w.pending, req)
	if w.moved != nil {
		return
	}
	w.answer(w.checkAgain(ctx))
}

// joined answers each press of Check again that came while the worker
// checked on its own (§3.6, "A check already under way is waited for, never
// started twice"): with the outcome of the check of the episode Check again
// would check, when one of checked is, and otherwise with a check of its
// own. A closed web port's check answers them only when it checks the
// card's own episode. While the recheck after a move waits, they wait for
// it.
func (w *trustWorker) joined(ctx context.Context, checked ...trustChecked) {
	w.take()
	if len(w.pending) == 0 || w.moved != nil {
		return
	}
	kind := w.m.cardKind()
	card, _ := w.m.cardEpisode()
	for _, c := range checked {
		if c.ep.kind == kind && (!c.ep.closed || c.ep == card.episode) {
			w.answer(c.out)
			return
		}
	}
	w.answer(w.checkAgain(ctx))
}

// answer answers with out every Check again waiting, those that came during
// its check included. While the recheck after a move waits, nothing is
// answered: that recheck concludes (§3.2).
func (w *trustWorker) answer(out trustOutcome) {
	w.take()
	if w.moved != nil {
		return
	}
	for _, req := range w.pending {
		req.reply <- out
	}
	w.pending = nil
}

// take moves every Check again waiting in trustRequests to pending, without
// waiting.
func (w *trustWorker) take() {
	for {
		select {
		case req := <-w.m.trustRequests:
			w.pending = append(w.pending, req)
		default:
			return
		}
	}
}

// checkAgain is the check a Check again runs: the episode the Router screen
// shows, checked again whatever its last check concluded (§3.5, "Check
// again, whenever it is pressed"), or, with none unconfirmed, a fresh look
// at the router's certificate. An episode the router's connection has moved
// past has ended, and the look is at the router as it is now.
func (w *trustWorker) checkAgain(ctx context.Context) trustOutcome {
	if c, ok := w.m.cardEpisode(); ok {
		if out, _ := w.consider(ctx, c.episode, true, false); out.state != trustStale {
			return out
		}
	}
	return w.lookAgain(ctx)
}

// lookAgain looks at the certificate the router presents. The pinned one is
// the answer, "matches". Any other is the certificate's episode, checked at
// once. A router disconnected since the press is stale.
func (w *trustWorker) lookAgain(ctx context.Context) trustOutcome {
	m := w.m
	if m.busy != nil {
		if err := m.busy(ctx); err != nil {
			slog.Debug("a router trust check waits", "episode", string(certificateEpisode), "reason", err)
			return busyOutcome(err)
		}
	}
	conn, err := m.load(ctx)
	if err != nil {
		slog.Warn("a router trust check could not read the router's connection", "err", err)
		return trustOutcome{}
	}
	if !conn.configured {
		return trustOutcome{state: trustStale}
	}
	presented, err := m.fetchPresented(ctx, conn)
	if err != nil {
		return fetchFailed(ctx, trustEpisode{kind: certificateEpisode, host: conn.host}, err)
	}
	if strings.EqualFold(presented, conn.restFP) {
		return trustOutcome{state: trustMatches, presented: presented}
	}
	out, _ := w.consider(ctx, trustEpisode{kind: certificateEpisode, host: conn.host,
		pinned: conn.restFP, presented: presented}, true, false)
	return out
}

// seed checks, once, the episode of an identity alarm the last run left open
// (ruling PW-53). The episode is restored first, as the alarm describes it:
// the Router screen shows it, and its check can end it. An episode of its
// kind the worker has concluded since start stands instead.
func (w *trustWorker) seed(ctx context.Context, c trustConclusion) {
	m := w.m
	m.trustMu.Lock()
	_, seen := m.trustLast[c.episode.kind]
	if !seen {
		m.trustLast[c.episode.kind] = c
	}
	m.trustMu.Unlock()
	if seen {
		return
	}
	out, _ := w.consider(ctx, c.episode, true, false)
	w.joined(ctx, trustChecked{c.episode, out})
}

// consider checks ep once, and returns how the check ended; ran is false
// when it checked nothing. An episode its last check left unconfirmed is not
// checked again on its next mismatch: 100 failing polls cost one check (M5c
// §3.5). Any other conclusion ended the episode, so its next mismatch is
// checked afresh. Each kind keeps its own: a certificate's episode and a host
// key's, seen in turn, must not undo each other. force is a recheck's, or
// Check again's, which looks again all the same. second is the recheck 10 s
// after the certificate moved: a second move is disagrees.
func (w *trustWorker) consider(ctx context.Context, ep trustEpisode, force, second bool) (out trustOutcome, ran bool) {
	m := w.m
	last, _ := m.lastTrust(ep.kind)
	lastUnconfirmed := last.episode == ep && last.outcome.state == trustUnconfirmed
	if lastUnconfirmed && !force && !w.retry[ep.kind] {
		return trustOutcome{}, false
	}
	out = m.checkTrust(ctx, ep)
	if ctx.Err() != nil {
		return trustOutcome{}, true // cut short by shutdown: nothing concluded
	}
	switch out.state {
	case trustUnchecked, trustBusy, trustUnreachable:
		if lastUnconfirmed {
			w.retry[ep.kind] = true
		}
		return out, true
	case trustStale:
		if lastUnconfirmed {
			// The router was disconnected, or connected afresh: the
			// episode ended, and nothing more is checked for it.
			m.endEpisode(ep.kind)
		}
		return out, true
	case trustMoved:
		if !second {
			w.moved, w.movedC = &ep, m.trustAfter(trustMovedAfter)
			return out, true
		}
		out = trustOutcome{state: trustUnconfirmed, cause: causeDisagrees,
			presented: out.presented, certificate: out.certificate}
	}
	// Ruling PW-47: an unconfirmed outcome is concluded without step 8's
	// compare-and-swap, and the check's last look at the router's settings
	// may be long past. Look once more, and hold trustEndMu from that look
	// to the report. A Disconnect or a Connect that changed the settings
	// before the look ends the episode silently; one after it waits in
	// endEveryEpisode until this report is queued, so its own report of the
	// end comes after this one.
	m.trustEndMu.Lock()
	defer m.trustEndMu.Unlock()
	if out.state == trustUnconfirmed {
		stale, err := m.staleNow(ctx, ep)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("a router trust check could not read the router's connection", "err", err)
			}
			if lastUnconfirmed {
				w.retry[ep.kind] = true
			}
			return trustOutcome{}, true
		}
		if stale {
			slog.Info("a router trust check dropped an episode the router's connection has moved past",
				"episode", string(ep.kind), "host", ep.host)
			if lastUnconfirmed {
				m.endEpisode(ep.kind)
			}
			return trustOutcome{state: trustStale}, true
		}
	}
	if m.beforeReport != nil {
		m.beforeReport()
	}
	delete(w.retry, ep.kind)
	c := trustConclusion{episode: ep, outcome: out, at: time.Now()}
	m.trustMu.Lock()
	m.trustLast[ep.kind] = c
	m.trustMu.Unlock()
	m.concluded(c)
	return out, true
}

// armRecheck arms the 30-minute recheck when none is armed and a kind's last
// conclusion is unconfirmed. One armed when the last unconfirmed episode
// ended is left to fire: it finds nothing unconfirmed, checks nothing, and
// is not armed again.
func (w *trustWorker) armRecheck() {
	if w.recheckC != nil {
		return
	}
	for _, kind := range trustKinds {
		if c, ok := w.m.lastTrust(kind); ok && c.outcome.state == trustUnconfirmed {
			w.recheckC = w.m.trustAfter(trustRecheckEvery)
			return
		}
	}
}

// concluded is the one place every concluded check goes: on the worker's
// goroutine, or on the apply's for the audit fix's verified re-pin
// (repinREST). It logs one line, with fingerprint prefixes only, never the
// whole value: a warning when the router could not confirm, otherwise
// information. Then it reports the conclusion to the engine, which raises
// the alarms (M5c §3.4), without waiting on the pipeline.
func (m *routerManager) concluded(c trustConclusion) {
	level := slog.LevelInfo
	if c.outcome.state == trustUnconfirmed {
		level = slog.LevelWarn
	}
	slog.Log(context.Background(), level, "a router trust check concluded",
		"episode", string(c.episode.kind), "host", c.episode.host,
		"pinned", fingerprintPrefix(c.episode.pinned), "presented", fingerprintPrefix(c.episode.presented),
		"state", string(c.outcome.state), "cause", string(c.outcome.cause),
		"seen", fingerprintPrefix(c.outcome.presented), "certificate", c.outcome.certificate)
	m.reportTrust(trustReportOf(c), c.at)
}

// endEpisode ends kind's unconfirmed episode without a conclusion, because
// the router's connection moved past it, and tells the engine, which closes
// its alarm (M5c §3.3, "When an unconfirmed episode ends").
func (m *routerManager) endEpisode(kind trustEpisodeKind) {
	m.trustMu.Lock()
	delete(m.trustLast, kind)
	m.trustMu.Unlock()
	m.reportTrust(collect.RouterTrust{Kind: trustKindOf(kind), State: collect.TrustEnded}, time.Now())
}

// endEveryEpisode ends every episode about the router as it was, when
// Disconnect forgot it, or Connect or the take-over's reconnect connected
// afresh, and closes the alarm at once rather than at the worker's next
// look (M5c §3.3). All three call it with connectMu held and the router's
// settings already changed. trustEndMu orders it against the worker's own
// report (ruling PW-47): a check that looked at the settings before they
// changed has its report queued first, so the alarm it raises is closed by
// this one; a check that looks after finds its episode stale.
func (m *routerManager) endEveryEpisode() {
	m.trustEndMu.Lock()
	defer m.trustEndMu.Unlock()
	m.trustMu.Lock()
	clear(m.trustLast)
	m.trustMu.Unlock()
	m.reportTrust(collect.RouterTrust{State: collect.TrustEnded}, time.Now())
}

// checkTrust runs one check of ep. Step 1: a busy router leaves it
// unchecked. Step 2: an episode the router's configuration has moved past is
// dropped, the pins compared without regard to case. Only then does a router
// set from the environment conclude env_configured (§3.10, ruling PW-12), and
// m.check run the rest.
func (m *routerManager) checkTrust(ctx context.Context, ep trustEpisode) trustOutcome {
	if m.busy != nil {
		if err := m.busy(ctx); err != nil {
			// An apply or a take-over is running (or the store could not
			// say): the episode stays unchecked, and the next mismatch after
			// it starts the check.
			slog.Debug("a router trust check waits", "episode", string(ep.kind), "reason", err)
			return busyOutcome(err)
		}
	}
	conn, err := m.load(ctx)
	if err != nil {
		slog.Warn("a router trust check could not read the router's connection", "err", err)
		return trustOutcome{}
	}
	stale, err := m.episodeStale(ctx, ep, conn)
	if err != nil {
		slog.Warn("a router trust check could not read the router's connection", "err", err)
		return trustOutcome{}
	}
	if stale {
		slog.Info("a router trust check dropped an episode the router's connection has moved past",
			"episode", string(ep.kind), "host", ep.host)
		return trustOutcome{state: trustStale}
	}
	if conn.fromEnv {
		return trustOutcome{state: trustUnconfirmed, cause: causeEnvConfigured}
	}
	if m.check == nil {
		return trustOutcome{}
	}
	return m.check(ctx, ep, conn)
}

// episodeStale is §3.2 step 2's test, and the compare half of step 8's
// compare-and-swap: the router conn describes is no longer the one ep saw.
// Its host changed, or the pin of ep's kind no longer equals the pin ep saw,
// compared without regard to case: the pins in the typed errors are
// lower-cased, and AW_ROUTER_FINGERPRINT need not be.
func (m *routerManager) episodeStale(ctx context.Context, ep trustEpisode, conn routerConn) (bool, error) {
	if conn.host != ep.host {
		return true, nil
	}
	pin := conn.restFP
	if ep.kind == hostKeyEpisode {
		fp, _, err := m.st.Settings.Get(ctx, "router.ssh_fingerprint")
		if err != nil {
			return false, err
		}
		pin = fp
	}
	return !strings.EqualFold(pin, ep.pinned), nil
}

// staleNow is episodeStale on the router's connection as the store has it now.
func (m *routerManager) staleNow(ctx context.Context, ep trustEpisode) (bool, error) {
	conn, err := m.load(ctx)
	if err != nil {
		return false, err
	}
	return m.episodeStale(ctx, ep, conn)
}

// lastTrust is kind's last concluded episode, if any.
func (m *routerManager) lastTrust(kind trustEpisodeKind) (trustConclusion, bool) {
	m.trustMu.Lock()
	defer m.trustMu.Unlock()
	c, ok := m.trustLast[kind]
	return c, ok
}
