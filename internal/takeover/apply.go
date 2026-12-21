package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/hardware"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// serviceUser is the user the rendered script creates and everything after the
// reset signs in as. admin is disabled by the same script, so this is the only
// login Amberwall has from step 5 onwards.
const serviceUser = "amberwall"

const (
	// exportCommand is the router's own configuration, read for the version's
	// snapshot. terse because reconcile.MaskSecrets reads one line at a time
	// (internal/reconcile/diff.go), and show-sensitive because a snapshot
	// without the secrets is not a copy of anything.
	exportCommand = "/export terse show-sensitive"
	// fileRemovePrefix is how every file this package deletes is named. [find
	// name=…] rather than an .id: the id of a file on a router that has just
	// been reset means nothing to the process that uploaded it.
	fileRemovePrefix = "/file remove"
)

// removeFileCommand deletes one file from the router's file store by name.
func removeFileCommand(name string) string {
	return fileRemovePrefix + ` [find name="` + name + `"]`
}

// removeScript takes the rendered take-over script off the router over a
// session the caller already holds, best effort.
//
// The file is the reason every terminal path does this. It carries the
// generated admin password, the service user's password, every Wi-Fi
// passphrase and the WireGuard private key in clear text, and three of the
// four ways a set-up ends hand the router straight back to the household: a
// confirmed restore, a set-up the user stopped, and — until step 7 runs — a
// take-over that worked. Only step 7 used to remove it.
//
// It fails nothing and blocks nothing: its caller's outcome does not depend
// on it. Some callers have already written their row when this runs, and some
// — a review that failed after its upload, classify's three rows — take the
// file off first and decide after. Either way a router that will not remove
// the file is a fact to log, not a reason to call a confirmed restore a
// failure or to keep an abandoned set-up open. Bounded by ProbeTimeout for
// the reason probeRead gives.
func (j *Job) removeScript(ctx context.Context, s *routeros.SSH) {
	one, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	if _, err := s.Exec(one, removeFileCommand(ScriptName)); err != nil {
		// Masked like every other router message this package repeats: Exec
		// puts the console's own output in its error, and the console has just
		// been shown a command naming the file whose contents are secrets.
		slog.Warn("could not remove the set-up file from the router",
			"file", ScriptName, "err", reconcile.MaskSecrets(err.Error()))
	}
}

// removeScriptBestEffort is removeScript for the terminal paths with no
// session already open: it dials the router as the job signs in, removes the
// file and closes again, all inside one ProbeTimeout.
//
// A router that cannot be reached — or a job that no longer holds a password
// to reach it with, which is every job that outlived its process and keeps no
// previous set — logs and carries on. That is the whole contract: the
// caller's state change has already happened and this cannot undo it.
func (j *Job) removeScriptBestEffort(ctx context.Context, job *store.TakeoverJob) {
	one, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	s, err := j.dialAdmin(one, job)
	if err != nil {
		slog.Warn("could not reach the router to remove the set-up file",
			"file", ScriptName, "err", err)
		return
	}
	defer func() { _ = s.Close() }()
	j.removeScript(one, s)
}

// probeRead runs one read against a router that may have stopped listening,
// bounded by ProbeTimeout.
//
// Every read after the reset goes through here, and the bound is the whole
// point of it. The job's own goroutine runs on context.WithoutCancel — the
// work outlives the request that started it — and SSH.ExecRaw returns only
// when the session ends or its context is done, with no keepalive underneath
// it (routeros.DialSSH). A router that vanishes without closing the TCP flow
// would therefore park that goroutine for ever: finish never runs, the apply
// lock is never released, the row stays "running", and serve's shutdown waits
// on a wait group that can never fall to zero. Ten seconds of one dead read is
// the cost of never doing that.
func probeRead(ctx context.Context, s *routeros.SSH, cmd string) (string, error) {
	one, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	return s.ExecRaw(one, cmd)
}

// DefaultRESTFingerprint learns the router's REST certificate fingerprint by
// connecting once without pinning. Every reset regenerates the certificate, so
// there is nothing left to compare against and this is trust on first use by
// necessity rather than by preference — which is exactly why step 8 pins what
// it learned, and why nothing later re-learns it silently (every later change
// of pin waits for the router to vouch for the new certificate over pinned
// SSH, M5c spec §3). What it learns is not used until the router has vouched
// for it: connect asks the router's own shell which certificate it serves
// before the service password travels (M5c spec §3.8).
func DefaultRESTFingerprint(ctx context.Context, host string) (string, error) {
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: serviceUser})
	if err != nil {
		return "", err
	}
	cert, err := rest.Fetch(ctx)
	if err != nil {
		return "", err
	}
	return routeros.Fingerprint(cert), nil
}

// Confirm is step 4 onwards. It validates the typed phrase, takes reconcile's
// apply lock, records that the reset is going out and returns; everything from
// the reset on runs in the background, because the reset drops the network the
// browser is talking over and no answer would reach it.
//
// opMu is held for the synchronous part only. It is what stops a Review from
// interleaving with the read-state-then-write-running below — which is the
// same check-then-act race Review takes it for — and by the time it is let go
// the row says "running", which is what refuses every other router-writing
// call for as long as the job lasts. Holding it for the whole two minutes
// would turn those instant refusals into two-minute hangs.
//
// password is the router's admin password, typed again, and is optional in
// exactly the way Review's is: the reset is issued as admin, so a job whose
// server restarted since the review needs it back before the command can go
// out. Without it — nothing typed and nothing else held — this refuses with
// ErrNeedPassword on a router nothing has been sent to, rather than starting a
// job that fails on its first step.
//
// wifiAcknowledged is the confirm step's tick box (launch-safety spec T7): the
// household will reconnect the computer running Amberwall to the new Wi-Fi
// themselves. A job whose computer is on the router's Wi-Fi, as Review last
// read it, is refused without it with ErrWifiNotAcknowledged, before anything
// is armed, held or sent. When Confirm's own look finds the computer on the
// router's Wi-Fi, the same refusal comes after that look and before anything
// is held or sent; the look's facts reach the row first, with the review's
// UpdatedAt kept, so the wizard can show the box and the review still expires
// on time (G2). A wired job ignores it.
//
// A review older than ReviewExpiry is refused with ErrReviewExpired
// (launch-safety spec T3), straight after the state check and before the tick
// and the phrase, so the answer to an expired review is to review again
// whatever else was missing. It is the same answer whether the review's timer
// has stood the job down already or this is the first to find it expired.
func (j *Job) Confirm(ctx context.Context, user, phrase, password string, wifiAcknowledged bool) error {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoJob
	}
	// Reviewed and nothing else: reviewFailed stands a job back down to
	// configured precisely so a Confirm cannot reset the router into a script
	// whose credentials Amberwall does not hold.
	if State(job.State) != StateReviewed {
		// The expiry's own stand-down answers as an expired review.
		if stoodDownByExpiry(job) {
			return ErrReviewExpired
		}
		return ErrWrongState
	}
	// And a review no timer has stood down yet is stood down here, the way
	// the timer does it.
	if j.reviewExpired(job) {
		j.expireReview(ctx, &job)
		return ErrReviewExpired
	}
	if staleFacts(job) {
		return ErrFactsOutOfDate
	}
	// The same door (review R7), before the tick and the phrase: a look that
	// ended on a blocker is not one to confirm, whatever row a job carried
	// it to.
	if pf, _ := preflightOf(&job); pf.Blocker != "" {
		return ErrWrongState
	}
	// The same tick (Any MikroTik spec D3), before the phrase: a job parked
	// at reviewed whose look never met the first screen's box is refused
	// here too.
	if pf, ok := preflightOf(&job); ok && pf.Board != "" && !hardware.Tested(pf.Board) && !pf.UntestedAccepted {
		return ErrUntestedNotAccepted
	}
	if strings.ToLower(strings.TrimSpace(phrase)) != ConfirmPhrase {
		return ErrWrongPhrase
	}
	if pf, ok := preflightOf(&job); ok && pf.Host.OnWifi && !wifiAcknowledged {
		return ErrWifiNotAcknowledged
	}
	if password != "" {
		j.rearm(&job, password)
	}
	if _, held := j.signIn(); !held && job.Previous.Empty() {
		return ErrNeedPassword
	}
	if err := j.recheckUpstream(ctx, &job); err != nil {
		return err
	}
	// The tick again, now the look has read what the router holds (G2): a
	// computer that moved onto the router's Wi-Fi since Review is refused the
	// same way, with the look's facts on the row and the review's UpdatedAt
	// kept so the wizard shows the box and the review still expires on time.
	if pf, ok := preflightOf(&job); ok && pf.Host.OnWifi && !wifiAcknowledged {
		if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
			return err
		}
		return ErrWifiNotAcknowledged
	}
	release, err := j.cfg.Manager.HoldApply("setting the router up from scratch")
	if err != nil {
		return err
	}
	j.mu.Lock()
	j.release = release
	j.mu.Unlock()
	job.User = user
	job.State = string(StateRunning)
	if err := j.step(ctx, &job, StepReset, "running", "clearing the router"); err != nil {
		j.mu.Lock()
		j.release = nil
		j.mu.Unlock()
		release(reconcile.Result{Error: err.Error()})
		return err
	}
	// The row says running, so the review's set-up file is the reset's to
	// run now, and its timer is stopped.
	j.stopExpiry()
	// context.WithoutCancel for the same reason reconcile's StartApply uses
	// it: the work outlives the request that started it, and the caller's
	// context is cancelled the moment the response is written.
	go j.run(context.WithoutCancel(ctx), user, job, false)
	return nil
}

// recheckUpstream looks at the router's internet side again before the reset,
// when sign-in saw no upstream (P7, bench 2): another router on the internet
// cable may have handed out a lease in a range the settings use since Start
// read the router, and the reset would cut this router off from the computer
// running Amberwall. A job whose sign-in already knew the upstream is not
// dialled again while the mark is clear (G1): a look that failed, Review's or
// an earlier Confirm's, sets it and a whole one clears it, and a whole look's
// check covered the upstream, where an extra read is a dial that can fail.
// When the mark is set, Confirm looks again as a job whose sign-in saw no
// upstream does. A dial error, or a failed second look at the router, is
// returned as it is, so the job stays reviewed and the household can press
// Set up my router again (C7). A load error or a refusal comes through
// reviewFailedAfterUpload, which takes the review's script off the router
// over the session just opened, stands the job back down to configured, stops
// the review's expiry and fails the step. When the check passes, the refreshed
// facts reach the row with the reset step, or with G2's refusal, which writes
// them on the reviewed row.
func (j *Job) recheckUpstream(ctx context.Context, job *store.TakeoverJob) error {
	pf, ok := preflightOf(job)
	if !ok || (pf.Host.UpstreamSubnet != "" && !pf.HostReadFailed) {
		return nil
	}
	s, err := j.dialAdmin(ctx, job)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if err := rereadHost(ctx, s, job); err != nil {
		return err
	}
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return j.reviewFailedAfterUpload(ctx, job, s, err)
	}
	if err := checkAgainstRouter(doc, job); err != nil {
		return j.reviewFailedAfterUpload(ctx, job, s, err)
	}
	return nil
}

// run is steps 4 to 9. Every step's outcome is persisted before the next
// starts, so a server that dies mid-take-over knows exactly where it was, and
// finish runs however this exits — the apply lock must not be held by a
// goroutine that has gone.
//
// resumed says this job outlived the process that confirmed it (Resume). It is
// a parameter rather than something read off the row because the row cannot
// tell: Confirm persists state=running, step=reset *before* this starts, so a
// guard on the step alone would skip the reset for a job that has only just
// been confirmed.
func (j *Job) run(ctx context.Context, user string, job store.TakeoverJob, resumed bool) {
	defer func() {
		if r := recover(); r != nil {
			// A panic here would otherwise take the whole daemon down with it
			// (an unrecovered panic in any goroutine does), leaving a router
			// mid-take-over and a job row that never said so.
			slog.Error("the take-over stopped unexpectedly", "err", r, "stack", string(debug.Stack()))
			// Classified like any other failure rather than assumed to be
			// partial: a panic at step 2 left the router untouched and a
			// panic at step 6 may have left it half-configured, and only the
			// router can tell those apart.
			j.failAfterReset(ctx, &job, Step(job.Step),
				errors.New("the set-up stopped unexpectedly"))
		}
		j.finish(ctx, &job)
	}()
	if j.cfg.Pause != nil {
		j.cfg.Pause()
	}
	collectorsRunning := false
	resumeCollectors := func() {
		if !collectorsRunning && j.cfg.Resume != nil {
			j.cfg.Resume()
		}
		collectorsRunning = true
	}
	defer resumeCollectors()

	// The document and the rendered set the script was built from. They are
	// read here, before the reset, because a row that cannot be parsed can
	// still be failed honestly at this point: nothing has been sent yet.
	doc, set, err := renderedOf(&job)
	if err != nil {
		if resumed {
			// Past the reset, the same unreadable row means something else:
			// the router has been cleared and Amberwall cannot say what it is
			// running now. That is partial, which offers both ways back,
			// rather than "nothing changed", which offers only "Try again".
			//
			// The set-up file goes too (launch-safety spec T3): files survive
			// a reset, so it is sitting in the file store with every password
			// the script sets. Admin is the login this job no longer holds —
			// everything past the reset signs in as the service user — so the
			// sealed key takes the file off, once at each address, the way
			// classify does on its rows. Best effort: a router that never took
			// the key keeps the file, and that is a fact to log, not a second
			// failure.
			if s, _, _ := j.dialEitherSet(ctx, &job); s != nil {
				j.removeScript(ctx, s)
				_ = s.Close()
			} else {
				slog.Warn("could not reach the router to remove the set-up file",
					"file", ScriptName)
			}
			j.fail(ctx, &job, Step(job.Step), ClassPartial, err)
			return
		}
		// A router an earlier attempt cleared is not nothing-changed: it is
		// as that attempt left it, so classify asks it what it is, with
		// whichever set it still takes.
		if routerCleared(messagesOf(&job)) {
			j.failAfterReset(ctx, &job, StepReset, err)
			return
		}
		j.fail(ctx, &job, StepReset, ClassNothingChanged, err)
		// The review's set-up file is still on a router nothing has cleared,
		// as it is after a refused reset below.
		j.removeScriptBestEffort(ctx, &job)
		return
	}
	j.wifiOn = reconcile.ProbeSpecFor(doc, set, nil).WifiInterfaces
	j.resolve = j.dnsCheckFor(&job)

	// When the reset went out, kept for step 6's "has the router sent us a log
	// line since" check. It cannot come off the job row: step re-stamps
	// updated_at on every write, including the one immediately before the
	// check runs, which would ask whether a line arrived in the last few
	// milliseconds and warn on every healthy take-over.
	//
	// A resumed job never knew the real instant: it was in the memory of the
	// process that went away, so this is the moment the job was picked up
	// again instead. The check it feeds is warn-only, and what it then says —
	// "nothing has arrived yet" — is the truthful thing to say about a router
	// that has not logged anything since Amberwall came back.
	resetAt := j.cfg.Now()
	// A resumed job never re-issues the reset. The command may or may not have
	// gone out before the process died and nothing here can tell those apart,
	// so it counts as issued (design decision D4): sending it again would
	// clear a router that had already been set up, while everything after it
	// is idempotent — waiting, verifying, removing a file, recording a version
	// that does not exist yet. What the router really is, is what the wait and
	// its classification answer.
	if !resumed {
		if err := j.reset(ctx, &job); err != nil {
			// As above: a router an earlier attempt cleared is as that
			// attempt left it, so classify asks it what it is.
			if routerCleared(messagesOf(&job)) {
				j.failAfterReset(ctx, &job, StepReset, err)
				return
			}
			j.fail(ctx, &job, StepReset, ClassNothingChanged, err)
			// Nothing was cleared, so the household goes on using this router
			// with the review's set-up file still in its file store. The admin
			// login the user typed is still armed (finish drops it), and it is
			// what signs in to take the file off (launch-safety spec T3).
			j.removeScriptBestEffort(ctx, &job)
			return
		}
		_ = j.step(ctx, &job, StepReset, "ok", "the router is restarting")
	}

	_ = j.step(ctx, &job, StepWait, "running", "this takes about a minute")
	c, err := j.waitForRouter(ctx, &job)
	if errors.Is(err, notVouched{}) {
		// Failed as it is, not through failAfterReset: classify could only
		// put a sentence of its own, such as a failed line from the router's
		// log, in place of this one, and would call the router partial,
		// whose "Put back what you had" signs in to whatever answers. The
		// refusal is an outcome of its own (ruling PW-50).
		dropPrevious(&job)
		j.fail(ctx, &job, StepWait, ClassNotVouched, err)
		return
	}
	if err != nil {
		// The wait failing means only that the router never answered both
		// ways, to Amberwall's own key over the shell and as the service user
		// over REST, which is a long way short of knowing what it is doing:
		// it may be sitting on factory defaults, half configured, or gone.
		// classify is what asks (spec §4's table).
		j.failAfterReset(ctx, &job, StepWait, err)
		return
	}
	defer c.close()
	// The wait signing in with this attempt's key is the router taking the
	// new set, so the previous set goes in the same write that says the
	// router is back.
	dropPrevious(&job)
	_ = j.step(ctx, &job, StepWait, "ok", "the router is back")

	_ = j.step(ctx, &job, StepVerify, "running", "")
	res := j.verify(ctx, c, &job, resetAt)
	if !res.OK {
		// ProbeFailure carries the check's detail, which names the rows that
		// are off or missing; before this only the title reached the job (S9-1).
		j.failAfterReset(ctx, &job, StepVerify, errors.New(reconcile.ProbeFailure(res)))
		return
	}
	resumeCollectors() // telemetry can flow again the moment the router is known healthy
	_ = j.step(ctx, &job, StepVerify, "ok", strings.Join(res.Warnings, "; "))

	_ = j.step(ctx, &job, StepCleanup, "running", "")
	if err := j.cleanup(ctx, c); err != nil {
		// Not fatal: the take-over worked, and a file left behind is a
		// documented tidy-up rather than a reason to call this a failure.
		_ = j.step(ctx, &job, StepCleanup, "failed", reconcile.MaskSecrets(err.Error()))
	} else {
		_ = j.step(ctx, &job, StepCleanup, "ok", "")
	}

	_ = j.step(ctx, &job, StepRecord, "running", "")
	if id := job.VersionID; id != 0 {
		// This job already recorded its version and the process died between
		// that and here — the one step of the nine that is not idempotent,
		// because Versions.Create always inserts. Running it again would put a
		// second change in the history for a take-over that happened once, and
		// make it the current one.
		//
		// Nothing else from step 8 needs repeating either: the row carries an
		// id only once RecordTakeover returned, which is after the credentials
		// and every setting were written, and the process that has just picked
		// this job up read them at startup.
		_ = j.step(ctx, &job, StepRecord, "ok", fmt.Sprintf("already saved as change %d", id))
	} else {
		if err := j.record(ctx, user, c, &job, res); err != nil {
			j.failAfterReset(ctx, &job, StepRecord, err)
			return
		}
		_ = j.step(ctx, &job, StepRecord, "ok", fmt.Sprintf("saved as change %d", job.VersionID))
	}

	j.offerOldPort(ctx, user, &job)
	j.offerHost(ctx, user, c)
	j.audit(ctx, &job)
	job.State = string(StateDone)
}

// offerOldPort parks the change that puts the port the internet cable was in
// during the set-up back on the main network, for the household to review and
// apply. It never fails the take-over: an offer the manager refuses is logged,
// and the set-up still ends done.
func (j *Job) offerOldPort(ctx context.Context, user string, job *store.TakeoverJob) {
	pf, _ := preflightOf(job)
	if _, err := j.cfg.Manager.TakeoverJoinPort(ctx, user, pf.Internet.Port); err != nil {
		slog.Warn("could not offer the old internet port back", "port", pf.Internet.Port, "err", err)
	}
}

// offerHost parks the change that points the device intent.AmberwallDevice
// at Amberwall's own computer as the router sees it now
// (reconcile.Manager.TakeoverRelearnHost), read again over c's session, the
// one step 6 vouched for. Like offerOldPort's, it never fails the take-over:
// a read that fails, or an offer the manager refuses, is logged, and the
// set-up still ends done.
func (j *Job) offerHost(ctx context.Context, user string, c *conn) {
	ip, mac, err := j.rereadAmberwall(ctx, c.ssh)
	if err != nil {
		slog.Warn("could not read Amberwall's own address again after the set-up", "err", err)
		return
	}
	if _, err := j.cfg.Manager.TakeoverRelearnHost(ctx, user, mac, ip); err != nil {
		slog.Warn("could not offer the change for Amberwall's own address", "address", ip, "mac", mac, "err", err)
	}
}

// rereadAmberwall reads Amberwall's own computer again over s, a session as
// the service user, once the router runs its new settings: its address as the
// router sees that session (Config.HostIP, so AW_HOST_IP still wins), and
// the MAC address the router's ARP table gives that address, "" when it has
// none. Like readHostSide, it parses the address before the ARP read is
// written from it, so nothing but an address reaches the router's command
// line. Both reads are bounded by ProbeTimeout: a router that stops
// answering here must not hold the take-over's end.
func (j *Job) rereadAmberwall(ctx context.Context, s *routeros.SSH) (ip, mac string, err error) {
	one, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	ip, err = j.cfg.HostIP(one, s, serviceUser)
	if err != nil {
		return "", "", err
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", "", err
	}
	out, err := probeRead(ctx, s, arpCommand+addr.String())
	if err != nil {
		return "", "", err
	}
	if rows := routeros.ParseTerse(out); len(rows) > 0 {
		mac = rows[0]["mac-address"]
	}
	return addr.String(), mac, nil
}

// audit is step 9. It runs after the version is recorded, so a hardening check
// that cannot read the router loses nothing: the take-over is already saved,
// and the audit runs again daily and on demand. How it ends is how the job
// ends, so that outcome goes through lastStep.
func (j *Job) audit(ctx context.Context, job *store.TakeoverJob) {
	if j.cfg.Audit == nil {
		_ = j.lastStep(ctx, job, StepAudit, "skipped", "")
		return
	}
	_ = j.step(ctx, job, StepAudit, "running", "")
	summary, err := j.cfg.Audit(ctx)
	if err != nil {
		_ = j.lastStep(ctx, job, StepAudit, "failed", reconcile.MaskSecrets(err.Error()))
		return
	}
	_ = j.lastStep(ctx, job, StepAudit, "ok", summary)
}

// reset is step 4: the one command that clears the router, issued with the
// admin credentials the user typed on a router nothing has cleared yet, or
// with the set the router still takes on one an earlier attempt cleared.
func (j *Job) reset(ctx context.Context, job *store.TakeoverJob) error {
	s, err := j.dialAdmin(ctx, job)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Exec(ctx, ResetCommand); !resetIssued(err) {
		return err
	}
	return nil
}

// resetIssued reports whether the reset command's outcome means the router
// took it. The connection dropping IS the signal: the router reboots out from
// under the session, so EOF, a reset by the peer, a socket closed underneath
// the client or a channel that ended without an exit status are all what
// success looks like from here. The backup load a restore issues reboots the
// router in exactly the same way, and is read by exactly this rule.
//
// What is not success is the console answering back. RouterOS prints its
// refusals to stdout (spike S3), and ends the same refusal with exit status 0
// on one run and 1 on the next (measured on the CHR rig, M5c Task 25), which
// SSH.Exec reads either way as a *ScriptError — and a router that refused the
// command is still sitting there with the user's own configuration on it,
// which is a completely different thing to tell them.
func resetIssued(err error) bool {
	if err == nil {
		return true
	}
	var script *routeros.ScriptError
	return !errors.As(err, &script)
}

// waitForRouter is step 5: probe until the router answers as the service user
// the script created, then hand back the connection every step after it uses.
//
// Both the SSH host key and the REST certificate are regenerated by the reset
// — confirmed on all four bench applies — so both are learned fresh here and
// pinned by step 8; a job that kept the old pins would refuse every connection
// to the router it had just set up. The SSH half is no longer allowed to fail:
// its session is what vouches for the certificate before the service password
// travels (M5c spec §3.8), so a router that never takes Amberwall's own key
// ends the wait, and the wait's sentence says so. A router that names another
// certificate ends it at once.
func (j *Job) waitForRouter(ctx context.Context, job *store.TakeoverJob) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, ReconnectWait)
	defer cancel()
	hosts := j.targets(job)
	var last error
	for {
		// Each round asks every address in turn, and the first that answers
		// both ways is the router.
		for _, target := range hosts {
			c, err := j.connect(ctx, target, job.Creds)
			if err == nil {
				return c, nil
			}
			// A router that names another certificate is not a router still
			// coming up, and the sentence promises that Amberwall has stopped.
			if errors.Is(err, notVouched{}) {
				return nil, err
			}
			// A probe the window's own end cut short learned nothing about
			// the router, so the failure before it is the one this reports:
			// it is where the wizard reads why the router never counted as
			// back, such as a key it never took. The end is read off the
			// clock as well as off ctx: a dial reads its deadline off the
			// clock, so one the end cuts short fails about a millisecond
			// before ctx says it has ended (ruling PW-55).
			if last == nil || (ctx.Err() == nil && beforeDeadline(ctx)) {
				last = err
			}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the router did not answer at %s within %s: %w",
				strings.Join(hosts, " or "), ReconnectWait, last)
		case <-time.After(ProbeInterval):
		}
	}
}

// waitClock is the clock waitForRouter reads its window's end off. A variable
// so a test can move it past the deadline, or short of it (ruling PW-55);
// production never changes it.
var waitClock = time.Now

// beforeDeadline reports whether the clock still reads short of ctx's
// deadline. A context without one never ends by the clock.
func beforeDeadline(ctx context.Context) bool {
	end, ok := ctx.Deadline()
	return !ok || waitClock().Before(end)
}

// connect is one probe: SSH first because it is the cheaper one and the one
// whose key must work, then the certificate, then the router's own word for
// which certificate it serves, then a REST read that proves the service
// user's password too.
//
// REST is what decides the router is back. It is the connection every poll and
// every later apply uses, and a router still running its old configuration
// answers neither it nor SSH with these credentials — so "REST answered as
// amberwall" is the first moment the new configuration is known to exist.
//
// The whole probe is bounded by ProbeTimeout, not by the reconnect window: a
// half-awake router that accepts the connection and then says nothing would
// otherwise hold the only attempt open for five minutes. The connection this
// returns outlives that bound — DialSSH clears its handshake deadline and
// stops watching the context once the handshake is through.
func (j *Job) connect(ctx context.Context, target string, creds store.TakeoverCreds) (*conn, error) {
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	c := &conn{host: target}
	// No password on this dial, deliberately: the key is what the safe-mode
	// guard will use, so this is the only place that proves it before an apply
	// depends on it.
	s, sshErr := j.dialAt(ctx, routeros.SSHConfig{Host: target, User: serviceUser,
		PrivateKey: []byte(creds.SSHPrivateKeyPEM)})
	if sshErr == nil {
		c.ssh, c.sshFP = s, s.HostKeyFingerprint()
	}
	// A probe that has already run out of time learned nothing worth keeping:
	// its SSH half failed for want of a clock rather than for want of a key,
	// and reporting that as "the router refused Amberwall's key" would be a
	// lie the wizard then shows the user. The next probe starts fresh.
	if err := ctx.Err(); err != nil {
		c.close()
		return nil, err
	}
	// Without the key's session nothing can vouch for the certificate below,
	// so the password does not go out and this probe fails like any other. A
	// router still coming up is asked again. Only a router that refused the
	// key gets this sentence, and a wait that ends on that refusal is how the
	// wizard says that Amberwall's own key was not accepted. Any other
	// failure, such as nothing answering yet, is passed on as it is, as the
	// probe of a router that is down always was (ruling PW-50).
	if sshErr != nil {
		if routeros.ClassifySSHError(sshErr) == routeros.SSHFailureAuthRefused {
			return nil, fmt.Errorf("the router did not answer to Amberwall's own key: %w", sshErr)
		}
		return nil, sshErr
	}
	fp, err := j.cfg.RESTFingerprint(ctx, target)
	if err != nil {
		c.close()
		return nil, err
	}
	// Ask before the password travels (M5c spec §3.8). fp came from a bare
	// handshake with whatever answered at target; the router's own shell,
	// signed in with the key the script imported, says which certificate its
	// web service really serves. An answer that cannot be read is not a
	// disagreement: a router still setting itself up gives one, so it fails
	// this probe and the next probe asks again. So does a question the router
	// never answers, once QuestionTimeout runs out.
	qctx, qcancel := context.WithTimeout(ctx, QuestionTimeout)
	name, vouched, err := routeros.WWWSSLCertificate(qctx, c.ssh)
	qcancel()
	if err != nil {
		c.close()
		return nil, err
	}
	if !strings.EqualFold(vouched, fp) {
		// For the operator, not the household: which certificates, by
		// fingerprint prefix only, as the trust check logs them.
		slog.Warn("the take-over stopped: the router named a certificate other than the one the handshake showed",
			"host", target, "presented", fingerprintPrefix(fp), "named", fingerprintPrefix(vouched), "certificate", name)
		c.close()
		return nil, notVouched{}
	}
	client, err := j.cfg.DialREST(routeros.RESTConfig{Host: target, User: serviceUser,
		Password: creds.ServicePassword, Fingerprint: fp})
	if err != nil {
		c.close()
		return nil, err
	}
	if _, err := client.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"uptime"}}); err != nil {
		c.close()
		return nil, err
	}
	c.client, c.restFP = client, fp
	return c, nil
}

// notVouched is connect's refusal when the router's own shell names a
// certificate other than the one the handshake showed. Its text is what the
// wizard shows, whole: M5c spec §3.3's interception sentence, its last
// sentence changed because the wizard has no Check again button for it. It
// is a type rather than an errors.New because the text is the household's
// sentence, capital letter and full stop included.
type notVouched struct{}

func (notVouched) Error() string {
	return "Your router says it is using a different certificate from the one Amberwall was shown. " +
		"Something on your network may be answering in its place. Amberwall has stopped sending anything to it. " +
		"Try again once your network is back to normal."
}

// fingerprintPrefix is enough of a fingerprint to match against another log
// line, never the whole value, as cmd/amberwalld's trust check logs them.
func fingerprintPrefix(fp string) string {
	const n = 12
	if len(fp) <= n {
		return fp
	}
	return fp[:n] + "…"
}

// targets is where to look for the router after the reset, in the order to
// try them, by the side of the router Amberwall's computer is on, as preflight
// read it (launch-safety spec T1):
//
//   - lan: the main network's gateway. Amberwall's own address may change at
//     the next lease, but the settings fix the router's address on that
//     network, whatever its range.
//   - wan or routed: the address the wizard connected to. The router keeps the
//     lease it had, same MAC and same DHCP server, so that address still works
//     (spike S3 saw exactly this on the bench).
//   - unknown: the gateway, then the address the wizard connected to.
//
// Both addresses are read off the job row rather than off this process's own
// wizard session: the session goes when the job finishes, and goes with the
// process on a restart, while the router is still wherever the user typed. An
// address the row never recorded is left out, and an address is tried once.
func (j *Job) targets(job *store.TakeoverJob) []string {
	var out []string
	add := func(host string) {
		if host != "" && !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	pf, _ := preflightOf(job)
	switch pf.Host.Side {
	case sideLAN:
		add(job.Gateway)
	case sideWAN, sideRouted:
		add(job.RouterHost)
	default:
		add(job.Gateway)
		add(job.RouterHost)
	}
	return out
}

// restoreTarget is where to look for a router that has just had its old
// settings put back: the address it had before Amberwall, whichever way round
// the wiring is. The gateway is the address the *new* configuration would have
// put it on, and a configuration that has just been replaced is not the one
// answering.
func restoreTarget(job *store.TakeoverJob) string {
	if job.RouterHost != "" {
		return job.RouterHost
	}
	return job.Gateway
}

// dnsCheckFor is the resolver step 6 uses, or nil when the check could not
// mean anything here.
//
// Amberwall queries the router's own resolver from this host, which only works
// from inside the network it just built: the rendered management rule opens
// exactly tcp/22 and tcp/443 to a host outside it (render/firewall.go,
// fw:in:mgmt-wan), so the same query from the WAN side is dropped by the
// router's own firewall — and failing a take-over that worked because of a
// rule the take-over itself installed would be nonsense. So the side decides
// (launch-safety spec T1): a computer on the router's own network is asked,
// one beside or beyond the router is not, and a job whose side preflight
// could not read keeps the old guess, the two networks the defaults build.
// AW_PROBE_DNS=off turns it off everywhere, exactly as it does for
// reconcile's post-apply probe (the CHR rig, where QEMU's user-mode
// networking does not forward UDP/53).
func (j *Job) dnsCheckFor(job *store.TakeoverJob) func(ctx context.Context, addr, name string) error {
	if os.Getenv("AW_PROBE_DNS") == "off" || job.Gateway == "" {
		return nil
	}
	pf, _ := preflightOf(job)
	switch pf.Host.Side {
	case sideLAN:
		return j.cfg.Resolve
	case sideWAN, sideRouted:
		return nil
	}
	if !hostInDefaultNetworks(job.HostIP) {
		return nil
	}
	return j.cfg.Resolve
}

// cleanup is step 7. The take-over script carries the service password, the
// new admin password, every Wi-Fi passphrase and the WireGuard private key in
// clear text, and nothing on the router reads it after run-after-reset has
// finished (spike S3, confirmed on four separate bench applies).
// It is bounded by ProbeTimeout for the reason probeRead gives: a router that
// stops answering here has already been taken over successfully, and the tidy-up
// must not be what strands the goroutine that would record it.
func (j *Job) cleanup(ctx context.Context, c *conn) error {
	if c.ssh == nil {
		return errors.New("the router did not accept Amberwall's key, so the set-up file is still on it")
	}
	one, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	_, err := c.ssh.Exec(one, removeFileCommand(ScriptName))
	return err
}

// record is step 8. The credentials come from job.Creds — the sealed column
// Review wrote — never from a field on Job, so a process that resumed after a
// restart records exactly what the process that generated them would have.
func (j *Job) record(ctx context.Context, user string, c *conn, job *store.TakeoverJob,
	probe reconcile.ProbeResult) error {

	if job.Creds.Empty() {
		return errors.New("this set-up has no saved credentials to record")
	}
	doc, set, err := renderedOf(job)
	if err != nil {
		return err
	}
	// The post-take-over export, for the version's snapshot. A router that
	// will not give one up records an empty export and a warning, exactly as
	// an ordinary apply does.
	export := ""
	if c.ssh != nil {
		if export, err = probeRead(ctx, c.ssh, exportCommand); err != nil {
			// The kind of failure only: ExecRaw puts whatever was printed
			// before the failure into its error, and what was being printed
			// here is an export with show-sensitive on it (launch-safety spec
			// S5).
			slog.Warn("could not read the router's own configuration after the take-over",
				"reason", routeros.SafeReason(err))
			export = ""
		}
	}
	// The router's ID, which RecordTakeover binds (launch-safety spec O1): the
	// serial the preflight read, or for a router with none, its host key as
	// this connection found it. The reset made that key, and the preflight saw
	// the one before.
	pf, _ := preflightOf(job)
	v, err := j.cfg.Manager.RecordTakeover(ctx, user, reconcile.TakeoverRecord{
		Doc: doc, Set: set, Inputs: j.inputsFor(job), Export: export,
		Host: c.host, HostIP: job.HostIP, WANInterface: doc.WAN.Interface,
		CertName: CertName, SSHKeyFile: SSHPublicKeyName,
		ServicePassword:  job.Creds.ServicePassword,
		AdminPassword:    job.Creds.AdminPassword,
		SSHPrivateKeyPEM: job.Creds.SSHPrivateKeyPEM,
		RESTFingerprint:  c.restFP, SSHFingerprint: c.sshFP,
		RouterID: routeros.RouterID(pf.Serial, c.sshFP),
		Probe:    probe,
		// The snapshot's, kept as render.backup_password (launch-safety spec T12).
		BackupPassword: job.Creds.BackupPassword,
	})
	if err != nil {
		return err
	}
	// Which version this was, for the resume that must not write another one.
	// Set only now, after RecordTakeover returned: the caller persists it with
	// the step, so a row that carries an id is one whose credentials and
	// settings went in too. Anything that failed earlier leaves it zero, and a
	// resumed job records properly rather than skipping a step that never
	// finished.
	job.VersionID = v.ID
	// The server's own router session picks the new credentials up, which also
	// refreshes the syslog allow-list exactly as any reconnect does (spec §4).
	// A reconnect that fails does not undo a take-over that worked: the
	// credentials are stored, and the next connection attempt uses them.
	if j.cfg.Reconnect != nil {
		if err := j.cfg.Reconnect(ctx); err != nil {
			slog.Warn("the take-over recorded, but reconnecting to the router failed", "err", err)
		}
	}
	return nil
}

// renderedOf reads the document and the rendered set the job sealed at review.
// run reads them before the reset — a row that cannot be parsed is a set-up
// that could never be recorded, and finding that out before the router is
// cleared is the difference between "try again" and "partial" — and record
// reads them again to write the version. Parsing twice costs nothing and lets
// either step be read on its own.
func renderedOf(job *store.TakeoverJob) (*intent.Document, *render.ResourceSet, error) {
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return nil, nil, fmt.Errorf("the configuration this set-up was built from cannot be read: %w", err)
	}
	set := &render.ResourceSet{}
	if err := json.Unmarshal(job.Rendered, set); err != nil {
		return nil, nil, fmt.Errorf("the configuration this set-up sent to the router cannot be read: %w", err)
	}
	return doc, set, nil
}
