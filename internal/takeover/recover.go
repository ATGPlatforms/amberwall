package takeover

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Recover runs one of the four actions the wizard's "something went wrong"
// screen offers. Nothing else in this package reboots the router: a restore and
// a retry are the only two ways past a failure that do, and both are asked for
// by name (design decision D4). "Finish setting up" carries on from the wait
// and never resets the router (launch-safety spec T1).
//
// The action is checked before the job is, because a name this package does not
// have is the request's own mistake whatever state the job is in. Then the
// state, per action: what a job can recover *to* differs by what it is being
// asked to do, and "Put back what you had" and "Finish setting up" are much
// narrower than the other two.
//
// password is the router's admin password, typed again, and is optional: it is
// there because a restore needs it and a job that has finished no longer holds
// it (finish drops it, and a job resumed after a restart never had it). It is
// re-armed for this call and this call only — never written to the database,
// never audited, and gone with the job as every other copy of it is.
//
// jobID is the set-up the page shows, the id GET /takeover gave it: a request
// for any other, including 0 when a set-up exists, is refused as ErrJobChanged
// before the state is looked at, because the page that sent it was out of
// date (the review of #17, A2).
func (j *Job) Recover(ctx context.Context, user string, jobID int64, action, password string) (Status, error) {
	switch action {
	case "restore", "retry", "check", "finish":
	default:
		return Status{}, fmt.Errorf("%w: %q", ErrUnknownAction, action)
	}
	job, ok, err := j.current(ctx)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{}, ErrNoJob
	}
	if job.ID != jobID {
		return Status{}, ErrJobChanged
	}
	if !recoverableFor(job, action) {
		return Status{}, ErrWrongState
	}
	if password != "" {
		j.rearm(&job, password)
	}
	switch action {
	case "restore":
		return j.restore(ctx, user, job)
	case "retry":
		return j.retry(ctx, user, job)
	case "finish":
		return j.finishSetup(ctx, user, job)
	default:
		return j.recheck(ctx, job)
	}
}

// rearm puts the admin password the user has just typed again back where the
// job signs in from, at the address and under the login name the row recorded
// when the wizard first connected. Those two are columns precisely so this
// works in a process that never ran the wizard; the password is not, and is
// gone again the moment the job ends.
func (j *Job) rearm(job *store.TakeoverJob, password string) {
	cfg := routeros.SSHConfig{Host: restoreTarget(job), User: job.RouterUser, Password: password}
	if cfg.User == "" {
		cfg.User = "admin"
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.admin = cfg
}

// recoverableFor reports whether this job can be asked to do this.
//
// retry and check take the wide gate. A take-over that failed is the ordinary
// case; a review that failed is the other one, leaving the job active,
// untouched on the router and carrying nothing-changed, where "Try again" is
// the same button meaning the same thing. Everything else — a job still
// running, one that worked, one already restored or abandoned — has nothing to
// recover.
//
// check refuses a refused certificate. classify would put its own class in
// place of the refusal's, after which "Put back what you had" is allowed
// (ruling PW-50).
// "Try again" is the refusal's way on.
//
// restore takes the narrow one: see restorable.
//
// finish takes the narrowest: a failed job whose router ran every line of the
// script (ClassUnchecked), and nothing else (launch-safety spec T1). On any
// other router, carrying on from the wait would wait for a router that may
// not be there, or check one the script never finished.
func recoverableFor(job store.TakeoverJob, action string) bool {
	if action == "restore" {
		return failedAfterReset(job)
	}
	if action == "finish" {
		return State(job.State) == StateFailed && Classification(job.Classification) == ClassUnchecked
	}
	if action == "check" && Classification(job.Classification) == ClassNotVouched {
		return false
	}
	if State(job.State) == StateFailed {
		return true
	}
	return !State(job.State).finished() &&
		Classification(job.Classification) == ClassNothingChanged
}

// failedAfterReset reports whether the reset actually went out and left this
// job's router in one of the four states that has a router worth putting
// back. A job that never touched the router has nothing to undo, and loading a
// backup over it would be the first thing Amberwall ever did to that device —
// exactly the surprise design decision D4 exists to prevent.
//
// A refused certificate is not one of them, though the reset went out:
// putting the router back signs in over the shell to whatever answers, with
// passwords among its ways in, and the refusal's sentence has just told the
// household that Amberwall stopped sending anything to it (ruling PW-50).
func failedAfterReset(job store.TakeoverJob) bool {
	if State(job.State) != StateFailed {
		return false
	}
	switch Classification(job.Classification) {
	case ClassPartial, ClassFactoryDefaults, ClassUnreachable, ClassUnchecked:
		return true
	}
	return false
}

// restorable reports whether "Put back what you had" can actually do anything:
// the reset went out, and there is a copy on the router to load. It is what
// the wizard's button and needsPassword are both asking.
func restorable(job store.TakeoverJob) bool {
	return failedAfterReset(job) && job.RouterBackup != ""
}

// restore is "Put back what you had": load the copy step 2 left on the router,
// over whichever SSH login still answers, and wait out the reboot it causes. It
// is one of the two places in M2b that deliberately reboots a router, and the
// only one that is not behind the typed phrase.
//
// It requires the admin password the user typed, and refuses without it. That
// password is the one the *restored* configuration has — the reset took it away
// and the backup brings it back — so it is the only thing that can tell a
// router that was put back from one that was not. Without it the alternative is
// to watch the router answer and guess, and a wrong guess here ends the job
// "restored" and throws away the credentials that were the last way in to a
// router still sitting in the failed state. The wizard's screen asks for it
// (Status.NeedsPassword) and POST /takeover/recover carries it.
//
// The apply lock is held for the whole of it, released by finish on every path
// out of awaitRestore: the router is about to go away, and an apply that
// started meanwhile would be talking to a device in the middle of replacing its
// own configuration.
func (j *Job) restore(ctx context.Context, user string, job store.TakeoverJob) (Status, error) {
	if job.RouterBackup == "" {
		return Status{}, ErrNoBackup
	}
	if _, ok := j.typedAdminLogin(&job); !ok {
		return j.statusOf(job), ErrNeedPassword
	}
	claimed, err := j.loadBackup(ctx, user, &job)
	if err != nil {
		if !claimed {
			// Nothing was written and no lock is held: another operation has
			// the job, and stamping this failure over its row would take the
			// job away from it.
			return Status{}, err
		}
		// The classification stands: whatever the router was before this
		// failed to reach it, it still is.
		j.fail(ctx, &job, StepReset, Classification(job.Classification), err)
		j.finish(ctx, &job)
		return j.statusOf(job), err
	}
	// context.WithoutCancel for the same reason Confirm uses it: the wait
	// outlives the request, whose context is cancelled as the response is
	// written.
	go j.awaitRestore(context.WithoutCancel(ctx), job)
	return j.statusOf(job), nil
}

// refuseNewerSetUp refuses a recovery when j.latest names a set-up other than
// the one this recovery was asked for: a new set-up has started since the page
// was drawn, perhaps in another window, and writing the old row back — or
// arming its retry — would overwrite the new one's (the review of #17, A2). An
// error from the read is returned as it is.
func (j *Job) refuseNewerSetUp(ctx context.Context, job store.TakeoverJob) error {
	latest, ok, err := j.latest(ctx)
	if err != nil {
		return err
	}
	if ok && latest.ID != job.ID {
		return ErrJobChanged
	}
	return nil
}

// loadBackup claims the job and makes the one router write a restore makes. It
// is the only part of a restore that holds opMu.
//
// It holds that lock across reading the job row, taking the apply lock and
// writing "running" back, because that is the check-then-act every
// router-writing operation here has to make atomically: two restores that both
// read "failed" would both reboot the router. Once the row says running, every
// other exported method refuses on the state alone, which is why the lock is
// let go before anything waits. opMu is taken before the apply lock here for
// the same reason and in the same order Confirm takes them.
//
// It reports whether the claim went through, because a caller that never got it
// holds neither the row nor the apply lock, and must leave both exactly as it
// found them: the operation that did get them is using them.
func (j *Job) loadBackup(ctx context.Context, user string, job *store.TakeoverJob) (bool, error) {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	current, ok, err := j.cfg.Store.Takeover.Get(ctx, job.ID)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, ErrNoJob
	}
	// A Close, or a Disconnect's CloseFinished, can land between Recover's
	// unlocked read and this one. The row it named is still there, now closed;
	// writing it back open would reopen a set-up the household was told is
	// closed, so the second read refuses it as out of date rather than absent
	// (the review of #17, C8). A new set-up can start in that window, perhaps
	// in another browser window, and then the row is no longer the latest: a
	// new set-up has started since the page was drawn, and acting on the old
	// row would write its state or sign-in over the new one's, so the second
	// read refuses it as out of date too (the review of #17, A2).
	if current.Closed {
		return false, ErrJobChanged
	}
	if err := j.refuseNewerSetUp(ctx, current); err != nil {
		return false, err
	}
	// The same question Recover asked of the row it read, asked again of the
	// row as it is now — not merely "is something else running", the way this
	// first refused. A job another recovery has already finished with is not
	// running either, and loading a backup over a router that has just been
	// put back (or taken over successfully) is the surprise design decision D4
	// exists to prevent. claimForRetry re-reads for exactly this reason.
	if !recoverableFor(current, "restore") {
		return false, ErrWrongState
	}
	release, err := j.cfg.Manager.HoldApply("setting the router up from scratch")
	if err != nil {
		return false, err
	}
	*job = current
	job.User = user
	job.State = string(StateRunning)
	j.mu.Lock()
	j.release = release
	j.mu.Unlock()
	// Written before the router is dialled, not after: from here on this
	// restore owns the job, and a dial that takes half a minute to fail is
	// exactly when a second one must be refused.
	if err := j.step(ctx, job, StepReset, "running", "putting your old settings back"); err != nil {
		return true, err
	}
	s, _, _ := j.dialEitherSet(ctx, job)
	if s == nil {
		return true, errors.New("takeover: the router is not answering, so nothing can be put back from here")
	}
	defer func() { _ = s.Close() }()
	password, err := j.backupPassword(ctx, *job)
	if err != nil {
		return true, err
	}
	// resetIssued, not err == nil: the router reboots as the backup takes, so
	// the connection dropping under the session is what success looks like
	// from here, and a console that answers back is what refusal looks like.
	// The one error that leaves here is that refusal, and its text is not
	// counted on to keep the password out: a *ScriptError names the refused
	// line, but an *ExitStatusError quotes the whole command, password="…"
	// included. MaskSecrets at the boundaries — j.fail, and routerFailure for
	// the answers — is what keeps the password out of the log and the body.
	if _, err := s.Exec(ctx, fmt.Sprintf(BackupLoadCommand, job.RouterBackup, routeros.Quote(password))); !resetIssued(err) {
		return true, err
	}
	return true, nil
}

// restoreOutcome is what one probe of a router being put back found.
type restoreOutcome string

const (
	// outcomeNoAnswer is a router that did not answer.
	outcomeNoAnswer restoreOutcome = "no answer"
	// outcomePasswordRefused is a router that answered and refused the password typed.
	outcomePasswordRefused restoreOutcome = "password refused"
	// outcomeAnotherName is a router that answered to a name other than the one recorded.
	outcomeAnotherName restoreOutcome = "another identity"
	// outcomeNothingToCompare is a job with no recorded name to compare the router by.
	outcomeNothingToCompare restoreOutcome = "nothing to compare"
	// outcomeConfirmed is the router answering as itself.
	outcomeConfirmed restoreOutcome = "confirmed"
)

// awaitRestore waits for the router to come back from the reboot the backup
// load caused and ends the job restored. It holds no lock: the row says
// running, which is what keeps everything else off the router.
func (j *Job) awaitRestore(ctx context.Context, job store.TakeoverJob) {
	defer func() {
		if r := recover(); r != nil {
			// An unrecovered panic in any goroutine takes the whole daemon
			// with it, and this one would leave a rebooting router and a row
			// that still said "running".
			slog.Error("putting the router back stopped unexpectedly", "err", r, "stack", string(debug.Stack()))
			j.fail(ctx, &job, StepReset, Classification(job.Classification),
				errors.New("putting your old settings back stopped unexpectedly"))
		}
		j.finish(ctx, &job)
	}()
	// The window bounds the probing and nothing else. Hanging it on ctx would
	// cancel the very writes that record how this ended — the step below, and
	// finish — which are the one thing that has to survive it. Nothing else
	// ends this wait: the context is uncancellable on purpose
	// (context.WithoutCancel), exactly as the take-over's own run is, so a
	// browser going away cannot leave a rebooting router with nobody watching.
	start := time.Now()
	_ = j.step(ctx, &job, StepReset, "running",
		"the router is restarting with your old settings, which can take up to "+RestoreWait.String())
	// Put back has its own window, RestoreWait: a backup load reboots slower
	// than the take-over's reset, so the take-over's ReconnectWait is not
	// enough (S9-2).
	giveUp := time.After(RestoreWait)
	attempts := 0
	last := outcomeNoAnswer
	lastName := ""
	for {
		// The wait comes first. The router accepts the load command and only
		// then reboots, so for the second or two in between it is still
		// answering as whatever the take-over left — and a probe that ran
		// straight away would call that "it came back".
		select {
		case <-giveUp:
			slog.Warn("put back: the router did not confirm in time",
				"job", job.ID, "outcome", string(last), "attempts", attempts, "window", RestoreWait.String())
			pf, _ := preflightOf(&job)
			// Failed, not restored, and the classification stands: the backup
			// load went out but nothing confirmed it took, and the sealed
			// credentials stay on the row because they may still be the only
			// way in to a router that is exactly as it was before this ran.
			job.State = string(StateFailed)
			_ = j.lastStep(ctx, &job, StepReset, "failed",
				restoreFailedSentence(last, restoreTarget(&job), lastName, pf.Identity))
			return
		case <-time.After(ProbeInterval):
		}
		attempts++
		o, name := j.probeRestore(ctx, &job)
		if attempts == 1 || o != last {
			slog.Info("put back: the router's answer changed",
				"job", job.ID, "outcome", string(o), "name", name, "attempt", attempts,
				"after", time.Since(start).Round(time.Second).String())
		}
		last, lastName = o, name
		if o == outcomeConfirmed {
			job.State = string(StateRestored)
			job.Classification = string(ClassRestored)
			job.Error = ""
			_ = j.lastStep(ctx, &job, StepReset, "ok",
				"Your router was put back the way it was, and answers as "+name+" again.")
			return
		}
	}
}

// probeRestore reports what one probe of the router found and, when the probe
// got in, the name the router answered to: the recorded one when it is back as
// the router the user had before Amberwall, or another (empty when it could not
// be read) when it is not.
// It is spec §4's own test and nothing weaker: the admin password the user
// typed signs in, at the address the router was on before the take-over, and
// the router answers to the identity the preflight recorded. Its outcome says
// which of those failed when the probe did not confirm.
//
// Every part of that is load-bearing. The reset took the typed password away
// (keep-users=no) and the backup is what brings it back, so the password
// working again is itself evidence of the configuration behind it. The address
// is the pre-reset one because the take-over's own gateway is where the
// configuration that has just been replaced would have put it. And the identity
// is what separates "answering" from "answering as itself": a router still
// running the half-finished take-over answers too, and calling that restored
// would end the job with its credentials thrown away and its router still
// broken.
//
// A job whose preflight recorded no identity at all therefore has nothing that
// can confirm it: this reports outcomeNothingToCompare without dialling, the
// window runs out and the job ends failed, with its credentials kept and a
// message that claims no check it did not make. The alternative — believing the
// password on its own — is the same wrong answer with the credentials
// destroyed.
//
// Not answering yet is the ordinary case for most of a reboot, so this reports
// outcomeNoAnswer and is asked again rather than treating any of it as a
// failure.
func (j *Job) probeRestore(ctx context.Context, job *store.TakeoverJob) (restoreOutcome, string) {
	pf, _ := preflightOf(job)
	if pf.Identity == "" {
		// The preflight never got a name to record, so there is nothing here
		// to tell a router that was put back from one that was not. The
		// password alone will not do it: a router whose script stopped before
		// it set the new one answers to the old one too, and calling that
		// "restored" would end the job and throw away the credentials that are
		// the last way in to a device still sitting in the failed state.
		//
		// Unconfirmed, then, for as long as the window lasts — which ends the
		// job failed with those credentials kept, and the message says exactly
		// what was and was not checked.
		return outcomeNothingToCompare, ""
	}
	admin, ok := j.typedAdminLogin(job)
	if !ok {
		return outcomeNothingToCompare, "" // restore refuses before this, so nothing gets here
	}
	// One budget for the whole probe, dial and read together, and it is
	// released only once the read is done: cancelling it before the read — and
	// then reading on the job's own uncancellable context — is how a router
	// that answers TCP and nothing else parks this wait for ever.
	one, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	s, err := j.dialAt(one, admin)
	if err != nil {
		if routeros.ClassifySSHError(err) == routeros.SSHFailureAuthRefused {
			return outcomePasswordRefused, ""
		}
		return outcomeNoAnswer, ""
	}
	defer func() { _ = s.Close() }()
	name := identityOf(one, s)
	if name != pf.Identity {
		// It answers, but as something other than the router the preflight
		// saw, so the backup has not taken yet.
		return outcomeAnotherName, name
	}
	// Confirmed, so this session is the last one this job will ever have on
	// this router — and the router is about to go back to the household with
	// the take-over script still sitting in its file store, secrets and all.
	// A backup load puts the configuration back, not the file store, and no
	// step 7 is coming for a job that ended here. Best effort: it cannot
	// unconfirm what has just been confirmed.
	//
	// ctx rather than one: the session outlives the context that dialled it
	// (routeros.DialSSH consults it only for the connect), and this write
	// deserves a probe budget of its own rather than whatever the identity
	// read happened to leave behind.
	j.removeScript(ctx, s)
	return outcomeConfirmed, name
}

// restoreFailedSentence is what Put back says when RestoreWait runs out: the
// copy went out, the wait ended, and the last answer the router gave names the
// reason it could not be confirmed.
func restoreFailedSentence(o restoreOutcome, host, name, want string) string {
	base := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took."
	switch o {
	case outcomePasswordRefused:
		return base + " The router at " + host + " did not accept the admin password you typed."
	case outcomeAnotherName:
		if name == "" {
			return base + " The router at " + host + " let Amberwall in, but its name could not be read."
		}
		return base + ` The router at ` + host + ` answered as "` + name + `", not "` + want + `".`
	case outcomeNothingToCompare:
		return base + " Amberwall recorded no name for this router before it started, so it has nothing to compare it with."
	default:
		return base + " Nothing answered at " + host + "."
	}
}

// typedAdminLogin is the admin credentials the user typed, aimed at the address
// the router was on before Amberwall, and whether the job still holds them.
//
// A retry may have put the service user's key in the same field, and that is
// neither a password anybody typed nor anything a restored router would accept
// — the configuration a backup puts back has no amberwall user in it at all.
func (j *Job) typedAdminLogin(job *store.TakeoverJob) (routeros.SSHConfig, bool) {
	j.mu.Lock()
	cfg := j.admin
	j.mu.Unlock()
	if cfg.Password == "" || cfg.User == serviceUser {
		return routeros.SSHConfig{}, false
	}
	// The host key is not pinned: the reset regenerated it and the backup has
	// just replaced it again, so there is nothing left to compare against.
	cfg.Host, cfg.HostKeyFingerprint, cfg.PrivateKey = restoreTarget(job), "", nil
	return cfg, true
}

// retry re-runs from step 3 — generate, render, upload, dry-run — against the
// router as it now is. Everything step 3 makes is made again and overwrites the
// sealed set in the job row: a fresh key pair, a fresh service password, a
// fresh admin password and a fresh upload of amberwall.pub. Reusing them would
// hand the same secrets to a device that already has the previous script
// sitting in its file store, and on a factory-defaults retry the previous
// public key is gone anyway — /user/ssh-keys import consumed it and the reset
// wiped what was left. Review does all of that; retry only has to say which
// credentials to sign in with, clear the failure and call it.
//
// The set the router still takes is kept in the row as the previous set,
// sealed like the new one, until the router signs in with the new key after
// this attempt's reset, and an Amberwall that restarts in between signs in
// with it.
//
// It never retakes the "before Amberwall" copy: the router is no longer in the
// state that copy describes, and overwriting it would destroy the only way
// back. Snapshot refuses a second one for exactly that reason.
//
// It holds opMu for its own read-check-write and lets it go before calling
// Review, which takes the same lock and is not reentrant. Holding it across the
// review would deadlock on the first line of the work this hands off; not
// holding it for the claim would let a retry read "failed", have a restore
// write "running" underneath it, and then write "configured" over the top —
// taking a job away from an operation that is halfway through rebooting the
// router.
func (j *Job) retry(ctx context.Context, user string, job store.TakeoverJob) (Status, error) {
	// Which set signs in now, and where: asked before the job is claimed and
	// not under opMu, because each dial can take a ProbeTimeout and nothing
	// else should wait on a lock for that. Only a job whose retry signs in
	// with a key is asked. claimForRetry decides again from the row as it is
	// by then.
	key, host := "", ""
	if retryUsesServiceCredentials(&job) {
		key, host = j.setAnswersAt(ctx, &job)
	}
	if err := j.claimForRetry(ctx, user, &job, key, host); err != nil {
		return j.statusOf(job), err
	}
	// No password here: armForRetry has already chosen what this review signs
	// in with — the sealed service key on a router the script part-configured,
	// or the typed password Recover re-armed on one it never reached — and
	// re-arming from a stale argument would undo that choice.
	if _, err := j.Review(ctx, user, ""); err != nil {
		// Read back rather than hand back the row from before: a review that
		// failed has written its own, and the wizard's next screen is drawn
		// from whichever of them it is given.
		st, _ := j.Status(ctx)
		return st, err
	}
	return j.Status(ctx)
}

// claimForRetry takes the job for a retry: re-read under opMu, refuse unless
// the row still says what the caller decided on, choose the credentials the
// review will sign in with, and stand the job back up as one waiting to be
// reviewed — which is also what makes it the active job again, because Review
// works on that and nothing else.
//
// The credentials are chosen from the row as it is *now*, and before the
// classification is cleared: it is the classification that says which of them
// can still sign in.
//
// Everything the last attempt left behind about how it ended goes here, and
// that includes the version it recorded: a retry is a new attempt at the whole
// take-over, not a continuation of the one that failed.
func (j *Job) claimForRetry(ctx context.Context, user string, job *store.TakeoverJob, key, host string) error {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	current, ok, err := j.cfg.Store.Takeover.Get(ctx, job.ID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoJob
	}
	// A row closed, or a newer set-up started, since Recover read it: see
	// loadBackup (C8, A2).
	if current.Closed {
		return ErrJobChanged
	}
	if err := j.refuseNewerSetUp(ctx, current); err != nil {
		return err
	}
	if !recoverableFor(current, "retry") {
		return ErrWrongState
	}
	if err := j.armForRetry(&current, key, host); err != nil {
		return err
	}
	current.State = string(StateConfigured)
	current.Classification, current.Error = "", ""
	// And the version the last attempt recorded, if it got that far: a job can
	// fail after step 8 succeeded (a panic in the audit stage is recovered and
	// classified), and this attempt is a new recording of a new script with
	// credentials Review is about to generate afresh. Leaving the id would
	// make run take its "already saved" skip, so the router would end up
	// answering to a password settings has never seen — reported as a
	// take-over that worked.
	current.VersionID = 0
	current.User = user
	current.UpdatedAt = j.cfg.Now()
	saved, err := j.cfg.Store.Takeover.Put(ctx, current)
	if err != nil {
		return err
	}
	*job = saved
	return nil
}

// armForRetry decides which credentials the retry signs in with and puts them
// where every step reads them from, or asks for the admin password back.
//
// After a reset that got as far as creating the amberwall user the sealed
// service credentials are the only ones left: the same script sets an admin
// password only Amberwall knows and disables the user on the way past. A router
// the script never touched, and a router the reset never reached, are the
// opposite — there is no amberwall user on either, and the password the user
// typed is the only thing that will do.
//
// Which of those it is, is what the classification already says, so this asks
// the row rather than the router. "Check again" is how a stale one gets
// refreshed.
//
// The set the router takes is kept and armed by keepPrevious and armPrevious.
func (j *Job) armForRetry(job *store.TakeoverJob, key, host string) error {
	if retryUsesServiceCredentials(job) {
		if err := j.keepPrevious(job, key, host); err != nil {
			return err
		}
		j.armPrevious(job)
		return nil
	}
	if _, ok := j.signIn(); ok {
		return nil
	}
	return ErrNeedPassword
}

// armServiceKey puts the sealed service key where every step reads the job's
// sign-in from: at answered, the address where it signed in just before the
// job was claimed, or at the first address the router is looked for at when
// it signed in nowhere. finishSetup asks where it answers first.
func (j *Job) armServiceKey(job *store.TakeoverJob, answered string) {
	host := answered
	if hosts := j.targets(job); host == "" && len(hosts) > 0 {
		host = hosts[0]
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.admin = routeros.SSHConfig{Host: host, User: serviceUser,
		PrivateKey: []byte(job.Creds.SSHPrivateKeyPEM)}
}

// retryUsesServiceCredentials reports whether the sealed set is what still
// signs in to this router. Partial says the script created the amberwall user;
// unreachable says the reset went out and nobody can tell how far the script
// got, which makes the sealed set the only credentials worth trying. A
// refused certificate says the key's own session answered, and unchecked says
// the key signed in to a router that ran every line. The retry signs in
// with that key and never with a password: a key proves itself without being
// handed over, so whatever answers learns nothing from it (ruling PW-50).
func retryUsesServiceCredentials(job *store.TakeoverJob) bool {
	if job.Creds.SSHPrivateKeyPEM == "" {
		return false
	}
	switch Classification(job.Classification) {
	case ClassPartial, ClassUnreachable, ClassNotVouched, ClassUnchecked:
		return true
	}
	return false
}

// dropPrevious forgets the set the router took before this attempt: the
// caller's next write of the row stores it gone.
func dropPrevious(job *store.TakeoverJob) {
	job.Previous, job.PreviousHost = store.TakeoverCreds{}, ""
}

// previousHosts is where to look for the router with the previous set: the
// address it last signed in at, then each address the router is looked for
// at, in order.
func (j *Job) previousHosts(job *store.TakeoverJob) []string {
	hosts := []string{job.PreviousHost}
	for _, host := range j.targets(job) {
		if host != job.PreviousHost {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// setAnswersAt reports which set signs in to the router now, named by its
// SSHPrivateKeyPEM, and where: this attempt's set first, then the previous
// set at the addresses it is looked for at. No previous set means no login
// is tried. It closes the session it opens, because its caller wants only the
// answer.
func (j *Job) setAnswersAt(ctx context.Context, job *store.TakeoverJob) (key, host string) {
	if host := j.keyAnswersAt(ctx, job); host != "" {
		return job.Creds.SSHPrivateKeyPEM, host
	}
	s, host, _ := j.dialAfterReset(ctx, j.previousHosts(job), job.Previous)
	if s == nil {
		return "", ""
	}
	_ = s.Close()
	return job.Previous.SSHPrivateKeyPEM, host
}

// keepPrevious records which set the router still takes, on the row
// claimForRetry re-read under opMu, so a key the row no longer holds counts
// as no answer: this attempt's set answered, or the previous set the row
// holds did, or nothing did and the router is either not answering or no
// attempt it saw has changed it.
func (j *Job) keepPrevious(job *store.TakeoverJob, key, host string) error {
	switch {
	case key == job.Creds.SSHPrivateKeyPEM:
		job.Previous, job.PreviousHost = job.Creds, host
	case key == job.Previous.SSHPrivateKeyPEM && !job.Previous.Empty():
		job.PreviousHost = host
	case !job.Previous.Empty():
		return ErrNotAnsweringYet
	default:
		hosts := j.targets(job)
		host = ""
		if len(hosts) > 0 {
			host = hosts[0]
		}
		job.Previous, job.PreviousHost = job.Creds, host
	}
	// One copy of the backup password, with the set the job signs in with.
	job.Previous.BackupPassword = ""
	return nil
}

// armPrevious puts the set the router still takes where every step reads the
// job's sign-in from, at the address it answered at.
func (j *Job) armPrevious(job *store.TakeoverJob) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.admin = routeros.SSHConfig{Host: job.PreviousHost, User: serviceUser,
		PrivateKey: []byte(job.Previous.SSHPrivateKeyPEM)}
}

// keyAnswersAt is the address where the sealed service key signs in after the
// reset: the first of j.targets(job) that takes it, or "" when none does. It
// closes the session it opens, because its callers want only the address.
func (j *Job) keyAnswersAt(ctx context.Context, job *store.TakeoverJob) string {
	s, host, _ := j.dialAfterReset(ctx, j.targets(job), job.Creds)
	if s == nil {
		return ""
	}
	_ = s.Close()
	return host
}

// recheck is "Check again": re-probe the router, re-name what it left behind,
// and write nothing to it but the set-up file's removal (classify).
//
// A router that came back is not a take-over that succeeded, and this does not
// pretend otherwise. Nothing here verifies, records a version or hands the
// credentials over — the job ended, and the ways forward are still the buttons
// beside this one. What changes is the sentence the wizard shows and which of
// those buttons it offers: an unreachable router that is now answering becomes
// partial, with the failing line from its own log, and "Put back what you had"
// becomes possible where a moment ago it was not.
func (j *Job) recheck(ctx context.Context, job store.TakeoverJob) (Status, error) {
	// The same check-then-act loadBackup and claimForRetry make, under opMu
	// from before the router is asked anything until the answer is written:
	// Recover read this row before it got here, the store's contract is the
	// whole row, and stamping the stale copy back would revert whatever a
	// recovery that claimed the job in the meantime had written — its state,
	// its error, its classification and its version id together.
	//
	// The questioning is under the lock too, because classify takes the
	// set-up file off (launch-safety spec T3). Outside it, a check could take
	// off the script a retry had just uploaded and its review had just passed,
	// and the reset that followed would find no script to run. A retry or a
	// restore pressed meanwhile waits out the probe timeouts this one spends.
	j.opMu.Lock()
	defer j.opMu.Unlock()
	current, ok, err := j.cfg.Store.Takeover.Get(ctx, job.ID)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{}, ErrNoJob
	}
	// A row closed, or a newer set-up started, since Recover read it: see
	// loadBackup (C8, A2).
	if current.Closed {
		return Status{}, ErrJobChanged
	}
	if err := j.refuseNewerSetUp(ctx, current); err != nil {
		return Status{}, err
	}
	if !recoverableFor(current, "check") {
		return Status{}, ErrWrongState
	}
	job = current
	// Nothing was waited out here: one dial, and the sentence classify gives
	// back says so rather than borrowing step 5's five minutes.
	class, detail := j.classify(ctx, &job, 0)
	if detail == "" && Classification(job.Classification) == class {
		// The router had nothing to add, so what the job already said stands.
		// Only while the classification stands too: a sentence written for
		// another one, such as an unreachable router's, would follow the job
		// onto a panel it does not describe (launch-safety spec T1).
		detail = job.Error
	}
	job.Classification = string(class)
	if err := j.step(ctx, &job, Step(job.Step), "failed", reconcile.MaskSecrets(detail)); err != nil {
		return Status{}, err
	}
	return j.statusOf(job), nil
}

// finishSetup is "Finish setting up" (launch-safety spec T1): the take-over
// carried on from the wait, on a router classify found had run every line of
// the script without Amberwall having checked it. It never resets the router:
// run's resumed path skips the reset, and everything after it is idempotent —
// waiting, verifying, removing a file, recording a version.
//
// It claims the job the way loadBackup and claimForRetry do: under opMu, the
// row read again and asked recoverableFor again, the apply lock taken, the
// key armed and "running" written back before anything waits. Where the key
// signs in is asked first, outside the lock, as retry asks it: each dial can
// take a ProbeTimeout.
//
// The classification and the sentence go, as a retry's do: a job that ends
// done carries neither, and one that fails again is classified again. The
// version id stays: a job that recorded one is past step 8, and run's
// "already saved" skip is right for it.
func (j *Job) finishSetup(ctx context.Context, user string, job store.TakeoverJob) (Status, error) {
	answered := j.keyAnswersAt(ctx, &job)
	j.opMu.Lock()
	defer j.opMu.Unlock()
	current, ok, err := j.cfg.Store.Takeover.Get(ctx, job.ID)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{}, ErrNoJob
	}
	// A row closed, or a newer set-up started, since Recover read it: see
	// loadBackup (C8, A2).
	if current.Closed {
		return Status{}, ErrJobChanged
	}
	if err := j.refuseNewerSetUp(ctx, current); err != nil {
		return Status{}, err
	}
	if !recoverableFor(current, "finish") {
		return Status{}, ErrWrongState
	}
	release, err := j.cfg.Manager.HoldApply("finishing the set-up")
	if err != nil {
		return Status{}, err
	}
	j.armServiceKey(&current, answered)
	j.mu.Lock()
	j.release = release
	j.mu.Unlock()
	job = current
	job.User = user
	job.State = string(StateRunning)
	job.Classification, job.Error = "", ""
	if err := j.step(ctx, &job, StepWait, "running", "finishing the set-up"); err != nil {
		j.mu.Lock()
		j.release = nil
		j.mu.Unlock()
		release(reconcile.Result{Error: err.Error()})
		return Status{}, err
	}
	// context.WithoutCancel for the same reason Confirm uses it: the work
	// outlives the request, whose context is cancelled as the response is
	// written.
	go j.run(context.WithoutCancel(ctx), user, job, true)
	return j.statusOf(job), nil
}
