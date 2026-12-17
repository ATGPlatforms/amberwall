package takeover

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Resume is called once at startup. A take-over takes minutes and spans a
// reboot, which is exactly the kind of thing that is running when somebody
// restarts the container (design decision D1), so a job that outlived the
// process that started it is picked up at the step it reached.
//
// There are two cases, and they divide at the reset:
//
//   - Before it: nothing has been sent to the router, so there is nothing to
//     honour. Leave the job where it is; the wizard comes back, supplies the
//     admin password again (Reauthenticate) and Review generates a fresh set
//     of credentials over the sealed one.
//   - After it: the router is rebooting, or booted, whether or not Amberwall
//     is watching — and the credentials it was given are in the job row,
//     sealed at Review precisely for this (spec §4, Persistence). So the job
//     picks them up and carries on: wait, verify, clean up, record, audit,
//     signing in as the service user with the key the rendered script
//     imported. It needs no typed password at all, and declaring that router
//     "partial" because one process's memory went away would be declaring a
//     healthy take-over a failure.
//
// A job past the reset with no sealed credentials cannot be finished by
// anybody, and that is a real partial: it can only have come from a database
// written by a build before those columns existed.
//
// It returns as soon as the job is claimed — the work itself runs in the same
// background goroutine Confirm hands to, under the apply lock this took.
func (j *Job) Resume(ctx context.Context) {
	job, ok := j.claimForResume(ctx)
	if !ok {
		return
	}
	if job.Creds.Empty() {
		slog.Warn("a take-over past the reset has no saved credentials; it cannot be finished from here",
			"step", job.Step)
		j.fail(ctx, &job, Step(job.Step), ClassPartial, errors.New(
			"the details Amberwall gave your router were not saved, so this set-up cannot be "+
				"finished from here — put back what you had, or try again"))
		j.finish(ctx, &job)
		return
	}
	slog.Info("resuming a take-over", "step", job.Step, "started", job.StartedAt)
	// context.WithoutCancel for the same reason Confirm uses it, and one more:
	// the context this is called with is the daemon's own, so a SIGTERM
	// arriving mid-take-over would otherwise cancel the very writes that
	// record how the job ended. Shutdown still waits for it — the apply lock
	// this holds is what serve joins on.
	go j.run(context.WithoutCancel(ctx), job.User, job, true)
}

// claimForResume takes the job for this process: read the row, decide whether
// it is one to pick up, take the apply lock and write "running" back, all
// under opMu — the same check-then-act every router-writing operation here
// makes atomically (Confirm and loadBackup take the two locks in this order
// for the same reason). The lock is let go before anything waits, because by
// then the row says running, which is what refuses every other call.
//
// It reports whether the claim went through. Every refusal is logged rather
// than returned: nothing is waiting on this at startup, and a take-over left
// unfinished is worth a line in the log either way.
func (j *Job) claimForResume(ctx context.Context) (store.TakeoverJob, bool) {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		slog.Error("could not read the take-over that was in progress", "err", err)
		return job, false
	}
	if !ok {
		return job, false
	}
	// An expired review is stood down as its timer would have done it; the
	// timer went with the process that armed it (launch-safety spec T3).
	if j.reviewExpired(job) {
		j.expireReview(ctx, &job)
		return job, false
	}
	if !resumable(job) {
		slog.Info("a take-over is waiting for the wizard to come back",
			"state", job.State, "step", job.Step, "started", job.StartedAt)
		return job, false
	}
	release, err := j.cfg.Manager.HoldApply("setting the router up from scratch")
	if err != nil {
		slog.Error("could not resume the take-over: something else is using the router", "err", err)
		return job, false
	}
	j.mu.Lock()
	j.release = release
	j.mu.Unlock()
	if err := j.step(ctx, &job, Step(job.Step), "running", "picking up where Amberwall left off"); err != nil {
		slog.Error("could not record that the take-over was resumed", "err", err)
		j.mu.Lock()
		j.release = nil
		j.mu.Unlock()
		release(reconcile.Result{Error: err.Error()})
		return job, false
	}
	return job, true
}

// resumable reports whether this row is a take-over to pick up and carry on,
// rather than one the wizard is still driving. It is the other side of
// beforeTheReset, and deliberately the same one question: a job this process
// can finish on its own is exactly one that has passed the point where
// somebody has to type a password, which is a running job whose step says the
// reset went out. Every other row — a job the wizard holds, and a finished one,
// which is not running either — belongs to somebody else or to nobody.
func resumable(job store.TakeoverJob) bool { return !beforeTheReset(job) }

// Reauthenticate supplies the router's admin password again after a restart,
// for the steps that sign in as admin — the ones before the reset, which are
// the ones a resumed job leaves for the wizard to drive. It is not stored; it
// lives in memory for the rest of the job's life and goes when the job ends,
// exactly like the one Start took (spec §4, Persistence).
//
// It proves the password against the router before telling the wizard it
// worked, and keeps nothing when it does not: a job left holding a password
// that does not sign in would fail its next step for a reason the user has no
// way to see.
func (j *Job) Reauthenticate(ctx context.Context, password string) error {
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoJob
	}
	// The same fields, from the same two columns, as the password on the
	// recover route: the address the wizard signed in to and the login name it
	// used, both kept precisely so this works in a process that never ran the
	// wizard.
	j.rearm(&job, password)
	s, err := j.dialHeld(ctx)
	if err != nil {
		// All of it, not just the password: rearm has already replaced
		// whatever else was in there, and half a login is no use to anybody.
		j.mu.Lock()
		j.admin = routeros.SSHConfig{}
		j.mu.Unlock()
		return fmt.Errorf("takeover: that password was not accepted: %w", err)
	}
	_ = s.Close()
	return nil
}
