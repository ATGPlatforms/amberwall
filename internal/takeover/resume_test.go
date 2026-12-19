package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestResumeBeforeTheResetLeavesTheJobAlone(t *testing.T) {
	// Nothing has been sent to the router, so there is nothing to pick up: the
	// wizard comes back, supplies the admin password again, and Review
	// generates a fresh set.
	for _, step := range []Step{StepPreflight, StepSnapshot, StepRender} {
		t.Run(string(step), func(t *testing.T) {
			ctx := context.Background()
			j := jobOver(t, storeWithJob(t, step, StateRunning))
			j.Resume(ctx)
			got, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != StateRunning {
				t.Errorf("state = %q, want the job left where it was", got.State)
			}
			if !got.NeedsPassword {
				t.Error("the pre-reset steps sign in as admin, so the typed password is needed again")
			}
			if len(drain(j)) != 0 {
				t.Error("a job before the reset must not restart itself: the user is still deciding")
			}
		})
	}
}

func TestResumeLeavesAJobAwaitingTheWizardAlone(t *testing.T) {
	// A retry stands a failed job back up as one waiting to be reviewed and
	// leaves the step where the failure was (claimForRetry). Picking that up
	// as a take-over in flight would run the steps after a reset the user has
	// just asked to do again — so what makes a job resumable is the state as
	// well as the step.
	for _, state := range []State{StatePreflight, StateConfigured, StateReviewed} {
		t.Run(string(state), func(t *testing.T) {
			ctx := context.Background()
			st := storeWithJob(t, StepVerify, state)
			j := jobOver(t, st)
			j.Resume(ctx)
			if len(drain(j)) != 0 {
				t.Error("a job the wizard still owns must not be resumed")
			}
			if got := jobIn(t, st); State(got.State) != state || Step(got.Step) != StepVerify {
				t.Errorf("job = %s/%s, want it left exactly as it was", got.State, got.Step)
			}
			// And nothing is holding the apply lock on its behalf.
			if j.cfg.Manager.ApplyState().Running {
				t.Error("a job that was not resumed must not be holding the apply lock")
			}
			// The wizard has to be told to ask for the password again. What
			// this job does next is a Review, which signs in as admin — and
			// the step it is sitting on says nothing about that, because a
			// retry leaves the step where the failure was.
			got, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !got.NeedsPassword {
				t.Error("a job the wizard has to drive again needs the typed password again (spec §4)")
			}
		})
	}
}

func TestResumeBeforeTheResetRegeneratesTheCredentials(t *testing.T) {
	// The pre-reset path is the one that *does* make new secrets: nothing was
	// sent, so nothing has to be honoured, and the previous set is only a
	// liability.
	ctx := context.Background()
	st := storeWithJob(t, StepRender, StateReviewed)
	srv, _ := routerConsole(t)
	j := jobOverWithSSH(t, st, srv)
	before := jobIn(t, st).Creds
	if before.Empty() {
		t.Fatal("storeWithJob must seed a reviewed job with a sealed set to overwrite")
	}
	j.Resume(ctx)
	if _, err := j.Review(ctx, "ajay", ""); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("review after a restart = %v, want ErrNeedPassword", err)
	}
	if err := j.Reauthenticate(ctx, "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	after := jobIn(t, st).Creds
	if after == before {
		t.Error("a re-run Review must overwrite the sealed set, not reuse it")
	}
	if after.Empty() {
		t.Error("and it must leave a new one behind")
	}
}

func TestResumeAfterTheResetFinishesTheTakeover(t *testing.T) {
	// The point of sealing the generated credentials: a server restarted
	// between the reset and step 8 signs in as the service user with the key
	// the rendered script imported, finishes the remaining steps, and records
	// version 1. Declaring this router "partial" because one process's memory
	// went away would be declaring a healthy take-over a failure.
	for _, step := range []Step{StepReset, StepWait, StepVerify, StepCleanup, StepRecord, StepAudit} {
		t.Run(string(step), func(t *testing.T) {
			ctx := context.Background()
			st := storeWithJob(t, step, StateRunning)
			j := jobOver(t, st)
			j.Resume(ctx)
			got := waitForState(t, j, StateDone, 5*time.Second)
			if got.Classification != "" {
				t.Fatalf("classification = %q, want none: this take-over worked", got.Classification)
			}
			if got.NeedsPassword {
				t.Error("nothing here signs in as admin — the service user's key is in the job row")
			}
			v, ok, err := st.Versions.Current(ctx)
			if err != nil || !ok {
				t.Fatalf("current version = %v %v", ok, err)
			}
			if v.Source != "takeover" || v.Guard != "reset" || v.ID != 1 {
				t.Fatalf("version = %d %s/%s, want the take-over saved as change 1", v.ID, v.Source, v.Guard)
			}
			// The credentials moved from the job row into settings, and only
			// one copy is left.
			pw, ok, _ := st.Settings.GetSecret(ctx, "router.password")
			if !ok || pw == "" {
				t.Error("the sealed service password must reach settings")
			}
			key, ok, _ := st.Settings.GetSecret(ctx, "router.ssh_key")
			if !ok || !strings.Contains(key, "OPENSSH PRIVATE KEY") {
				t.Error("the sealed private key must reach settings, or the safe-mode guard cannot dial")
			}
			if !jobIn(t, st).Creds.Empty() {
				t.Error("a finished job must not keep a second copy of the router's credentials")
			}
		})
	}
}

func TestResumeNeverReissuesTheReset(t *testing.T) {
	// A job found at the reset step may have had the command go out or not,
	// and nothing here can tell the two apart. Sending it again is the one
	// mistake that cannot be undone — it would clear a router that had already
	// been set up — so a resumed job never sends it (design decision D4) and
	// lets the wait decide what the router really is.
	ctx := context.Background()
	st := storeWithJob(t, StepReset, StateRunning)
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j := jobOverWithSSH(t, st, srv)
	j.Resume(ctx)
	waitForFinish(t, j, StateDone)
	if ranOnPrefix(srv, "/system reset-configuration") {
		t.Fatalf("a resumed job re-issued the reset; it ran %v", srv.Commands())
	}
}

func TestResumeSignsInAsTheServiceUserWithTheSealedKey(t *testing.T) {
	// Not just "it finished": it finished *the right way*. sshtest records the
	// key each connection authenticated with, so this pins that the resumed
	// process used the sealed private half rather than a password.
	ctx := context.Background()
	st := storeWithJob(t, StepWait, StateRunning)
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j := jobOverWithSSH(t, st, srv)
	want := jobPublicKeyBefore(t, st) // read before the resume clears the row
	j.Resume(ctx)
	waitForFinish(t, j, StateDone)
	// Compared field by field: the sealed copy carries the "amberwall"
	// comment routeros.NormalizeKeyComment puts on it and the wire form the
	// server records does not, and the key itself is the second field of both.
	offered := strings.Fields(srv.OfferedKey)
	sealed := strings.Fields(want)
	if len(offered) < 2 {
		t.Fatalf("the resumed job must dial with the sealed key; offered %q", srv.OfferedKey)
	}
	if len(sealed) < 2 || offered[1] != sealed[1] {
		t.Errorf("offered %q, want the pair Review sealed (%q)", srv.OfferedKey, want)
	}
}

// TestAResumedRetryWhoseResetNeverLeftFindsThePreviousSet: Amberwall stopped
// with a retry's job at the reset, and the reset never reached the router (a
// resumed job counts it as issued and never sends it again). The router still
// takes only the key from before the retry, so it is asked with that key: it
// is as the last attempt left it, not on factory defaults. The set it takes
// becomes the job's set, with the copy's password kept, and the set-up file
// comes off over it. The same holds where the row cannot be read.
func TestAResumedRetryWhoseResetNeverLeftFindsThePreviousSet(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	for _, tc := range []struct {
		name, rendered, want string
	}{
		{"the row is readable", "",
			"The router didn't restart this time, so it is still as the last attempt left it. That attempt stopped part-way through: "},
		{"the rendered set cannot be read", "{not json",
			"the configuration this set-up sent to the router cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := storeWithJob(t, StepReset, StateRunning)
			job := jobIn(t, st)
			job.Creds.BackupPassword = "the-copy-password"
			if tc.rendered != "" {
				job.Rendered = []byte(tc.rendered)
			}
			if _, err := st.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			prev := holdingBothSets(t, st, job.RouterHost)
			srv, _ := routerConsole(t)
			srv.Exec = partialTakeoverConsole(srv)
			j, _ := testJobOn(t, st, afterResetFake(), srv, takesOnly(t, prev.SSHPrivateKeyPEM))
			j.Resume(ctx)
			got := waitForFinish(t, j, StateFailed)
			if got.Classification != ClassPartial && got.Classification != ClassUnchecked {
				t.Errorf("classification = %q, want partial or unchecked", got.Classification)
			}
			if !strings.HasPrefix(got.Error, tc.want) {
				t.Errorf("the wizard shows %q, want it to start %q", got.Error, tc.want)
			}
			if tc.rendered == "" && !strings.Contains(got.Error, "line 134") {
				t.Errorf("the wizard shows %q, want the line the last attempt stopped at", got.Error)
			}
			row := jobIn(t, st)
			if row.Creds.SSHPrivateKeyPEM != prev.SSHPrivateKeyPEM {
				t.Error("the job does not hold the set the router takes")
			}
			if row.Creds.BackupPassword != job.Creds.BackupPassword {
				t.Error("the job lost the password its copy was saved with")
			}
			if !row.Previous.Empty() || row.PreviousHost != "" {
				t.Error("the set the router takes is the job's own now, and is still kept as the previous set too")
			}
			if !ranOnPrefix(srv, removeSetUpFile) {
				t.Error("the set-up file was not taken off")
			}
		})
	}
}

func TestResumeWaitsWhereTheWizardFoundTheRouter(t *testing.T) {
	// The address is a column, not something this process remembers: Amberwall
	// is beside the router, on its WAN side, so the router keeps the lease it
	// had and a resumed job must wait at the address the user typed rather
	// than at the gateway the new configuration names.
	ctx := context.Background()
	st := storeWithJob(t, StepWait, StateRunning)
	onSide(t, st, sideWAN)
	j := jobOver(t, st)
	job := jobIn(t, st)
	j.Resume(ctx)
	waitForFinish(t, j, StateDone)
	dialed := j.dialedHostsForTest()
	if len(dialed) == 0 {
		t.Fatal("a resumed job past the reset must dial the router")
	}
	for _, host := range dialed {
		if host != job.RouterHost {
			t.Errorf("dialled %q, want the address the wizard used (%q); the gateway is %q",
				host, job.RouterHost, job.Gateway)
		}
	}
}

func TestResumePastTheResetWithNoCredentialsIsPartial(t *testing.T) {
	// A row written before the credentials were sealed — an older build's
	// database — leaves a router that was reset into a script nobody holds the
	// login for. Nothing here can finish it, and saying so is the only honest
	// answer: partial offers both "Put back what you had" and "Try again".
	ctx := context.Background()
	st := storeWithJob(t, StepWait, StateRunning)
	job := jobIn(t, st)
	job.Creds = renderedCreds{}
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	j := jobOver(t, st)
	j.Resume(ctx)
	got := waitForFinish(t, j, StateFailed)
	if got.Classification != ClassPartial {
		t.Errorf("classification = %q, want partial", got.Classification)
	}
	if got.Error == "" {
		t.Error("a failed job must say what happened")
	}
}

func TestResumeDoesNothingWithNoJob(t *testing.T) {
	ctx := context.Background()
	j := jobOver(t, emptyStore(t))
	j.Resume(ctx) // must not panic, must not block
	if got, _ := j.Status(ctx); got.Active {
		t.Errorf("status = %+v", got)
	}
}

func TestResumeLeavesAFinishedJobAlone(t *testing.T) {
	for _, state := range []State{StateDone, StateFailed, StateRestored, StateAbandoned} {
		ctx := context.Background()
		j := jobOver(t, storeWithJob(t, StepAudit, state))
		j.Resume(ctx)
		if len(drain(j)) != 0 {
			t.Errorf("state %s: a finished job must not run again", state)
		}
	}
}

func TestResumeTakesTheApplyLock(t *testing.T) {
	// A resumed job is still a take-over: an apply must not start beside it.
	// The router holds the first command it is asked to run so the check is
	// deterministic rather than a race against a job that finishes in
	// microseconds.
	ctx := context.Background()
	st := storeWithJob(t, StepWait, StateRunning)
	srv, _ := routerConsole(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	console := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		once.Do(func() { close(entered) })
		<-release
		return console(cmd)
	}
	j := jobOverWithSSH(t, st, srv)
	j.Resume(ctx)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the resumed job never reached the router")
	}
	if err := j.cfg.Manager.StartApply(ctx, "ajay", "", false); !errors.Is(err, reconcile.ErrApplyInProgress) {
		t.Fatalf("StartApply beside a resumed take-over = %v", err)
	}
	close(release)
	waitForFinish(t, j, StateDone)
	if err := j.cfg.Manager.StartApply(ctx, "ajay", "", false); errors.Is(err, reconcile.ErrApplyInProgress) {
		t.Error("the lock must be released when the resumed job finishes")
	}
}

func TestReauthenticateLetsAResumedJobCarryOn(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	st := storeWithJob(t, StepRender, StateReviewed)
	j := jobOverWithSSH(t, st, srv)
	if _, err := j.Review(ctx, "ajay", ""); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("review after a restart = %v, want ErrNeedPassword", err)
	}
	if err := j.Reauthenticate(ctx, "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("review after re-authenticating: %v", err)
	}
}

func TestReauthenticateRefusesAPasswordTheRouterDoesNot(t *testing.T) {
	// It proves the password against the router before telling the wizard it
	// worked, and keeps nothing when it does not: a job left holding a
	// password that does not sign in would fail its next step for a reason the
	// user has no way to see.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	st := storeWithJob(t, StepRender, StateReviewed)
	j := jobOverWithSSH(t, st, srv)
	if err := j.Reauthenticate(ctx, "not-the-password"); err == nil {
		t.Fatal("a password the router refuses must be refused here too")
	}
	if j.adminPasswordForTest() != "" {
		t.Error("a refused password must not be kept")
	}
	if st, _ := j.Status(ctx); !st.NeedsPassword {
		t.Error("the wizard still has to ask")
	}
}

func TestReauthenticateWithoutAJobSaysSo(t *testing.T) {
	ctx := context.Background()
	j := jobOver(t, emptyStore(t))
	if err := j.Reauthenticate(ctx, "pw"); !errors.Is(err, ErrNoJob) {
		t.Fatalf("reauthenticate = %v, want ErrNoJob", err)
	}
}

func TestTheTypedPasswordIsNeverPersisted(t *testing.T) {
	ctx := context.Background()
	// A password distinctive enough to find in a whole database, and the one
	// the fake router accepts, so the preflight really runs.
	const typed = "label-password-1234"
	srv := sshtest.Start(t, typed)
	srv.Exec = routerConsoleExec(srv)
	j, st := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: typed}); err != nil {
		t.Fatal(err)
	}
	// Every column of the row, and every settings row, read raw.
	rows, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rows, typed) {
		t.Fatal("the router's admin password must never reach the database (spec §4, Persistence)")
	}
}

func TestTheTypedPasswordIsDiscardedWhenTheJobCompletes(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	if j.adminPasswordForTest() != "" {
		t.Error("the password is held for the job's lifetime and no longer")
	}
}

func TestReviewTakesTheAdminPasswordAgainAfterARestart(t *testing.T) {
	// The wizard's way back into a job that outlived the process that started
	// it, and the one spec §4 describes: the password comes in the review's own
	// body, arms this job for the rest of its life, and is written down
	// nowhere. Before it arrives the review is refused with the sentinel the
	// screen draws its password field from.
	ctx := context.Background()
	const typed = "typed-again-4417"
	st := storeWithJob(t, StepRender, StateReviewed)
	srv := sshtest.Start(t, typed)
	srv.Exec = routerConsoleExec(srv)
	j := jobOverWithSSH(t, st, srv)
	if got, _ := j.Status(ctx); !got.NeedsPassword {
		t.Fatal("a reviewed job with nothing in memory has to ask for the password again")
	}
	if _, err := j.Review(ctx, "ajay", ""); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("review after a restart = %v, want ErrNeedPassword", err)
	}
	if _, err := j.Review(ctx, "ajay", typed); err != nil {
		t.Fatalf("review with the password: %v", err)
	}
	if got, _ := j.Status(ctx); got.NeedsPassword {
		t.Error("the job holds it now, so the wizard must stop asking")
	}
	// Every column of every table: the typed password is not in any of them.
	dump, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, typed) {
		t.Fatal("a password supplied to a review must never reach the database (spec §4, Persistence)")
	}
}

func TestConfirmTakesTheAdminPasswordAgainAfterARestart(t *testing.T) {
	// The reset is issued as admin, so a job confirmed by a process that no
	// longer holds the typed password is refused here — on a router nothing has
	// been sent to — rather than started and failed a moment later. The same
	// confirm carrying the password goes through.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	j.forgetAdminPasswordForTest()
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("confirm after a restart = %v, want ErrNeedPassword", err)
	}
	if ranOnPrefix(srv, "/system reset-configuration") {
		t.Fatal("a refused confirm must not have touched the router")
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateReviewed || !got.NeedsPassword {
		t.Fatalf("status = %s (needsPassword %v), want a reviewed job asking for the password",
			got.State, got.NeedsPassword)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "pw", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	if !ranOnPrefix(srv, "/system reset-configuration") {
		t.Error("the reset must go out once the password is back")
	}
	if j.adminPasswordForTest() != "" {
		t.Error("and it is discarded with the job, like every other copy of it")
	}
}

func TestReviewWithAPasswordTheRouterRefusesAsksAgain(t *testing.T) {
	// A password the router said no to must not be kept: signIn counts any
	// non-empty password as a login held, so keeping it would flip
	// NeedsPassword to false and take away the very field the user has to fix
	// the typo in — while the job still cannot sign in to anything.
	ctx := context.Background()
	const typed = "typed-again-4417"
	st := storeWithJob(t, StepRender, StateReviewed)
	srv := sshtest.Start(t, typed)
	srv.Exec = routerConsoleExec(srv)
	j := jobOverWithSSH(t, st, srv)
	if _, err := j.Review(ctx, "ajay", "not-the-one"); err == nil {
		t.Fatal("a review must fail when the router refuses the password it was given")
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NeedsPassword {
		t.Error("the wizard must still be asking: this job cannot sign in to anything")
	}
	if j.adminPasswordForTest() != "" {
		t.Error("a refused password must not be kept")
	}
	// And the right one still gets through, on the same job.
	if _, err := j.Review(ctx, "ajay", typed); err != nil {
		t.Fatalf("review with the password the router accepts: %v", err)
	}
	if got, _ := j.Status(ctx); got.NeedsPassword {
		t.Error("the job holds a working login now, so the wizard must stop asking")
	}
}

func TestAResetTheRouterRefusesForgetsTheLoginToo(t *testing.T) {
	// The same rule on the confirm path, where the admin dial is the reset
	// itself: the job ends failed with nothing changed, and the screen it
	// leaves behind asks for the password rather than claiming one is held.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	// Sign-in saw the router's upstream, so the admin dial Confirm makes is
	// the reset's own, which is what this test is about.
	job := mustActive(t, j)
	pf, _ := preflightOf(&job)
	pf.Host.UpstreamSubnet = "192.168.1.0/24"
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	j.forgetAdminPasswordForTest()
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "not-the-one", false); err != nil {
		t.Fatal(err)
	}
	got := waitForFinish(t, j, StateFailed)
	if got.Classification != ClassNothingChanged {
		t.Errorf("classification = %q, want nothing-changed: the router refused the login", got.Classification)
	}
	if ranOnPrefix(srv, "/system reset-configuration") {
		t.Error("a login the router refused cannot have run the reset")
	}
	if !got.NeedsPassword {
		t.Error("the failure screen has to ask for the password again")
	}
	if j.adminPasswordForTest() != "" {
		t.Error("a refused password must not be kept")
	}
}

func TestResumeAfterTheVersionWasRecordedDoesNotRecordASecond(t *testing.T) {
	// Versions.Create always inserts, so a job resumed at the audit — one
	// whose step 8 finished and whose process then died — must skip the
	// record and go on. Two versions for one take-over would put a change in
	// the history that never happened, and the second would be "current".
	ctx := context.Background()
	st := storeWithJob(t, StepAudit, StateRunning)
	job := jobIn(t, st)
	// What the process that died left behind: the version step 8 wrote, the
	// credentials it moved into settings, and the row's own note of which
	// version that was. RecordTakeover writes all three, and the row's note
	// last, so a job that carries one is a job whose settings are in place.
	v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay",
		Source: "takeover", State: "applied", Guard: "reset", Summary: []string{"Set up from scratch"},
		Intent: job.Intent, Rendered: job.Rendered, Ops: []byte("[]"), Probe: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, "router.password", job.Creds.ServicePassword); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, "router.ssh_key", job.Creds.SSHPrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	job.VersionID = v.ID
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}

	j := jobOver(t, st)
	j.Resume(ctx)
	got := waitForFinish(t, j, StateDone)
	versions, err := st.Versions.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || versions[0].ID != v.ID {
		t.Fatalf("%d versions, want only the one step 8 already recorded", len(versions))
	}
	// And it does not tell the user it saved something it did not.
	for _, m := range got.Messages {
		if m.Step == StepRecord && m.Status == "ok" && !strings.Contains(m.Message, "already") {
			t.Errorf("the record step said %q for a version that was already there", m.Message)
		}
	}
	// The job still finishes properly: the credentials it no longer needs go,
	// and the ones the router answers to are where they have always been.
	if !jobIn(t, st).Creds.Empty() {
		t.Error("a finished job must not keep a second copy of the router's credentials")
	}
	if pw, ok, _ := st.Settings.GetSecret(ctx, "router.password"); !ok || pw == "" {
		t.Error("the service password must still be in settings: skipping the record must not lose it")
	}
}

func TestRetryAfterTheVersionWasRecordedRecordsAgain(t *testing.T) {
	// A job can fail after step 8 succeeded — a panic in the audit stage is
	// recovered and classified — and "Try again" is offered for it. That retry
	// generates fresh credentials, resets the router into a fresh script, and
	// must record what it did: taking the "already saved" skip would leave the
	// router answering to a password settings has never seen, reported as a
	// take-over that worked.
	ctx := context.Background()
	st := storeWithJob(t, StepAudit, StateFailed)
	job := jobIn(t, st)
	job.Classification = string(ClassPartial)
	job.Error = "the set-up stopped unexpectedly"
	// What the first attempt left: its version, its credentials in settings,
	// and the row's note of which version that was.
	v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay",
		Source: "takeover", State: "applied", Guard: "reset", Summary: []string{"Set up from scratch"},
		Intent: job.Intent, Rendered: job.Rendered, Ops: []byte("[]"), Probe: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-first-attempts-password"); err != nil {
		t.Fatal(err)
	}
	job.VersionID = v.ID
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}

	j := jobOver(t, st)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	// The credentials this attempt made, read while the row still holds them.
	// Never printed: only compared with what settings ends up with.
	fresh := jobIn(t, st).Creds
	if fresh.Empty() || fresh == job.Creds {
		t.Fatal("a retry must render a fresh set of credentials")
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)

	versions, err := st.Versions.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 {
		t.Fatalf("%d versions, want the retry to have recorded its own", len(versions))
	}
	current, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || current.ID == v.ID {
		t.Fatalf("current version = %d (%v %v), want the one this attempt recorded", current.ID, ok, err)
	}
	// The whole point: the router answers to the credentials this attempt
	// gave it, and settings is where every later connection reads them from.
	pw, ok, err := st.Settings.GetSecret(ctx, "router.password")
	if err != nil || !ok {
		t.Fatalf("no service password in settings: %v %v", ok, err)
	}
	if pw != fresh.ServicePassword {
		t.Error("settings must hold the password this attempt gave the router, not the one before it")
	}
	if got := jobIn(t, st); got.VersionID != current.ID {
		t.Errorf("the job's version id = %d, want the version it recorded (%d)", got.VersionID, current.ID)
	}
}
