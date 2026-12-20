package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestRestoreLoadsTheOnRouterBackupAndEndsRestored(t *testing.T) {
	// Spec §4's own test for a restore, end to end: load the copy, and confirm
	// it took by signing in with the admin password the user typed — which the
	// reset had taken away and the backup brings back — and reading back the
	// identity the preflight recorded.
	ctx := context.Background()
	j, srv, res := failedTakeover(t) // ends in partial
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	// With the password the snapshot saved the copy with, quoted as the save
	// quoted it (launch-safety spec T12).
	_, password := savedBackup(t, srv)
	want := `/system/backup load name=` + res.Backup + ` password=` + routeros.Quote(password)
	if !ranOn(srv, want) {
		t.Fatal("the router was never asked to load the backup with the password it was saved with")
	}
	st := waitForFinish(t, j, StateRestored)
	if st.Classification != ClassRestored {
		t.Errorf("classification = %q", st.Classification)
	}
	if !strings.Contains(lastMessage(st), "put back") ||
		!strings.Contains(lastMessage(st), preResetIdentity(t, j)) {
		t.Errorf("message = %q, want it to say the router answers as itself again", lastMessage(st))
	}
	// The router is the user's own again, so the credentials Amberwall
	// generated for it are valid for nothing and must not outlive the job.
	if !lastJob(t, j).Creds.Empty() {
		t.Error("a restored job must not keep credentials the router no longer has")
	}
	// And nor must the password the user typed, on this path any more than on
	// the others that end a job (spec §4, Persistence).
	if j.adminPasswordForTest() != "" {
		t.Error("the typed admin password must not outlive the job")
	}
}

// TestARestoreOfACopySavedWithNoPasswordLoadsItWithAnEmptyOne is a job from
// before launch-safety spec T12: its copy was saved with no password, and it
// holds none, nor do settings. The password="" argument is not optional, even
// for a copy with no password: RouterOS refuses outright without it
// ("missing value(s) of argument(s) password" — one more
// rig-found fix).
func TestARestoreOfACopySavedWithNoPasswordLoadsItWithAnEmptyOne(t *testing.T) {
	ctx := context.Background()
	j, srv, res := failedTakeover(t)
	job := lastJob(t, j)
	job.Creds.BackupPassword = ""
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	if want := `/system/backup load name=` + res.Backup + ` password=""`; !ranOn(srv, want) {
		t.Fatalf("the router was never asked to load the backup as %s", want)
	}
	waitForFinish(t, j, StateRestored)
}

// TestARestoreAfterTheHandOverLoadsTheCopyWithThePasswordInSettings is a job
// retried after an earlier run reached step 8 (launch-safety spec T12): that
// run kept the copy's password as render.backup_password and ended without
// it, so the retry's Review had none to carry over, and its run failed after
// the reset. "Put back what you had" loads the same copy with the password
// settings hold.
func TestARestoreAfterTheHandOverLoadsTheCopyWithThePasswordInSettings(t *testing.T) {
	ctx := context.Background()
	j, srv, res := failedTakeover(t)
	_, password := savedBackup(t, srv)
	if err := j.cfg.Store.Settings.SetSecret(ctx, "render.backup_password", password); err != nil {
		t.Fatal(err)
	}
	job := lastJob(t, j)
	job.Creds.BackupPassword = ""
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	if want := `/system/backup load name=` + res.Backup + ` password=` + routeros.Quote(password); !ranOn(srv, want) {
		t.Fatal("the router was never asked to load the backup with the password settings hold")
	}
	waitForFinish(t, j, StateRestored)
}

func TestARestoreThatDidNotTakeEndsFailedWithTheCredentialsKept(t *testing.T) {
	// The load command went out and the router carried on answering as the
	// half-finished take-over: same identity, same amberwall user. That is a
	// restore that did NOT happen, and calling it "restored" would end the job
	// and delete the only credentials that can still reach a router which is
	// exactly as broken as it was.
	ctx := context.Background()
	j, _, _ := failedTakeover(t) // its console never stops answering as amberwall
	sealed := lastJob(t, j).Creds
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassPartial {
		t.Errorf("classification = %q, want the one it had", st.Classification)
	}
	job := lastJob(t, j)
	host := restoreTarget(&job)
	want := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took." +
		` The router at ` + host + ` answered as "amberwall-router", not "home-router".`
	if got := lastMessage(st); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	if got := lastJob(t, j).Creds; got != sealed {
		t.Error("an unconfirmed restore must keep the credentials the next recovery signs in with")
	}
}

func TestRestoreNeedsTheAdminPasswordAndSaysSo(t *testing.T) {
	// The job dropped the typed password when it ended, and only that password
	// can confirm a restore. Refuse, and tell the wizard to ask.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", ""); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("restore = %v, want ErrNeedPassword", err)
	}
	if st, _ := j.Status(ctx); !st.NeedsPassword {
		t.Error("the wizard needs to know to ask for it")
	}
	// Nothing was sent to the router: a refusal is not a half-done restore.
	if ranOnPrefix(srv, "/system/backup load") {
		t.Fatal("a refused restore must not have touched the router")
	}
	// And supplying it lets the same restore through.
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
}

func TestRestoreLooksForTheRouterWhereItWasBeforeAmberwall(t *testing.T) {
	// A restored router comes back on the address it had before the take-over,
	// never on the gateway the new configuration would have given it — and the
	// job that has to find it there has, by then, no wizard session left to
	// remember where that was. The row does.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	// Beside the router, on its WAN side: the router is looked for where the
	// wizard found it before the backup loads too (launch-safety spec T1).
	onSide(t, j.cfg.Store, sideWAN)
	job := lastJob(t, j)
	if job.RouterHost != srv.Addr {
		t.Fatalf("router host = %q, want the address the wizard signed in to (%q)", job.RouterHost, srv.Addr)
	}
	if job.RouterUser != "admin" {
		t.Errorf("router user = %q", job.RouterUser)
	}
	putBack(srv)
	dialedBefore := len(j.dialedHostsForTest())
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
	for _, host := range j.dialedHostsForTest()[dialedBefore:] {
		if host != job.RouterHost {
			t.Errorf("dialled %q, want the pre-Amberwall address %q (gateway is %q)",
				host, job.RouterHost, job.Gateway)
		}
	}
}

func TestPutBackLoadsTheBackupWhereTheRouterIsLookedFor(t *testing.T) {
	// "Put back what you had" signs in with the key where the router is
	// looked for after the reset, which from the router's own network is the
	// gateway (launch-safety spec T1), and loads the backup there. Then it
	// waits for the router where it was before Amberwall, as before.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	onSide(t, j.cfg.Store, sideLAN)
	job := lastJob(t, j)
	putBack(srv)
	before := len(j.dialedHostsForTest())
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
	got := j.dialedHostsForTest()[before:]
	if len(got) < 2 || got[0] != job.Gateway {
		t.Fatalf("dialled %v, want the backup loaded over a session at the gateway, %s", got, job.Gateway)
	}
	for _, host := range got[1:] {
		if host != job.RouterHost {
			t.Errorf("after the load dialled %q, want the pre-Amberwall address %s (all: %v)", host, job.RouterHost, got)
		}
	}
}

func TestRestoreIsRefusedOnAJobThatNeverTouchedTheRouter(t *testing.T) {
	// Nothing was ever sent to this router, so there is nothing to undo, and
	// loading a backup over it would be the first thing Amberwall ever did to
	// the device — exactly the surprise design decision D4 exists to prevent.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	srv.SCPError = "no such file" // the snapshot download fails, so no copy is held
	j, _ := testJob(t, ax3Fake(), srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if _, err := j.Review(ctx, "ajay", ""); err == nil {
		t.Fatal("expected the snapshot to fail")
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); !errors.Is(err, ErrWrongState) {
		t.Fatalf("restore = %v, want ErrWrongState", err)
	}
	// "Try again" is what that screen offers instead, and it still works.
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "check", ""); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreIsRefusedWithNoBackup(t *testing.T) {
	// The guard for a row that says the reset went out but names no copy: a
	// corrupt job rather than one the wizard can make, and a button that cannot
	// work is worse than no button.
	ctx := context.Background()
	j, _, _ := failedTakeover(t)
	job := lastJob(t, j)
	job.RouterBackup = ""
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("restore = %v, want ErrNoBackup", err)
	}
}

func TestRetryReRunsFromStepThreeWithTheSameIntent(t *testing.T) {
	ctx := context.Background()
	j, srv, res := failedTakeover(t)
	firstCreds := lastJob(t, j).Creds
	firstKey, _ := srv.File(SSHPublicKeyName)
	srv.Exec = routerConsoleExec(srv) // the console answers normally again
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	after, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != StateReviewed {
		t.Fatalf("state = %q, want reviewed — retry re-runs render/upload/dry-run, not the reset", after.State)
	}
	if after.Classification != "" || after.Error != "" {
		t.Errorf("a retry clears the previous failure: %q %q", after.Classification, after.Error)
	}
	// The before-Amberwall copy is NOT retaken: the router is no longer in the
	// state that copy describes, and overwriting it would destroy the only way
	// back.
	if snap := mustSnapshot(t, j); snap.RouterBackup != res.Backup {
		t.Errorf("router backup = %q, want the original %q", snap.RouterBackup, res.Backup)
	}
	// Everything step 3 makes is made again. The previous script is still in
	// the router's file store with the previous secrets in it, so nothing is
	// reused. Nothing here prints a credential: what is asserted is that they
	// changed and are present, never what they are.
	next := lastJob(t, j).Creds
	if next == firstCreds {
		t.Error("a retry must generate a fresh set, not reuse the one the failed attempt leaked")
	}
	if next.SSHPrivateKeyPEM == "" || next.ServicePassword == "" || next.AdminPassword == "" {
		t.Error("the new set must be sealed into the job row too")
	}
	if pub, ok := srv.File(SSHPublicKeyName); !ok || string(pub) == string(firstKey) {
		t.Error("a retry must re-upload the new public key: the reset consumed the old one")
	}
	// All but the backup's password (launch-safety spec T12): the copy is
	// the one the first attempt saved, and it is locked with that one.
	if next.BackupPassword == "" || next.BackupPassword != firstCreds.BackupPassword {
		t.Error("a retry must keep the password the copy it reuses was saved with")
	}
}

func TestRetryNeedsTheAdminPasswordAgainWhenTheServiceUserDoesNotAnswer(t *testing.T) {
	// factory-defaults: admin has the label password, amberwall does not exist,
	// and this process no longer holds the password the user typed (a restart,
	// or the job simply having ended).
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, _ := reviewedJobWith(t, restFailsAsAmberwall)
	srv.Exec = factoryDefaultsConsole()
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	if st := waitForFinish(t, j, StateFailed); st.Classification != ClassFactoryDefaults {
		t.Fatalf("classification = %q, want factory-defaults first", st.Classification)
	}
	j.forgetAdminPasswordForTest()
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("retry = %v, want ErrNeedPassword", err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.NeedsPassword {
		t.Error("the wizard needs to know to ask for it")
	}
	// A refusal leaves the job exactly where it was: nothing was sent to the
	// router and nothing was written down.
	if lastJob(t, j).State != string(StateFailed) {
		t.Error("a refused retry must not have moved the job")
	}
	// Supplying it — the recover route's own password field — lets it through.
	srv.Exec = routerConsoleExec(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", "pw"); err != nil {
		t.Fatalf("retry after re-authenticating: %v", err)
	}
	if st, _ := j.Status(ctx); st.State != StateReviewed {
		t.Errorf("state = %q, want reviewed", st.State)
	}
}

func TestTryAgainSignsInWhereTheKeyAnswered(t *testing.T) {
	// Try again asks every address with the key before it claims the job, and
	// the review it hands over to signs in where the key answered
	// (launch-safety spec T1). Here the side is unknown and nothing answers at
	// the gateway, so that is where the wizard found the router.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	// Unknown side, as the test's premise needs: the router is looked for at
	// the gateway first, then where the wizard found it (launch-safety spec T1).
	onSide(t, j.cfg.Store, "")
	srv.Exec = routerConsoleExec(srv) // the console answers normally again
	job := lastJob(t, j)
	silentAt(job.Gateway)(&j.cfg)
	before := len(j.dialedHostsForTest())
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	if st, _ := j.Status(ctx); st.State != StateReviewed {
		t.Fatalf("state = %q, want reviewed", st.State)
	}
	// The gateway, then where the key answered, then the review, there and
	// nowhere else.
	got := j.dialedHostsForTest()[before:]
	if len(got) < 3 || got[0] != job.Gateway || got[1] != job.RouterHost {
		t.Fatalf("dialled %v, want %s, then %s, then the review", got, job.Gateway, job.RouterHost)
	}
	for _, host := range got[2:] {
		if host != job.RouterHost {
			t.Errorf("the review dialled %q, want only %s, where the key answered (all: %v)", host, job.RouterHost, got)
		}
	}
	// And what it signs in with is the row's previous set, at the same
	// address, so a process that restarts signs in where this one does. The
	// copy's password stays with the job's own set.
	kept := lastJob(t, j)
	if armed, _ := j.signIn(); kept.Previous.SSHPrivateKeyPEM != string(armed.PrivateKey) || kept.PreviousHost != armed.Host {
		t.Errorf("the row keeps the previous set at %q and the review signs in at %q; want the same set at the same address",
			kept.PreviousHost, armed.Host)
	}
	if kept.Previous.BackupPassword != "" {
		t.Error("the previous set holds the copy's password")
	}
}

func TestTryAgainArmsTheFirstAddressWhenTheKeyAnswersNowhere(t *testing.T) {
	// When the key answers nowhere, the review is armed with it at the first
	// address the router is looked for at, which for a side preflight could
	// not read is the gateway (launch-safety spec T1). Nothing answers there
	// either, so the review fails.
	ctx := context.Background()
	j, _, _ := failedTakeover(t)
	// Unknown side, as the test's premise needs: the first address the router
	// is looked for at is the gateway (launch-safety spec T1).
	onSide(t, j.cfg.Store, "")
	job := lastJob(t, j)
	j.cfg.DialSSH = silentDial
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err == nil {
		t.Fatal("a review that reaches nothing must fail")
	}
	got, ok := j.signIn()
	if !ok || got.Host != job.Gateway || got.User != serviceUser || len(got.PrivateKey) == 0 || got.Password != "" {
		t.Errorf("armed %s at %s, with a key %v and a password %v; want the sealed key at the gateway, %s",
			got.User, got.Host, len(got.PrivateKey) > 0, got.Password != "", job.Gateway)
	}
	// The row keeps the same set at the same address.
	if kept := lastJob(t, j); kept.Previous.SSHPrivateKeyPEM != string(got.PrivateKey) || kept.PreviousHost != got.Host {
		t.Errorf("the row keeps the previous set at %q and %q is armed; want the same set at the same address",
			kept.PreviousHost, got.Host)
	}
}

func TestTryAgainAsksTheRouterBeforeItTakesTheJob(t *testing.T) {
	// Each dial can take a ProbeTimeout, so Try again asks where the key
	// answers before it takes opMu, and nothing that needs the lock waits on
	// the network meanwhile (launch-safety spec T1).
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	srv.Exec = routerConsoleExec(srv)
	var asked, free atomic.Bool
	dial := j.cfg.DialSSH
	j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		if asked.CompareAndSwap(false, true) && j.opMu.TryLock() {
			j.opMu.Unlock()
			free.Store(true)
		}
		return dial(ctx, sc)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	if !asked.Load() || !free.Load() {
		t.Error("Try again's first dial ran while opMu was held")
	}
}

// TestARestartAfterTryAgainStillSignsInWithThePreviousSet: a retry's review
// makes a new set the router has not seen yet, and until the reset the job
// signs in with the set its row keeps as the previous set. Amberwall
// restarting between the review and Set up my router loses the copy in
// memory, not the row's, so the set-up runs with no password, and the reset
// reaches the router signed in with the key from before the retry.
func TestARestartAfterTryAgainStillSignsInWithThePreviousSet(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	first := lastJob(t, j).Creds
	var resetWith atomic.Value
	inner := routerConsoleExec(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			resetWith.Store(srv.OfferedKey)
		}
		return inner(cmd)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	restarted := New(j.cfg)
	if err := restarted.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatalf("Set up my router after a restart = %v, want it to run with the previous set", err)
	}
	waitForFinish(t, restarted, StateFailed)
	offered, _ := resetWith.Load().(string)
	if !sameKey(offered, first.SSHPublicKey) {
		t.Errorf("the reset went out signed in with %q, want the key from before the retry", offered)
	}
	if !lastJob(t, restarted).Previous.Empty() {
		t.Error("the new key signed in after the reset, so the previous set must be gone from the row")
	}
}

// TestARefusedResetAfterTryAgainKeepsTheSetTheRouterTakes: on a router an
// earlier attempt cleared, this attempt failing before its reset is not
// "nothing changed". The router is as the last attempt left it and takes only
// the key from before the retry, so it is asked with that key: the job keeps
// the set the router takes, the set-up file comes off over it, and Try again
// needs no password. A refused reset is one such failure, and a row that
// cannot be read before the reset is the other.
func TestARefusedResetAfterTryAgainKeepsTheSetTheRouterTakes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		refuse bool // the router refuses the reset; otherwise the row cannot be read
	}{
		{"the router refuses the reset", true},
		{"the rendered set cannot be read", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, srv, _ := failedTakeover(t)
			first := lastJob(t, j).Creds
			takesOnly(t, first.SSHPrivateKeyPEM)(&j.cfg)
			var confirmed atomic.Bool
			var removedWith atomic.Value
			inner := routerConsoleExec(srv)
			srv.Exec = func(cmd string) (string, int) {
				switch {
				case cmd == removeSetUpFile && confirmed.Load():
					removedWith.Store(srv.OfferedKey)
				case strings.HasPrefix(cmd, "/system reset-configuration") && tc.refuse:
					return "bad parameter run-after-reset\n", 0
				}
				return inner(cmd)
			}
			if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
				t.Fatal(err)
			}
			if !tc.refuse {
				job := mustActive(t, j)
				job.Rendered = []byte("{not json")
				if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
					t.Fatal(err)
				}
			}
			confirmed.Store(true)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			st := waitForFinish(t, j, StateFailed)
			if st.Classification == ClassNothingChanged {
				t.Error("a router an earlier attempt cleared is called unchanged")
			}
			const want = "The router didn't restart this time, so it is still as the last attempt left it."
			if st.Error != want {
				t.Errorf("the wizard shows %q, want %q", st.Error, want)
			}
			if lastJob(t, j).Creds.SSHPrivateKeyPEM != first.SSHPrivateKeyPEM {
				t.Error("the job does not hold the set the router takes")
			}
			offered, _ := removedWith.Load().(string)
			if !sameKey(offered, first.SSHPublicKey) {
				t.Errorf("the set-up file came off signed in with %q, want the key from before the retry", offered)
			}
			if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
				t.Errorf("Try again after that = %v, want it to need no password", err)
			}
		})
	}
}

// TestTheNewKeySigningInDeletesThePreviousSet: the wait signing in with this
// attempt's key is the router taking the new set, so the previous set goes, in
// the same write that says the router is back.
func TestTheNewKeySigningInDeletesThePreviousSet(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	holdingBothSets(t, j.cfg.Store, lastJob(t, j).RouterHost)
	var mu sync.Mutex
	var held []bool // at each write whose last message is the wait's "ok"
	j.cfg.Store.Takeover.WriteHook = func() {
		job, ok, err := j.cfg.Store.Takeover.Latest(ctx)
		if err != nil || !ok {
			return
		}
		var list []Progress
		if json.Unmarshal(job.Messages, &list) != nil || len(list) == 0 {
			return
		}
		if last := list[len(list)-1]; last.Step == StepWait && last.Status == "ok" {
			mu.Lock()
			held = append(held, !job.Previous.Empty())
			mu.Unlock()
		}
	}
	defer func() { j.cfg.Store.Takeover.WriteHook = nil }()
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	mu.Lock()
	defer mu.Unlock()
	if len(held) == 0 {
		t.Fatal("no write said the router is back, so this test proved nothing")
	}
	if held[0] {
		t.Error("the write that says the router is back still holds the previous set")
	}
}

// TestANotVouchedRouterDeletesThePreviousSet: a router that names another
// certificate has signed in with this attempt's key first, so it has taken the
// new set, and the previous set goes with the refusal.
func TestANotVouchedRouterDeletesThePreviousSet(t *testing.T) {
	ctx := context.Background()
	rec := &vouchRecorder{}
	j, srv, _ := reviewedJobWith(t, rec.wire(testRESTFingerprint))
	srv.Exec = rec.answering(afterResetConsole(srv), func(int) (string, int) { return vouches(otherRESTFingerprint) })
	holdingBothSets(t, j.cfg.Store, lastJob(t, j).RouterHost)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	if st := waitForFinish(t, j, StateFailed); st.Classification != ClassNotVouched {
		t.Fatalf("classification = %q, want not-vouched", st.Classification)
	}
	if !lastJob(t, j).Previous.Empty() {
		t.Error("the router took the new key before it named another certificate, so the previous set must be gone")
	}
}

// TestEveryAddressRefusingThePreviousSetDropsIt: Check again asks with the
// job's set, then with the previous set where it last signed in and then at
// the other addresses, each address once. A previous set every address
// refuses signs in nowhere, so it goes. One that met no answer stays: a router
// that says nothing has said nothing about it. Only both sets refused
// everywhere is a router on factory defaults.
func TestEveryAddressRefusingThePreviousSetDropsIt(t *testing.T) {
	ctx := context.Background()
	silent := func(*testing.T) func(context.Context, routeros.SSHConfig) (*routeros.SSH, error) {
		return silentDial
	}
	for _, tc := range []struct {
		name              string
		current, previous func(*testing.T) func(context.Context, routeros.SSHConfig) (*routeros.SSH, error)
		class             Classification
		kept              bool
	}{
		{"both sets refused", refusingAt, refusingAt, ClassFactoryDefaults, false},
		{"the job's set refused, the previous set met no answer", refusingAt, silent, ClassUnreachable, true},
		{"the job's set met no answer, the previous set refused", silent, refusingAt, ClassUnreachable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, _, _ := failedTakeover(t)
			// Unknown side, as the test's premise needs: Check again tries the
			// gateway first and then where the wizard found the router (T1).
			onSide(t, j.cfg.Store, "")
			job := lastJob(t, j)
			prev := holdingBothSets(t, j.cfg.Store, job.RouterHost)
			current, previous := tc.current(t), tc.previous(t)
			j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
				if string(sc.PrivateKey) == prev.SSHPrivateKeyPEM {
					return previous(ctx, sc)
				}
				return current(ctx, sc)
			}
			before := len(j.dialedHostsForTest())
			st, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
			if err != nil {
				t.Fatal(err)
			}
			if st.Classification != tc.class {
				t.Errorf("classification = %q, want %q", st.Classification, tc.class)
			}
			if kept := !lastJob(t, j).Previous.Empty(); kept != tc.kept {
				t.Errorf("previous set kept = %v, want %v", kept, tc.kept)
			}
			want := []string{job.Gateway, job.RouterHost, job.RouterHost, job.Gateway}
			if got := j.dialedHostsForTest()[before:]; !slices.Equal(got, want) {
				t.Errorf("dialled %v, want %v", got, want)
			}
		})
	}
}

// TestARefusedPreviousSetAsksForThePasswordAgain: Try again keeps the set the
// router took last, and a review that finds it refused at every address has
// nothing left to sign in with: the set goes, from the row too, and the wizard
// asks for the admin password.
func TestARefusedPreviousSetAsksForThePasswordAgain(t *testing.T) {
	ctx := context.Background()
	j, _, _ := failedTakeover(t)
	j.cfg.DialSSH = refusingAt(t)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); !errors.Is(err, ErrNeedPassword) {
		t.Fatalf("retry = %v, want ErrNeedPassword", err)
	}
	job := lastJob(t, j)
	if State(job.State) != StateConfigured {
		t.Errorf("state = %q, want configured", job.State)
	}
	if !job.Previous.Empty() {
		t.Error("a previous set every address refused is still in the row")
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.NeedsPassword {
		t.Error("the wizard needs to know to ask for the admin password")
	}
}

// TestTryAgainWithTwoSetsAndNoAnswerIsRefused: a failed job can hold two sets,
// and when the router answers to neither, only the router could say which one
// it takes. Try again is refused before anything is written or armed, so both
// sets stay for Check again or a later Try again to decide between.
func TestTryAgainWithTwoSetsAndNoAnswerIsRefused(t *testing.T) {
	ctx := context.Background()
	j, _, _ := failedTakeover(t)
	holdingBothSets(t, j.cfg.Store, lastJob(t, j).RouterHost)
	j.cfg.DialSSH = silentDial
	before, err := j.cfg.Store.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); !errors.Is(err, ErrNotAnsweringYet) {
		t.Fatalf("retry = %v, want ErrNotAnsweringYet", err)
	}
	after, err := j.cfg.Store.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Compared and never printed: the dump holds every sealed column.
	if after != before {
		t.Error("a refused retry wrote to the store")
	}
	if _, held := j.signIn(); held {
		t.Error("a refused retry armed a sign-in")
	}
}

// TestTryAgainKeepsWhicheverSetAnswered: a failed job holding two sets keeps
// the one the router signs in with as the previous set, at the address it
// answered at, and arms it, so memory and the row agree. The previous set is
// looked for where it last signed in first, then at the addresses the router
// is looked for at. The copy's password stays with the job's own set.
func TestTryAgainKeepsWhicheverSetAnswered(t *testing.T) {
	ctx := context.Background()
	const gone = "192.0.2.10" // where the previous set last signed in; nothing answers there now
	for _, tc := range []struct {
		name     string
		previous bool // the router takes the previous set, not the job's
	}{
		{"the router takes the job's set", false},
		{"the router takes the previous set", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, srv, _ := failedTakeover(t)
			// Unknown side, as the test's premise needs: the router is looked
			// for at the gateway first (launch-safety spec T1).
			onSide(t, j.cfg.Store, "")
			srv.Exec = routerConsoleExec(srv)
			job := lastJob(t, j)
			prev := holdingBothSets(t, j.cfg.Store, gone)
			want := job.Creds
			if tc.previous {
				want = prev
			}
			takesOnly(t, want.SSHPrivateKeyPEM)(&j.cfg)
			silentAt(gone)(&j.cfg)
			before := len(j.dialedHostsForTest())
			if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
				t.Fatal(err)
			}
			kept := lastJob(t, j)
			if kept.Previous.SSHPrivateKeyPEM != want.SSHPrivateKeyPEM {
				t.Error("the previous set is not the set the router signed in with")
			}
			if kept.PreviousHost != job.Gateway {
				t.Errorf("previous host = %q, want %q, where it signed in", kept.PreviousHost, job.Gateway)
			}
			if kept.Previous.BackupPassword != "" {
				t.Error("the previous set holds the copy's password; it stays with the job's set alone")
			}
			armed, ok := j.signIn()
			if !ok || string(armed.PrivateKey) != kept.Previous.SSHPrivateKeyPEM || armed.Host != kept.PreviousHost {
				t.Errorf("armed a key at %q (held %v), want the previous set's key at %q", armed.Host, ok, kept.PreviousHost)
			}
			if tc.previous {
				got := j.dialedHostsForTest()[before:]
				want := []string{job.Gateway, job.RouterHost, gone, job.Gateway}
				if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
					t.Errorf("dialled %v, want it to start %v", got, want)
				}
			}
		})
	}
}

// TestAReviewAfterARestartSignsInWithThePreviousSet: Amberwall restarting after
// Try again stood a set-up back up leaves it nothing in memory to sign in
// with, and the set the row keeps is enough: the wizard asks for no password,
// and Check it again's review signs in with the key from before the retry. A
// router that says nothing at either address leaves the set in the row.
func TestAReviewAfterARestartSignsInWithThePreviousSet(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	first := lastJob(t, j).Creds
	srv.Exec = routerConsoleExec(srv)
	// Unknown side, as the test's premise needs: the retry signs in at the
	// gateway first and the review tries both addresses (launch-safety spec T1).
	onSide(t, j.cfg.Store, "")
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	job := lastJob(t, j)
	restarted := New(j.cfg)
	restarted.cfg.DialSSH = silentDial
	st, err := restarted.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NeedsPassword {
		t.Error("a restarted Amberwall asks for the admin password, though the row keeps a set the router takes")
	}
	wantErr := "takeover: the router is not answering at " + job.Gateway + ", " + job.RouterHost
	if _, err := restarted.Review(ctx, "ajay", ""); err == nil || err.Error() != wantErr {
		t.Fatalf("review with nothing answering = %v, want %q", err, wantErr)
	}
	if lastJob(t, restarted).Previous.SSHPrivateKeyPEM != first.SSHPrivateKeyPEM {
		t.Fatal("a router that said nothing cost the row its previous set")
	}
	restarted.cfg.DialSSH = j.cfg.DialSSH
	takesOnly(t, first.SSHPrivateKeyPEM)(&restarted.cfg)
	if _, err := restarted.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("review over the previous set = %v", err)
	}
	if !sameKey(srv.OfferedKey, first.SSHPublicKey) {
		t.Errorf("the review signed in with %q, want the key from before the retry", srv.OfferedKey)
	}
}

// TestPutBackSignsInWithWhicheverSetTheRouterTakes: Put back what you had asks
// with the job's set and then with the previous set, so a router that takes
// only the key from before the retry is put back all the same, with the
// password the copy was saved with.
func TestPutBackSignsInWithWhicheverSetTheRouterTakes(t *testing.T) {
	ctx := context.Background()
	j, srv, res := failedTakeover(t)
	prev := holdingBothSets(t, j.cfg.Store, lastJob(t, j).RouterHost)
	takesOnly(t, prev.SSHPrivateKeyPEM)(&j.cfg)
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	_, password := savedBackup(t, srv)
	if !ranOn(srv, `/system/backup load name=`+res.Backup+` password=`+routeros.Quote(password)) {
		t.Fatal("the router was never asked to load the copy with the password it was saved with")
	}
	waitForFinish(t, j, StateRestored)
}

// TestPutBackNeedsOnlyTheKeyOnceAdminHasAmberwallsPassword: the take-over
// script sets admin's password straight after the service user's key, so a
// router whose script stopped part-way holds an admin password the household
// never typed. This router takes only the key until the copy loads. Put back
// what you had still reaches it with the service key, and only the router
// the copy put back, with the household's own admin password again, is asked
// for the password they typed.
func TestPutBackNeedsOnlyTheKeyOnceAdminHasAmberwallsPassword(t *testing.T) {
	ctx := context.Background()
	j, srv, res := failedTakeover(t)
	putBack(srv)
	loading := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/system/backup load") {
			srv.SetKeyOnly(false)
		}
		return loading(cmd)
	}
	srv.SetKeyOnly(true)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	_, password := savedBackup(t, srv)
	if !ranOn(srv, `/system/backup load name=`+res.Backup+` password=`+routeros.Quote(password)) {
		t.Fatal("the router was never asked to load the copy with the password it was saved with")
	}
	waitForFinish(t, j, StateRestored)
}

// TestTryAgainNeedsOnlyTheKeyOnceAdminHasAmberwallsPassword: Try again on a
// router whose script stopped part-way signs in with the key the failed
// attempt left there, even when the household types the admin password
// again, so the admin password the script set straight after that key is in
// nobody's way.
func TestTryAgainNeedsOnlyTheKeyOnceAdminHasAmberwallsPassword(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	first := lastJob(t, j).Creds
	srv.Exec = routerConsoleExec(srv) // the console answers normally again
	srv.SetKeyOnly(true)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", "pw"); err != nil {
		t.Fatal(err)
	}
	if st, _ := j.Status(ctx); st.State != StateReviewed {
		t.Fatalf("state = %q, want reviewed", st.State)
	}
	if !sameKey(srv.OfferedKey, first.SSHPublicKey) {
		t.Errorf("the review signed in with %q, want the key the failed attempt left", srv.OfferedKey)
	}
}

func TestCheckReclassifiesAndChangesNothingButTheSetUpFile(t *testing.T) {
	// "Check again" on the unreachable screen: re-probe, re-classify, and
	// change nothing but the set-up file. A router that came back while the
	// user was reading the screen stops being unreachable, and loses the file
	// (launch-safety spec T3).
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, _ := reviewedJobWith(t, restFailsAsAmberwall)
	inner := routerConsoleExec(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			srv.Close()
			return "", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	first := waitForFinish(t, j, StateFailed)
	if first.Classification != ClassUnreachable {
		t.Fatalf("classification = %q, want unreachable first", first.Classification)
	}
	if !strings.Contains(first.Error, ReconnectWait.String()) {
		t.Errorf("error = %q, want step 5 to say how long it waited", first.Error)
	}
	// A re-check on a router that is still not answering makes one dial, and
	// must not claim the five minutes step 5 spent: the user pressed a button
	// and got an answer straight back.
	again, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
	if err != nil {
		t.Fatal(err)
	}
	if again.Classification != ClassUnreachable {
		t.Fatalf("classification = %q, want unreachable still", again.Classification)
	}
	if strings.Contains(again.Error, ReconnectWait.String()) {
		t.Errorf("error = %q, want it not to claim a wait it never made", again.Error)
	}
	// The router answers again, but only over SSH — the partial state.
	revived, _ := routerConsole(t)
	revived.Exec = partialTakeoverConsole(revived)
	j.redirectSSHForTest(revived)
	before := len(srv.Commands())
	st, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
	if err != nil {
		t.Fatal(err)
	}

	if st.Classification != ClassPartial {
		t.Fatalf("classification = %q (%q)", st.Classification, st.Error)
	}
	if !strings.Contains(st.Error, "line 134") {
		t.Errorf("error = %q, want the router's own account of where it stopped", st.Error)
	}
	// A re-check reads and re-reads, and its one write is taking the set-up
	// file off the router it signed in to.
	if len(srv.Commands()) != before {
		t.Error("a re-check must not run anything new on the router it had given up on")
	}
	if state := lastJob(t, j).State; State(state) != StateFailed {
		t.Errorf("state = %q, want the job left where it was: a router that came back is not a take-over that worked", state)
	}
	removed := false
	for _, cmd := range revived.Commands() {
		if cmd == removeSetUpFile {
			removed = true
			continue
		}
		if !strings.HasPrefix(cmd, "/log print") && !strings.Contains(cmd, "print") {
			t.Errorf("a re-check ran %q on the router; it may only read, and take the set-up file off", cmd)
		}
	}
	if !removed {
		t.Error("the router came back, so Check again must take the set-up file off it")
	}
}

func TestFinishSettingUpRunsEveryStepAfterTheReset(t *testing.T) {
	// "Finish setting up" (launch-safety spec T1) on a take-over that stopped
	// at verify, on a router that ran every line of the script: the job
	// carries on from the wait, as a resumed take-over does, and the router
	// is never reset again. The row is written as the store holds it: failed
	// at verify, unchecked, its sentence the check that failed.
	ctx := context.Background()
	st := storeWithJob(t, StepVerify, StateFailed)
	job := jobIn(t, st)
	job.Classification, job.Error = "unchecked", "addresses are being handed out"
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j := jobOverWithSSH(t, st, srv)
	got, err := j.Recover(ctx, "ajay", currentID(t, j), "finish", "")
	if err != nil {
		t.Fatalf("Finish setting up = %v", err)
	}
	if got.State != StateRunning || got.Step != StepWait {
		t.Errorf("Finish setting up answered %s at %s, want running at the wait", got.State, got.Step)
	}
	done := waitForFinish(t, j, StateDone)
	var ended []Step
	for _, p := range done.Messages {
		if p.Status == "ok" {
			ended = append(ended, p.Step)
		}
	}
	if want := []Step{StepWait, StepVerify, StepCleanup, StepRecord, StepAudit}; !slices.Equal(ended, want) {
		t.Errorf("the steps that ended ok = %v, want %v", ended, want)
	}
	if ranOnPrefix(srv, "/system reset-configuration") {
		t.Errorf("Finish setting up reset the router; it ran %v", srv.Commands())
	}
	if done.Classification != "" || done.Error != "" {
		t.Errorf("a take-over that worked still says %q (%q)", done.Classification, done.Error)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || v.Source != "takeover" || v.ID != 1 {
		t.Fatalf("current version = %d %s, %v %v; want the take-over saved as change 1", v.ID, v.Source, ok, err)
	}
	if !jobIn(t, st).Creds.Empty() {
		t.Error("a finished job must not keep a second copy of the router's credentials")
	}
}

func TestFinishSettingUpIsRefusedUnlessTheJobIsAFailedUncheckedOne(t *testing.T) {
	// Carrying on from the wait is right only for a router that ran every
	// line of the script (launch-safety spec T1). Every other job is refused
	// before anything is dialled, and its row stays as it was. The first two
	// rows each change one half of the rule alone.
	ctx := context.Background()
	for _, tc := range []struct {
		state State
		class Classification
	}{
		{StateRunning, ClassUnchecked},
		{StateFailed, ClassPartial},
		{StateDone, ClassUnchecked},
		{StateFailed, ClassUnreachable},
		{StateFailed, ClassFactoryDefaults},
		{StateFailed, ClassNothingChanged},
		{StateFailed, ClassNotVouched},
		{StateRestored, ClassRestored},
	} {
		st := storeWithJob(t, StepVerify, tc.state)
		job := jobIn(t, st)
		job.Classification, job.Error = string(tc.class), "addresses are being handed out"
		if _, err := st.Takeover.Put(ctx, job); err != nil {
			t.Fatal(err)
		}
		j := jobOver(t, st)
		if _, err := j.Recover(ctx, "ajay", currentID(t, j), "finish", ""); !errors.Is(err, ErrWrongState) {
			t.Errorf("%s %s: Finish setting up = %v, want ErrWrongState", tc.state, tc.class, err)
		}
		if dialled := j.dialedHostsForTest(); len(dialled) != 0 {
			t.Errorf("%s %s: a refused Finish setting up dialled %v", tc.state, tc.class, dialled)
		}
		if got := jobIn(t, st); got.State != job.State || got.Classification != job.Classification || got.Error != job.Error {
			t.Errorf("%s %s: the row became %s %s (%q)", tc.state, tc.class, got.State, got.Classification, got.Error)
		}
	}
}

func TestFinishSettingUpRereadsTheJobUnderTheLock(t *testing.T) {
	// The check-then-act Finish setting up makes atomically, as Try again
	// and Put back what you had make theirs. Recover reads the row once and
	// hands it on; by the time the claim is made a retry may have taken the
	// job. Reading it again under opMu is what stops this taking the apply
	// lock and carrying on a take-over somebody else now holds.
	ctx := context.Background()
	st := storeWithUncheckedJob(t)
	j := jobOver(t, st)
	stale := jobIn(t, st) // the row as Recover saw it
	claimed := stale
	claimed.State = string(StateRunning)
	if _, err := st.Takeover.Put(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	if _, err := j.finishSetup(ctx, "ajay", stale); !errors.Is(err, ErrWrongState) {
		t.Fatalf("finish = %v, want ErrWrongState: the row moved under it", err)
	}
	if j.cfg.Manager.ApplyState().Running {
		t.Error("a refused Finish setting up must not hold the apply lock")
	}
	if got := jobIn(t, st).State; State(got) != StateRunning {
		t.Fatalf("state = %q, want the job left to whoever claimed it", got)
	}
}

func TestFinishSettingUpHoldsTheApplyLock(t *testing.T) {
	// Finish setting up talks to the router for as long as the wait, the
	// checks and the record take, and an apply must not start beside it
	// (launch-safety spec T1). The router holds the first command it is
	// asked, so everything here is looked at while the job is in the wait.
	//
	// The key is armed where it signed in. Nothing answers at the gateway
	// here, so that is the router's own address, not the first address the
	// router is looked for at.
	ctx := context.Background()
	st := storeWithUncheckedJob(t)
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
	job := jobIn(t, st)
	silentAt(job.Gateway)(&j.cfg)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "finish", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("Finish setting up never reached the router")
	}
	if msg := j.cfg.Manager.ApplyState().Progress.Message; msg != "finishing the set-up" {
		t.Errorf("the apply lock is held for %q, want %q", msg, "finishing the set-up")
	}
	if err := j.cfg.Manager.StartApply(ctx, "ajay", "", false); !errors.Is(err, reconcile.ErrApplyInProgress) {
		t.Errorf("StartApply beside Finish setting up = %v", err)
	}
	if cfg, held := j.signIn(); !held || cfg.User != serviceUser || len(cfg.PrivateKey) == 0 || cfg.Host != job.RouterHost {
		t.Errorf("armed %q at %q (key %t), want the service key at %s, where it signed in",
			cfg.User, cfg.Host, len(cfg.PrivateKey) > 0, job.RouterHost)
	}
	close(release)
	waitForFinish(t, j, StateDone)
	if err := j.cfg.Manager.StartApply(ctx, "ajay", "", false); errors.Is(err, reconcile.ErrApplyInProgress) {
		t.Error("the lock must be released when Finish setting up ends")
	}
}

func TestAFailedVerifyWhoseRouterThenPassesEndsDoneAfterFinish(t *testing.T) {
	// The case Finish setting up exists for (launch-safety spec T1): the
	// router ran every line of the script, and a check failed only because
	// something on it was not ready yet. The job ends failed and unchecked,
	// and keeps the words of the check that failed. Once the router passes,
	// Finish setting up carries the same job on to done, and the router is
	// reset once, by Confirm.
	ctx := context.Background()
	f := takenOverFake()
	f.Tables["ip/dhcp-server"] = []routeros.Object{}
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) { return f, nil }
	})
	adminWasOn(t, j.cfg.Store)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	failed := waitForFinish(t, j, StateFailed)
	if failed.Classification != ClassUnchecked || !strings.Contains(failed.Error, "addresses are being handed out") {
		t.Fatalf("the take-over ended %q (%q), want unchecked with the check that failed",
			failed.Classification, failed.Error)
	}
	if _, err := f.Add(ctx, "ip/dhcp-server", map[string]string{"name": "aw-dhcp-main", "disabled": "false"}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "finish", ""); err != nil {
		t.Fatal(err)
	}
	done := waitForFinish(t, j, StateDone)
	if done.Classification != "" || done.Error != "" {
		t.Errorf("a take-over that worked still says %q (%q)", done.Classification, done.Error)
	}
	resets := 0
	for _, cmd := range srv.Commands() {
		if cmd == ResetCommand {
			resets++
		}
	}
	if resets != 1 {
		t.Errorf("the router was reset %d times, want once, by Confirm", resets)
	}
	if v, ok, err := j.cfg.Store.Versions.Current(ctx); err != nil || !ok || v.Source != "takeover" {
		t.Errorf("current version = %s, %v %v; want the take-over saved", v.Source, ok, err)
	}
}

// heldAddressRead is a router check 3 is waiting on: its second read of
// /ip/address closes asked and answers once release is closed, so a test can
// look at the job between two of check 3's reads.
type heldAddressRead struct {
	*routeros.Fake
	reads          atomic.Int64
	asked, release chan struct{}
}

func (c *heldAddressRead) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "ip/address" && c.reads.Add(1) == 2 {
		close(c.asked)
		<-c.release
	}
	return c.Fake.Print(ctx, path, opts)
}

func TestAnInternetAddressAfterTheWaitEndsDoneAfterFinish(t *testing.T) {
	// Launch-safety spec T5's late connection. Check 3 waits for the internet
	// address with the job at step verify, running, and fails when
	// WANAddressWait runs out: the job ends failed and unchecked, with the
	// check's name. An address that comes up after that still ends in Finish
	// setting up (T1), which carries the same job on to done.
	ctx := context.Background()
	shrinkAddressWait(t, 20*time.Millisecond, time.Millisecond)
	f := takenOverFake()
	f.Tables["ip/address"] = []routeros.Object{}
	router := &heldAddressRead{Fake: f, asked: make(chan struct{}), release: make(chan struct{})}
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) { return router, nil }
	})
	adminWasOn(t, j.cfg.Store)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-router.asked:
	case <-time.After(10 * time.Second):
		t.Fatal("check 3 never read the internet address a second time")
	}
	st, err := j.Status(ctx)
	close(router.release)
	if err != nil {
		t.Fatal(err)
	}
	if st.Step != StepVerify || st.State != StateRunning {
		t.Errorf("between two of check 3's reads the set-up is at step %s, %s; want verify, running", st.Step, st.State)
	}
	failed := waitForFinish(t, j, StateFailed)
	if failed.Classification != ClassUnchecked || failed.Step != StepVerify ||
		!strings.Contains(failed.Error, "the router has an internet address") {
		t.Fatalf("the take-over ended %q at %s (%q), want unchecked at verify, with the check that failed",
			failed.Classification, failed.Step, failed.Error)
	}
	if _, err := f.Add(ctx, "ip/address", map[string]string{"interface": "ether1", "address": "10.73.31.114/24"}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "finish", ""); err != nil {
		t.Fatal(err)
	}
	done := waitForFinish(t, j, StateDone)
	if done.Classification != "" || done.Error != "" {
		t.Errorf("a take-over that worked still says %q (%q)", done.Classification, done.Error)
	}
}

func TestUncheckedNeedsAllFiveConditions(t *testing.T) {
	// classify calls a router unchecked only when all five conditions of the
	// launch-safety spec's T1 hold: Amberwall's key signs in, the router does
	// not look like factory defaults, its log names no refused line, its
	// admin user reads disabled, and the preflight found admin on. The first
	// row holds all five. Each row after it changes one thing about the
	// router or the job, and the job must then be classified as something
	// else. Each row asks through "Check again", which classifies the job as
	// the store holds it: failed at verify, partial, with the check that
	// failed.
	//
	// The service password is one this router takes, so a classifier that
	// also signed in with it, as one did before T1, would get past a refused
	// key.
	ctx := context.Background()
	disabled := routerCapture(t, "chr-managed/user-print-terse-where-name=admin.txt")
	enabled := routerCapture(t, "chr/user-print-terse-where-name=admin.txt")
	refusedLine := "22:04:31 system,error,critical failure: invalid private key " +
		"(/interface/wireguard/add; line 134)\r\n"
	for _, tc := range []struct {
		name      string
		refuseKey bool              // the router refuses Amberwall's key
		answers   map[string]string // what the router answers instead, by exact command
		failAdmin bool              // the admin read ends with exit status 1
		offBefore bool              // the preflight found admin already off
		badFacts  bool              // the job's preflight facts cannot be read
		want      Classification
	}{
		{name: "every condition holds", want: ClassUnchecked},
		{name: "the key is refused", refuseKey: true, want: ClassFactoryDefaults},
		{name: "the router looks like factory defaults", answers: map[string]string{
			userListCommand: "0 X name=\"admin\" group=full\n", identityCommand: "name: " + stockIdentity + "\n"},
			want: ClassFactoryDefaults},
		{name: "the log names a refused line", answers: map[string]string{criticalLogCommand: refusedLine},
			want: ClassPartial},
		{name: "admin reads on", answers: map[string]string{adminCommand: enabled}, want: ClassPartial},
		{name: "the preflight found admin off", offBefore: true, want: ClassPartial},
		// A router that will not say counts as admin on, and a job whose
		// preflight cannot be read as admin off.
		{name: "the router lists no admin", answers: map[string]string{adminCommand: "\r\n"}, want: ClassPartial},
		{name: "the admin read fails", failAdmin: true, want: ClassPartial},
		{name: "the job's preflight facts cannot be read", badFacts: true, want: ClassPartial},
		// admin is found by its name, wherever it is in the list.
		{name: "the router lists every user", answers: map[string]string{
			adminCommand: "0 name=amberwall group=full\r\n1" + strings.TrimPrefix(disabled, "0")},
			want: ClassUnchecked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := storeWithJob(t, StepVerify, StateFailed)
			job := jobIn(t, st)
			job.Classification, job.Error = string(ClassPartial), "addresses are being handed out"
			job.Creds.ServicePassword = "pw"
			facts, err := json.Marshal(Preflight{AdminOffBefore: tc.offBefore})
			if err != nil {
				t.Fatal(err)
			}
			job.Facts = facts
			if tc.badFacts {
				job.Facts = []byte("{not json")
			}
			if _, err := st.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			srv, _ := routerConsole(t)
			srv.RejectKeys = tc.refuseKey
			inner := afterResetConsole(srv)
			answers := map[string]string{adminCommand: disabled}
			for cmd, out := range tc.answers {
				answers[cmd] = out
			}
			srv.Exec = func(cmd string) (string, int) {
				if cmd == adminCommand && tc.failAdmin {
					return "", 1
				}
				if out, ok := answers[cmd]; ok {
					return out, 0
				}
				return inner(cmd)
			}
			j := jobOverWithSSH(t, st, srv)
			got, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
			if err != nil {
				t.Fatal(err)
			}
			if got.Classification != tc.want {
				t.Errorf("classification = %q (%q), want %q", got.Classification, got.Error, tc.want)
			}
		})
	}
}

func TestCheckAgainThatFindsUncheckedClearsTheOldSentence(t *testing.T) {
	// "Check again" on a job whose router ran every line of the script. A
	// job whose wait ran out becomes unchecked, and the sentence written for
	// the unreachable panel goes with the old classification rather than
	// following the job onto the Finish panel (launch-safety spec T1).
	// classify gives unchecked no sentence of its own, so the job is left
	// with none. A job that was unchecked already keeps the words of the
	// check that stopped it: the sentence stands while the classification
	// does.
	ctx := context.Background()
	for _, tc := range []struct {
		step   Step
		class  Classification
		before string
		want   string
	}{
		{StepWait, ClassUnreachable, "The router did not come back within 5m0s.", ""},
		{StepVerify, ClassUnchecked, "addresses are being handed out", "addresses are being handed out"},
	} {
		st := storeWithJob(t, tc.step, StateFailed)
		job := jobIn(t, st)
		job.Classification, job.Error = string(tc.class), tc.before
		facts, err := json.Marshal(Preflight{AdminOffBefore: false})
		if err != nil {
			t.Fatal(err)
		}
		job.Facts = facts
		if _, err := st.Takeover.Put(ctx, job); err != nil {
			t.Fatal(err)
		}
		j := jobOver(t, st)
		got, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
		if err != nil {
			t.Fatal(err)
		}
		if got.Classification != ClassUnchecked || got.Error != tc.want {
			t.Errorf("Check again on a %s job = %q (%q), want unchecked (%q)",
				tc.class, got.Classification, got.Error, tc.want)
		}
		if row := jobIn(t, st); row.Error != tc.want {
			t.Errorf("the %s job's stored row says %q, want %q", tc.class, row.Error, tc.want)
		}
	}
}

func TestAnUncheckedJobCanStillBePutBackOrTriedAgain(t *testing.T) {
	// Finish setting up is the first way on from unchecked, not the only one
	// (launch-safety spec T1). The reset went out, so "Put back what you
	// had" can load the copy step 2 left on the router, and "Try again"
	// signs in with the sealed service key, which the router has just taken.
	job := jobIn(t, storeWithUncheckedJob(t))
	if !failedAfterReset(job) || !restorable(job) {
		t.Error("an unchecked job must offer Put back what you had")
	}
	if !retryUsesServiceCredentials(&job) {
		t.Error("Try again on an unchecked job must sign in with the service key, not ask for a password")
	}
}

func TestRecoverRejectsAnUnknownAction(t *testing.T) {
	ctx := context.Background()
	j, _, _ := failedTakeover(t)
	_, err := j.Recover(ctx, "ajay", currentID(t, j), "reboot", "")
	if !errors.Is(err, ErrUnknownAction) {
		t.Fatalf("recover = %v; only restore, retry, check and finish exist — nothing here reboots the "+
			"router unasked (design decision D4)", err)
	}
}

func TestRecoverIsRefusedWhileTheJobIsStillRunning(t *testing.T) {
	// state=running is what refuses every router-writing call for as long as
	// the job lasts, and a recovery is the loudest of them: it reboots the
	// router or sends it a new script.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	job := mustActive(t, j)
	job.State = string(StateRunning)
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"restore", "retry", "check", "finish"} {
		if _, err := j.Recover(ctx, "ajay", currentID(t, j), action, ""); !errors.Is(err, ErrWrongState) {
			t.Errorf("%s = %v, want ErrWrongState", action, err)
		}
	}
}

func TestRecoverIsRefusedForATakeoverThatWorked(t *testing.T) {
	// There is nothing to recover from, and putting the old settings back over
	// a router Amberwall is now managing would be a surprise of its own.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	for _, action := range []string{"restore", "retry", "check", "finish"} {
		if _, err := j.Recover(ctx, "ajay", currentID(t, j), action, ""); !errors.Is(err, ErrWrongState) {
			t.Errorf("%s = %v, want ErrWrongState", action, err)
		}
	}
}

// TestRecoverAfterADisconnectIsNoJob: a set-up a Disconnect closed is history.
// None of the failure card's buttons may act on it, least of all "Put back
// what you had" on a router Amberwall no longer manages.
func TestRecoverAfterADisconnectIsNoJob(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepAudit, StateDone)
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	j := jobOver(t, st)
	for _, action := range []string{"restore", "retry", "check", "finish"} {
		if _, err := j.Recover(ctx, "ajay", currentID(t, j), action, ""); !errors.Is(err, ErrNoJob) {
			t.Errorf("%s after a Disconnect = %v, want ErrNoJob", action, err)
		}
	}
}

// ranOnPrefix reports whether the router was asked to run any command starting
// this way.
func ranOnPrefix(srv interface{ Commands() []string }, prefix string) bool {
	for _, got := range srv.Commands() {
		if strings.HasPrefix(got, prefix) {
			return true
		}
	}
	return false
}

// ranOn reports whether the router was asked to run exactly this command.
func ranOn(srv interface{ Commands() []string }, cmd string) bool {
	for _, got := range srv.Commands() {
		if got == cmd {
			return true
		}
	}
	return false
}

// takesOnly is a Config tweak for a router that takes one key, key, and
// refuses every other, as a router does whose amberwall user carries that key
// alone. Passwords go where they went before.
func takesOnly(t *testing.T, key string) func(*Config) {
	t.Helper()
	refuse := refusingAt(t)
	return func(c *Config) {
		take := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if len(sc.PrivateKey) > 0 && string(sc.PrivateKey) != key {
				return refuse(ctx, sc)
			}
			return take(ctx, sc)
		}
	}
}

// holdingBothSets gives the store's latest job a previous set at host, beside
// the set it holds, as a retry leaves it, and returns the previous set.
func holdingBothSets(t *testing.T, st *store.Store, host string) store.TakeoverCreds {
	t.Helper()
	job := jobIn(t, st)
	prev, err := generateCreds()
	if err != nil {
		t.Fatal(err)
	}
	job.Previous, job.PreviousHost = prev, host
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	return prev
}

// sameKey reports whether offered, a key as sshtest records it, is public, a
// sealed public key. The key is the second field of both: the sealed copy
// carries a comment the wire form does not.
func sameKey(offered, public string) bool {
	o, p := strings.Fields(offered), strings.Fields(public)
	return len(o) >= 2 && len(p) >= 2 && o[1] == p[1]
}

// preResetIdentity is the name the router answered to before the take-over,
// read back out of the job's own preflight facts.
func preResetIdentity(t *testing.T, j *Job) string {
	t.Helper()
	st, err := j.Status(context.Background())
	if err != nil || st.Facts == nil {
		t.Fatalf("no preflight facts on the job: %v", err)
	}
	if st.Facts.Identity == "" {
		t.Fatal("the preflight recorded no identity, so a restore cannot be confirmed against one")
	}
	return st.Facts.Identity
}

func TestCheckOnARefusedResetStaysNothingChanged(t *testing.T) {
	// The console refused the reset, so the router is still running exactly
	// what it always had and the job says so. Looking again must not go and
	// question a device nothing was ever sent to and come back with a
	// different answer: nothing-changed is a statement about a reset that
	// never happened, and no later probe can make it happen.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			// RouterOS's own shape for a refusal, printed to stdout with a
			// zero exit status (spike S3).
			return "bad parameter run-after-reset\n", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	was := waitForFinish(t, j, StateFailed)
	if was.Step != StepReset || was.Classification != ClassNothingChanged {
		t.Fatalf("job = step %s, classification %q", was.Step, was.Classification)
	}
	st, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Classification != ClassNothingChanged {
		t.Fatalf("classification = %q (%q), want it unchanged", st.Classification, st.Error)
	}
	// And the reason the reset gave is still the reason: the router had
	// nothing to add, so nothing replaced it.
	if st.Error != was.Error {
		t.Errorf("error = %q, want the one the reset left: %q", st.Error, was.Error)
	}
}

func TestRetryIsRefusedWhileARestoreIsInFlight(t *testing.T) {
	// A restore holds the job from the moment it claims it until the router
	// has come back, and it reboots the device in between. A retry that read
	// "failed", let the restore write "running" underneath it and then wrote
	// "configured" over the top would take the job away from an operation
	// halfway through rebooting a router — and then upload a script to it.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	// Long enough to still be waiting when the retry arrives, and short enough
	// that the test does not sit through five minutes: this router never comes
	// back as itself, so the restore waits the whole window out.
	shrinkReconnect(t, 2*time.Second, 20*time.Millisecond)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", "pw"); !errors.Is(err, ErrWrongState) {
		t.Fatalf("retry = %v, want ErrWrongState while a restore has the job", err)
	}
	if got := lastJob(t, j).State; State(got) != StateRunning {
		t.Fatalf("state = %q, want the restore still holding the job", got)
	}
	// The script the failed take-over left is still the one on the router: no
	// retry got as far as uploading another.
	waitForFinish(t, j, StateFailed)
	// And once the restore has finished with it, the retry is possible again.
	srv.Exec = routerConsoleExec(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", "pw"); err != nil {
		t.Fatal(err)
	}
	if st, _ := j.Status(ctx); st.State != StateReviewed {
		t.Errorf("state = %q, want reviewed", st.State)
	}
}

func TestRetryRereadsTheJobUnderTheLock(t *testing.T) {
	// The check-then-act a retry has to make atomically. Recover reads the row
	// once and hands it on; by the time the retry writes, a restore may have
	// claimed the job and be halfway through rebooting the router. Reading it
	// again under opMu — the same lock the backup load takes — is what stops
	// the retry writing "configured" over that "running" and then uploading a
	// script to a device that is rebooting.
	ctx := context.Background()
	j, _, _ := failedTakeover(t)
	stale := lastJob(t, j) // the row as Recover saw it
	claimed := stale
	claimed.State = string(StateRunning)
	if _, err := j.cfg.Store.Takeover.Put(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	if _, err := j.retry(ctx, "ajay", stale); !errors.Is(err, ErrWrongState) {
		t.Fatalf("retry = %v, want ErrWrongState: the row moved under it", err)
	}
	if got := lastJob(t, j).State; State(got) != StateRunning {
		t.Fatalf("state = %q, want the job left to whoever claimed it", got)
	}
}

// forgetTheIdentity blanks the name the preflight recorded, for the tests
// about a restore that has nothing to confirm itself against. It is the shape
// of a job whose router would not say what it was called when the wizard
// first looked: Preflight.Identity is empty then, and only then.
func forgetTheIdentity(t *testing.T, j *Job) {
	t.Helper()
	ctx := context.Background()
	job := lastJob(t, j)
	pf, ok := preflightOf(&job)
	if !ok {
		t.Fatal("this job has no preflight facts to edit")
	}
	pf.Identity = ""
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
}

func TestARestoreWithNoRecordedIdentityIsNeverConfirmed(t *testing.T) {
	// The router really is put back here — putBack makes it answer as the
	// user's own again — and the typed password signs in. What is missing is
	// the name to compare it against, and without that the password is
	// evidence about the password, not about the configuration behind it: the
	// reset took that password away and only the backup brings it back, but a
	// router whose script never got as far as taking it answers just the same.
	//
	// So this ends failed with the credentials kept, which leaves every way
	// back open, rather than "restored" with them thrown away.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	forgetTheIdentity(t, j)
	putBack(srv)
	shrinkReconnect(t, 300*time.Millisecond, 20*time.Millisecond)
	sealed := lastJob(t, j).Creds
	if sealed.Empty() {
		t.Fatal("a failed take-over must still hold the credentials its router has")
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification == ClassRestored {
		t.Error("a restore nothing confirmed must not be reported as one that took")
	}
	want := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took." +
		" Amberwall recorded no name for this router before it started, so it has nothing to compare it with."
	if got := lastMessage(st); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	if lastJob(t, j).Creds != sealed {
		t.Error("the credentials must be kept: they may still be the only way in to this router")
	}
}

func TestRestoreRereadsTheJobUnderTheLock(t *testing.T) {
	// The same check-then-act a retry has to make atomically, from the other
	// side. Recover reads the row once and hands it on; by the time the backup
	// load goes out another recovery may have finished with the job
	// altogether. Reading it again under opMu — and asking the same question
	// Recover asked, rather than only "is it running" — is what stops a second
	// restore rebooting a router that has already been put back.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	stale := lastJob(t, j) // partial, with a copy on the router: restorable
	moved := stale
	moved.State = string(StateRestored)
	moved.Classification = string(ClassRestored)
	if _, err := j.cfg.Store.Takeover.Put(ctx, moved); err != nil {
		t.Fatal(err)
	}
	j.rearm(&stale, "pw") // the password Recover would have armed for it
	if _, err := j.restore(ctx, "ajay", stale); !errors.Is(err, ErrWrongState) {
		t.Fatalf("restore = %v, want ErrWrongState: the row moved under it", err)
	}
	if ranOnPrefix(srv, "/system/backup load") {
		t.Error("a refused restore must not have touched the router")
	}
	if got := lastJob(t, j).State; State(got) != StateRestored {
		t.Fatalf("state = %q, want the job left as the recovery that finished it wrote it", got)
	}
}

func TestCheckAgainRereadsTheJobUnderTheLock(t *testing.T) {
	// The third of the four recoveries, and the one that used to write back
	// the row it was handed rather than the row as it now is. Recover reads
	// once; by the time "Check again" has finished questioning the router a
	// retry may have claimed the job, and stamping the stale row over that
	// would revert its state, its error, its classification and the version it
	// recorded — all four in one Put, because the store's contract is the
	// whole row.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	stale := lastJob(t, j) // the row as Recover saw it
	claimed := stale
	claimed.State = string(StateRunning)
	if _, err := j.cfg.Store.Takeover.Put(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	srv.SetFile(ScriptName, []byte("/system identity set name=amberwall-router\n"))
	if _, err := j.recheck(ctx, stale); !errors.Is(err, ErrWrongState) {
		t.Fatalf("check = %v, want ErrWrongState: the row moved under it", err)
	}
	if got := lastJob(t, j).State; State(got) != StateRunning {
		t.Fatalf("state = %q, want the job left to whoever claimed it", got)
	}
	// And the router keeps its set-up file. The job has moved on, so the file
	// is its new owner's, such as the script a retry's review uploaded and
	// its reset is about to run (launch-safety spec T3).
	if _, ok := srv.File(ScriptName); !ok {
		t.Error("a Check again the job had moved on from took the set-up file off the router")
	}
}

// TestRecoverRefusesASetUpThePageDidNotShow is the review of #17, A2: Recover
// acts only on the set-up the page shows, named by its id. A request for any
// other set-up is refused as ErrJobChanged before the action's state is
// looked at, and leaves the row and the router as they were.
func TestRecoverRefusesASetUpThePageDidNotShow(t *testing.T) {
	ctx := context.Background()
	failed := func(t *testing.T) (*Job, *sshtest.Server) {
		t.Helper()
		j, srv, _ := failedTakeover(t)
		return j, srv
	}
	for _, tc := range []struct {
		action string
		setUp  func(t *testing.T) (*Job, *sshtest.Server)
	}{
		{"restore", failed},
		{"retry", failed},
		{"check", failed},
		{"finish", func(t *testing.T) (*Job, *sshtest.Server) {
			t.Helper()
			return jobOver(t, storeWithUncheckedJob(t)), nil
		}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			j, srv := tc.setUp(t)
			before := lastJob(t, j)
			if _, err := j.Recover(ctx, "ajay", currentID(t, j)+1, tc.action, "pw"); !errors.Is(err, ErrJobChanged) {
				t.Errorf("recover %s for another set-up = %v; want ErrJobChanged", tc.action, err)
			}
			after := lastJob(t, j)
			if after.State != before.State || after.Classification != before.Classification || after.Closed != before.Closed {
				t.Errorf("a refused %s changed the row: state %q to %q, classification %q to %q, closed %v to %v",
					tc.action, before.State, after.State, before.Classification, after.Classification, before.Closed, after.Closed)
			}
			if tc.action == "restore" && ranOnPrefix(srv, "/system/backup load") {
				t.Error("a refused restore must not have touched the router")
			}
		})
	}
}

// TestARecoveryDoesNotReopenAClosedSetUp is the review of #17, C8: Recover
// reads the row without opMu, then each action reads it again under the lock.
// A Close, or a Disconnect's CloseFinished, can land in between. The second
// read must refuse the closed row as ErrJobChanged, not write it back open.
func TestARecoveryDoesNotReopenAClosedSetUp(t *testing.T) {
	ctx := context.Background()
	t.Run("retry", func(t *testing.T) {
		j, _, _ := failedTakeover(t)
		stale := lastJob(t, j)
		if err := j.cfg.Store.Takeover.CloseFinished(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := j.retry(ctx, "ajay", stale); !errors.Is(err, ErrJobChanged) {
			t.Fatalf("retry = %v, want ErrJobChanged: the row was closed under it", err)
		}
		got := lastJob(t, j)
		if !got.Closed || got.State != stale.State || got.Classification != stale.Classification {
			t.Errorf("after a refused retry = closed %v, state %q, classification %q; want closed true, %q, %q",
				got.Closed, got.State, got.Classification, stale.State, stale.Classification)
		}
	})
	t.Run("restore", func(t *testing.T) {
		j, srv, _ := failedTakeover(t)
		stale := lastJob(t, j)
		if err := j.cfg.Store.Takeover.CloseFinished(ctx); err != nil {
			t.Fatal(err)
		}
		j.rearm(&stale, "pw") // the password Recover would have armed for it
		if _, err := j.restore(ctx, "ajay", stale); !errors.Is(err, ErrJobChanged) {
			t.Fatalf("restore = %v, want ErrJobChanged: the row was closed under it", err)
		}
		got := lastJob(t, j)
		if !got.Closed || got.State != stale.State || got.Classification != stale.Classification {
			t.Errorf("after a refused restore = closed %v, state %q, classification %q; want closed true, %q, %q",
				got.Closed, got.State, got.Classification, stale.State, stale.Classification)
		}
		if ranOnPrefix(srv, "/system/backup load") {
			t.Error("a refused restore must not have touched the router")
		}
	})
	t.Run("check", func(t *testing.T) {
		j, _, _ := failedTakeover(t)
		stale := lastJob(t, j)
		if err := j.cfg.Store.Takeover.CloseFinished(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := j.recheck(ctx, stale); !errors.Is(err, ErrJobChanged) {
			t.Fatalf("check = %v, want ErrJobChanged: the row was closed under it", err)
		}
		got := lastJob(t, j)
		if !got.Closed || got.State != stale.State || got.Classification != stale.Classification {
			t.Errorf("after a refused check = closed %v, state %q, classification %q; want closed true, %q, %q",
				got.Closed, got.State, got.Classification, stale.State, stale.Classification)
		}
	})
	t.Run("finish", func(t *testing.T) {
		st := storeWithUncheckedJob(t)
		j := jobOver(t, st)
		stale := jobIn(t, st)
		if err := st.Takeover.CloseFinished(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := j.finishSetup(ctx, "ajay", stale); !errors.Is(err, ErrJobChanged) {
			t.Fatalf("finish = %v, want ErrJobChanged: the row was closed under it", err)
		}
		got := jobIn(t, st)
		if !got.Closed || got.State != stale.State || got.Classification != stale.Classification {
			t.Errorf("after a refused finish = closed %v, state %q, classification %q; want closed true, %q, %q",
				got.Closed, got.State, got.Classification, stale.State, stale.Classification)
		}
		if j.cfg.Manager.ApplyState().Running {
			t.Error("a refused Finish setting up must not hold the apply lock")
		}
	})
}

// TestARecoveryStopsOnceANewerSetUpHasStarted is the review of #17, A2: each
// locked re-read refuses a row that is no longer the latest, not only one that
// was closed. A new set-up can start between Recover's unlocked read and the
// action's second read — a tab still showing the sign-in form starting one
// while another tab's recovery is past its own check — and acting on the old
// row would write its state, or the sign-in its retry arms, over the new one.
func TestARecoveryStopsOnceANewerSetUpHasStarted(t *testing.T) {
	ctx := context.Background()
	startNewer := func(t *testing.T, st *store.Store) store.TakeoverJob {
		t.Helper()
		newer, err := st.Takeover.Put(ctx, store.TakeoverJob{
			State: string(StatePreflight), Step: string(StepPreflight),
			StartedAt: time.Now().Add(time.Second), UpdatedAt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return newer
	}
	refused := func(t *testing.T, j *Job, st *store.Store, stale, newer store.TakeoverJob, err error) {
		t.Helper()
		if !errors.Is(err, ErrJobChanged) {
			t.Fatalf("recovery = %v, want ErrJobChanged: a newer set-up has started", err)
		}
		got, ok, err := st.Takeover.Get(ctx, stale.ID)
		if err != nil || !ok {
			t.Fatalf("reading the stale row back: %v %v", ok, err)
		}
		if got.State != stale.State || got.Classification != stale.Classification || got.Closed {
			t.Errorf("after a refused recovery = state %q, classification %q, closed %v; want %q, %q, false",
				got.State, got.Classification, got.Closed, stale.State, stale.Classification)
		}
		kept, ok, err := st.Takeover.Get(ctx, newer.ID)
		if err != nil || !ok {
			t.Fatalf("reading the newer row back: %v %v", ok, err)
		}
		if kept.State != newer.State {
			t.Errorf("the newer set-up's state = %q, want %q", kept.State, newer.State)
		}
		latest, ok, err := j.latest(ctx)
		if err != nil || !ok || latest.ID != newer.ID {
			t.Errorf("latest = id %d (ok %v, err %v), want the newer set-up %d", latest.ID, ok, err, newer.ID)
		}
	}
	t.Run("retry", func(t *testing.T) {
		j, _, _ := failedTakeover(t)
		stale := lastJob(t, j)
		newer := startNewer(t, j.cfg.Store)
		j.mu.Lock()
		j.admin = routeros.SSHConfig{Host: "192.0.2.10:22", User: "admin", Password: "newer"}
		j.mu.Unlock()
		_, err := j.retry(ctx, "ajay", stale)
		refused(t, j, j.cfg.Store, stale, newer, err)
		cfg, ok := j.signIn()
		if !ok || cfg.Host != "192.0.2.10:22" || cfg.User != "admin" ||
			cfg.Password != "newer" || len(cfg.PrivateKey) != 0 {
			t.Errorf("sign-in after a refused retry = %+v (held %v); want the newer set-up's sign-in", cfg, ok)
		}
	})
	t.Run("restore", func(t *testing.T) {
		j, srv, _ := failedTakeover(t)
		stale := lastJob(t, j)
		newer := startNewer(t, j.cfg.Store)
		j.rearm(&stale, "pw") // the password Recover would have armed for it
		_, err := j.restore(ctx, "ajay", stale)
		refused(t, j, j.cfg.Store, stale, newer, err)
		if ranOnPrefix(srv, "/system/backup load") {
			t.Error("a refused restore must not have touched the router")
		}
	})
	t.Run("check", func(t *testing.T) {
		j, _, _ := failedTakeover(t)
		stale := lastJob(t, j)
		newer := startNewer(t, j.cfg.Store)
		_, err := j.recheck(ctx, stale)
		refused(t, j, j.cfg.Store, stale, newer, err)
	})
	t.Run("finish", func(t *testing.T) {
		st := storeWithUncheckedJob(t)
		j := jobOver(t, st)
		stale := jobIn(t, st)
		newer := startNewer(t, st)
		_, err := j.finishSetup(ctx, "ajay", stale)
		refused(t, j, st, stale, newer, err)
		if j.cfg.Manager.ApplyState().Running {
			t.Error("a refused Finish setting up must not hold the apply lock")
		}
	})
}

func TestAConfirmedRestoreTakesTheSetUpScriptWithIt(t *testing.T) {
	// The script holds the generated admin password, the service user's
	// password, every Wi-Fi passphrase and the WireGuard private key in clear
	// text. A restore hands the router straight back to the household still
	// running it — a backup load replaces the configuration, not the file
	// store — and a restore never reaches step 7.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	// The classifier took the file off when the take-over failed
	// (launch-safety spec T3). A router whose removal failed would still hold
	// one, so one is put back, and what this test sees is the restore's own
	// removal.
	srv.SetFile(ScriptName, []byte("/system identity set name=amberwall-router\n"))
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
	if _, ok := srv.File(ScriptName); ok {
		t.Error("a confirmed restore must not leave the set-up script and its secrets on the router")
	}
}

func TestARestoreThatCannotRemoveTheScriptIsStillARestore(t *testing.T) {
	// Best effort, and the emphasis is on effort: the router has been put back
	// and said so, and a file that would not go is a thing to log rather than
	// a reason to call a confirmed restore a failure.
	ctx := context.Background()
	shrinkProbeTimeout(t, 50*time.Millisecond)
	j, srv, _ := failedTakeover(t)
	putBack(srv)
	was := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, fileRemovePrefix) {
			return "no such item", 0
		}
		return was(cmd)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
}

func TestARestoreThatStopsAnsweringMidProbeStillEndsTheJob(t *testing.T) {
	// The backup load is accepted, the router reboots, and then it answers SSH
	// but never a command — a blackhole rather than a closed connection. The
	// confirmation reads the router's identity, and reading it on the job's
	// own uncancellable context would park the wait for ever: no failure, no
	// finish, and the apply lock held by a goroutine that is never coming back.
	ctx := context.Background()
	shrinkProbeTimeout(t, 50*time.Millisecond)
	j, srv, _ := failedTakeover(t)
	inner := routerConsoleExec(srv)
	srv.Exec = blackholeConsole(t, func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/system/backup load") {
			return "", 0
		}
		return inner(cmd)
	}, func(cmd string) bool { return strings.Contains(cmd, "/system/identity") })
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	// Nothing confirmed the restore inside the window, so it ends failed with
	// its credentials kept — and it ends, which is the whole of the point.
	waitForFinish(t, j, StateFailed)
}

func TestCheckAgainComesBackWhenTheRouterStopsAnsweringMidDiagnosis(t *testing.T) {
	// "Check again" is a synchronous request, so an unbounded read here holds
	// the HTTP handler open as well as stranding the diagnosis.
	ctx := context.Background()
	shrinkProbeTimeout(t, 50*time.Millisecond)
	j, srv, _ := failedTakeover(t)
	srv.Exec = blackholeConsole(t, partialTakeoverConsole(srv), func(cmd string) bool {
		return strings.Contains(cmd, "/user print") || strings.Contains(cmd, "/user/print") ||
			strings.Contains(cmd, "/log print")
	})
	done := make(chan error, 1)
	id := currentID(t, j)
	go func() {
		_, err := j.Recover(ctx, "ajay", id, "check", "")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal(`"Check again" never came back: the diagnosis reads the router with no deadline on it`)
	}
}

func TestPutBackWaitsOutItsOwnWindow(t *testing.T) {
	// S9-2: on bench 2 an ax3 took at least 3m24s to answer SSH again after a
	// backup load, which left little or none of the take-over's five minutes to
	// confirm it. Put back has a window of its own, separate from ReconnectWait,
	// and a router that answers as itself inside that window is still confirmed.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	shrinkRestore(t, 3*time.Second)
	putBackAfter(srv, 600*time.Millisecond)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
}

func TestPutBackSaysNothingAnswered(t *testing.T) {
	// A router that stops answering altogether leaves the failure sentence
	// saying that nothing answered at the address Put back looked for it on.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/system/backup load") {
			srv.Close()
			return "", 0
		}
		return inner(cmd)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	job := lastJob(t, j)
	host := restoreTarget(&job)
	want := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took." +
		" Nothing answered at " + host + "."
	if got := lastMessage(st); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}

func TestPutBackSaysWhatTheRouterAnsweredLast(t *testing.T) {
	// The failure sentence reports the router's last answer, not its first: a
	// router that answered as the half-finished take-over and then went quiet
	// leaves "Nothing answered", not the name it gave before.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	shrinkRestore(t, 2*time.Second)
	logs := captureLog(t)
	inner := srv.Exec
	var loaded atomic.Bool
	var reads atomic.Int32
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/system/backup load") {
			loaded.Store(true)
			return "", 0
		}
		if loaded.Load() && strings.Contains(cmd, "/system/identity") {
			if reads.Add(1) == 2 {
				srv.Close()
			}
		}
		return inner(cmd)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	// Premise: the log shows the router's answer change from the half-finished
	// take-over to nothing at all.
	var answers []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, `msg="put back: the router's answer changed"`) {
			answers = append(answers, line)
		}
	}
	firstAnother, thenNothing := -1, -1
	for i, line := range answers {
		if firstAnother < 0 && strings.Contains(line, `outcome="another identity"`) {
			firstAnother = i
		}
		if firstAnother >= 0 && i > firstAnother && thenNothing < 0 && strings.Contains(line, `outcome="no answer"`) {
			thenNothing = i
		}
	}
	if firstAnother < 0 || thenNothing < 0 {
		t.Fatalf("the log does not show another identity then no answer: %q", logs.String())
	}
	job := lastJob(t, j)
	host := restoreTarget(&job)
	want := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took." +
		" Nothing answered at " + host + "."
	if got := lastMessage(st); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}

func TestPutBackSaysThePasswordWasNotAccepted(t *testing.T) {
	// When the admin password the user typed is wrong, the load still goes out
	// by the service key, and the wait sees the router refuse that password.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	putBack(srv)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "not-the-password"); err != nil {
		t.Fatal(err)
	}
	if !ranOnPrefix(srv, "/system/backup load") {
		t.Fatal("the load must go out by the service key even when the typed password is wrong")
	}
	st := waitForFinish(t, j, StateFailed)
	job := lastJob(t, j)
	host := restoreTarget(&job)
	want := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took." +
		" The router at " + host + " did not accept the admin password you typed."
	if got := lastMessage(st); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}

func TestPutBackSaysWhenTheNameCannotBeRead(t *testing.T) {
	// A router that lets the typed password in but will not say its name has
	// not answered as itself, and the sentence says its name could not be read
	// rather than quoting an empty one.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	putBack(srv)
	inner := srv.Exec
	var loaded atomic.Bool
	srv.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/system/backup load") {
			loaded.Store(true)
		}
		if loaded.Load() && strings.Contains(cmd, "/system/identity") {
			return "", 1
		}
		return inner(cmd)
	}
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	job := lastJob(t, j)
	host := restoreTarget(&job)
	want := "Your old settings were sent back to the router, but it did not answer as itself again within " +
		RestoreWait.String() + ", so Amberwall cannot confirm they took." +
		" The router at " + host + " let Amberwall in, but its name could not be read."
	if got := lastMessage(st); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}

func TestPutBackLogsEachChangeInTheRoutersAnswer(t *testing.T) {
	// The log has one line per change in what the router answers, and none for
	// a probe that repeats the answer before it. Probes 2 and 3 repeat "another
	// identity", and the second line's attempt=4 is what proves that a repeat
	// writes no line (T2-3). The count, not a timer, decides when the router
	// comes back, so a slow probe cannot change the answer sequence (CR-2).
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	shrinkRestore(t, 10*time.Second)
	putBackAfterReads(srv, 3)
	logs := captureLog(t)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
	var lines []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, `msg="put back: the router's answer changed"`) {
			lines = append(lines, line)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("the log has %d lines for the router's answer changing, want 2: %q", len(lines), logs.String())
	}
	jobField := "job=" + strconv.FormatInt(lastJob(t, j).ID, 10)
	for _, want := range []string{
		`outcome="another identity"`, "name=amberwall-router", "level=INFO", "attempt=1", "after=", jobField,
	} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("the first line is %q, want %q in it", lines[0], want)
		}
	}
	for _, want := range []string{
		"outcome=confirmed", "name=home-router", "level=INFO", "attempt=4", "after=", jobField,
	} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("the second line is %q, want %q in it", lines[1], want)
		}
	}
}

func TestPutBackSaysTheRouterIsRestartingAndForHowLong(t *testing.T) {
	// The wizard's live line says the router is restarting with the old
	// settings and how long that can take, after the event that says the load
	// went out.
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	putBack(srv)
	drain(j)
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateRestored)
	msgs := drain(j)
	loadAt := -1
	for i, p := range msgs {
		if p.Step == StepReset && p.Status == "running" && p.Message == "putting your old settings back" {
			loadAt = i
			break
		}
	}
	if loadAt < 0 {
		t.Fatalf("the progress stream never showed the backup loading: %+v", msgs)
	}
	want := "the router is restarting with your old settings, which can take up to " + RestoreWait.String()
	restartAt := -1
	for i, p := range msgs[loadAt+1:] {
		if p.Step == StepReset && p.Status == "running" && p.Message == want {
			restartAt = loadAt + 1 + i
			break
		}
	}
	if restartAt < 0 {
		t.Fatalf("the progress stream never said %q: %+v", want, msgs)
	}
}
