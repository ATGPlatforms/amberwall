package takeover

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// removeSetUpFile is the command that takes the set-up file off the router, in
// launch-safety spec T3's own words. It is spelled out rather than built with
// removeFileCommand, so a change to that helper's wording shows here.
const removeSetUpFile = `/file remove [find name="aw-takeover.rsc"]`

// TestEveryTerminalArmTakesTheSetUpFileOff is launch-safety spec T3's
// failing-first test. aw-takeover.rsc holds the generated admin password, the
// service user's password, every Wi-Fi passphrase, the WireGuard private key
// and the PPPoE password in clear text, and files survive a reset. Each row
// ends a set-up a different way, and each asserts that the console saw the
// file removed after the last command whose name starts with after: the
// router's log, where the arm reads it, or else the step that failed. The
// file is then gone from the router's file store.
//
// The classifier's three rows from the log down are here: partial with the
// refused line, unchecked, and partial without a line, which is where this
// failed verify ends, because routerConsole answers no admin read. The last
// row is a review nobody confirmed, half an hour and a minute on.
func TestEveryTerminalArmTakesTheSetUpFileOff(t *testing.T) {
	ctx := context.Background()
	// refusing is a console that answers every command as inner does, except
	// the one that starts with prefix, which it answers with out and status.
	refusing := func(inner func(string) (string, int), prefix, out string, status int) func(string) (string, int) {
		return func(cmd string) (string, int) {
			if strings.HasPrefix(cmd, prefix) {
				return out, status
			}
			return inner(cmd)
		}
	}
	// reviewFails runs a first review that fails at the step its router is
	// set up to refuse, and checks it failed as a review does.
	reviewFails := func(t *testing.T, srv *sshtest.Server) {
		t.Helper()
		j, _ := testJob(t, ax3Fake(), srv)
		startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
		if _, err := j.Review(ctx, "ajay", ""); err == nil {
			t.Fatal("the review went through; this row needs it to fail")
		}
		job := mustActive(t, j)
		if State(job.State) == StateReviewed || Classification(job.Classification) != ClassNothingChanged {
			t.Fatalf("the review left the job %s, %q; want it failed, nothing changed", job.State, job.Classification)
		}
	}
	for _, tc := range []struct {
		name  string
		after string
		end   func(t *testing.T) *sshtest.Server
	}{
		{"partial", "/log print", func(t *testing.T) *sshtest.Server {
			j, srv, _ := failedTakeover(t)
			if job := lastJob(t, j); Classification(job.Classification) != ClassPartial ||
				!strings.Contains(job.Error, "line 134") {
				t.Fatalf("the take-over ended %q (%q), want partial, with the refused line", job.Classification, job.Error)
			}
			return srv
		}},
		{"unchecked", "/log print", func(t *testing.T) *sshtest.Server {
			shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
			j, srv, _ := reviewedJobWith(t, restFailsAsAmberwall)
			adminWasOn(t, j.cfg.Store)
			srv.Exec = afterResetConsole(srv)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			if st := waitForFinish(t, j, StateFailed); st.Classification != ClassUnchecked {
				t.Fatalf("the take-over ended %q (%q), want unchecked", st.Classification, st.Error)
			}
			return srv
		}},
		{"a failed verify", "/log print", func(t *testing.T) *sshtest.Server {
			// Check 3 fails, through WANAddressWait's seam (launch-safety
			// spec T5).
			shrinkAddressWait(t, 20*time.Millisecond, time.Millisecond)
			f := takenOverFake()
			f.Tables["ip/address"] = []routeros.Object{}
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) { return f, nil }
			})
			srv.Exec = afterResetConsole(srv)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			st := waitForFinish(t, j, StateFailed)
			if st.Step != StepVerify || st.Classification != ClassPartial ||
				!strings.Contains(st.Error, "the router has an internet address") {
				t.Fatalf("the take-over ended %q at %s (%q), want partial at verify, check 3 failing",
					st.Classification, st.Step, st.Error)
			}
			return srv
		}},
		{"a review whose upload failed", "scp -t " + ScriptName, func(t *testing.T) *sshtest.Server {
			srv, _ := routerConsole(t)
			srv.SCPError, srv.SCPRefuseFile = "scp: no space left on device", ScriptName
			reviewFails(t, srv)
			return srv
		}},
		{"a review whose dry-run could not run", "/import ", func(t *testing.T) *sshtest.Server {
			srv, _ := routerConsole(t)
			srv.Exec = refusing(srv.Exec, "/import ", "failure: cannot read the file\n", 1)
			reviewFails(t, srv)
			return srv
		}},
		{"a review the router refused", "/import ", func(t *testing.T) *sshtest.Server {
			srv, _ := routerConsole(t)
			srv.Exec = refusing(srv.Exec, "/import ", "dry-run parameter cannot be used in non-verbose mode\n", 0)
			reviewFails(t, srv)
			return srv
		}},
		{"a refused reset", "/system reset-configuration", func(t *testing.T) *sshtest.Server {
			j, srv, _ := reviewedJob(t)
			srv.Exec = refusing(afterResetConsole(srv), "/system reset-configuration", "bad parameter run-after-reset\n", 0)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			if st := waitForFinish(t, j, StateFailed); st.Step != StepReset || st.Classification != ClassNothingChanged {
				t.Fatalf("the take-over ended %q at %s, want nothing changed at the reset", st.Classification, st.Step)
			}
			return srv
		}},
		{"a row that cannot be read, before the reset", "/import ", func(t *testing.T) *sshtest.Server {
			j, srv, _ := reviewedJob(t)
			job := mustActive(t, j)
			job.Rendered = []byte("{not json")
			if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			if st := waitForFinish(t, j, StateFailed); st.Step != StepReset || st.Classification != ClassNothingChanged {
				t.Fatalf("the take-over ended %q at %s, want nothing changed at the reset", st.Classification, st.Step)
			}
			if ranOnPrefix(srv, "/system reset-configuration") {
				t.Fatal("the reset went out; this row is a job that stopped before it")
			}
			return srv
		}},
		{"an expired review", "/import ", func(t *testing.T) *sshtest.Server {
			// Through Status, which stands down an expired review that no
			// timer has (launch-safety spec T3). The timer's own run is
			// TestAReviewExpiresThirtyMinutesAfterItPassed.
			var clock handClock
			j, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
			clock.move(31 * time.Minute)
			if _, err := j.Status(ctx); err != nil {
				t.Fatal(err)
			}
			return srv
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.end(t)
			cmds := srv.Commands()
			from := 0
			for i, cmd := range cmds {
				if strings.HasPrefix(cmd, tc.after) {
					from = i + 1
				}
			}
			if from == 0 {
				t.Fatalf("the console never saw %q, so this row proves nothing: %q", tc.after, cmds)
			}
			if !slices.Contains(cmds[from:], removeSetUpFile) {
				t.Errorf("the console never saw %s after %q; it saw %q", removeSetUpFile, cmds[from-1], cmds[from-1:])
			}
			if _, ok := srv.File(ScriptName); ok {
				t.Errorf("%s is still on the router, with every password the script sets", ScriptName)
			}
		})
	}
}

// TestAResumedJobWithAnUnreadableRowStillTakesTheSetUpFileOff is the resumed
// arm of launch-safety spec T3, and the one the table above cannot hold: its
// job issues no command before the removal, so there is no "after" to count
// from. The row's rendered set is unreadable and the reset went out before
// the process died, so the file — which survives a reset — is still in the
// file store with every password the script sets in it. The sealed service
// key is the only login a resumed job past the reset holds, and it is what
// takes the file off, best effort, the way classify does on its rows. The job
// still fails partial; that is not the finding — the file staying is.
func TestAResumedJobWithAnUnreadableRowStillTakesTheSetUpFileOff(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepWait, StateRunning)
	job := jobIn(t, st)
	job.Rendered = []byte("{not json")
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	srv, _ := routerConsole(t)
	srv.SetFile(ScriptName, []byte("/system identity set name=amberwall-router\n"))
	srv.Exec = afterResetConsole(srv)
	j, _ := testJobOn(t, st, afterResetFake(), srv, moving)
	j.Resume(ctx)
	if got := waitForFinish(t, j, StateFailed); got.Classification != ClassPartial {
		t.Fatalf("the take-over ended %q (%q), want partial", got.Classification, got.Error)
	}
	if !slices.Contains(srv.Commands(), removeSetUpFile) {
		t.Errorf("the console never saw %s; it saw %q", removeSetUpFile, srv.Commands())
	}
	if _, ok := srv.File(ScriptName); ok {
		t.Errorf("%s is still on the router, with every password the script sets", ScriptName)
	}
}
