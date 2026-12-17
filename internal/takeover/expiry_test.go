package takeover

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestAReviewThatExpiredAcrossARestartIsStoodDown is launch-safety spec T3's
// restart row: a review passed by a process that has gone, read half an hour
// and a minute later by a new one over the same database. Status and Resume
// each stand it down to configured, with the step message "the review
// expired". The password went with the first process, so nothing is sent to
// the router and the set-up file stays until the next Review replaces it
// (§9 R4).
func TestAReviewThatExpiredAcrossARestartIsStoodDown(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		read func(j *Job) error
	}{
		{"Status", func(j *Job) error {
			_, err := j.Status(ctx)
			return err
		}},
		{"Resume", func(j *Job) error {
			j.Resume(ctx)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clock handClock
			first, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
			clock.move(31 * time.Minute)
			j, _ := testJobOn(t, first.cfg.Store, takenOverFake(), srv, func(c *Config) { c.Now = clock.now })
			sent := len(srv.Commands())
			if err := tc.read(j); err != nil {
				t.Fatal(err)
			}
			job := mustActive(t, j)
			msgs := messagesOf(&job)
			last := msgs[len(msgs)-1]
			if State(job.State) != StateConfigured || last.Step != StepRender || last.Status != "failed" ||
				last.Message != "the review expired" {
				t.Fatalf("31 minutes after the review, %s left the job %s, its last step %s %s %q; "+
					"want it stood down to configured with the review's step failed, %q",
					tc.name, job.State, last.Step, last.Status, last.Message, "the review expired")
			}
			if got := srv.Commands()[sent:]; len(got) != 0 {
				t.Errorf("a process holding no password sent the router %q", got)
			}
			if _, ok := srv.File(ScriptName); !ok {
				t.Errorf("%s is gone from the router, though nothing was sent to take it off", ScriptName)
			}
		})
	}
}

// TestAnExpiredRetryReviewTakesTheFileOffAfterARestart: a retry's review that
// expired across a restart is stood down, and its set-up file comes off over
// the previous set the row keeps, the only sign-in the router takes before
// the reset. A previous set every address refuses goes, and the answer that
// stood the review down already asks for the admin password.
func TestAnExpiredRetryReviewTakesTheFileOffAfterARestart(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		takes bool // the router takes the previous set; otherwise it refuses it everywhere
	}{
		{"the router takes the previous set", true},
		{"the router refuses it everywhere", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clock handClock
			first, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
			prev := holdingBothSets(t, first.cfg.Store, lastJob(t, first).RouterHost)
			var mu sync.Mutex
			removedWith := ""
			inner := srv.Exec
			srv.Exec = func(cmd string) (string, int) {
				if cmd == removeSetUpFile {
					mu.Lock()
					removedWith = srv.OfferedKey
					mu.Unlock()
				}
				return inner(cmd)
			}
			dial := func(c *Config) { c.DialSSH = refusingAt(t) }
			if tc.takes {
				dial = takesOnly(t, prev.SSHPrivateKeyPEM)
			}
			clock.move(31 * time.Minute)
			j, _ := testJobOn(t, first.cfg.Store, takenOverFake(), srv, func(c *Config) {
				c.Now = clock.now
				dial(c)
			})
			st, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.takes {
				if !st.NeedsPassword {
					t.Error("the answer that stood the review down must ask for the admin password")
				}
				if !jobIn(t, first.cfg.Store).Previous.Empty() {
					t.Error("a previous set every address refused is still in the row")
				}
				return
			}
			mu.Lock()
			offered := removedWith
			mu.Unlock()
			if !sameKey(offered, prev.SSHPublicKey) {
				t.Errorf("the set-up file came off signed in with %q, want the previous set's key", offered)
			}
			if _, ok := srv.File(ScriptName); ok {
				t.Errorf("%s is still on the router", ScriptName)
			}
			if st.NeedsPassword {
				t.Error("the row keeps a set the router takes, so no password is needed")
			}
		})
	}
}

// heldTimer is one timer a review armed, held by the test in place of
// time.AfterFunc (holdReviewTimers): the wait it was armed with, the work it
// does when it fires, and the timer the job holds, which never fires by
// itself.
type heldTimer struct {
	d     time.Duration
	fire  func()
	timer *time.Timer
}

// stopped reports whether the job has stopped the timer. It stops the timer
// itself, so it is asked once, at the end.
func (h heldTimer) stopped() bool { return !h.timer.Stop() }

// holdReviewTimers puts reviewTimer in the test's hands until the test ends:
// every timer a review arms is recorded, armed for an hour so it never fires
// by itself, and fired only when the test calls its fire. The func reports the
// timers armed so far, in order.
func holdReviewTimers(t *testing.T) func() []heldTimer {
	t.Helper()
	var mu sync.Mutex
	var held []heldTimer
	was := reviewTimer
	reviewTimer = func(d time.Duration, f func()) *time.Timer {
		timer := time.AfterFunc(time.Hour, func() {})
		mu.Lock()
		held = append(held, heldTimer{d: d, fire: f, timer: timer})
		mu.Unlock()
		return timer
	}
	t.Cleanup(func() { reviewTimer = was })
	return func() []heldTimer {
		mu.Lock()
		defer mu.Unlock()
		return append([]heldTimer(nil), held...)
	}
}

// armed is the one timer the review armed, failing the test unless there is
// exactly one.
func armed(t *testing.T, timers func() []heldTimer) heldTimer {
	t.Helper()
	held := timers()
	if len(held) != 1 {
		t.Fatalf("the review armed %d timers, want one", len(held))
	}
	return held[0]
}

// standsDown checks that job was stood down by the expiry: back at configured,
// its last step the review's, failed, with "the review expired", which the
// row's error column holds too.
func standsDown(t *testing.T, job store.TakeoverJob, when string) {
	t.Helper()
	msgs := messagesOf(&job)
	last := msgs[len(msgs)-1]
	if State(job.State) != StateConfigured || last.Step != StepRender || last.Status != "failed" ||
		last.Message != "the review expired" || job.Error != "the review expired" {
		t.Fatalf("%s the job is %s, its last step %s %s %q, its error %q; "+
			"want it stood down to configured with the review's step failed, %q",
			when, job.State, last.Step, last.Status, last.Message, job.Error, "the review expired")
	}
}

// TestAReviewExpiresThirtyMinutesAfterItPassed is launch-safety spec T3's
// expiry, run by its timer. The review arms one for ReviewExpiry; when it
// fires, half an hour on, the job is stood back down to configured and the
// set-up file comes off the router. Nothing is emitted, so a wizard on the
// confirm step stays there until Set up my router meets ErrReviewExpired.
func TestAReviewExpiresThirtyMinutesAfterItPassed(t *testing.T) {
	ctx := context.Background()
	timers := holdReviewTimers(t)
	var clock handClock
	j, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
	timer := armed(t, timers)
	if timer.d != 30*time.Minute {
		t.Fatalf("the review armed its timer for %v, want 30 minutes", timer.d)
	}
	seen := watchEvents(t, j)
	sent := len(srv.Commands())
	clock.move(30 * time.Minute)
	timer.fire()
	standsDown(t, mustActive(t, j), "once the timer fired,")
	if got := srv.Commands()[sent:]; !slices.Contains(got, removeSetUpFile) {
		t.Errorf("the console never saw %s once the timer fired; it saw %q", removeSetUpFile, got)
	}
	if _, ok := srv.File(ScriptName); ok {
		t.Errorf("%s is still on the router, with every password the script sets", ScriptName)
	}
	if got := seen(); len(got) != 0 {
		t.Errorf("the expiry emitted %s %s; want nothing, so the wizard stays on the confirm step",
			got[0].p.Step, got[0].p.Status)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrReviewExpired) {
		t.Errorf("Confirm once the timer had fired = %v, want ErrReviewExpired", err)
	}
}

// TestAReviewIsConfirmedTwentyNineMinutesAfterItPassed: a Confirm 29 minutes
// after the review passed runs, though the set-up started 49 minutes before,
// because the expiry counts from the review. The review's timer is stopped
// as the reset goes out.
func TestAReviewIsConfirmedTwentyNineMinutesAfterItPassed(t *testing.T) {
	ctx := context.Background()
	timers := holdReviewTimers(t)
	var clock handClock
	srv, _ := routerConsole(t)
	j, _ := testJobWith(t, takenOverFake(), srv, func(c *Config) { c.Now = clock.now })
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	clock.move(20 * time.Minute)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	clock.move(29 * time.Minute)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatalf("Confirm 29 minutes after the review = %v, want the set-up to run", err)
	}
	waitForFinish(t, j, StateDone)
	if !armed(t, timers).stopped() {
		t.Error("the review's timer is still armed after the reset went out")
	}
}

// TestAConfirmThirtyOneMinutesOnIsAnExpiredReview is launch-safety spec T3's
// Confirm at 31 minutes, one row per way to meet the expired review: before
// its timer has fired and after, with the wrong phrase, and on the router's
// Wi-Fi without the tick. Each answers ErrReviewExpired, which comes before
// the tick and the phrase (ruling PB-15). No reset is sent, the apply lock is
// not held, and the job is stood down with its file off the router and its
// timer stopped.
func TestAConfirmThirtyOneMinutesOnIsAnExpiredReview(t *testing.T) {
	ctx := context.Background()
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arp := "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:01 interface=bridge published=no status=reachable vrf=main\r\n\r\n"
	onWifi := hostReads{addresses: lan, arp: arp,
		wifi: routerCapture(t, "synthetic/interface-wifi-registration-table-print-terse.txt")}
	// review is a review that passed with the clock at clock, on the
	// router's Wi-Fi when wifi says so.
	review := func(t *testing.T, clock *handClock, wifi bool) (*Job, *sshtest.Server) {
		t.Helper()
		if !wifi {
			j, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
			return j, srv
		}
		srv, _, _ := hostSideConsole(t, onWifi)
		j, _ := testJobWith(t, takenOverFake(), srv, func(c *Config) {
			hostAt("192.168.88.30")(c)
			c.Now = clock.now
		})
		startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
		if _, err := j.Review(ctx, "ajay", ""); err != nil {
			t.Fatal(err)
		}
		job := mustActive(t, j)
		if pf, ok := preflightOf(&job); !ok || !pf.Host.OnWifi {
			t.Fatal("the review did not find Amberwall's computer on the router's Wi-Fi; this row needs it there")
		}
		return j, srv
	}
	for _, tc := range []struct {
		name   string
		fired  bool
		phrase string
		wifi   bool
	}{
		{name: "before its timer fired", phrase: ConfirmPhrase},
		{name: "after its timer fired", fired: true, phrase: ConfirmPhrase},
		{name: "with the wrong phrase", phrase: "set it up"},
		{name: "on the router's Wi-Fi, without the tick", phrase: ConfirmPhrase, wifi: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timers := holdReviewTimers(t)
			var clock handClock
			j, srv := review(t, &clock, tc.wifi)
			clock.move(31 * time.Minute)
			if tc.fired {
				armed(t, timers).fire()
			}
			err := j.Confirm(ctx, "ajay", tc.phrase, "", false)
			if !errors.Is(err, ErrReviewExpired) {
				t.Fatalf("Confirm 31 minutes after the review = %v, want ErrReviewExpired", err)
			}
			if ranOnPrefix(srv, "/system reset-configuration") {
				t.Error("an expired review reset the router")
			}
			if j.cfg.Manager.ApplyState().Running {
				t.Error("a refused Confirm must not leave the apply lock held")
			}
			standsDown(t, mustActive(t, j), "after the Confirm")
			if _, ok := srv.File(ScriptName); ok {
				t.Errorf("%s is still on the router, with every password the script sets", ScriptName)
			}
			if !armed(t, timers).stopped() {
				t.Error("the expired review's timer is still armed")
			}
		})
	}
}

// TestAReviewsTimerThatFiresAfterTheJobMovedOnDoesNothing is launch-safety
// spec T3's stale timer. Each row moves the job on from its review a
// different way, then fires that review's timer half an hour on: the row and
// the router are left as they were. Every row but the edit also stops the
// timer. An edit stops nothing, since PutIntent leaves the timer alone, and it
// is the timer's own read of the row, under opMu, that leaves the edited job
// alone. The last row
// is a new set-up whose review passed in the same second as the first's, so
// only the job's id tells the two apart.
func TestAReviewsTimerThatFiresAfterTheJobMovedOnDoesNothing(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		moveOn  func(t *testing.T, j *Job, srv *sshtest.Server, clock *handClock)
		stopped bool
	}{
		{"a Confirm", func(t *testing.T, j *Job, srv *sshtest.Server, _ *handClock) {
			srv.Exec = afterResetConsole(srv)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForFinish(t, j, StateDone)
		}, true},
		{"a new review", func(t *testing.T, j *Job, _ *sshtest.Server, clock *handClock) {
			clock.move(time.Minute)
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"a new review that fails", func(t *testing.T, j *Job, srv *sshtest.Server, clock *handClock) {
			clock.move(time.Minute)
			inner := srv.Exec
			srv.Exec = func(cmd string) (string, int) {
				if strings.HasPrefix(cmd, "/import ") {
					return "failure: cannot read the file\n", 1
				}
				return inner(cmd)
			}
			if _, err := j.Review(ctx, "ajay", ""); err == nil {
				t.Fatal("the second review went through; this row needs it to fail")
			}
		}, true},
		{"an Abandon", func(t *testing.T, j *Job, _ *sshtest.Server, _ *handClock) {
			if err := j.Abandon(ctx, "ajay"); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"an edit", func(t *testing.T, j *Job, _ *sshtest.Server, _ *handClock) {
			doc, err := intent.Load(mustActive(t, j).Intent)
			if err != nil {
				t.Fatal(err)
			}
			doc.Wifi.SSIDs[0].Name = "The Smiths"
			y, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := j.PutIntent(ctx, "ajay", string(y)); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"an Abandon and a new set-up reviewed in the same second", func(t *testing.T, j *Job, srv *sshtest.Server, _ *handClock) {
			if err := j.Abandon(ctx, "ajay"); err != nil {
				t.Fatal(err)
			}
			startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timers := holdReviewTimers(t)
			var clock handClock
			j, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
			first := armed(t, timers)
			tc.moveOn(t, j, srv, &clock)
			before, sent := lastJob(t, j), len(srv.Commands())
			clock.move(30 * time.Minute)
			first.fire()
			if d := rowDiff(before, lastJob(t, j)); d != "" {
				t.Errorf("the first review's timer, fired after %s, changed the row's %s", tc.name, d)
			}
			if got := srv.Commands()[sent:]; len(got) != 0 {
				t.Errorf("the first review's timer, fired after %s, sent the router %q", tc.name, got)
			}
			if tc.stopped && !first.stopped() {
				t.Errorf("%s left the first review's timer armed", tc.name)
			}
		})
	}
}
