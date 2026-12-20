package takeover

import (
	"context"
	"errors"
	"fmt"
	"reflect"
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

// The event a take-over ends on is the one the wizard re-reads on. It draws
// the running card until GET /takeover says the job has ended, and nothing
// else ever prompts it to read again, so that event must go out only once the
// row says how the job ended (M5c W5, ruling PW-19), on every path that
// reaches finish. Each case below is one of those paths.
func TestTheEventAJobEndsOnGoesOutAfterItsRow(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		want   State
		step   Step
		status string
		end    func(t *testing.T) (*Job, func() []atEvent)
	}{
		{"a take-over that worked", StateDone, StepAudit, "ok", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, moving)
			srv.Exec = afterResetConsole(srv)
			return confirmWatched(t, j)
		}},
		{"a take-over whose audit failed", StateDone, StepAudit, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				moving(c)
				c.Audit = func(context.Context) (string, error) { return "", errors.New("the router did not answer") }
			})
			srv.Exec = afterResetConsole(srv)
			return confirmWatched(t, j)
		}},
		{"a take-over with no audit to run", StateDone, StepAudit, "skipped", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, func(c *Config) { moving(c); c.Audit = nil })
			srv.Exec = afterResetConsole(srv)
			return confirmWatched(t, j)
		}},
		{"a row that cannot be read, before the reset", StateFailed, StepReset, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, moving)
			srv.Exec = afterResetConsole(srv)
			job := mustActive(t, j)
			job.Rendered = []byte("{not json")
			if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			return confirmWatched(t, j)
		}},
		{"a row that cannot be read, resumed past the reset", StateFailed, StepWait, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			st := storeWithJob(t, StepWait, StateRunning)
			job := jobIn(t, st)
			job.Rendered = []byte("{not json")
			if _, err := st.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			return resumeWatched(t, st)
		}},
		{"a reset the router refused", StateFailed, StepReset, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, moving)
			inner := afterResetConsole(srv)
			srv.Exec = func(cmd string) (string, int) {
				if strings.Contains(cmd, "reset-configuration") {
					return "bad parameter run-after-reset\n", 0
				}
				return inner(cmd)
			}
			return confirmWatched(t, j)
		}},
		{"a router that named another certificate", StateFailed, StepWait, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			// The router's own shell names a certificate other than the one
			// the handshake showed, and the job fails where it refuses
			// (ruling PW-50).
			j, srv, _ := reviewedJobWith(t, moving)
			inner := afterResetConsole(srv)
			srv.Exec = func(cmd string) (string, int) {
				if strings.Contains(cmd, "aw-www-ssl fp=") {
					return vouches(otherRESTFingerprint)
				}
				return inner(cmd)
			}
			return confirmWatched(t, j)
		}},
		{"a router that never came back", StateFailed, StepWait, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
			var down atomic.Bool
			gone := errors.New("dial tcp: connect: no route to host")
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				moving(c)
				dial := c.DialSSH
				c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
					if down.Load() {
						return nil, gone
					}
					return dial(ctx, sc)
				}
				c.RESTFingerprint = func(context.Context, string) (string, error) {
					if down.Load() {
						return "", gone
					}
					return testRESTFingerprint, nil
				}
			})
			inner := afterResetConsole(srv)
			srv.Exec = func(cmd string) (string, int) {
				if strings.Contains(cmd, "reset-configuration") {
					down.Store(true)
					return "", 0
				}
				return inner(cmd)
			}
			return confirmWatched(t, j)
		}},
		{"a router that came back unhealthy", StateFailed, StepVerify, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				moving(c)
				f := takenOverFake()
				f.Tables["ip/dhcp-server"] = []routeros.Object{}
				c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) { return f, nil }
			})
			srv.Exec = afterResetConsole(srv)
			return confirmWatched(t, j)
		}},
		{"a take-over that could not be recorded", StateFailed, StepRecord, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			// Step 8 writes through the manager, so a manager over a store
			// that has gone away fails that step and nothing before it.
			gone := emptyStore(t)
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				moving(c)
				c.Manager = reconcile.NewManager(reconcile.ManagerConfig{Store: gone,
					Client: func() (routeros.Client, error) { return takenOverFake(), nil }})
			})
			srv.Exec = afterResetConsole(srv)
			if err := gone.Close(); err != nil {
				t.Fatal(err)
			}
			return confirmWatched(t, j)
		}},
		{"a take-over that panicked", StateFailed, StepAudit, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				moving(c)
				c.Audit = func(context.Context) (string, error) { panic("the audit fell over") }
			})
			srv.Exec = afterResetConsole(srv)
			return confirmWatched(t, j)
		}},
		{"a resumed job with no saved credentials", StateFailed, StepWait, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			st := storeWithJob(t, StepWait, StateRunning)
			job := jobIn(t, st)
			job.Creds = store.TakeoverCreds{}
			if _, err := st.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			return resumeWatched(t, st)
		}},
		{"a restore the router never answered", StateFailed, StepReset, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, _ := failedTakeoverDialling(t, func(routeros.SSHConfig) error {
				return errors.New("dial tcp: connect: no route to host")
			})
			seen := watchEvents(t, j)
			if _, err := j.Recover(ctx, "ajay", currentID(t, j), "restore", "pw"); err == nil {
				t.Fatal("a restore that reached nothing = nil, want its error")
			}
			return j, seen
		}},
		{"a restore that was never confirmed", StateFailed, StepReset, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			j, _ := failedTakeoverDialling(t, nil)
			return restoreWatched(t, j)
		}},
		{"a restore that took", StateRestored, StepReset, "ok", func(t *testing.T) (*Job, func() []atEvent) {
			j, srv := failedTakeoverDialling(t, nil)
			putBack(srv)
			return restoreWatched(t, j)
		}},
		{"a restore that panicked", StateFailed, StepReset, "failed", func(t *testing.T) (*Job, func() []atEvent) {
			// The load goes out signed in as the service user; the first
			// dial as admin is the confirmation's, from the goroutine that
			// waits for the router to come back.
			j, _ := failedTakeoverDialling(t, func(sc routeros.SSHConfig) error {
				if sc.User == "admin" {
					panic("the dial fell over")
				}
				return nil
			})
			return restoreWatched(t, j)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, seen := tc.end(t)
			waitForFinish(t, j, tc.want)
			endsAfterItsRow(t, j, seen(), tc.want, tc.step, tc.status)
		})
	}
}

// atEvent is one take-over event, with what GET /takeover answered and what
// the job row held at the instant it went out.
type atEvent struct {
	p   Progress
	st  Status
	row store.TakeoverJob
}

// watchEvents records every take-over event from here on, with atEvent's two
// reads. Both are made in the goroutine that emits, before it goes on
// (onEmitForTest), because a reader of Events() is not so placed: measured on
// the done path before this change, a reader that re-read on each event it
// received found the job still running at its last event in 99 runs of 100,
// but in only 11 of 100 under -race. A test built on one would mostly pass,
// under -race, on the very order it exists to fail.
func watchEvents(t *testing.T, j *Job) func() []atEvent {
	t.Helper()
	var mu sync.Mutex
	var seen []atEvent
	j.onEmitForTest(func(ev reconcile.Event) {
		p, ok := ev.Data.(Progress)
		if !ok {
			return
		}
		ctx := context.Background()
		st, err := j.Status(ctx)
		if err != nil {
			t.Errorf("GET /takeover at %s %s: %v", p.Step, p.Status, err)
		}
		row, _, err := j.cfg.Store.Takeover.Latest(ctx)
		if err != nil {
			t.Errorf("the row at %s %s: %v", p.Step, p.Status, err)
		}
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, atEvent{p: p, st: st, row: row})
	})
	return func() []atEvent {
		mu.Lock()
		defer mu.Unlock()
		return append([]atEvent(nil), seen...)
	}
}

// endsAfterItsRow is the rule, asked of a job that has finished: its last
// event is the step it ended on, and a browser that re-read on that event was
// told what it is told now, from the row there is now.
func endsAfterItsRow(t *testing.T, j *Job, seen []atEvent, want State, step Step, status string) {
	t.Helper()
	if len(seen) == 0 {
		t.Fatal("the job emitted nothing")
	}
	last := seen[len(seen)-1]
	if last.p.Step != step || last.p.Status != status {
		t.Fatalf("the last event = %s %s, want %s %s", last.p.Step, last.p.Status, step, status)
	}
	if last.st.Active || last.st.State != want {
		t.Errorf("GET /takeover at the last event said active=%v, state %q; want a job that has ended %s",
			last.st.Active, last.st.State, want)
	}
	now, err := j.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d := statusDiff(last.st, now); d != "" {
		t.Errorf("GET /takeover at the last event and once the job had ended differ in %s", d)
	}
	if d := rowDiff(last.row, lastJob(t, j)); d != "" {
		t.Errorf("the row at the last event is not the one the job ended with: %s", d)
	}
}

// statusDiff names what differs between two answers to GET /takeover.
func statusDiff(a, b Status) string {
	var d []string
	if a.Active != b.Active {
		d = append(d, fmt.Sprintf("active (%v, then %v)", a.Active, b.Active))
	}
	if a.State != b.State {
		d = append(d, fmt.Sprintf("state (%s, then %s)", a.State, b.State))
	}
	if a.NeedsPassword != b.NeedsPassword {
		d = append(d, fmt.Sprintf("needsPassword (%v, then %v)", a.NeedsPassword, b.NeedsPassword))
	}
	if len(d) == 0 && !reflect.DeepEqual(a, b) {
		d = append(d, "another field")
	}
	return strings.Join(d, ", ")
}

// rowDiff names what differs between two copies of the job row. It never
// prints a credential, only whether the two copies hold the same ones.
func rowDiff(a, b store.TakeoverJob) string {
	var d []string
	if a.State != b.State {
		d = append(d, fmt.Sprintf("state (%s, then %s)", a.State, b.State))
	}
	if a.Creds != b.Creds {
		d = append(d, fmt.Sprintf("credentials (empty %v, then empty %v)", a.Creds.Empty(), b.Creds.Empty()))
	}
	if !a.UpdatedAt.Equal(b.UpdatedAt) {
		d = append(d, fmt.Sprintf("updated_at (%s, then %s)",
			a.UpdatedAt.Format(time.TimeOnly), b.UpdatedAt.Format(time.TimeOnly)))
	}
	if len(d) == 0 && !reflect.DeepEqual(a, b) {
		d = append(d, "another column")
	}
	return strings.Join(d, ", ")
}

// moving is a clock that reads a second later every time it is asked, so a
// row written again after an event cannot pass for the row that was there
// when it went out.
func moving(c *Config) {
	c.Now = advancingClock(time.Date(2026, 9, 4, 10, 15, 0, 0, time.UTC), time.Second)
}

// confirmWatched confirms a reviewed job, watching every event from there on.
func confirmWatched(t *testing.T, j *Job) (*Job, func() []atEvent) {
	t.Helper()
	seen := watchEvents(t, j)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	return j, seen
}

// resumeWatched is what serve does at startup over a store a take-over was
// running in — jobOver, on the moving clock — watching every event from the
// resume on.
func resumeWatched(t *testing.T, st *store.Store) (*Job, func() []atEvent) {
	t.Helper()
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j, _ := testJobOn(t, st, afterResetFake(), srv, moving)
	seen := watchEvents(t, j)
	j.Resume(context.Background())
	return j, seen
}

// restoreWatched asks a failed job to put back what the user had, with the
// password they typed, watching every event from there on.
func restoreWatched(t *testing.T, j *Job) (*Job, func() []atEvent) {
	t.Helper()
	seen := watchEvents(t, j)
	if _, err := j.Recover(context.Background(), "ajay", currentID(t, j), "restore", "pw"); err != nil {
		t.Fatal(err)
	}
	return j, seen
}

// failedTakeoverDialling is failedTakeover on the moving clock, with gate in
// front of the job's SSH dial once the take-over has failed: a dial the gate
// refuses fails, and a gate may panic. A nil gate lets every dial through.
func failedTakeoverDialling(t *testing.T, gate func(routeros.SSHConfig) error) (*Job, *sshtest.Server) {
	t.Helper()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	var armed atomic.Bool
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		moving(c)
		restFailsAsAmberwall(c)
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if gate != nil && armed.Load() {
				if err := gate(sc); err != nil {
					return nil, err
				}
			}
			return dial(ctx, sc)
		}
	})
	srv.Exec = partialTakeoverConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateFailed)
	armed.Store(true)
	return j, srv
}
