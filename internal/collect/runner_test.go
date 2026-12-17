package collect

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func fastIntervals() map[string]time.Duration {
	return map[string]time.Duration{"interfaces": 10 * time.Millisecond, "leases": 10 * time.Millisecond}
}

func TestRunnerEmitsObservations(t *testing.T) {
	f := routeros.NewFake()
	seedFromFixture(t, f, "interface", "interface.json")
	seedFromFixture(t, f, "ip/dhcp-server/lease", "lease.json")
	out := make(chan Observation, 16)
	r := NewRunner(f, out, RunnerOptions{Intervals: fastIntervals()}, NewInterfacePoller(), NewLeasePoller())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	seen := map[Kind]bool{}
	deadline := time.After(2 * time.Second)
	for !seen[KindInterfaces] || !seen[KindLeases] {
		select {
		case o := <-out:
			seen[o.Kind] = true
		case <-deadline:
			t.Fatalf("timed out; seen = %v", seen)
		}
	}
	for _, st := range r.Status() {
		if st.State != "running" {
			t.Fatalf("poller %s state = %s", st.Name, st.State)
		}
	}
}

func TestRunnerBackoffOnError(t *testing.T) {
	f := routeros.NewFake() // nothing seeded → every print is a 404
	out := make(chan Observation, 16)
	r := NewRunner(f, out, RunnerOptions{Intervals: fastIntervals()}, NewLeasePoller())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	select {
	case o := <-out:
		if o.Kind != KindPollError || o.PollError == nil || o.PollError.Source != "leases" {
			t.Fatalf("obs = %+v", o)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no poll_error observation")
	}
	waitFor(t, 2*time.Second, func() bool {
		sts := r.Status()
		return len(sts) == 1 && sts[0].State == "backoff" && sts[0].LastError != ""
	})
}

// waitFor polls cond until true or the deadline expires.
func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

// movingPoller answers one interval before its first poll and another after
// it — the conntrack poller's shape.
type movingPoller struct {
	mu          sync.Mutex
	polls       int
	first, then time.Duration
}

func (p *movingPoller) Name() string { return "moving" }
func (p *movingPoller) Interval() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.polls == 0 {
		return p.first
	}
	return p.then
}
func (p *movingPoller) Poll(context.Context, routeros.Client) (Observation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.polls++
	return Observation{Kind: KindResource, At: time.Now()}, nil
}

// TestRunnerReReadsAMovingInterval pins P8: the interval is re-read after
// every poll, so a poller that stretches itself is honoured for the very next
// sleep. With the interval read once at start, ten milliseconds would run the
// poll dozens of times inside this window.
func TestRunnerReReadsAMovingInterval(t *testing.T) {
	p := &movingPoller{first: 10 * time.Millisecond, then: time.Second}
	out := make(chan Observation, 64)
	r := NewRunner(routeros.NewFake(), out, RunnerOptions{}, p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	time.Sleep(300 * time.Millisecond)
	p.mu.Lock()
	n := p.polls
	p.mu.Unlock()
	if n != 1 {
		t.Fatalf("polls in 300 ms = %d, want exactly 1: the runner kept the interval it read before the first poll", n)
	}
}

// disablingPoller disables itself with a reason on its very first poll — the
// runner's own shape for "tell me why", regardless of which real poller
// triggers it.
type disablingPoller struct{ reason string }

func (disablingPoller) Name() string            { return "disabling" }
func (disablingPoller) Interval() time.Duration { return 10 * time.Millisecond }
func (p disablingPoller) Poll(context.Context, routeros.Client) (Observation, error) {
	return Observation{}, DisableReason(p.reason)
}

func TestRunnerLogsThePollersOwnDisableReason(t *testing.T) {
	oldLogger := slog.Default()
	var logs safeBuffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(oldLogger)

	out := make(chan Observation, 4)
	r := NewRunner(routeros.NewFake(), out, RunnerOptions{}, disablingPoller{reason: "no wireless interfaces on this device"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Run(ctx) // the one poller disables on its first poll, so Run returns on its own

	if sts := r.Status(); len(sts) != 1 || sts[0].State != "disabled" {
		t.Fatalf("status = %+v", sts)
	}
	got := logs.String()
	if !strings.Contains(got, `msg="poller disabled"`) || !strings.Contains(got, "poller=disabling") ||
		!strings.Contains(got, `reason="no wireless interfaces on this device"`) {
		t.Fatalf("disable log = %q", got)
	}
}

// flushingPoller retires like the radio poller does when a router has no
// Wi-Fi: it hands back a final observation for the engine to act on.
type flushingPoller struct{}

func (flushingPoller) Name() string            { return "flushing" }
func (flushingPoller) Interval() time.Duration { return 10 * time.Millisecond }
func (flushingPoller) Poll(context.Context, routeros.Client) (Observation, error) {
	return Observation{Kind: KindRadios, At: time.Now()}, DisableReason("no wireless interfaces on this device")
}

// TestRunnerEmitsARetiringPollersFinalObservation: a poller that retires with
// an observation has it emitted before the poller is dropped, so the engine
// can flush state (the radio poller clears a router's failed radios this way).
func TestRunnerEmitsARetiringPollersFinalObservation(t *testing.T) {
	captureLogs(t)
	out := make(chan Observation, 4)
	r := NewRunner(routeros.NewFake(), out, RunnerOptions{}, flushingPoller{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Run(ctx) // the one poller retires on its first poll, so Run returns on its own
	select {
	case o := <-out:
		if o.Kind != KindRadios || len(o.Radios) != 0 {
			t.Fatalf("flushed obs = %+v, want an empty radios read", o)
		}
	default:
		t.Fatal("the retiring poller's final observation was not emitted")
	}
	if sts := r.Status(); len(sts) != 1 || sts[0].State != "disabled" {
		t.Fatalf("status = %+v, want the poller disabled", sts)
	}
}

// TestRunnerEmitsNothingWhenARetiringPollerHasNoObservation: a poller that
// retires with a zero Observation (every poller but the radio one) emits
// nothing — the disable branch is unchanged for them.
func TestRunnerEmitsNothingWhenARetiringPollerHasNoObservation(t *testing.T) {
	captureLogs(t)
	out := make(chan Observation, 4)
	r := NewRunner(routeros.NewFake(), out, RunnerOptions{}, disablingPoller{reason: "menu absent on this device"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Run(ctx)
	select {
	case o := <-out:
		t.Fatalf("a poller that retired with no observation emitted %+v, want nothing", o)
	default:
	}
}
