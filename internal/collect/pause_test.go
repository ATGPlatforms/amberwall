package collect

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// tickPoller reports every poll on a channel so the test can observe polling
// stopping and restarting without sleeping on wall-clock guesses.
type tickPoller struct{ polled chan struct{} }

func (tickPoller) Name() string            { return "tick" }
func (tickPoller) Interval() time.Duration { return 5 * time.Millisecond }
func (p tickPoller) Poll(ctx context.Context, _ routeros.Client) (Observation, error) {
	select {
	case p.polled <- struct{}{}:
	case <-ctx.Done():
	}
	return Observation{Kind: KindPollError, At: time.Now(), PollError: &PollError{Source: "tick"}}, nil
}

func TestRunnerPauseStopsPollingAndResumeRestartsIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := tickPoller{polled: make(chan struct{}, 64)}
	out := make(chan Observation, 64)
	go func() {
		for { // drain
			if _, ok := <-out; !ok {
				return
			}
		}
	}()
	r := NewRunner(routeros.NewFake(), out, RunnerOptions{}, p)
	go r.Run(ctx)

	select {
	case <-p.polled:
	case <-time.After(2 * time.Second):
		t.Fatal("the poller never ran")
	}
	r.Pause()
	if !r.Paused() {
		t.Fatal("Paused() must report the pause")
	}
	// drain whatever was already in flight, then assert silence
	for len(p.polled) > 0 {
		<-p.polled
	}
	select {
	case <-p.polled:
		t.Fatal("a paused runner must not start another poll")
	case <-time.After(200 * time.Millisecond):
	}
	if st := r.Status(); st[0].State != "paused" {
		t.Errorf("status = %+v, want paused", st[0])
	}
	r.Resume()
	select {
	case <-p.polled:
	case <-time.After(2 * time.Second):
		t.Fatal("polling did not resume")
	}
	if r.Paused() {
		t.Error("Paused() must clear on resume")
	}
}

func TestPauseThenCancelDoesNotLeakTheRunner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := tickPoller{polled: make(chan struct{}, 8)}
	out := make(chan Observation, 8)
	r := NewRunner(routeros.NewFake(), out, RunnerOptions{}, p)
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	r.Pause()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a paused runner must still stop when its context is cancelled")
	}
}
