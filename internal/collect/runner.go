package collect

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// PollerStatus is one poller's health, for the router-status API.
type PollerStatus struct {
	Name        string    `json:"name"`
	State       string    `json:"state"` // running | backoff | disabled
	LastSuccess time.Time `json:"lastSuccess"`
	LastError   string    `json:"lastError"`
}

// RunnerOptions tunes the Runner; Intervals overrides per-poller intervals
// (used by AW_DEV_FAST_POLL and tests), MaxBackoff caps exponential backoff
// (default 5 min per master §4.5). WANInterface is the configured WAN
// interface name, router.wan_interface, passed to any poller that accepts
// one: the ARP poller's fallback (M1 carry-forward, spec §12), and the
// interface poller's choice of DHCP client (M5c spec §5.2).
type RunnerOptions struct {
	Intervals    map[string]time.Duration
	MaxBackoff   time.Duration
	WANInterface string
}

// Runner runs pollers on jittered tickers with per-call timeouts and
// exponential backoff, emitting Observations to out.
type Runner struct {
	client  routeros.Client
	out     chan<- Observation
	opts    RunnerOptions
	pollers []Poller

	mu     sync.Mutex
	status map[string]*PollerStatus

	pauseMu sync.Mutex
	paused  bool
	resumed chan struct{}
}

// NewRunner builds a Runner; call Run to start it.
func NewRunner(c routeros.Client, out chan<- Observation, opts RunnerOptions, pollers ...Poller) *Runner {
	if opts.MaxBackoff == 0 {
		opts.MaxBackoff = 5 * time.Minute
	}
	r := &Runner{client: c, out: out, opts: opts, pollers: pollers, status: map[string]*PollerStatus{}}
	for _, p := range pollers {
		if s, ok := p.(interface{ SetWANInterface(string) }); ok && opts.WANInterface != "" {
			s.SetWANInterface(opts.WANInterface)
		}
		r.status[p.Name()] = &PollerStatus{Name: p.Name(), State: "running"}
	}
	return r
}

// SetWANInterface names the WAN on a live runner: the same hand-off
// NewRunner makes from RunnerOptions.WANInterface at construction, for a
// name that arrives after the runner started — reconcile's recordVersion
// writes router.wan_interface when a version becomes current, and on a
// fresh install that first version is Adopt's, written while the
// Connect-started runner is already polling. The pollers keep M1's choice
// until a name arrives and carry the new one from their next poll on; an
// empty name changes nothing, as at construction (a router never applied to
// has no setting).
func (r *Runner) SetWANInterface(name string) {
	if name == "" {
		return
	}
	for _, p := range r.pollers {
		if s, ok := p.(interface{ SetWANInterface(string) }); ok {
			s.SetWANInterface(name)
		}
	}
}

// Run blocks until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, p := range r.pollers {
		wg.Add(1)
		go func(p Poller) {
			defer wg.Done()
			r.loop(ctx, p)
		}(p)
	}
	wg.Wait()
}

func (r *Runner) interval(p Poller) time.Duration {
	if d, ok := r.opts.Intervals[p.Name()]; ok {
		return d
	}
	return p.Interval()
}

// pollTimeout bounds one call: the poll interval, capped at 50 s (REST calls
// die at 60 s router-side; the client caps at 55 s).
func pollTimeout(interval time.Duration) time.Duration {
	if interval > 50*time.Second {
		return 50 * time.Second
	}
	return interval
}

// jittered adds 0–10 % to d so pollers drift apart.
func jittered(d time.Duration) time.Duration {
	return d + time.Duration(rand.Int64N(int64(d)/10+1))
}

// Pause stops the pollers from starting new polls. An apply holds this from
// its first operation until the health probe passes, so telemetry never races
// configuration (master §4.5). In-flight polls finish normally.
func (r *Runner) Pause() {
	r.pauseMu.Lock()
	defer r.pauseMu.Unlock()
	if r.paused {
		return
	}
	r.paused = true
	r.resumed = make(chan struct{})
}

// Resume lets the pollers run again.
func (r *Runner) Resume() {
	r.pauseMu.Lock()
	defer r.pauseMu.Unlock()
	if !r.paused {
		return
	}
	r.paused = false
	close(r.resumed)
	r.resumed = nil
}

// Paused reports whether polling is currently held.
func (r *Runner) Paused() bool {
	r.pauseMu.Lock()
	defer r.pauseMu.Unlock()
	return r.paused
}

// waitResume blocks while paused; it returns false when ctx ends first, so a
// paused runner still shuts down promptly.
func (r *Runner) waitResume(ctx context.Context) bool {
	r.pauseMu.Lock()
	paused, ch := r.paused, r.resumed
	r.pauseMu.Unlock()
	if !paused {
		return true
	}
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	}
}

func (r *Runner) loop(ctx context.Context, p Poller) {
	base := r.interval(p)
	select { // jittered start
	case <-ctx.Done():
		return
	case <-time.After(time.Duration(rand.Int64N(int64(base) + 1))):
	}
	backoff := base
	for {
		if !r.waitResume(ctx) {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, pollTimeout(base))
		obs, err := p.Poll(cctx, r.client)
		cancel()
		// Re-read after the poll (P8): a poller whose interval moves — the
		// conntrack poller stretches under load — is honoured for the sleep
		// that follows and for the next poll's timeout, not from the next
		// process start. The Intervals override still wins inside interval.
		base = r.interval(p)
		switch {
		case errors.Is(err, ErrDisable):
			r.setStatus(p.Name(), "disabled", err)
			reason := "no reason given"
			var dr *disableErr
			if errors.As(err, &dr) {
				reason = dr.reason
			}
			slog.Info("poller disabled", "poller", p.Name(), "reason", reason)
			// A retiring poller may hand back a final observation to flush
			// state: the radio poller returns an empty radios read so the
			// engine clears a router's failed radios when its Wi-Fi is gone.
			// Pollers that retire with a zero Observation (every other one)
			// emit nothing.
			if obs.Kind != "" {
				r.emit(ctx, obs)
			}
			return
		case err != nil:
			r.setStatus(p.Name(), "backoff", err)
			r.emit(ctx, Observation{Kind: KindPollError, At: time.Now(),
				PollError: &PollError{Source: p.Name(), Message: err.Error()}})
			backoff = min(backoff*2, r.opts.MaxBackoff)
		default:
			r.setStatus(p.Name(), "running", nil)
			backoff = base
			r.emit(ctx, obs)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(jittered(backoff)):
		}
	}
}

func (r *Runner) emit(ctx context.Context, obs Observation) {
	select {
	case r.out <- obs:
	case <-ctx.Done():
	}
}

func (r *Runner) setStatus(name, state string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.status[name]
	st.State = state
	if err == nil {
		st.LastSuccess = time.Now()
		st.LastError = ""
	} else {
		st.LastError = err.Error()
	}
}

// Status returns a sorted snapshot of poller states.
func (r *Runner) Status() []PollerStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PollerStatus, 0, len(r.status))
	for _, st := range r.status {
		out = append(out, *st)
	}
	paused := r.Paused()
	for i := range out {
		if paused && out[i].State == "running" {
			out[i].State = "paused"
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
