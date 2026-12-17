package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// landLaunch sets pollersReadBlock to land one launch in the window between
// pausePollers' (or resumePollers') read of the runner and its call on it:
// the relaunch a confirmed trust check, the audit fix's re-pin or the
// take-over's reconnect makes while an apply holds the pollers (M5c ruling
// PW-46). While the manager's lock is free in that window, the launch runs
// to its end inside it, as any of those could. While the caller holds the
// lock, the launch starts on its own goroutine and waits for the lock, as it
// would in production. launched closes once the launch has returned; seen
// counts the windows the block ran in.
func landLaunch(t *testing.T, r *trustRig) (launched <-chan struct{}, seen *atomic.Int32) {
	t.Helper()
	conn, err := r.m.load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	seen = new(atomic.Int32)
	r.m.pollersReadBlock = func() {
		if seen.Add(1) > 1 {
			return
		}
		if r.m.mu.TryLock() {
			r.m.mu.Unlock()
			r.m.launch(conn)
			close(done)
			return
		}
		go func() {
			r.m.launch(conn)
			close(done)
		}()
	}
	return done, seen
}

// waitLaunched waits for landLaunch's launch to return.
func waitLaunched(t *testing.T, launched <-chan struct{}) {
	t.Helper()
	select {
	case <-launched:
	case <-time.After(5 * time.Second):
		t.Fatal("the launch landed in the window never returned")
	}
}

// TestPausingThePollersLandsOnTheRunnerALaunchPutsInPlace is ruling PW-46's
// pause: a launch that comes while an apply's pausePollers runs replaces the
// runner, and the pause must hold on the runner it puts in place. Called
// after the manager's lock is let go, the pause landed on the runner the
// launch had just replaced, and the new one polled through the apply.
func TestPausingThePollersLandsOnTheRunnerALaunchPutsInPlace(t *testing.T) {
	r := newTrustRig(t)
	r.connect()
	r.presented.Store(trustPinned)
	r.start()
	first := r.runner()
	if first == nil {
		t.Fatal("start launched no runner")
	}
	launched, seen := landLaunch(t, r)
	r.m.pausePollers()
	if n := seen.Load(); n != 1 {
		t.Fatalf("pausePollers ran the window between its read and its call %d times, want once: no launch could land in it", n)
	}
	waitLaunched(t, launched)
	second := r.runner()
	if second == first {
		t.Fatalf("the launch in the window left the runner %p in place", first)
	}
	if !second.Paused() {
		t.Errorf("the runner a launch put in place while pausePollers ran is not paused (the one it replaced: paused %v): the pollers poll on through the apply", first.Paused())
	}
}

// TestResumingThePollersLandsOnTheRunnerALaunchPutsInPlace is ruling PW-46's
// resume, the worst case: a launch that comes while an apply's resumePollers
// runs copies the paused state into the runner it puts in place, and the
// resume must reach that runner. Called after the manager's lock is let go,
// the resume landed on the runner the launch had just replaced, and the
// pollers stayed paused after the apply until the next one resumed them.
func TestResumingThePollersLandsOnTheRunnerALaunchPutsInPlace(t *testing.T) {
	r := newTrustRig(t)
	r.connect()
	r.presented.Store(trustPinned)
	r.start()
	first := r.runner()
	if first == nil {
		t.Fatal("start launched no runner")
	}
	r.m.pausePollers()
	if !first.Paused() {
		t.Fatal("pausePollers did not pause the runner")
	}
	launched, seen := landLaunch(t, r)
	r.m.resumePollers()
	if n := seen.Load(); n != 1 {
		t.Fatalf("resumePollers ran the window between its read and its call %d times, want once: no launch could land in it", n)
	}
	waitLaunched(t, launched)
	second := r.runner()
	if second == first {
		t.Fatalf("the launch in the window left the runner %p in place", first)
	}
	if second.Paused() {
		t.Errorf("the runner a launch put in place while resumePollers ran is still paused (the one it replaced: paused %v): the pollers stay paused after the apply until the next one resumes them", first.Paused())
	}
}
