package main

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// nextInterfaceObs waits for the next interfaces observation on out.
func nextInterfaceObs(t *testing.T, out <-chan collect.Observation) collect.Observation {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case o := <-out:
			if o.Kind == collect.KindInterfaces {
				return o
			}
		case <-deadline:
			t.Fatal("no interface observation arrived")
		}
	}
}

// wanDownsRaised replays obs at 0 s, 31 s and 62 s apart against a fresh
// engine: the WAN port's link stays down past WANDownAfter (the 30 s
// default), so exactly one wan_down must come out of it.
func wanDownsRaised(t *testing.T, obs collect.Observation) int {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := engine.New(st, engine.Config{})
	t0 := time.Now()
	for _, at := range []time.Duration{0, 31 * time.Second, 62 * time.Second} {
		o := obs
		o.At = t0.Add(at)
		if err := e.Process(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	down, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "wan_down"})
	if err != nil {
		t.Fatal(err)
	}
	return len(down)
}

// TestAdoptNamesTheLiveRunnerTheWAN is the review's probe
// (TestProbeAdoptLeavesTheRunnerWithoutTheWANName) lifted as a regression
// test. Connect starts the runner before any version exists; the first
// version — Adopt's — then writes router.wan_interface, and recordVersion
// hands the name to the live runner through ManagerConfig.WANInterfaceSet
// (serve wires it to nameWAN), instead of the runner learning it only at a
// restart (spec D2: "no WAN watch" is for a router with no settings yet).
// The fake router's WAN is static (no DHCP client anywhere), so the name on
// the observation is the only thing that can start the watch.
func TestAdoptNamesTheLiveRunnerTheWAN(t *testing.T) {
	ctx := context.Background()
	t.Setenv("AW_ROUTER_HOST", "192.0.2.1")
	t.Setenv("AW_ROUTER_PASSWORD", "x")
	t.Setenv("AW_DEV_FAST_POLL", "1")

	fake := routeros.NewFake()
	// A static WAN on ether1: no DHCP client anywhere. Link is down.
	fake.Tables["interface"] = []routeros.Object{
		{".id": "*1", "name": "ether1", "rx-byte": "1000", "tx-byte": "2000", "running": "false", "link-downs": "1"},
		{".id": "*2", "name": "ether2", "rx-byte": "1000", "tx-byte": "2000", "running": "true", "link-downs": "0"},
	}
	fake.Tables["ip/dhcp-client"] = []routeros.Object{}
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return fake, nil }
	t.Cleanup(func() { newClient = oldClient })

	// Case 1: the runner Connect launched, then Adopt's write. The write and
	// the nameWAN call are one step in production — recordVersion sets the
	// setting and calls ManagerConfig.WANInterfaceSet with what it wrote.
	st1, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st1.Close() })
	m := newRouterManager(st1, engine.New(st1, engine.Config{}))
	out := make(chan collect.Observation, 256)
	runCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	m.start(runCtx, out)

	o0 := nextInterfaceObs(t, out)
	if o0.WANName != "" {
		t.Fatalf("WANName = %q before any version, want empty: nothing names the WAN yet", o0.WANName)
	}

	if err := st1.Settings.Set(ctx, "router.wan_interface", "ether1"); err != nil {
		t.Fatal(err)
	}
	m.nameWAN("ether1")

	o1 := nextInterfaceObs(t, out)
	if o1.WANName != "ether1" {
		t.Fatalf("after Adopt's write the runner's WANName = %q, want ether1", o1.WANName)
	}
	if n := wanDownsRaised(t, o1); n != 1 {
		t.Fatalf("wan_down raised = %d, want 1: the named port's link stays down past WANDownAfter", n)
	}

	// Case 2: the same daemon restarted — launch reads the setting at start,
	// so the restarted runner names the WAN the same way.
	st2, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	if err := st2.Settings.Set(ctx, "router.wan_interface", "ether1"); err != nil {
		t.Fatal(err)
	}
	m2 := newRouterManager(st2, engine.New(st2, engine.Config{}))
	out2 := make(chan collect.Observation, 256)
	runCtx2, cancel2 := context.WithCancel(ctx)
	t.Cleanup(cancel2)
	m2.start(runCtx2, out2)
	o2 := nextInterfaceObs(t, out2)
	if o2.WANName != "ether1" {
		t.Fatalf("after a restart the runner's WANName = %q, want ether1", o2.WANName)
	}
	if n := wanDownsRaised(t, o2); n != 1 {
		t.Fatalf("after a restart wan_down raised = %d, want 1", n)
	}
}
