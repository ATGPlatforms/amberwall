package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
)

func TestRuleCountersKeepTheLatestAndWhenItStartedCounting(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	e := New(st, Config{})
	at := time.Unix(1_757_000_000, 0).UTC()
	send := func(t2 time.Time, packets int64) {
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindCounters, At: t2,
			Counters: []collect.RuleCounter{{Key: "fw:raw:threat-src:feodo", Packets: packets, Bytes: packets * 100}}}); err != nil {
			t.Fatal(err)
		}
	}
	send(at, 10)
	got := e.RuleCounters()["fw:raw:threat-src:feodo"]
	if got.Packets != 10 || got.Bytes != 1000 || !got.Since.Equal(at) {
		t.Fatalf("first sighting = %+v", got)
	}
	// A later, larger count keeps the SAME since: the rule has been counting
	// all along, which is what "since the rule was loaded" means (D9).
	send(at.Add(time.Minute), 25)
	got = e.RuleCounters()["fw:raw:threat-src:feodo"]
	if got.Packets != 25 || !got.Since.Equal(at) {
		t.Fatalf("second sighting = %+v", got)
	}
	// A DECREASE is a reset — a reboot, or the rule being re-added by an
	// apply — and it is the only signal the router gives that the counter's
	// own clock started again.
	send(at.Add(2*time.Minute), 3)
	got = e.RuleCounters()["fw:raw:threat-src:feodo"]
	if got.Packets != 3 || !got.Since.Equal(at.Add(2*time.Minute)) {
		t.Fatalf("after a reset = %+v", got)
	}
	// The map handed out is a copy: a caller must not be able to edit the
	// engine's own state, and the Protect view holds one across a request.
	snap := e.RuleCounters()
	snap["fw:raw:threat-src:feodo"] = RuleCount{Packets: 999}
	if e.RuleCounters()["fw:raw:threat-src:feodo"].Packets != 3 {
		t.Fatal("RuleCounters handed out its own map")
	}
}

// TestOnRebootFiresFromTheUptimeCheckAlone: the uptime decrease a resource
// poll sees fires the hook. The "system started" line used to fire it too,
// but anyone on the LAN can send that line, so it is a timeline event only
// (launch-safety spec S2).
func TestOnRebootFiresFromTheUptimeCheckAlone(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	fired := make(chan struct{}, 4)
	e := New(st, Config{OnReboot: func() { fired <- struct{}{} }})
	at := time.Unix(1_757_000_000, 0).UTC()

	// The uptime decrease a resource poll sees.
	res := func(uptime int64, t2 time.Time) collect.Observation {
		return collect.Observation{Kind: collect.KindResource, At: t2,
			Resource: &collect.ResourceStats{UptimeSeconds: uptime, TotalMemory: 1, FreeMemory: 1}}
	}
	if err := e.Process(ctx, res(1000, at)); err != nil {
		t.Fatal(err)
	}
	if len(fired) != 0 {
		t.Fatal("the first resource poll is not a reboot")
	}
	if err := e.Process(ctx, res(5, at.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	if len(fired) != 1 {
		t.Fatalf("%d hook calls after an uptime decrease, want one", len(fired))
	}

	// The "system started" line, which arrives within about a second of
	// boot, fires nothing.
	line, ok := collect.ParseSyslog("<30>Aug 31 19:47:51 home-router system started", at)
	if !ok {
		t.Fatal("the captured line must parse")
	}
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &line}); err != nil {
		t.Fatal(err)
	}
	if len(fired) != 1 {
		t.Fatalf("%d hook calls, want the uptime check's alone: the syslog line fired it too", len(fired))
	}
}
