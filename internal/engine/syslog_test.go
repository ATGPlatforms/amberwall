package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestSyslogAccountLinesBecomeTimelineEventsNotAlarms(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	e := New(st, Config{})
	at := time.Now()
	for _, line := range []collect.SyslogLine{
		{At: at, Class: "account", Event: "router_login", User: "amberwall", From: "10.73.31.204", Service: "ssh", Message: "user amberwall logged in from 10.73.31.204 via ssh"},
		{At: at, Class: "account", Event: "router_login_failure", User: "admin", From: "203.0.113.7", Service: "ssh"},
	} {
		l := line
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &l}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := st.Events.List(ctx, 10, 0)
	if err != nil || len(events) != 2 {
		t.Fatalf("events = %d %v", len(events), err)
	}
	if events[0].Type != "router_login_failure" || events[1].Type != "router_login" {
		t.Fatalf("event types = %q %q", events[0].Type, events[1].Type)
	}
	alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{})
	if len(alarms) != 0 {
		t.Errorf("M2a raises no alarms for account lines: %+v", alarms)
	}
}

// TestSystemStartedIsATimelineEventOnly is launch-safety spec S2's fourth
// change. Anyone on the LAN can send a line as the router, and a forged
// "system started" line raised a reboot alarm, which pushes, and poked the
// list sync, which holds back the household's applies. The line is a
// timeline event now, and nothing more: the uptime check raises the reboot
// alarm and pokes the sync on its own.
func TestSystemStartedIsATimelineEventOnly(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	fired := 0
	e := New(st, Config{OnReboot: func() { fired++ }})
	at := time.Unix(1_756_000_000, 0)
	line, ok := collect.ParseSyslog("<30>Aug 24 01:46:40 home-router system started", at)
	if !ok || line.Event != "router_started" {
		t.Fatalf("the line parsed as %+v, %v", line, ok)
	}
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &line}); err != nil {
		t.Fatal(err)
	}
	if alarms := alarmsOf(t, st); len(alarms) != 0 {
		t.Errorf("alarms = %+v, want none", alarms)
	}
	if fired != 0 {
		t.Errorf("OnReboot was called %d times, want never", fired)
	}
	events, err := st.Events.List(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != "router_started" {
		t.Fatalf("events = %+v, want one, router_started", events)
	}
}

// TestARebootSeenByBothIsOneAlarmFromTheUptimeCheck: the "system started"
// line reaches the receiver within about a second of boot, before the next
// poll. The poll's uptime alone raises the alarm, so one reboot is one
// alarm, the uptime check's, with the version and board it read.
func TestARebootSeenByBothIsOneAlarmFromTheUptimeCheck(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	e := New(st, Config{})
	at := time.Unix(1_756_000_000, 0)
	if err := e.Process(ctx, resourceObs(at.Add(-time.Hour), 100000)); err != nil {
		t.Fatal(err)
	}
	line := collect.SyslogLine{At: at, Class: "system", Event: "router_started", Message: "system started"}
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: at, Syslog: &line}); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, resourceObs(at.Add(15*time.Second), 15)); err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "router_reboot"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 || payloadOf(t, alarms[0])["version"] != "7.24.1 (stable)" {
		t.Fatalf("router_reboot alarms = %+v, want one, the uptime check's", alarms)
	}
}

func TestUnclassifiedSyslogIsStoredRawAndPruned(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	e := New(st, Config{SyslogKeep: 5})
	for i := 0; i < 12; i++ {
		line := collect.SyslogLine{At: time.Now(), Host: "home-router", Facility: 3, Severity: 6,
			Message: "query from 192.168.88.2: #" + string(rune('a'+i)) + " x. A"}
		if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: time.Now(), Syslog: &line}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.Syslog.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) > 5 {
		t.Fatalf("the ring kept %d rows, want at most 5", len(rows))
	}
	if rows[0].Host != "home-router" || rows[0].Facility != 3 {
		t.Errorf("row = %+v", rows[0])
	}
}

func TestDNSLinesGoToTheLogAndNotTheRawRing(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	e := New(st, Config{})
	now := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
	doc := &intent.Document{}
	l := NewDNSLog(DNSLogConfig{Store: st, Doc: func() *intent.Document { return doc },
		Now: func() time.Time { return now }, Enabled: true})
	e.SetDNSLog(l)

	line, _ := collect.ParseSyslog("<30>Sep  7 10:00:00 home-router query from 192.168.88.20: #1 news.example. A", now)
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: now, Syslog: &line}); err != nil {
		t.Fatal(err)
	}
	raw, err := st.Syslog.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 0 {
		t.Fatalf("a lookup was stored raw as well: %+v", raw)
	}
	// A dns-topic line the parser does not understand still goes to the ring.
	other, _ := collect.ParseSyslog("<28>Sep  7 10:00:01 home-router DoH server response not OK: 0:  [ignoring repeated messages]", now)
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: now, Syslog: &other}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := st.Syslog.List(ctx, 10); len(raw) != 1 {
		t.Fatalf("the unparseable line did not reach the ring: %+v", raw)
	}
	// With no log wired at all — a daemon started before Task 15's wiring —
	// nothing changes: the line goes to the ring as it did in M2a.
	bare := New(st, Config{})
	if err := bare.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: now, Syslog: &line}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := st.Syslog.List(ctx, 10); len(raw) != 2 {
		t.Fatalf("without a log, a lookup must still be kept raw: %+v", raw)
	}
}
