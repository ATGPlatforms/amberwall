package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// alarmsOf reads every alarm the engine has raised.
func alarmsOf(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	got, err := st.Alarms.List(context.Background(), store.AlarmFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func payloadOf(t *testing.T, a store.Alarm) map[string]string {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal(a.Payload, &m); err != nil {
		t.Fatalf("payload %s: %v", a.Payload, err)
	}
	return m
}

// engineWithHits is an engine with a hits log and a named device.
func engineWithHits(t *testing.T, at time.Time) (*Engine, *store.Store, int64) {
	t.Helper()
	st := testStore(t)
	e := New(st, Config{})
	e.SetHitsLog(NewHitsLog(HitsLogConfig{Store: st, Attr: e.Attribution(),
		Now: func() time.Time { return at }}))
	dev, _, err := st.Devices.UpsertSeen(context.Background(), store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Rename(context.Background(), dev.ID, "Kids iPad"); err != nil {
		t.Fatal(err)
	}
	return e, st, dev.ID
}

// feed parses a captured message as the receiver does, arriving at the
// instant the test is reasoning about. ParseSyslog dates every line by its
// arrival and never reads the header's time (launch-safety spec S2), so the
// header written from at is only what a router on the same clock would send,
// and every alarm here keys its dedupe on at.
func feed(e *Engine, at time.Time, msg string) error {
	line, ok := collect.ParseSyslog("<30>"+at.Format("Jan _2 15:04:05")+" home-router "+msg, at)
	if !ok {
		return fmt.Errorf("the line did not parse: %s", msg)
	}
	return e.Process(context.Background(), collect.Observation{
		Kind: collect.KindSyslog, At: at, Syslog: &line})
}

func TestAnOutboundThreatHitRaisesAndNamesTheDevice(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, id := engineWithHits(t, at)
	msg := "aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44100->203.0.113.9:443, len 60"
	if err := feed(e, at, msg); err != nil {
		t.Fatal(err)
	}
	got := alarmsOf(t, st)
	if len(got) != 1 || got[0].Type != "threat_hit" {
		t.Fatalf("alarms = %+v", got)
	}
	if got[0].DeviceID == nil || *got[0].DeviceID != id {
		t.Fatalf("the alarm does not name the device: %+v", got[0])
	}
	p := payloadOf(t, got[0])
	for k, want := range map[string]string{"name": "Kids iPad", "src": "192.168.88.20",
		"dst": "203.0.113.9", "dstPort": "443", "proto": "TCP",
		"feed": "feodo", "feedName": "Feodo Tracker"} {
		if p[k] != want {
			t.Errorf("payload[%q] = %q, want %q", k, p[k], want)
		}
	}
	// P10: the key is device-or-source, destination, feed and the UTC hour.
	wantKey := fmt.Sprintf("%d|203.0.113.9|feodo|%d", id, at.UTC().Unix()/3600)
	if got[0].DedupeKey != wantKey {
		t.Fatalf("dedupe key = %q, want %q", got[0].DedupeKey, wantKey)
	}
	// A second hit in the same hour raises nothing; a different destination
	// does; the next hour does.
	if err := feed(e, at.Add(time.Minute), msg); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 1 {
		t.Fatalf("%d alarms after a repeat, want one", n)
	}
	other := "aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44100->198.51.100.7:443, len 60"
	if err := feed(e, at.Add(2*time.Minute), other); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 2 {
		t.Fatalf("%d alarms after a second destination, want two", n)
	}
	if err := feed(e, at.Add(time.Hour), msg); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 3 {
		t.Fatalf("%d alarms in the next hour, want three", n)
	}
}

func TestAnInboundHitAndABypassAttemptRaiseNothing(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, _ := engineWithHits(t, at)
	// D7: a listed address knocking from the WAN is counted and shown, never
	// notified — otherwise a scanned WAN is a phone buzzing all night.
	for _, msg := range []string{
		"aw-threat:feodo:in: prerouting: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:44512->192.0.2.1:443, len 60",
		"aw-bypass:dot: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44100->1.1.1.1:853, len 60",
		"aw-bypass:doh: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44102->9.9.9.9:443, len 60",
	} {
		if err := feed(e, at, msg); err != nil {
			t.Fatal(err)
		}
	}
	if got := alarmsOf(t, st); len(got) != 0 {
		t.Fatalf("alarms = %+v, want none", got)
	}
	// They are still stored, which is what the device page and the card read.
	e.hitsLog().Flush(context.Background())
	rows, _, _ := st.ThreatHits.List(context.Background(), store.ThreatHitFilter{Limit: 10})
	if len(rows) != 3 {
		t.Fatalf("%d rows, want all three counted and shown", len(rows))
	}
}

func TestAPortScanRaisesOncePerSourcePerHour(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, id := engineWithHits(t, at)
	msg := "aw-portscan: forward: in:bridge out:bridge, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:51234->192.168.88.40:22, len 60"
	for i := range 3 {
		if err := feed(e, at.Add(time.Duration(i)*time.Minute), msg); err != nil {
			t.Fatal(err)
		}
	}
	got := alarmsOf(t, st)
	if len(got) != 1 || got[0].Type != "port_scan" {
		t.Fatalf("alarms = %+v", got)
	}
	if got[0].DeviceID == nil || *got[0].DeviceID != id {
		t.Fatalf("the scan alarm does not name the device: %+v", got[0])
	}
	p := payloadOf(t, got[0])
	if p["name"] != "Kids iPad" || p["src"] != "192.168.88.20" {
		t.Fatalf("payload = %+v", p)
	}
	if want := fmt.Sprintf("192.168.88.20|%d", at.UTC().Unix()/3600); got[0].DedupeKey != want {
		t.Fatalf("dedupe key = %q, want %q", got[0].DedupeKey, want)
	}
}

func TestTheLoginBurstRaisesOnTheFifthAndStartsAgainAfterwards(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, _ := engineWithHits(t, at)
	fail := func(t time.Time, from string) error {
		return feed(e, t, "login failure for user admin from "+from+" via ssh")
	}
	// Four is not a burst.
	for i := range 4 {
		if err := fail(at.Add(time.Duration(i)*time.Second), "203.0.113.9"); err != nil {
			t.Fatal(err)
		}
	}
	if got := alarmsOf(t, st); len(got) != 0 {
		t.Fatalf("alarms after four failures = %+v, want none", got)
	}
	// Another source's failures do not count towards this one's.
	if err := fail(at.Add(5*time.Second), "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if got := alarmsOf(t, st); len(got) != 0 {
		t.Fatalf("alarms = %+v, want none: the fifth failure was from somebody else", got)
	}
	// The fifth from the same source is.
	if err := fail(at.Add(6*time.Second), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	got := alarmsOf(t, st)
	if len(got) != 1 || got[0].Type != "login_failure_burst" {
		t.Fatalf("alarms = %+v", got)
	}
	p := payloadOf(t, got[0])
	if p["from"] != "203.0.113.9" || p["via"] != "ssh" || p["count"] != "5" {
		t.Fatalf("payload = %+v", p)
	}
	if want := fmt.Sprintf("203.0.113.9|%d", at.Add(6*time.Second).UTC().Unix()/600); got[0].DedupeKey != want {
		t.Fatalf("dedupe key = %q, want %q", got[0].DedupeKey, want)
	}
	// P10: the fifth CLEARS the slice, so a sixth starts a new count rather
	// than raising on every failure from now on. (The dedupe would suppress
	// it inside this bucket anyway; the point is the next bucket does not
	// raise on its first failure.)
	if err := fail(at.Add(7*time.Second), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 1 {
		t.Fatalf("%d alarms after a sixth failure, want one", n)
	}
	// The next ten-minute bucket is what actually shows the clearing, and
	// nothing else does: while an uncleaned slice still holds this source's
	// five failures, the FIRST failure of the next bucket already finds
	// len >= 5 and raises a second alarm there; a cleared slice counts to
	// five again and raises on the fifth.
	//
	// The fourth of the four is the one that pins the window: the bucket
	// opens at +400 s, and +610 s is a shade more than ten minutes after the
	// sixth failure at +7 s, so that entry has fallen out of the window by
	// then and the count really is four. (Four failures alone cannot show
	// this — one inside the window plus four reaches five too.)
	next := at.Add(400 * time.Second)
	for i := range 3 {
		if err := fail(next.Add(time.Duration(i)*time.Second), "203.0.113.9"); err != nil {
			t.Fatal(err)
		}
	}
	if err := fail(next.Add(210*time.Second), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 1 {
		t.Fatalf("%d alarms after four failures in the next bucket, want one: the fifth failure cleared its window", n)
	}
	// The fifth there is the new count's fifth, under the next bucket's own
	// key — so the burst is a fresh alarm rather than a suppressed repeat.
	if err := fail(next.Add(211*time.Second), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 2 {
		t.Fatalf("%d alarms after a fifth failure in the next bucket, want two", n)
	}
	// A stale failure falls out of the window: four inside ten minutes and
	// one from before it is not a burst.
	for i := range 4 {
		if err := fail(at.Add(20*time.Minute+time.Duration(i)*time.Second), "203.0.113.11"); err != nil {
			t.Fatal(err)
		}
	}
	if err := fail(at.Add(45*time.Minute), "203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	if n := len(alarmsOf(t, st)); n != 2 {
		t.Fatalf("%d alarms, want two: the four earlier failures are outside the sliding ten minutes", n)
	}
	// The account line is still a timeline event, exactly as it was in M2a.
	evs, err := st.Events.List(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	failures := 0
	for _, ev := range evs {
		if ev.Type == "router_login_failure" {
			failures++
		}
	}
	if failures == 0 {
		t.Fatal("the login failures stopped being timeline events")
	}
}

// D8 (finding 20): the burst's payload carried from/via/count and nothing
// else, so both screens named a bare address even when the router's own log
// said the failures came from a device Amberwall knows — the bench's .2, which
// is Ajays-MBP. The attribution is the same cache the hits log reads (P8), and
// the lookup is made AFTER noteLoginFailure's window is unlocked: e.Attribution
// takes e.mu itself, so asking while the window is held would deadlock the
// engine rather than merely naming the wrong thing.
func TestALoginBurstNamesTheDeviceThatHeldTheAddress(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, id := engineWithHits(t, at)
	if err := st.Devices.RecordIP(context.Background(), id, "192.168.88.2", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	fail := func(t time.Time, from string) error {
		return feed(e, t, "login failure for user admin from "+from+" via ssh")
	}
	for i := range LoginBurstCount {
		if err := fail(at.Add(time.Duration(i)*time.Second), "192.168.88.2"); err != nil {
			t.Fatal(err)
		}
	}
	got := alarmsOf(t, st)
	if len(got) != 1 || got[0].Type != "login_failure_burst" {
		t.Fatalf("alarms = %+v", got)
	}
	if got[0].DeviceID == nil || *got[0].DeviceID != id {
		t.Fatalf("the burst does not name the device that held the address: %+v", got[0])
	}
	if p := payloadOf(t, got[0]); p["name"] != "Kids iPad" {
		t.Errorf("payload[\"name\"] = %q, want %q", p["name"], "Kids iPad")
	}
	// An address no device has ever held is not a device. The payload keeps
	// exactly the keys it always had — the ABSENCE of "name" is what the
	// screens read as "show the address instead", and an empty string would
	// read the same and say less.
	for i := range LoginBurstCount {
		if err := fail(at.Add(time.Minute+time.Duration(i)*time.Second), "203.0.113.9"); err != nil {
			t.Fatal(err)
		}
	}
	got = alarmsOf(t, st)
	if len(got) != 2 {
		t.Fatalf("alarms = %+v, want the unknown source's own burst as well", got)
	}
	var unknown *store.Alarm
	for i := range got {
		if payloadOf(t, got[i])["from"] == "203.0.113.9" {
			unknown = &got[i]
		}
	}
	if unknown == nil {
		t.Fatalf("no burst from the unknown address: %+v", got)
	}
	if unknown.DeviceID != nil {
		t.Errorf("the unknown source's burst names device %d", *unknown.DeviceID)
	}
	p := payloadOf(t, *unknown)
	if _, ok := p["name"]; ok {
		t.Errorf("payload carries name=%q for an address no device held", p["name"])
	}
	if p["from"] != "203.0.113.9" || p["via"] != "ssh" || p["count"] != "5" {
		t.Errorf("payload = %+v, want the three keys the burst always carried", p)
	}
}

// TestFailuresFromSomethingThatIsNotAnAddressCountNoBurst: anyone on the LAN
// can send a line as the router, and "from" was any word at all, so five
// lines could raise "five failed sign-ins" from a name the sender chose. The
// parser keeps "from" only when it is an address or a MAC address
// (launch-safety spec S2); anything else is "", which counts no burst.
func TestFailuresFromSomethingThatIsNotAnAddressCountNoBurst(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, _ := engineWithHits(t, at)
	for i := range 2 * LoginBurstCount {
		if err := feed(e, at.Add(time.Duration(i)*time.Second), "login failure for user admin from Kids-iPad via ssh"); err != nil {
			t.Fatal(err)
		}
	}
	if got := alarmsOf(t, st); len(got) != 0 {
		t.Fatalf("alarms = %+v, want none: \"Kids-iPad\" is not an address", got)
	}
}

// TestTickForgetsLoginFailuresOlderThanTheWindow is launch-safety spec S2:
// loginFails got a key for every source a failure named and never lost one,
// so a LAN host could grow it for ever. Tick drops a source once its newest
// failure is LoginBurstWindow old, and a source a burst has just emptied.
func TestTickForgetsLoginFailuresOlderThanTheWindow(t *testing.T) {
	ctx := context.Background()
	at := time.Unix(1_757_000_000, 0).UTC()
	e, _, _ := engineWithHits(t, at)
	sources := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.loginFails)
	}
	fail := func(at time.Time, from string) {
		t.Helper()
		if err := feed(e, at, "login failure for user admin from "+from+" via ssh"); err != nil {
			t.Fatal(err)
		}
	}
	fail(at, "203.0.113.1")                     // one failure
	fail(at.Add(-5*time.Minute), "203.0.113.2") // an older failure,
	fail(at.Add(time.Minute), "203.0.113.2")    // then a newer one
	for i := range LoginBurstCount {            // a burst, which empties its source
		fail(at.Add(time.Duration(i)*time.Second), "203.0.113.3")
	}
	if n := sources(); n != 3 {
		t.Fatalf("%d sources before any tick, want 3", n)
	}
	// A second before the first source's window runs out, the burst's
	// emptied source goes and the other two stay.
	if err := e.Tick(ctx, at.Add(LoginBurstWindow-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := sources(); n != 2 {
		t.Fatalf("%d sources a second before any window ran out, want 2: the burst's empty one goes at once", n)
	}
	// The first source's newest failure is now exactly the window old. The
	// second's newest is a minute younger, so it stays, though its older
	// failure is long out of the window.
	if err := e.Tick(ctx, at.Add(LoginBurstWindow)); err != nil {
		t.Fatal(err)
	}
	if n := sources(); n != 1 {
		t.Fatalf("%d sources once the first one's window ran out, want 1", n)
	}
	if err := e.Tick(ctx, at.Add(time.Minute+LoginBurstWindow)); err != nil {
		t.Fatal(err)
	}
	if n := sources(); n != 0 {
		t.Fatalf("%d sources once every window ran out, want none", n)
	}
}

// TestLoginFailuresAreCountedForAtMost1024Sources is launch-safety spec S2:
// while loginFails holds 1 024 sources, a failure from a new one is not
// counted, and one Warn an hour says so. A source already held still counts.
func TestLoginFailuresAreCountedForAtMost1024Sources(t *testing.T) {
	ctx := context.Background()
	logs := captureLogs(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, _ := engineWithHits(t, at)
	for i := range 1024 {
		if err := e.noteLoginFailure(ctx, fmt.Sprintf("10.0.%d.%d", i/256, i%256), "ssh", at); err != nil {
			t.Fatal(err)
		}
	}
	fail := func(at time.Time, from string) {
		t.Helper()
		if err := feed(e, at, "login failure for user admin from "+from+" via ssh"); err != nil {
			t.Fatal(err)
		}
	}
	// A new source fails five times in five seconds: none is counted.
	for i := range LoginBurstCount {
		fail(at.Add(time.Duration(i)*time.Second), "203.0.113.9")
	}
	e.mu.Lock()
	n := len(e.loginFails)
	e.mu.Unlock()
	if n != 1024 {
		t.Fatalf("loginFails holds %d sources, want 1024", n)
	}
	if got := alarmsOf(t, st); len(got) != 0 {
		t.Fatalf("alarms = %+v, want none: the new source's failures were not counted", got)
	}
	const warning = "login failures from new addresses were not counted"
	if c := strings.Count(logs.String(), warning); c != 1 {
		t.Fatalf("%d warnings for five uncounted failures, want 1:\n%s", c, logs.String())
	}
	// A source already held still counts: four more failures make its burst.
	for i := range LoginBurstCount - 1 {
		fail(at.Add(time.Duration(10+i)*time.Second), "10.0.0.1")
	}
	if got := alarmsOf(t, st); len(got) != 1 || payloadOf(t, got[0])["from"] != "10.0.0.1" {
		t.Fatalf("alarms = %+v, want the held source's burst", got)
	}
	// Exactly an hour after the first warning, the next uncounted failure
	// warns again.
	fail(at.Add(time.Hour), "203.0.113.9")
	if c := strings.Count(logs.String(), warning); c != 2 {
		t.Fatalf("%d warnings an hour on, want 2:\n%s", c, logs.String())
	}
}

// threatLine is an outbound threat hit from the named device to 203.0.113.n.
func threatLine(n int) string {
	return fmt.Sprintf("aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44100->203.0.113.%d:443, len 60", n)
}

// scanLine is a port scan from 192.168.88.n.
func scanLine(n int) string {
	return fmt.Sprintf("aw-portscan: forward: in:bridge out:bridge, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.%d:51234->192.168.88.40:22, len 60", n)
}

// TestEachForgeableTypeRecordsAtMost12AlarmsAnHour is launch-safety spec
// S2's alarm budget. Forged lines can raise threat_hit, port_scan and
// login_failure_burst, each alarm a push. Each of the three records at most
// 12 new alarms an hour: the 13th, here the 13th burst, raises nothing.
func TestEachForgeableTypeRecordsAtMost12AlarmsAnHour(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC().Truncate(time.Hour)
	for _, c := range []struct {
		typ   string
		lines func(i int) []string // the lines of the i-th distinct alarm
	}{
		{"threat_hit", func(i int) []string { return []string{threatLine(1 + i)} }},
		{"port_scan", func(i int) []string { return []string{scanLine(100 + i)} }},
		{"login_failure_burst", func(i int) []string {
			msg := fmt.Sprintf("login failure for user admin from 203.0.113.%d via ssh", 1+i)
			return []string{msg, msg, msg, msg, msg}
		}},
	} {
		t.Run(c.typ, func(t *testing.T) {
			e, st, _ := engineWithHits(t, at)
			for i := range 13 {
				for j, msg := range c.lines(i) {
					if err := feed(e, at.Add(time.Duration(i)*time.Minute+time.Duration(j)*time.Second), msg); err != nil {
						t.Fatal(err)
					}
				}
			}
			got := alarmsOf(t, st)
			if len(got) != 12 {
				t.Fatalf("%d alarms from 13 in an hour, want 12", len(got))
			}
			for _, a := range got {
				if a.Type != c.typ {
					t.Fatalf("an alarm of type %s, want %s", a.Type, c.typ)
				}
			}
		})
	}
}

// TestARepeatTheStoreDedupesSpendsNoBudget: the budget counts new alarms. A
// device that hits the same address all hour is one alarm, which leaves
// eleven for everything else.
func TestARepeatTheStoreDedupesSpendsNoBudget(t *testing.T) {
	at := time.Unix(1_757_000_000, 0).UTC().Truncate(time.Hour)
	e, st, _ := engineWithHits(t, at)
	for i := range 30 {
		if err := feed(e, at.Add(time.Duration(i)*time.Second), threatLine(1)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 11 {
		if err := feed(e, at.Add(time.Minute+time.Duration(i)*time.Second), threatLine(2+i)); err != nil {
			t.Fatal(err)
		}
	}
	if got := alarmsOf(t, st); len(got) != 12 {
		t.Fatalf("%d alarms, want 12: thirty lines to one address are one alarm, and eleven are left", len(got))
	}
}

// TestTheHourTurnLogsTheAlarmsItHeldBack: when the hour turns, one Warn per
// type gives the count of alarms the hour held back, each counted once
// however many lines repeated it, and a type that held none back gets no
// line. A tick within the hour writes nothing, and the next hour records
// alarms again.
func TestTheHourTurnLogsTheAlarmsItHeldBack(t *testing.T) {
	ctx := context.Background()
	logs := captureLogs(t)
	at := time.Unix(1_757_000_000, 0).UTC().Truncate(time.Hour)
	e, st, _ := engineWithHits(t, at)
	scan := func(at time.Time, n int) {
		t.Helper()
		if err := feed(e, at, scanLine(n)); err != nil {
			t.Fatal(err)
		}
	}
	// Fifteen sources scan, each twice: twelve alarms, and three held back.
	for i := range 15 {
		scan(at.Add(time.Duration(i)*time.Minute), 100+i)
		scan(at.Add(time.Duration(i)*time.Minute+time.Second), 100+i)
	}
	// One threat hit, well inside its own type's budget.
	if err := feed(e, at.Add(20*time.Minute), threatLine(1)); err != nil {
		t.Fatal(err)
	}
	if got := alarmsOf(t, st); len(got) != 13 {
		t.Fatalf("%d alarms, want 13: twelve scans and the hit", len(got))
	}
	const msg = "alarms over the hourly limit were not recorded"
	if err := e.Tick(ctx, at.Add(59*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), msg) {
		t.Fatalf("written before the hour turned:\n%s", logs.String())
	}
	if err := e.Tick(ctx, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	want := `level=WARN msg="` + msg + `" type=port_scan count=3` + "\n"
	if c := strings.Count(logs.String(), msg); c != 1 || !strings.Contains(logs.String(), want) {
		t.Fatalf("%d lines when the hour turned, want one ending %q:\n%s", c, want, logs.String())
	}
	scan(at.Add(time.Hour+time.Minute), 100)
	if got := alarmsOf(t, st); len(got) != 14 {
		t.Fatalf("%d alarms, want 14: the new hour's first scan is recorded", len(got))
	}
}

// TestTheFirstAlarmOfANewHourIsRecordedBeforeAnyTick: the hour also turns at
// the first raise in it, so the new hour's budget does not wait for a tick,
// and the hour before still gets its line.
func TestTheFirstAlarmOfANewHourIsRecordedBeforeAnyTick(t *testing.T) {
	logs := captureLogs(t)
	at := time.Unix(1_757_000_000, 0).UTC().Truncate(time.Hour)
	e, st, _ := engineWithHits(t, at)
	for i := range 13 {
		if err := feed(e, at.Add(time.Duration(i)*time.Minute), scanLine(100+i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := feed(e, at.Add(time.Hour), scanLine(100)); err != nil {
		t.Fatal(err)
	}
	if got := alarmsOf(t, st); len(got) != 13 {
		t.Fatalf("%d alarms, want 13: twelve, and the new hour's first", len(got))
	}
	want := `level=WARN msg="alarms over the hourly limit were not recorded" type=port_scan count=1` + "\n"
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("no line ending %q:\n%s", want, logs.String())
	}
}

// TestNoThreatAlarmWhileHitLoggingIsOff is M5b spec §4.3: while the household
// has "Tell me about hits" off, an outbound hit raises nothing, even from a
// router that still logs (not fixed yet, or edited by hand). The hit is still
// recorded, a port scan still raises, and once the switch is back on the next
// hit raises again.
func TestNoThreatAlarmWhileHitLoggingIsOff(t *testing.T) {
	ctx := context.Background()
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, _ := engineWithHits(t, at)
	on := false
	e.cfg.LogHits = func(context.Context) (bool, error) { return on, nil }
	out := "aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44100->203.0.113.9:443, len 60"
	scan := "aw-portscan: forward: in:bridge out:bridge, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:51234->192.168.88.40:22, len 60"
	for _, msg := range []string{out, scan} {
		if err := feed(e, at, msg); err != nil {
			t.Fatal(err)
		}
	}
	if got := alarmsOf(t, st); len(got) != 1 || got[0].Type != "port_scan" {
		t.Fatalf("with hit logging off: alarms = %+v, want the port scan's alone", got)
	}
	e.hitsLog().Flush(ctx)
	rows, _, err := st.ThreatHits.List(ctx, store.ThreatHitFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	recorded := false
	for _, r := range rows {
		recorded = recorded || r.Kind == "threat" && r.Feed == "feodo" && r.Dst == "203.0.113.9"
	}
	if !recorded {
		t.Fatalf("the hit was not recorded: %+v", rows)
	}

	on = true
	if err := feed(e, at.Add(time.Minute), out); err != nil {
		t.Fatal(err)
	}
	// Newest first: the hit a minute on, then the port scan.
	if got := alarmsOf(t, st); len(got) != 2 || got[0].Type != "threat_hit" {
		t.Fatalf("with hit logging back on: alarms = %+v, want a threat_hit beside the port scan", got)
	}
}

// TestAnUnreadableHitLoggingSwitchRaisesNothing: when the switch can't be
// read, the line fails with the reason and raises nothing. The hit is
// recorded all the same.
func TestAnUnreadableHitLoggingSwitchRaisesNothing(t *testing.T) {
	ctx := context.Background()
	at := time.Unix(1_757_000_000, 0).UTC()
	e, st, _ := engineWithHits(t, at)
	gone := errors.New("the store is gone")
	e.cfg.LogHits = func(context.Context) (bool, error) { return true, gone }
	out := "aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:44100->203.0.113.9:443, len 60"
	if err := feed(e, at, out); !errors.Is(err, gone) {
		t.Fatalf("feed = %v, want the switch's own error", err)
	}
	if got := alarmsOf(t, st); len(got) != 0 {
		t.Fatalf("alarms = %+v, want none", got)
	}
	e.hitsLog().Flush(ctx)
	rows, _, err := st.ThreatHits.List(ctx, store.ThreatHitFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d rows, want the hit recorded", len(rows))
	}
}
