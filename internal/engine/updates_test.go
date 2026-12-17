package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// updateCheckEngine builds an engine whose RouterClient hands out f, and —
// when on — a household who has switched the check on.
func updateCheckEngine(t *testing.T, on bool) (*Engine, *store.Store, *routeros.Fake) {
	t.Helper()
	e, st := testEngine(t)
	f := routeros.NewFake()
	e.cfg.RouterClient = func() (routeros.Client, error) { return f, nil }
	if on {
		if err := st.Settings.Set(context.Background(), store.SettingUpdateCheckDaily, "1"); err != nil {
			t.Fatal(err)
		}
	}
	return e, st, f
}

// seedUpdate answers the fake's /system/package/update the way a real router
// prints it: one row with the installed and latest versions and the channel.
func seedUpdate(f *routeros.Fake, installed, latest, channel string) {
	f.Tables["system/package/update"] = []routeros.Object{
		{"installed-version": installed, "latest-version": latest, "channel": channel}}
}

// checkCalls counts how many times the fake was asked to run the check.
func checkCalls(f *routeros.Fake) int {
	n := 0
	for _, c := range f.Calls {
		if strings.Contains(c, "check-for-updates") {
			n++
		}
	}
	return n
}

// TestCheckForUpdatesDoesNothingWhenTheSettingIsOff pins the privacy promise
// the whole feature stands on (spec §9; the 2026-09-11 ruling that rejected a
// scheduled router-side check): the setting is off by default, and until a
// household turns it on, no check-for-updates command reaches the router —
// not an alarm, not a print, nothing.
func TestCheckForUpdatesDoesNothingWhenTheSettingIsOff(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, false)
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatalf("CheckForUpdates with the setting off = %v, want nil", err)
	}
	if n := checkCalls(f); n != 0 {
		t.Fatalf("the router was asked to check for updates %d time(s) with the setting off", n)
	}
	if alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "update_available"}); err != nil || len(alarms) != 0 {
		t.Fatalf("alarms = %+v %v, want none", alarms, err)
	}
}

// TestCheckForUpdatesWithoutAClientSourceDoesNothing pins the nil-client
// branch: an engine built with a zero-value Config (a future New caller that
// forgot RouterClient) and the setting already on from a previous run is a
// quiet no-op — no panic, no alarm, no error.
func TestCheckForUpdatesWithoutAClientSourceDoesNothing(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	if err := st.Settings.Set(ctx, store.SettingUpdateCheckDaily, "1"); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatalf("CheckForUpdates with no client source = %v, want nil", err)
	}
	if alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "update_available"}); err != nil || len(alarms) != 0 {
		t.Fatalf("alarms = %+v %v, want none", alarms, err)
	}
}

func TestCheckForUpdatesRaisesWhenAVersionIsAvailable(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "update_available"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 {
		t.Fatalf("alarms = %+v, want exactly one", alarms)
	}
	a := alarms[0]
	if a.DedupeKey != "update_available:7.25" {
		t.Fatalf("dedupe key = %q, want update_available:7.25", a.DedupeKey)
	}
	// The payload is a flat string map: that is exactly the shape the
	// notification dispatcher hands notify.Format (api/server.go).
	var payload map[string]string
	if err := json.Unmarshal(a.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"installed": "7.24.1", "latest": "7.25", "channel": "stable"}
	for k, v := range want {
		if payload[k] != v {
			t.Errorf("payload[%q] = %q, want %q", k, payload[k], v)
		}
	}
}

// TestCheckForUpdatesRaisesNothingWhenUpToDate covers both halves of spec
// §9's up-to-date sentence: no alarm when installed == latest, and the alarm
// an older check left open is cleared once the installed version catches up
// to it — it must not sit on the Alerts screen for ever.
func TestCheckForUpdatesRaisesNothingWhenUpToDate(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	// The household upgraded the router by hand — Amberwall never does —
	// and the next day's check finds the two versions equal.
	seedUpdate(f, "7.25", "7.25", "stable")
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "update_available"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 {
		t.Fatalf("alarms = %+v, want just the one raised before the upgrade", alarms)
	}
	if alarms[0].State != "acknowledged" {
		t.Fatalf("the caught-up alarm's state = %q, want acknowledged", alarms[0].State)
	}
}

func TestCheckForUpdatesRaisesOncePerVersion(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckForUpdates(ctx); err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "update_available"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 || alarms[0].State != "new" {
		t.Fatalf("alarms = %+v, want one still-new alarm: the daily check repeats, the alarm must not", alarms)
	}
}

// TestCheckForUpdatesRaisesAgainForANewerVersion: a newer version closes the
// alarm for the one the household skipped and raises its own (M5c spec §5.1).
// Before M5c the skipped version's alarm stayed open beside it. A version
// named again after another is news again, so it pushes too.
func TestCheckForUpdatesRaisesAgainForANewerVersion(t *testing.T) {
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	mustCheckForUpdates(t, e)
	first := updateAlarms(t, st)
	if len(first) != 1 || len(pushedAlarms(e)) != 1 {
		t.Fatalf("the first check stored %+v, want one update_available alarm, pushed", first)
	}
	seedUpdate(f, "7.24.1", "7.26", "stable")
	mustCheckForUpdates(t, e)
	alarms := updateAlarms(t, st)
	pushed := pushedAlarms(e)
	if len(alarms) != 2 || alarms[0].DedupeKey != "update_available:7.26" || alarms[0].State != "new" ||
		len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after 7.26 was named: alarms %+v, pushed %+v; want a new alarm for 7.26, pushed", alarms, pushed)
	}
	if alarms[1].ID != first[0].ID || alarms[1].State != "acknowledged" || alarms[1].DedupeKey != "retired:update_available:7.25" {
		t.Errorf("the 7.25 alarm is %+v, want it closed and retired", alarms[1])
	}
	seedUpdate(f, "7.24.1", "7.25", "stable")
	mustCheckForUpdates(t, e)
	alarms = updateAlarms(t, st)
	pushed = pushedAlarms(e)
	if len(alarms) != 3 || alarms[0].DedupeKey != "update_available:7.25" || alarms[0].State != "new" ||
		len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after 7.25 was named again: alarms %+v, pushed %+v; want a new alarm for 7.25, pushed", alarms, pushed)
	}
	if alarms[1].State != "acknowledged" {
		t.Errorf("the 7.26 alarm is %+v, want it closed", alarms[1])
	}
}

// failingCommandClient stands in for a router that refuses the check itself;
// everything else goes to the fake.
type failingCommandClient struct {
	*routeros.Fake
}

func (failingCommandClient) Command(context.Context, string, map[string]string) ([]routeros.Object, error) {
	return nil, errors.New("the router refused the check")
}

func TestCheckForUpdatesOnARouterErrorRaisesNothing(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	e.cfg.RouterClient = func() (routeros.Client, error) { return failingCommandClient{f}, nil }
	err := e.CheckForUpdates(ctx)
	if err == nil {
		t.Fatal("a failing check = nil error, want the router's error back")
	}
	if alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "update_available"}); err != nil || len(alarms) != 0 {
		t.Fatalf("alarms = %+v %v, want none from a failed check", alarms, err)
	}
}

// TestTheTickCallsCheckForUpdatesOnceADay is the schedule (brief step 4): the
// tick runs the check the first time it is due, not again within the day, and
// then again the next day — and never at all while the setting is off.
func TestTheTickCallsCheckForUpdatesOnceADay(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.24.1", "stable") // up to date: no alarm noise
	t0 := time.Unix(1_757_000_000, 0).UTC()

	if err := e.Tick(ctx, t0); err != nil {
		t.Fatal(err)
	}
	if n := checkCalls(f); n != 1 {
		t.Fatalf("the first tick ran the check %d time(s), want once", n)
	}
	if err := e.Tick(ctx, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := checkCalls(f); n != 1 {
		t.Fatalf("a tick an hour later ran the check again (%d so far)", n)
	}
	if err := e.Tick(ctx, t0.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := checkCalls(f); n != 2 {
		t.Fatalf("a tick the next day ran the check %d time(s) in total, want 2", n)
	}
	// Off means off: not even the due tick may reach the router.
	if err := st.Settings.Set(ctx, store.SettingUpdateCheckDaily, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, t0.Add(50*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := checkCalls(f); n != 2 {
		t.Fatalf("the tick ran the check with the setting off (%d calls)", n)
	}
}

// pushedAlarms drains e.Events() and returns the alarm carried by every
// "alarms" event in it. Each is one SSE message and, through internal/api's
// publishAlarm, one push to the household's phones.
func pushedAlarms(e *Engine) []store.Alarm {
	var out []store.Alarm
	for {
		select {
		case ev := <-e.Events():
			if ev.Name == "alarms" {
				al, _ := ev.Data.(store.Alarm)
				out = append(out, al)
			}
		default:
			return out
		}
	}
}

// updateAlarms is every update_available alarm, newest first.
func updateAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	alarms, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: "update_available"})
	if err != nil {
		t.Fatal(err)
	}
	return alarms
}

// mustCheckForUpdates runs one update check that must succeed.
func mustCheckForUpdates(t *testing.T, e *Engine) {
	t.Helper()
	if err := e.CheckForUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// raiseUnlessSeen is raise's twin (M5c spec §5.1): what it raises reaches SSE
// and a push through one "alarms" event and the timeline through one "alarm"
// event, exactly as raise's does. It raises nothing, and says nothing, while
// the same alarm is new or acknowledged.
func TestEngineRaiseUnlessSeenAnnouncesOnlyWhatItRaises(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	timeline := func() int {
		t.Helper()
		events, err := st.Events.List(ctx, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range events {
			if ev.Type == "alarm" {
				n++
			}
		}
		return n
	}
	a := store.NewAlarm{Type: "update_available", DedupeKey: "update_available:7.25", At: e.now(),
		Payload: map[string]string{"installed": "7.24.1", "latest": "7.25", "channel": "stable"}}
	if err := e.raiseUnlessSeen(ctx, a); err != nil {
		t.Fatal(err)
	}
	pushed := pushedAlarms(e)
	if len(pushed) != 1 || pushed[0].Type != "update_available" || pushed[0].State != "new" ||
		pushed[0].DedupeKey != "update_available:7.25" {
		t.Fatalf("the first raise pushed %+v, want the one new update_available alarm", pushed)
	}
	if n := timeline(); n != 1 {
		t.Fatalf("the first raise left %d alarm events on the timeline, want 1", n)
	}
	if err := e.raiseUnlessSeen(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Alarms.Ack(ctx, pushed[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := e.raiseUnlessSeen(ctx, a); err != nil {
		t.Fatal(err)
	}
	if again := pushedAlarms(e); len(again) != 0 {
		t.Errorf("raising the same alarm while it was new, then acknowledged, pushed %+v, want nothing", again)
	}
	if n := timeline(); n != 1 {
		t.Errorf("the timeline holds %d alarm events, want 1", n)
	}
}

// An update_available alarm the household acknowledged stays quiet while the
// router keeps naming the same version (M5c spec §5.1, A10). Before M5c the
// next day's check raised it again, and the phone buzzed again.
func TestCheckForUpdatesStaysQuietOnceAcknowledged(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	mustCheckForUpdates(t, e)
	alarms := updateAlarms(t, st)
	pushed := pushedAlarms(e)
	if len(alarms) != 1 || len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("the first check stored %+v and pushed %+v, want one update_available alarm, pushed", alarms, pushed)
	}
	if _, err := st.Alarms.Ack(ctx, alarms[0].ID); err != nil {
		t.Fatal(err)
	}
	mustCheckForUpdates(t, e)
	if pushed := pushedAlarms(e); len(pushed) != 0 {
		t.Errorf("the check after the acknowledgement pushed %+v, want nothing", pushed)
	}
	if got := updateAlarms(t, st); len(got) != 1 || got[0].ID != alarms[0].ID || got[0].State != "acknowledged" {
		t.Errorf("update_available alarms after the check: %+v, want the one, still acknowledged", got)
	}
}

// Installing a version closes every update_available alarm, even one for a
// version the household skipped on the way (M5c spec §5.1). Before M5c only
// the alarm for the installed version itself closed.
func TestCheckForUpdatesInstallingANewerVersionClosesTheSkippedOne(t *testing.T) {
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	mustCheckForUpdates(t, e)
	pushedAlarms(e)
	seedUpdate(f, "7.26", "7.26", "stable")
	mustCheckForUpdates(t, e)
	alarms := updateAlarms(t, st)
	if len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Fatalf("after 7.26 was installed: %+v, want the one 7.25 alarm, closed", alarms)
	}
	if pushed := pushedAlarms(e); len(pushed) != 0 {
		t.Errorf("the check after the install pushed %+v, want nothing", pushed)
	}
}

// A router that says it is up to date without naming the newest version is
// up to date, as the audit reads it (reconcile's updateChecked): the check
// closes every update_available alarm.
func TestCheckForUpdatesReadsAnUpToDateStatus(t *testing.T) {
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	mustCheckForUpdates(t, e)
	f.Tables["system/package/update"] = []routeros.Object{
		{"installed-version": "7.26", "channel": "stable", "status": "System is already up to date"}}
	mustCheckForUpdates(t, e)
	if alarms := updateAlarms(t, st); len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Fatalf("after the router said it is up to date: %+v, want the one alarm, closed", alarms)
	}
}

// A check the router could not finish names no newest version. Neither does a
// print without the update row, nor a status that says a new version exists
// without naming it, which the audit would count as checked. None is an
// answer to act on, so no alarm changes, and CheckForUpdates says the check
// failed, which has the tick try again in an hour (A11).
func TestCheckForUpdatesWithoutAnAnswerChangesNothing(t *testing.T) {
	ctx := context.Background()
	e, st, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.25", "stable")
	mustCheckForUpdates(t, e)
	before := updateAlarms(t, st)
	pushedAlarms(e)
	for _, c := range []struct {
		name string
		rows []routeros.Object
	}{
		{"a check that ended in an error", []routeros.Object{
			{"installed-version": "7.24.1", "channel": "stable", "status": "ERROR: could not resolve dns name"}}},
		{"a print without the update row", []routeros.Object{}},
		{"news of a version the router does not name", []routeros.Object{
			{"installed-version": "7.24.1", "channel": "stable", "status": "New version is available"}}},
	} {
		f.Tables["system/package/update"] = c.rows
		if err := e.CheckForUpdates(ctx); err == nil {
			t.Errorf("%s: CheckForUpdates = nil error, want the check reported as failed", c.name)
		}
		if alarms := updateAlarms(t, st); len(alarms) != 1 || alarms[0].ID != before[0].ID || alarms[0].State != "new" ||
			alarms[0].DedupeKey != "update_available:7.25" {
			t.Errorf("%s: update_available alarms %+v, want the 7.25 alarm open, as it was", c.name, alarms)
		}
		if pushed := pushedAlarms(e); len(pushed) != 0 {
			t.Errorf("%s: pushed %+v, want nothing", c.name, pushed)
		}
	}
}

// flakyUpdateRouter refuses the update check while down, and counts every
// attempt, answered or not.
type flakyUpdateRouter struct {
	*routeros.Fake
	down     bool
	attempts int
}

func (r *flakyUpdateRouter) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	r.attempts++
	if r.down {
		return nil, errors.New("dial tcp 192.168.88.1:443: connect: no route to host")
	}
	return r.Fake.Command(ctx, path, args)
}

// A11 (M5c spec §5.1): a failed update check is tried again after an hour,
// not at the next 15-second tick and not the next day. Once a check gets an
// answer, the next one is a day away.
func TestAFailedUpdateCheckIsTriedAgainAfterAnHour(t *testing.T) {
	ctx := context.Background()
	e, _, f := updateCheckEngine(t, true)
	seedUpdate(f, "7.24.1", "7.24.1", "stable")
	r := &flakyUpdateRouter{Fake: f, down: true}
	e.cfg.RouterClient = func() (routeros.Client, error) { return r, nil }
	t0 := time.Unix(1_757_000_000, 0).UTC()
	steps := []struct {
		at       time.Duration
		down     bool
		attempts int
		why      string
	}{
		{0, true, 1, "the first tick tries the check, and it fails"},
		{15 * time.Second, true, 1, "the next tick must not try again"},
		{time.Hour - time.Second, true, 1, "a tick short of an hour must not try again"},
		{time.Hour, false, 2, "a tick an hour after the failure tries again"},
		{2 * time.Hour, false, 2, "a check that got an answer is not tried again within the day"},
		{25 * time.Hour, false, 3, "a day after the answered check, the tick runs it again"},
	}
	for _, s := range steps {
		r.down = s.down
		if err := e.Tick(ctx, t0.Add(s.at)); err != nil {
			t.Fatal(err)
		}
		if r.attempts != s.attempts {
			t.Fatalf("at t0+%v: %d attempt(s) so far, want %d: %s", s.at, r.attempts, s.attempts, s.why)
		}
	}
}
