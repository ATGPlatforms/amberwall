package reconcile

import (
	"context"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// pushedAlarms drains m.Events() and returns the alarm carried by every
// "alarms" event in it. Each is one SSE message and, through internal/api's
// publishAlarm, one push to the household's phones.
func pushedAlarms(m *Manager) []store.Alarm {
	var out []store.Alarm
	for {
		select {
		case ev := <-m.Events():
			if ev.Name == "alarms" {
				al, _ := ev.Data.(store.Alarm)
				out = append(out, al)
			}
		default:
			return out
		}
	}
}

// driftAlarms is every config_drift alarm, newest first.
func driftAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	alarms, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: "config_drift"})
	if err != nil {
		t.Fatal(err)
	}
	return alarms
}

// acknowledge is the household pressing Acknowledge on an alarm
// (internal/api/alarms.go).
func acknowledge(t *testing.T, st *store.Store, id int64) {
	t.Helper()
	if _, err := st.Alarms.Ack(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

// mustCheckDrift runs one drift check, which also runs the leftovers pass.
func mustCheckDrift(t *testing.T, m *Manager) DriftReport {
	t.Helper()
	rep, err := m.CheckDrift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// raiseOrphan leaves the state M2 leaves (M5b's ledger, carried as FR-4): a
// store failure after the check replaced its stored list, and before the
// alarm was updated, keeps an alarm under an older key open beside the real
// one, and no later check names that key again. key is a key no check here
// produces.
func raiseOrphan(t *testing.T, m *Manager, st *store.Store, alarmType, key string) store.Alarm {
	t.Helper()
	al, raised, err := st.Alarms.Raise(context.Background(), store.NewAlarm{Type: alarmType, DedupeKey: key,
		At: m.cfg.Now(), Payload: map[string]string{"count": "1"}})
	if err != nil || !raised {
		t.Fatalf("raising the orphan: raised %v, err %v", raised, err)
	}
	return al
}

// alarmNow reads one alarm back.
func alarmNow(t *testing.T, st *store.Store, id int64) store.Alarm {
	t.Helper()
	al, ok, err := st.Alarms.Get(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("alarm %d: found %v, err %v", id, ok, err)
	}
	return al
}

// raiseUnlessSeen is raise's twin (M5c spec §5.1): what it raises reaches SSE
// and a push through one "alarms" event and the timeline through one "alarm"
// event, exactly as raise's does. It raises nothing, and says nothing, while
// the same alarm is new or acknowledged.
func TestManagerRaiseUnlessSeenAnnouncesOnlyWhatItRaises(t *testing.T) {
	ctx := context.Background()
	m, st, _ := adoptedManager(t)
	drainEvents(m)
	timeline := func() int {
		t.Helper()
		events, err := st.Events.List(ctx, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range events {
			if e.Type == "alarm" {
				n++
			}
		}
		return n
	}
	before := timeline()
	a := store.NewAlarm{Type: "config_drift", DedupeKey: "x", At: m.cfg.Now(), Payload: map[string]string{"count": "1"}}
	if err := m.raiseUnlessSeen(ctx, a); err != nil {
		t.Fatal(err)
	}
	pushed := pushedAlarms(m)
	if len(pushed) != 1 || pushed[0].Type != "config_drift" || pushed[0].State != "new" || pushed[0].DedupeKey != "x" {
		t.Fatalf("the first raise pushed %+v, want the one new config_drift alarm", pushed)
	}
	if got := timeline() - before; got != 1 {
		t.Fatalf("the first raise added %d alarm events to the timeline, want 1", got)
	}
	if err := m.raiseUnlessSeen(ctx, a); err != nil {
		t.Fatal(err)
	}
	acknowledge(t, st, pushed[0].ID)
	if err := m.raiseUnlessSeen(ctx, a); err != nil {
		t.Fatal(err)
	}
	if again := pushedAlarms(m); len(again) != 0 {
		t.Errorf("raising the same alarm while it was new, then acknowledged, pushed %+v, want nothing", again)
	}
	if got := timeline() - before; got != 1 {
		t.Errorf("the timeline holds %d alarm events from these raises, want 1", got)
	}
}

// An acknowledged config_drift alarm stays quiet while the drift is the same
// (M5c spec §5.1): the next check raises nothing and pushes nothing. Before
// M5c every check raised it again, and the phone buzzed again.
func TestAnAcknowledgedDriftAlarmStaysQuietWhileTheDriftIsTheSame(t *testing.T) {
	m, st, f := adoptedManager(t)
	drainEvents(m)
	winboxEdit(f)
	mustCheckDrift(t, m)
	alarms := driftAlarms(t, st)
	pushed := pushedAlarms(m)
	if len(alarms) != 1 || len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("the first check stored %+v and pushed %+v, want one config_drift alarm, pushed", alarms, pushed)
	}
	acknowledge(t, st, alarms[0].ID)
	mustCheckDrift(t, m)
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("the check after the acknowledgement pushed %+v, want nothing", pushed)
	}
	if got := driftAlarms(t, st); len(got) != 1 || got[0].ID != alarms[0].ID || got[0].State != "acknowledged" {
		t.Errorf("config_drift alarms after the check: %+v, want the one, still acknowledged", got)
	}
}

// A changed drift closes the old alarm and pushes the new one. A drift that
// changes back is news again, so it pushes too.
func TestAChangedDriftClosesTheOldAlarmAndPushesTheNewOne(t *testing.T) {
	m, st, f := adoptedManager(t)
	drainEvents(m)
	winboxEdit(f)
	mustCheckDrift(t, m)
	first := driftAlarms(t, st)
	if len(first) != 1 || len(pushedAlarms(m)) != 1 {
		t.Fatalf("the first check stored %+v, want one config_drift alarm, pushed", first)
	}
	f.Tables["ip/dns/static"] = append(f.Tables["ip/dns/static"], routeros.Object{
		".id": "*yy", "name": "sneaky.home", "address": "192.0.2.5"})
	mustCheckDrift(t, m)
	alarms := driftAlarms(t, st)
	pushed := pushedAlarms(m)
	if len(alarms) != 2 || alarms[0].State != "new" || len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after the drift changed: alarms %+v, pushed %+v; want a second alarm, open and pushed", alarms, pushed)
	}
	if alarms[1].ID != first[0].ID || alarms[1].State != "acknowledged" {
		t.Errorf("the first alarm is %+v, want it closed", alarms[1])
	}
	statics := f.Tables["ip/dns/static"]
	f.Tables["ip/dns/static"] = statics[:len(statics)-1]
	mustCheckDrift(t, m)
	alarms = driftAlarms(t, st)
	pushed = pushedAlarms(m)
	if len(alarms) != 3 || alarms[0].State != "new" || alarms[0].DedupeKey != first[0].DedupeKey ||
		len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after the drift changed back: alarms %+v, pushed %+v; want a third alarm for the first drift, open and pushed", alarms, pushed)
	}
	if alarms[1].State != "acknowledged" {
		t.Errorf("the second alarm is %+v, want it closed", alarms[1])
	}
}

// A drift that clears and later comes back pushes again, though the
// household acknowledged it the first time.
func TestADriftThatClearsAndComesBackPushesAgain(t *testing.T) {
	m, st, f := adoptedManager(t)
	drainEvents(m)
	winboxEdit(f)
	mustCheckDrift(t, m)
	first := driftAlarms(t, st)
	if len(first) != 1 || len(pushedAlarms(m)) != 1 {
		t.Fatalf("the first check stored %+v, want one config_drift alarm, pushed", first)
	}
	acknowledge(t, st, first[0].ID)
	rows := f.Tables["ip/firewall/filter"]
	f.Tables["ip/firewall/filter"] = rows[:len(rows)-1]
	if rep := mustCheckDrift(t, m); len(rep.Items) != 0 {
		t.Fatalf("after the rule went: drift %+v, want none", rep.Items)
	}
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("the clean check pushed %+v, want nothing", pushed)
	}
	winboxEdit(f)
	mustCheckDrift(t, m)
	alarms := driftAlarms(t, st)
	pushed := pushedAlarms(m)
	if len(alarms) != 2 || alarms[0].State != "new" || alarms[0].DedupeKey != first[0].DedupeKey ||
		len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after the drift came back: alarms %+v, pushed %+v; want a second alarm for the same drift, open and pushed", alarms, pushed)
	}
}

// M2's orphan is swept at the next config_drift check, silently: while the
// drift remains, and when it clears.
func TestTheNextDriftCheckSweepsAnOrphanedAlarm(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	drainEvents(m)
	winboxEdit(f)
	mustCheckDrift(t, m)
	current := driftAlarms(t, st)
	if len(current) != 1 {
		t.Fatalf("the first check stored %+v, want one config_drift alarm", current)
	}
	orphan := raiseOrphan(t, m, st, "config_drift",
		DriftHash([]DriftItem{{Menu: "/ip/dns/static", Kind: DriftUntagged, Fingerprint: "long gone"}}))
	pushedAlarms(m)
	mustCheckDrift(t, m)
	if al := alarmNow(t, st, orphan.ID); al.State != "acknowledged" {
		t.Errorf("the check with the drift unchanged left the orphan %+v, want it closed", al)
	}
	if al := alarmNow(t, st, current[0].ID); al.State != "new" || al.DedupeKey != current[0].DedupeKey {
		t.Errorf("the check with the drift unchanged left the real alarm %+v, want it open, as it was", al)
	}
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("sweeping the orphan pushed %+v, want nothing", pushed)
	}
	second := raiseOrphan(t, m, st, "config_drift",
		DriftHash([]DriftItem{{Menu: "/ip/dns/static", Kind: DriftUntagged, Fingerprint: "gone too"}}))
	rows := f.Tables["ip/firewall/filter"]
	f.Tables["ip/firewall/filter"] = rows[:len(rows)-1]
	mustCheckDrift(t, m)
	for _, id := range []int64{second.ID, current[0].ID} {
		if al := alarmNow(t, st, id); al.State != "acknowledged" {
			t.Errorf("after the clean check: %+v, want it closed", al)
		}
	}
	events, err := st.Events.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleared := 0
	for _, e := range events {
		if e.Type == "drift_cleared" {
			cleared++
		}
	}
	if cleared != 1 {
		t.Errorf("%d drift_cleared events, want 1", cleared)
	}
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("the clean check pushed %+v, want nothing", pushed)
	}
}

// An acknowledged unfinished_changes alarm stays quiet while the leftovers
// are the same.
func TestAnAcknowledgedLeftoversAlarmStaysQuietWhileTheyAreTheSame(t *testing.T) {
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, false)
	drainEvents(m)
	mustCheckDrift(t, m)
	alarms := leftoverAlarms(t, st)
	pushed := pushedAlarms(m)
	if len(alarms) != 1 || len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("the first check stored %+v and pushed %+v, want one unfinished_changes alarm, pushed", alarms, pushed)
	}
	acknowledge(t, st, alarms[0].ID)
	mustCheckDrift(t, m)
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("the check after the acknowledgement pushed %+v, want nothing", pushed)
	}
	if got := leftoverAlarms(t, st); len(got) != 1 || got[0].ID != alarms[0].ID || got[0].State != "acknowledged" {
		t.Errorf("unfinished_changes alarms after the check: %+v, want the one, still acknowledged", got)
	}
}

// A changed set of leftovers closes the old alarm and pushes the new one,
// and a set that changes back pushes too.
func TestAChangedSetOfLeftoversClosesTheOldAlarmAndPushesTheNewOne(t *testing.T) {
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, false)
	drainEvents(m)
	mustCheckDrift(t, m)
	first := leftoverAlarms(t, st)
	if len(first) != 1 || len(pushedAlarms(m)) != 1 {
		t.Fatalf("the first check stored %+v, want one unfinished_changes alarm, pushed", first)
	}
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "no")
	mustCheckDrift(t, m)
	alarms := leftoverAlarms(t, st)
	pushed := pushedAlarms(m)
	if len(alarms) != 2 || alarms[0].State != "new" || len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after the set changed: alarms %+v, pushed %+v; want a second alarm, open and pushed", alarms, pushed)
	}
	if alarms[1].ID != first[0].ID || alarms[1].State != "acknowledged" {
		t.Errorf("the first alarm is %+v, want it closed", alarms[1])
	}
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "true")
	mustCheckDrift(t, m)
	alarms = leftoverAlarms(t, st)
	pushed = pushedAlarms(m)
	if len(alarms) != 3 || alarms[0].State != "new" || alarms[0].DedupeKey != first[0].DedupeKey ||
		len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after the set changed back: alarms %+v, pushed %+v; want a third alarm for the first set, open and pushed", alarms, pushed)
	}
	if alarms[1].State != "acknowledged" {
		t.Errorf("the second alarm is %+v, want it closed", alarms[1])
	}
}

// Leftovers that are finished by hand and later come back push again,
// though the household acknowledged them the first time.
func TestLeftoversThatClearAndComeBackPushAgain(t *testing.T) {
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, false)
	drainEvents(m)
	mustCheckDrift(t, m)
	first := leftoverAlarms(t, st)
	if len(first) != 1 || len(pushedAlarms(m)) != 1 {
		t.Fatalf("the first check stored %+v, want one unfinished_changes alarm, pushed", first)
	}
	acknowledge(t, st, first[0].ID)
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "no")
	delete(routerRow(f, "ip/firewall/filter", "aw:rule:no-tiktok-kids"), "time")
	if rep := mustCheckDrift(t, m); len(rep.Leftovers) != 0 {
		t.Fatalf("after both by hand: leftovers %+v, want none", rep.Leftovers)
	}
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("the check with nothing left pushed %+v, want nothing", pushed)
	}
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "true")
	routerRow(f, "ip/firewall/filter", "aw:rule:no-tiktok-kids")["time"] = "20h-23h,sat,sun"
	mustCheckDrift(t, m)
	alarms := leftoverAlarms(t, st)
	pushed := pushedAlarms(m)
	if len(alarms) != 2 || alarms[0].State != "new" || alarms[0].DedupeKey != first[0].DedupeKey ||
		len(pushed) != 1 || pushed[0].ID != alarms[0].ID {
		t.Fatalf("after the leftovers came back: alarms %+v, pushed %+v; want a second alarm for the same set, open and pushed", alarms, pushed)
	}
}

// M2's orphan is swept at the next leftovers pass, silently: while the
// leftovers remain, and when the last of them is finished.
func TestTheNextLeftoversPassSweepsAnOrphanedAlarm(t *testing.T) {
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, false)
	drainEvents(m)
	mustCheckDrift(t, m)
	current := leftoverAlarms(t, st)
	if len(current) != 1 {
		t.Fatalf("the first check stored %+v, want one unfinished_changes alarm", current)
	}
	orphan := raiseOrphan(t, m, st, "unfinished_changes",
		leftoversHash([]store.LeftoverRow{{Op: "set", Menu: "/ip/dns", Ref: "long gone"}}))
	pushedAlarms(m)
	mustCheckDrift(t, m)
	if al := alarmNow(t, st, orphan.ID); al.State != "acknowledged" {
		t.Errorf("the pass with the leftovers unchanged left the orphan %+v, want it closed", al)
	}
	if al := alarmNow(t, st, current[0].ID); al.State != "new" || al.DedupeKey != current[0].DedupeKey {
		t.Errorf("the pass with the leftovers unchanged left the real alarm %+v, want it open, as it was", al)
	}
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("sweeping the orphan pushed %+v, want nothing", pushed)
	}
	second := raiseOrphan(t, m, st, "unfinished_changes",
		leftoversHash([]store.LeftoverRow{{Op: "set", Menu: "/ip/dns", Ref: "gone too"}}))
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "no")
	delete(routerRow(f, "ip/firewall/filter", "aw:rule:no-tiktok-kids"), "time")
	if rep := mustCheckDrift(t, m); len(rep.Leftovers) != 0 {
		t.Fatalf("after both by hand: leftovers %+v, want none", rep.Leftovers)
	}
	for _, id := range []int64{second.ID, current[0].ID} {
		if al := alarmNow(t, st, id); al.State != "acknowledged" {
			t.Errorf("after the pass with nothing left: %+v, want it closed", al)
		}
	}
	if got := clearedEvents(t, st); len(got) != 1 {
		t.Errorf("unfinished_changes_cleared events %v, want one", got)
	}
	if pushed := pushedAlarms(m); len(pushed) != 0 {
		t.Errorf("the pass with nothing left pushed %+v, want nothing", pushed)
	}
}
