package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func adoptedManager(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
	t.Helper()
	m, st, f := managedManager(t)
	if err := m.DeleteDraft(context.Background()); err != nil {
		t.Fatal(err)
	}
	return m, st, f
}

// winboxEdit adds an untagged filter rule, the way a person does in WinBox.
func winboxEdit(f *routeros.Fake) {
	f.Tables["ip/firewall/filter"] = append(f.Tables["ip/firewall/filter"], routeros.Object{
		".id": "*zz", "chain": "forward", "action": "accept", "dst-address": "203.0.113.9",
		"comment": "temporary, I promise"})
}

func TestCheckDriftFindsAnUntaggedRuleAndRaisesTheAlarmOnce(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	if rep, err := m.CheckDrift(ctx); err != nil || len(rep.Items) != 0 {
		t.Fatalf("a converged router has no drift: %+v %v", rep, err)
	}
	winboxEdit(f)
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Kind != DriftUntagged || rep.Items[0].Menu != "/ip/firewall/filter" {
		t.Fatalf("drift = %+v", rep.Items)
	}
	if rep.CheckedAt.IsZero() || rep.Hash == "" {
		t.Errorf("report = %+v", rep)
	}
	// stored, so the UI can render it without another router round-trip
	stored, err := m.Drift(ctx)
	if err != nil || len(stored.Items) != 1 {
		t.Fatalf("stored drift = %+v %v", stored, err)
	}
	if stored.Items[0].Fingerprint != rep.Items[0].Fingerprint {
		t.Error("the stored item must keep its fingerprint identity")
	}
	alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift"})
	if len(alarms) != 1 {
		t.Fatalf("alarms = %d, want one", len(alarms))
	}
	if !strings.Contains(string(alarms[0].Payload), "Someone added") {
		t.Errorf("payload = %s, want the plain-language summary", alarms[0].Payload)
	}
	// a second identical check does not raise a second alarm
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift"}); len(alarms) != 1 {
		t.Fatalf("alarms after a repeat check = %d", len(alarms))
	}
	// a *different* drift set raises a new one
	f.Tables["ip/dns/static"] = append(f.Tables["ip/dns/static"], routeros.Object{
		".id": "*yy", "name": "sneaky.home", "address": "192.0.2.5"})
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift"}); len(alarms) != 2 {
		t.Fatalf("a changed drift set must re-raise: %d alarms", len(alarms))
	}
}

func TestCleanCheckClosesTheOpenDriftAlarm(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	winboxEdit(f)
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	// the rule is removed again by hand
	rows := f.Tables["ip/firewall/filter"]
	f.Tables["ip/firewall/filter"] = rows[:len(rows)-1]
	rep, err := m.CheckDrift(ctx)
	if err != nil || len(rep.Items) != 0 {
		t.Fatalf("report = %+v %v", rep, err)
	}
	alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift"})
	if len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Fatalf("a clean check must acknowledge the open alarm: %+v", alarms)
	}
	events, _ := st.Events.List(ctx, 10, 0)
	found := false
	for _, e := range events {
		if e.Type == "drift_cleared" {
			found = true
		}
	}
	if !found {
		t.Error("clearing drift must leave a drift_cleared event on the timeline")
	}
}

func TestIgnoredDriftIsListedGreyedAndDoesNotAlarm(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	winboxEdit(f)
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := m.IgnoreDrift(ctx, rep.Items[0].Menu, "", rep.Items[0].Fingerprint, "my VPN box needs it")
	if err != nil || id == 0 {
		t.Fatalf("ignore = %d %v", id, err)
	}
	rep, err = m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || !rep.Items[0].Ignored {
		t.Fatalf("an ignored item stays listed, flagged: %+v", rep.Items)
	}
	if len(rep.Ignores) != 1 || rep.Ignores[0].Note != "my VPN box needs it" {
		t.Fatalf("ignores = %+v", rep.Ignores)
	}
	alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"})
	if len(alarms) != 0 {
		t.Fatalf("an ignored item must not keep an alarm open: %+v", alarms)
	}
	if err := m.UnignoreDrift(ctx, id); err != nil {
		t.Fatal(err)
	}
	rep, _ = m.CheckDrift(ctx)
	if rep.Items[0].Ignored {
		t.Error("un-ignoring must bring the item back")
	}
}

// TestADriftCheckReportsAnAmberwallRowRemovedByHand: a row removed on the
// router by hand is a change made outside Amberwall, so the check lists it in
// words and raises the alarm. Before, the check said the router matched, and
// only the next apply put the row back, whatever that apply was for.
func TestADriftCheckReportsAnAmberwallRowRemovedByHand(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	dropRow(t, f, "ip/dhcp-server/lease", "aw:dev:old-tv:lease")
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Kind != DriftMissing || rep.Items[0].Key != "dev:old-tv:lease" ||
		rep.Items[0].Summary != "fixed address 'Old TV' is missing from the router" {
		t.Fatalf("drift = %+v, want Old TV's fixed address missing", rep.Items)
	}
	if rep.Hash == DriftHash(nil) {
		t.Error("the report's hash is a clean check's")
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"}); len(alarms) != 1 {
		t.Fatalf("config_drift alarms = %d, want one", len(alarms))
	}
}

// TestAnIgnoredMissingRowStaysIgnoredAndIsStillPutBack: ignoring the item
// silences it, as for a row edited by hand, and putting the router back still
// puts the row back.
func TestAnIgnoredMissingRowStaysIgnoredAndIsStillPutBack(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	dropRow(t, f, "ip/dhcp-server/lease", "aw:dev:old-tv:lease")
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 {
		t.Fatalf("drift = %+v, want Old TV's fixed address missing", rep.Items)
	}
	it := rep.Items[0]
	if _, err := m.IgnoreDrift(ctx, it.Menu, it.Key, it.Fingerprint, "the TV is away for repair"); err != nil {
		t.Fatal(err)
	}
	if rep, err = m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Kind != DriftMissing || !rep.Items[0].Ignored {
		t.Fatalf("drift = %+v, want the missing row listed as ignored", rep.Items)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"}); len(alarms) != 0 {
		t.Errorf("an ignored item must not keep an alarm open: %+v", alarms)
	}
	if _, err := m.Reassert(ctx, "ajay", false); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, l := range p.Lines {
		texts = append(texts, l.Text)
	}
	if want := []string{"Put back fixed address 'Old TV', which was removed on the router by hand"}; !slices.Equal(texts, want) {
		t.Errorf("review = %q, want %q", texts, want)
	}
}

func TestReassertPutsTheRouterBackAndCanRemoveAdditions(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	// a tagged rule was edited, and an untagged one added
	for i, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == "aw:fw:in:established" {
			f.Tables["ip/firewall/filter"][i]["action"] = "drop"
		}
	}
	winboxEdit(f)
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := m.Reassert(ctx, "ajay", false)
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "reassert" {
		t.Fatalf("draft = %+v", info)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
	// the edited rule is back …
	for _, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == "aw:fw:in:established" && row["action"] != "accept" {
			t.Fatalf("re-assert did not restore the rule: %+v", row)
		}
	}
	// … and the addition survived, because we did not ask to remove it
	kept := false
	for _, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == "temporary, I promise" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("re-assert must preserve untagged additions unless asked (spec §6)")
	}
	// now ask
	if _, err := m.Reassert(ctx, "ajay", true); err != nil {
		t.Fatal(err)
	}
	p, _ = m.Preview(ctx)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
	for _, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == "temporary, I promise" {
			t.Fatal("removeAdditions did not remove the addition")
		}
	}
	if v, _, _ := st.Versions.Current(ctx); v.Source != "reassert" {
		t.Errorf("current version source = %q", v.Source)
	}
	// the flag does not leak into the next draft
	if v, _, _ := st.Settings.Get(ctx, "draft.remove_additions"); v != "" {
		t.Error("the removeAdditions flag must be cleared once the draft is applied")
	}
}

// TestReassertIsBlockedWhileAnApplyIsRunning is I3 (whole-branch review): a
// re-assert drafted while an unrelated apply is still running keeps its
// draft row but would lose draft.remove_additions the instant that running
// apply's finishApply clears the setting — "also remove anything that was
// added" silently becoming "leave the additions alone", the exact semantics
// putDraft was refactored to protect. Gating Reassert the same way as every
// other draft writer closes that.
func TestReassertIsBlockedWhileAnApplyIsRunning(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	m.newGuard = func(GuardKind, int64) Guard { return &blockingGuard{release: release} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !m.ApplyState().Running && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !m.ApplyState().Running {
		t.Fatal("the apply never started")
	}

	if _, err := m.Reassert(ctx, "ajay", true); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("Reassert during an apply = %v, want ErrApplyInProgress", err)
	}

	close(release)
	waitForApply(t, m)
}

// TestReassertRemoveAdditionsSparesAnIgnoredItem is Task 20's own ignore +
// removeAdditions interaction (not in the brief's own test file): an item
// the user explicitly told Amberwall to leave alone must survive "also
// remove anything that was added" exactly as it survives an ordinary drift
// check — spec §6's ignore semantics do not stop applying just because the
// trigger this time is a re-assert rather than /drift/check.
func TestReassertRemoveAdditionsSparesAnIgnoredItem(t *testing.T) {
	ctx := context.Background()
	m, _, f := adoptedManager(t)
	winboxEdit(f)
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.IgnoreDrift(ctx, rep.Items[0].Menu, "", rep.Items[0].Fingerprint, "my VPN box needs it"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reassert(ctx, "ajay", true); err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
	kept := false
	for _, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == "temporary, I promise" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("removeAdditions must spare an item the user explicitly ignored")
	}
}

// TestReassertRemovingAdditionsNamesWarnsAndRemoves is launch-safety spec O4
// end to end: someone added a port forward, a fixed address and a network
// port outside Amberwall. The drift check names each by its own properties,
// Reassert(true)'s review names each removal in the same words and warns that
// Amberwall can't put them back, and the apply removes all three.
func TestReassertRemovingAdditionsNamesWarnsAndRemoves(t *testing.T) {
	ctx := context.Background()
	m, _, f := adoptedManager(t)
	f.Tables["ip/firewall/nat"] = append(f.Tables["ip/firewall/nat"], routeros.Object{".id": "*h1",
		"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "25565",
		"in-interface-list": "WAN", "to-addresses": "192.168.88.20", "to-ports": "25565"})
	f.Tables["ip/dhcp-server/lease"] = append(f.Tables["ip/dhcp-server/lease"], routeros.Object{".id": "*h2",
		"address": "192.168.88.30", "mac-address": "AA:BB:CC:00:00:30", "server": "aw-dhcp-main"})
	f.Tables["interface/bridge/port"] = append(f.Tables["interface/bridge/port"], routeros.Object{".id": "*h3",
		"bridge": "bridge", "interface": "eoip-lab"})
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var summaries []string
	for _, it := range rep.Items {
		summaries = append(summaries, it.Summary)
	}
	slices.Sort(summaries)
	wantSummaries := []string{
		"Someone added a fixed address outside Amberwall: 192.168.88.30 for AA:BB:CC:00:00:30",
		"Someone added a network port outside Amberwall: eoip-lab on bridge",
		"Someone added a port forward outside Amberwall: TCP 25565 to 192.168.88.20",
	}
	if !slices.Equal(summaries, wantSummaries) {
		t.Errorf("drift summaries = %q, want %q", summaries, wantSummaries)
	}

	if _, err := m.Reassert(ctx, "ajay", true); err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range p.Lines {
		lines = append(lines, l.Text)
	}
	wantLines := []string{
		"Remove the port forward someone added outside Amberwall: TCP 25565 to 192.168.88.20",
		"Remove the fixed address someone added outside Amberwall: 192.168.88.30 for AA:BB:CC:00:00:30",
		"Remove the network port someone added outside Amberwall: eoip-lab on bridge",
	}
	if !slices.Equal(lines, wantLines) {
		t.Errorf("review lines = %q, want %q", lines, wantLines)
	}
	var warned []string
	for _, fd := range p.Findings {
		if fd.Rule == "removes-additions" {
			warned = append(warned, fd.Level+": "+fd.Message)
		}
	}
	want := "risky: This removes 3 things someone added to the router outside Amberwall. " +
		"Amberwall didn't make them and can't put them back. " +
		"To keep one, choose Ignore this on it under the router's changes first."
	if len(warned) != 1 || warned[0] != want {
		t.Errorf("removes-additions = %q, want %q", warned, want)
	}

	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if st := waitForApply(t, m); !st.Result.OK {
		t.Fatalf("apply = %+v", st.Result)
	}
	for table, id := range map[string]string{"ip/firewall/nat": "*h1", "ip/dhcp-server/lease": "*h2",
		"interface/bridge/port": "*h3"} {
		for _, row := range f.Tables[table] {
			if row[".id"] == id {
				t.Errorf("%s %s is still on the router: %+v", table, id, row)
			}
		}
	}
}

func TestAccountLoginSchedulesADebouncedCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, _, f := adoptedManager(t)
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	m.cfg.Now = func() time.Time { return now }
	m.driftDebounce = 30 * time.Millisecond // the real value is 30 s (spec §6)
	go m.Run(ctx)
	winboxEdit(f)
	m.NoteAccountEvent(ctx, "router_login", now)
	// still within the debounce: nothing has been checked yet
	time.Sleep(10 * time.Millisecond)
	if rep, _ := m.Drift(ctx); len(rep.Items) != 0 {
		t.Fatal("a check ran before the debounce elapsed")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rep, _ := m.Drift(ctx); len(rep.Items) == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the login never triggered a drift check")
}

// TestRunEmitsTheStoredReportWithAnErrorWhenACheckFails is I6 (whole-branch
// review): a failed check used to publish a synthetic *clean* report (an
// empty item list, timestamped "now"), so the drift card flipped to green
// "Your router matches the configuration Amberwall has" moments after
// failing to read the router — worse than showing nothing. Run must instead
// emit the untouched stored report (its own CheckedAt/items, from the last
// check that actually completed) with Error set to the plain reason, and
// must not touch the stored report or the config_drift alarm at all.
func TestRunEmitsTheStoredReportWithAnErrorWhenACheckFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, _, _ := adoptedManager(t)
	before, err := m.CheckDrift(ctx) // a clean, stored baseline
	if err != nil {
		t.Fatal(err)
	}
	m.driftDebounce = 10 * time.Millisecond
	m.cfg.Client = func() (routeros.Client, error) { return nil, errors.New("the router did not answer") }

	events := make(chan Event, 8)
	go func() {
		for ev := range m.Events() {
			events <- ev
		}
	}()
	go m.Run(ctx)
	m.NoteAccountEvent(ctx, "router_login", time.Now())

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case ev := <-events:
			if ev.Name != "drift" {
				continue
			}
			rep, ok := ev.Data.(DriftReport)
			if !ok {
				t.Fatalf("drift event data = %T", ev.Data)
			}
			if rep.Error == "" {
				continue // the earlier, successful baseline check's own clean emit
			}
			if !strings.Contains(rep.Error, "the router did not answer") {
				t.Errorf("error = %q, want the failure's own reason", rep.Error)
			}
			if !rep.CheckedAt.Equal(before.CheckedAt) {
				t.Errorf("checkedAt = %v, want the stored report's own (unchanged) timestamp %v", rep.CheckedAt, before.CheckedAt)
			}
			if len(rep.Items) != len(before.Items) {
				t.Errorf("items = %+v, want the stored report's own (unchanged) items %+v", rep.Items, before.Items)
			}
			stored, serr := m.Drift(ctx)
			if serr != nil {
				t.Fatal(serr)
			}
			if !reflect.DeepEqual(stored, before) {
				t.Errorf("a failed check must not touch the stored report:\ngot  %+v\nwant %+v", stored, before)
			}
			return
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	t.Fatal("Run never emitted a failed-check report with Error set")
}

func TestDailyScheduleFiresAtTheConfiguredTime(t *testing.T) {
	m, _, _ := adoptedManager(t)
	base := time.Date(2026, 9, 3, 3, 59, 0, 0, time.Local)
	m.cfg.DailyAt = "04:00"
	if m.dueDaily(base, time.Time{}) {
		t.Error("not due a minute before")
	}
	if !m.dueDaily(base.Add(time.Minute), time.Time{}) {
		t.Error("due at 04:00 when nothing has run yet")
	}
	if m.dueDaily(base.Add(time.Minute), base.Add(time.Minute)) {
		t.Error("not due twice in the same day")
	}
	if !m.dueDaily(base.Add(24*time.Hour+time.Minute), base.Add(time.Minute)) {
		t.Error("due again the next day")
	}
}

// TestDailyTickRunsDriftThenAudit is Task 21's schedule (ruling R37): the
// daily tick pairs a security check with the drift check, drift first —
// manager_apply.go's own comment on the post-apply pairing gives the reason,
// and it holds here too: two of the audit's items (auditFirewall) read the
// *stored* drift report, so an audit that ran before this tick's own drift
// check would report "could not check" even though the very same tick found
// something moments later. checkDriftNow and Manager.Audit each emit their
// own named event ("drift", "audit"), so the arrival order on m.Events() is
// the direct proof that Run calls them in that order, not audit-first and
// not only one of the two.
func TestDailyTickRunsDriftThenAudit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, _, f := adoptedManager(t)
	winboxEdit(f) // something for the drift check to find
	now := time.Date(2026, 9, 5, 4, 1, 0, 0, time.UTC)
	m.cfg.Now = func() time.Time { return now }
	m.cfg.DailyAt = "04:00"

	go m.Run(ctx)

	var order []string
	deadline := time.Now().Add(5 * time.Second)
	for len(order) < 2 && time.Now().Before(deadline) {
		select {
		case ev := <-m.Events():
			if ev.Name == "drift" || ev.Name == "audit" {
				order = append(order, ev.Name)
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if len(order) < 2 {
		t.Fatalf("the daily tick did not leave both a drift and an audit event behind (got %v)", order)
	}
	if order[0] != "drift" || order[1] != "audit" {
		t.Fatalf("event order = %v, want [drift audit]: the audit must run after the drift check", order)
	}

	driftRep, err := m.Drift(ctx)
	if err != nil || driftRep.CheckedAt.IsZero() {
		t.Fatalf("drift report = %+v, %v", driftRep, err)
	}
	auditRep, err := m.AuditReport(ctx)
	if err != nil || auditRep.CheckedAt.IsZero() {
		t.Fatalf("audit report = %+v, %v", auditRep, err)
	}
}

// TestTheDailySecurityCheckSaysNothingWithoutARouterToCheck: an Amberwall
// started after the daily time runs the security check within a second, and
// the check refuses a router Amberwall doesn't manage. Before a take-over, or
// with another router connected, that refusal is no failure: the drift check
// just before it keeps quiet for the same reason, and a fresh install's log
// must not end on a failed security check. Nor is the refusal while a change
// runs, which ends with a check of its own. A router Amberwall manages that
// doesn't answer has failed the check, and the log still says so.
func TestTheDailySecurityCheckSaysNothingWithoutARouterToCheck(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) *Manager
		want  []string // the log's lines about the check, each without its time
	}{
		{"a fresh install", func(t *testing.T) *Manager {
			m, st := testManager(t, routeros.NewFake())
			setSetting(t, st, SettingRouterID, "")
			setSetting(t, st, SettingBoundRouterID, "")
			return m
		}, nil},
		{"a router found but not taken over", func(t *testing.T) *Manager {
			m, _ := testManager(t, routeros.NewFake())
			return m
		}, nil},
		{"another router connected", func(t *testing.T) *Manager {
			m, st, _ := adoptedManager(t)
			setSetting(t, st, SettingRouterID, otherRouterID)
			return m
		}, nil},
		{"a change running", func(t *testing.T) *Manager {
			m, _, _ := adoptedManager(t)
			if _, err := m.HoldApply("changing the router"); err != nil {
				t.Fatal(err)
			}
			return m
		}, nil},
		{"the router Amberwall manages doesn't answer", func(t *testing.T) *Manager {
			m, _, _ := adoptedManager(t)
			m.cfg.Client = func() (routeros.Client, error) { return nil, errors.New("the router did not answer") }
			return m
		}, []string{`level=WARN msg="daily security check failed" err="the router did not answer"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.setup(t)
			buf := captureSlog(t)
			m.dailyAudit(ctx)
			var got []string
			for _, line := range strings.Split(buf.String(), "\n") {
				if strings.Contains(line, "daily security check failed") {
					_, rest, _ := strings.Cut(line, " ") // without its time=…
					got = append(got, rest)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("the log says %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAccountLogoutSchedulesAnImmediateCheck is the other half of
// NoteAccountEvent (spec §6: "…and again on the matching 'logged out'"): a
// logout must not wait for the debounce at all.
func TestAccountLogoutSchedulesAnImmediateCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, _, f := adoptedManager(t)
	m.driftDebounce = 30 * time.Millisecond
	go m.Run(ctx)
	winboxEdit(f)
	m.NoteAccountEvent(ctx, "router_logout", m.cfg.Now())
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rep, _ := m.Drift(ctx); len(rep.Items) == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("a logout must trigger a check without waiting for the debounce")
}

// TestAccountLinesStartADriftCheckAtMostOnceAMinute is launch-safety spec
// S2: anyone on the LAN can send a line as the router, a "logged out" line
// made a check due at once, and each check reads every managed menu. A check
// that account lines start now runs at most once a minute. Run asks
// takeAccountCheck on every wake-up; this test asks it as Run would, on a
// clock of its own.
func TestAccountLinesStartADriftCheckAtMostOnceAMinute(t *testing.T) {
	ctx := context.Background()
	m, _, _ := adoptedManager(t)
	start := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	now := start
	m.driftClock = func() time.Time { return now }
	checks := 0
	at := func(d time.Duration) {
		now = start.Add(d)
		if m.takeAccountCheck() {
			checks++
		}
	}
	// 100 "logged out" lines in 59.4 s, Run asking after each one.
	for i := range 100 {
		now = start.Add(time.Duration(i) * 600 * time.Millisecond)
		m.NoteAccountEvent(ctx, "router_logout", now)
		at(time.Duration(i) * 600 * time.Millisecond)
	}
	if checks != 1 {
		t.Fatalf("%d checks for 100 logouts within a minute, want 1", checks)
	}
	// The lines after the first check get theirs a minute after it, not
	// before.
	at(time.Minute - time.Millisecond)
	if checks != 1 {
		t.Fatalf("%d checks before the minute was up, want 1", checks)
	}
	at(time.Minute)
	if checks != 2 {
		t.Fatalf("%d checks a minute after the first, want 2", checks)
	}
	// A "logged in" line keeps to the floor too: its 30 s would end at
	// 1:31, but the minute since the last check ends at 2:00.
	now = start.Add(time.Minute + time.Second)
	m.NoteAccountEvent(ctx, "router_login", now)
	at(time.Minute + 59*time.Second)
	if checks != 2 {
		t.Fatalf("%d checks a second before the floor, want 2", checks)
	}
	at(2 * time.Minute)
	if checks != 3 {
		t.Fatalf("%d checks at the floor, want 3", checks)
	}
}

// TestARunOfLoginsPutsTheDriftCheckOffAtMostFiveMinutes is launch-safety
// spec S2: each "logged in" line moved the check 30 s later, so a stream of
// them meant no check at all until the daily one. A run of them now puts the
// check off by at most five minutes from its first line.
func TestARunOfLoginsPutsTheDriftCheckOffAtMostFiveMinutes(t *testing.T) {
	ctx := context.Background()
	m, _, _ := adoptedManager(t)
	start := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	now := start
	m.driftClock = func() time.Time { return now }
	var checks []time.Duration
	// A "logged in" line every 10 s for ten minutes; Run asks every second.
	for s := 0; s <= 600; s++ {
		now = start.Add(time.Duration(s) * time.Second)
		if s%10 == 0 && s < 600 {
			m.NoteAccountEvent(ctx, "router_login", now)
		}
		if m.takeAccountCheck() {
			checks = append(checks, now.Sub(start))
		}
	}
	if len(checks) != 1 || checks[0] != 5*time.Minute {
		t.Fatalf("checks at %v, want one, at 5m0s", checks)
	}
}

// TestRunStartsTheFloorsMinuteAtEachAccountCheck is launch-safety spec S2's
// wiring: a "logged out" line's check runs at the poke NoteAccountEvent
// sends, and a "logged in" line's runs at a tick, once its 30 s are up. Run
// takes both through takeAccountCheck, so each starts the floor's minute and
// ends the run of logins.
func TestRunStartsTheFloorsMinuteAtEachAccountCheck(t *testing.T) {
	ctx := context.Background()
	m, _, _ := adoptedManager(t)
	start := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := start
	m.driftClock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	set := func(d time.Duration) {
		mu.Lock()
		now = start.Add(d)
		mu.Unlock()
	}
	run := func() (stop func()) {
		ctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			m.Run(ctx)
			close(done)
		}()
		return func() {
			cancel()
			<-done
		}
	}
	waitFloor := func(want time.Time, what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			m.driftMu.Lock()
			last, first := m.lastAccountCheck, m.firstPendingLogin
			m.driftMu.Unlock()
			if last.Equal(want) && first.IsZero() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the floor's minute starts at %v, want %v; the first login is %v, want none",
					what, last, want, first)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// The logout comes before Run starts, so its poke is the first thing Run
	// sees: Run's first tick is a second away.
	m.NoteAccountEvent(ctx, "router_logout", start)
	stop := run()
	waitFloor(start, "a logout's check, at the poke")
	stop()
	// Run would take the login's poke at 12:02, with nothing due; the test
	// takes it instead, so at 12:02:30 only a tick can find the check.
	set(2 * time.Minute)
	m.NoteAccountEvent(ctx, "router_login", start.Add(2*time.Minute))
	<-m.driftPoke
	set(2*time.Minute + 30*time.Second)
	stop = run()
	defer stop()
	waitFloor(start.Add(2*time.Minute+30*time.Second), "a login's check, at a tick")
}

// TestIgnoreDriftRequiresAMenuAndAKeyOrFingerprint is the manager's own
// defensive check (Task 20 review): the API handler validates a well-formed
// HTTP request itself before ever reaching the manager, but IgnoreDrift keeps
// this as belt and braces for any other caller, and must map to 400 (via
// ErrInvalidIntent) rather than leak a bare "reconcile: " prefix.
func TestIgnoreDriftRequiresAMenuAndAKeyOrFingerprint(t *testing.T) {
	ctx := context.Background()
	m, _, _ := adoptedManager(t)
	if _, err := m.IgnoreDrift(ctx, "", "", "", "note"); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("no menu: err = %v, want ErrInvalidIntent", err)
	}
	if _, err := m.IgnoreDrift(ctx, "/ip/firewall/filter", "", "", "note"); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("no key/fingerprint: err = %v, want ErrInvalidIntent", err)
	}
}

// TestCheckDriftIsANoOpWhileAnApplyIsRunning is Task 20 review's third ruling:
// an apply logs in over SSH for its safe-mode PTY, so an account syslog line
// — and so a debounced drift check — routinely arrives while the pollers are
// paused and the router is mid-transaction. CheckDrift must not read the
// router (or touch the alarm/stored report) in that window; the real,
// unblocked check is finishApply's own, once the apply is actually done.
func TestCheckDriftIsANoOpWhileAnApplyIsRunning(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	before, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	m.newGuard = func(GuardKind, int64) Guard { return &blockingGuard{release: release} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !m.ApplyState().Running && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !m.ApplyState().Running {
		t.Fatal("the apply never started")
	}
	calls := len(f.Calls)
	winboxEdit(f) // drift appears mid-transaction; CheckDrift must not see it yet
	got, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != calls {
		t.Errorf("CheckDrift read the router while an apply was running: %d calls now, %d before", len(f.Calls), calls)
	}
	if !reflect.DeepEqual(got, before) {
		t.Errorf("CheckDrift changed the stored report while an apply was running:\ngot  %+v\nwant %+v", got, before)
	}
	close(release)
	waitForApply(t, m)
	// the post-apply check in finishApply is the one that actually runs,
	// once the transaction is over.
	after, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Items) != 1 || after.Items[0].Kind != DriftUntagged {
		t.Fatalf("the post-apply check never ran for real once the transaction ended: %+v", after)
	}
}

// ── Fix round 1 ──────────────────────────────────────────────────────────

// TestIgnoreDriftUpdatesTheStoredReportAndAlarmWithoutARouterRead is fix
// round 1, item 1: ignoring is a purely local decision (spec §6). The web UI
// only ever GETs /drift — it never re-runs CheckDrift — so IgnoreDrift and
// UnignoreDrift must themselves update the already-stored report and the
// config_drift alarm, and neither may touch the router to do it.
func TestIgnoreDriftUpdatesTheStoredReportAndAlarmWithoutARouterRead(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	winboxEdit(f)
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstHash := rep.Hash
	calls := len(f.Calls)
	id, err := m.IgnoreDrift(ctx, rep.Items[0].Menu, "", rep.Items[0].Fingerprint, "my VPN box needs it")
	if err != nil || id == 0 {
		t.Fatalf("ignore = %d %v", id, err)
	}
	if len(f.Calls) != calls {
		t.Errorf("IgnoreDrift read the router: %d calls now, %d before", len(f.Calls), calls)
	}
	// GET /drift (Drift, never CheckDrift) must already show it ignored.
	stored, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Items) != 1 || !stored.Items[0].Ignored {
		t.Fatalf("stored report after ignore = %+v", stored.Items)
	}
	if stored.Hash == firstHash {
		t.Error("the hash must be recomputed over the non-ignored items")
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 0 {
		t.Fatalf("ignoring the only open item must close the alarm: %+v", alarms)
	}
	events, err := st.Events.List(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Type == "drift_cleared" {
			found = true
		}
	}
	if !found {
		t.Error("ignoring the last open item must leave a drift_cleared event")
	}

	// Un-ignore: the router still is not read, the item is back, and a new
	// alarm opens with the recomputed (original) hash.
	calls = len(f.Calls)
	if err := m.UnignoreDrift(ctx, id); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != calls {
		t.Errorf("UnignoreDrift read the router: %d calls now, %d before", len(f.Calls), calls)
	}
	stored, err = m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Items) != 1 || stored.Items[0].Ignored {
		t.Fatalf("stored report after unignore = %+v", stored.Items)
	}
	if stored.Hash != firstHash {
		t.Errorf("hash after unignore = %q, want it back to the original %q", stored.Hash, firstHash)
	}
	alarms, err = st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 || alarms[0].DedupeKey != firstHash {
		t.Fatalf("un-ignoring must reopen the alarm with the recomputed hash: %+v", alarms)
	}
}

// drainEvents empties whatever the manager has already queued (e.g.
// adoptedManager's own Adopt call emits a "versions" event), so a test
// reading m.Events() next sees only what it itself triggers.
func drainEvents(m *Manager) {
	for {
		select {
		case <-m.Events():
		default:
			return
		}
	}
}

// TestManagerRaiseEmitsAnAlarmsEventOnlyOnce is fix round 1, item 3: nothing
// upstream of Store.Alarms.Raise ever emitted an "alarms" event on its own,
// and internal/api/server.go's notification dispatch only ever listens for
// that event — so a manager-raised alarm (config_drift, apply_failed) could
// never reach a notification channel in production. raise must emit exactly
// once per newly-raised alarm, and not at all when the store's own dedupe
// suppresses a repeat.
func TestManagerRaiseEmitsAnAlarmsEventOnlyOnce(t *testing.T) {
	ctx := context.Background()
	m, _, _ := adoptedManager(t)
	drainEvents(m) // adoptedManager's own Adopt call already queued a "versions" event
	if err := m.raise(ctx, store.NewAlarm{Type: "config_drift", DedupeKey: "x", At: m.cfg.Now(),
		Payload: map[string]string{"count": "1"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-m.Events():
		if ev.Name != "alarms" {
			t.Fatalf("event = %+v, want name %q", ev, "alarms")
		}
		al, ok := ev.Data.(store.Alarm)
		if !ok || al.Type != "config_drift" || al.State != "new" {
			t.Fatalf("event data = %+v", ev.Data)
		}
	default:
		t.Fatal("raise must emit an alarms event when the store reports it as newly raised")
	}
	// a dedupe-suppressed repeat raises nothing new, so it must not emit again.
	if err := m.raise(ctx, store.NewAlarm{Type: "config_drift", DedupeKey: "x", At: m.cfg.Now(),
		Payload: map[string]string{"count": "1"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-m.Events():
		t.Fatalf("a dedupe-suppressed raise must not emit again: %+v", ev)
	default:
	}
}

// TestPutDraftClearsAStaleRemoveAdditionsFlagFromAnEarlierReassert is fix
// round 1, item 4: SettingRemoveAdditions must never survive from one draft
// into a completely unrelated one. Reassert(removeAdditions=true) sets it;
// abandoning that draft by importing something else (rather than an explicit
// discard) must still clear it before the next apply ever looks at it.
func TestPutDraftClearsAStaleRemoveAdditionsFlagFromAnEarlierReassert(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	winboxEdit(f)
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reassert(ctx, "ajay", true); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := st.Settings.Get(ctx, SettingRemoveAdditions); v != "1" {
		t.Fatalf("reassert must set the flag first, got %q", v)
	}
	// The user abandons the reassert and imports something unrelated instead
	// of applying it or explicitly discarding it.
	doc := loadDoc(t, "hap-ax3-home.yaml")
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := st.Settings.Get(ctx, SettingRemoveAdditions); v != "" {
		t.Errorf("PutDraft must clear a stale removeAdditions flag left by an earlier reassert, got %q", v)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
	kept := false
	for _, row := range f.Tables["ip/firewall/filter"] {
		if row["comment"] == "temporary, I promise" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("the stale removeAdditions flag from the abandoned reassert must not affect this unrelated apply")
	}
}

// TestConcurrentCheckDriftProducesExactlyOneAlarmAndAConsistentReport is fix
// round 1, item 2's literal case: several concurrent CheckDrift calls against
// the same fake must never produce more than one open config_drift alarm, and
// the alarm's dedupe key must match the stored report's own hash.
func TestConcurrentCheckDriftProducesExactlyOneAlarmAndAConsistentReport(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	winboxEdit(f)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.CheckDrift(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 {
		t.Fatalf("alarms = %d, want exactly one", len(alarms))
	}
	rep, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Hash != alarms[0].DedupeKey {
		t.Fatalf("stored report = %+v, alarm dedupe = %q — must agree", rep, alarms[0].DedupeKey)
	}
}

// delayingClient inserts a short pause after every Print, so a checkDriftNow
// call reliably stays in flight for the whole span another goroutine needs to
// run concurrently — deterministically exercising the interleaving
// driftCheckMu exists to prevent (fix round 1, item 2), rather than hoping
// goroutine scheduling happens to overlap two fast, in-memory calls on a
// machine that might run them back-to-back often enough to hide a real race.
type delayingClient struct {
	routeros.Client
	delay time.Duration
}

func (d delayingClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	rows, err := d.Client.Print(ctx, path, opts)
	time.Sleep(d.delay)
	return rows, err
}

// TestConcurrentCheckDriftAndIgnoreProduceAConsistentReport is fix round 1,
// item 2's harder case: checkDriftNow (a router read) and
// applyIgnoresToStoredReport (an ignore, no router read) touch the same
// stored rows and the same alarm from two different computations. Whatever
// the interleaving, the stored report and the alarm must never disagree:
// "nothing open" must never coexist with a still-open alarm, and "something
// open" must correspond to exactly one open alarm.
func TestConcurrentCheckDriftAndIgnoreProduceAConsistentReport(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	winboxEdit(f)
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := m.Drift(ctx)
	if err != nil || len(rep.Items) != 1 {
		t.Fatalf("baseline = %+v %v", rep, err)
	}
	menu, fp := rep.Items[0].Menu, rep.Items[0].Fingerprint
	// slow the router reads right down so the CheckDrift goroutines are still
	// mid-flight when the ignore call runs.
	m.cfg.Client = func() (routeros.Client, error) { return delayingClient{Client: f, delay: 3 * time.Millisecond}, nil }

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.CheckDrift(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond) // let the CheckDrift calls get going first
		if _, err := m.IgnoreDrift(ctx, menu, "", fp, "concurrent ignore"); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()

	final, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"})
	if err != nil {
		t.Fatal(err)
	}
	openInReport := 0
	for _, it := range final.Items {
		if !it.Ignored {
			openInReport++
		}
	}
	if openInReport == 0 && len(alarms) != 0 {
		t.Fatalf("report shows nothing open but a config_drift alarm is still new: report=%+v alarms=%+v", final, alarms)
	}
	if openInReport > 0 && len(alarms) != 1 {
		t.Fatalf("report shows %d open but %d config_drift alarms are new (want exactly one): report=%+v alarms=%+v",
			openInReport, len(alarms), final, alarms)
	}
}

// blockingReadClient blocks its very first Print call until release is
// closed, then behaves normally — so a checkDriftNow built on it is
// deterministically still "in flight" for as long as a test needs, rather
// than hoping goroutine scheduling happens to overlap two fast, in-memory
// calls widely enough to catch a race that a slower machine might hide.
type blockingReadClient struct {
	*routeros.Fake
	release chan struct{}
	once    sync.Once
}

func (c *blockingReadClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	c.once.Do(func() { <-c.release })
	return c.Fake.Print(ctx, path, opts)
}

// TestDriftCheckMuSerialisesCheckDriftAndIgnore is fix round 1, item 2,
// proven directly rather than statistically: while a CheckDrift is blocked
// mid-read, a concurrent IgnoreDrift call (which touches the very same
// stored rows and alarm, with no router read of its own) must not proceed
// until the first one has released driftCheckMu — otherwise the two could
// interleave their own read-modify-write of drift_items/drift_state/alarms
// and leave the stored report and the alarm disagreeing about what is open.
func TestDriftCheckMuSerialisesCheckDriftAndIgnore(t *testing.T) {
	ctx := context.Background()
	m, _, f := adoptedManager(t)
	winboxEdit(f)
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := m.Drift(ctx)
	if err != nil || len(rep.Items) != 1 {
		t.Fatalf("baseline = %+v %v", rep, err)
	}
	menu, fp := rep.Items[0].Menu, rep.Items[0].Fingerprint

	release := make(chan struct{})
	blocking := &blockingReadClient{Fake: f, release: release}
	m.cfg.Client = func() (routeros.Client, error) { return blocking, nil }

	checkDone := make(chan struct{})
	go func() {
		defer close(checkDone)
		if _, err := m.CheckDrift(ctx); err != nil {
			t.Error(err)
		}
	}()
	// Give the goroutine a moment to actually enter checkDriftNow and block
	// on the first Print — best-effort only; the assertion below is what
	// actually proves serialisation, not this sleep (a false pass would need
	// IgnoreDrift's goroutine to also win a race against this sleep AND
	// return within the 100ms window below, which the blocked Print call
	// alone already makes impossible once it has actually started).
	time.Sleep(20 * time.Millisecond)

	ignoreDone := make(chan struct{})
	go func() {
		defer close(ignoreDone)
		if _, err := m.IgnoreDrift(ctx, menu, "", fp, "concurrent"); err != nil {
			t.Error(err)
		}
	}()

	select {
	case <-ignoreDone:
		t.Fatal("IgnoreDrift returned while CheckDrift was still blocked reading the router — driftCheckMu did not serialise them")
	case <-time.After(100 * time.Millisecond):
		// still blocked, as it must be: good.
	}
	close(release) // let the blocked router read complete
	<-checkDone
	<-ignoreDone
}

// TestDriftIsCleanAfterTheCertificateIsAdopted: the current version's stored
// set has www-ssl on aw-rest, and render.cert_name has since followed the
// certificate the router serves. The check measures against the adopted
// name, so www-ssl isn't reported as changed by hand.
func TestDriftIsCleanAfterTheCertificateIsAdopted(t *testing.T) {
	m, st, f := adoptedManager(t)
	rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"] = "home-cert"
	setSetting(t, st, SettingCertName, "home-cert")
	rep, err := m.CheckDrift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 0 {
		t.Errorf("drift after the adoption: %+v, want none", rep.Items)
	}
}

// TestDriftStillSeesAHandChangeAfterAnAdoption: the baseline names the adopted
// certificate, not whatever the router serves, so a later hand change is
// still drift.
func TestDriftStillSeesAHandChangeAfterAnAdoption(t *testing.T) {
	m, st, f := adoptedManager(t)
	rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"] = "other"
	setSetting(t, st, SettingCertName, "home-cert")
	rep, err := m.CheckDrift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Menu != "/ip/service" || rep.Items[0].Kind != DriftChanged ||
		!strings.Contains(rep.Items[0].Summary, "www-ssl") {
		t.Errorf("drift = %+v, want www-ssl changed by hand", rep.Items)
	}
}

// TestAReviewAfterAnAdoptionHasNoPutBack: a review measures against the
// adopted name too, so a draft that adds a blocked name neither puts www-ssl
// back on the old certificate nor lists it as changed by hand.
func TestAReviewAfterAnAdoptionHasNoPutBack(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"] = "home-cert"
	setSetting(t, st, SettingCertName, "home-cert")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.DNS.BlockedDomains = append(doc.DNS.BlockedDomains, intent.DomainRef{Domain: "ads.example.com"})
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Ops) == 0 {
		t.Fatal("the review has no operations, want the blocked name's")
	}
	for _, op := range p.Ops {
		if strings.HasPrefix(op, "/ip/service ") {
			t.Errorf("the review carries %q, want www-ssl left on the adopted certificate", op)
		}
	}
	for _, d := range p.Drift {
		if d.Menu == "/ip/service" {
			t.Errorf("the review lists %+v as changed by hand", d)
		}
	}
}

// TestWithAdoptedCertificateNamesTheCertificateOnACopy: the baseline differs
// from the stored set in www-ssl's certificate alone, and the set it was
// made from is left as it was.
func TestWithAdoptedCertificateNamesTheCertificateOnACopy(t *testing.T) {
	stored := func() *render.ResourceSet {
		return &render.ResourceSet{Objects: []render.Object{
			{Menu: "/ip/service", Op: "set", Target: "www-ssl", Props: map[string]string{"certificate": "aw-rest", "disabled": "no"}},
			{Menu: "/ip/service", Op: "set", Target: "www", Props: map[string]string{"disabled": "yes"}},
			{Menu: "/interface/ethernet", Op: "set", Target: "www-ssl", Props: map[string]string{"comment": "a port named so"}},
		}}
	}
	want := stored()
	want.Objects[0].Props["certificate"] = "home-cert"
	set := stored()
	if got := withAdoptedCertificate(set, "home-cert"); !reflect.DeepEqual(got, want) {
		t.Errorf("withAdoptedCertificate = %+v,\nwant %+v", got.Objects, want.Objects)
	}
	if !reflect.DeepEqual(set, stored()) {
		t.Errorf("withAdoptedCertificate changed the set it was given: %+v", set.Objects)
	}
}

// TestCheckDriftSoonAsksForACheckAtOnceWithinTheFloor: an adoption asks for a
// drift check now and wakes Run, keeping to the floor's minute since the last
// check, as a logout line does.
func TestCheckDriftSoonAsksForACheckAtOnceWithinTheFloor(t *testing.T) {
	m, _, _ := adoptedManager(t)
	start := time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)
	now := start
	m.driftClock = func() time.Time { return now }
	m.CheckDriftSoon()
	select {
	case <-m.driftPoke:
	default:
		t.Fatal("CheckDriftSoon did not wake Run")
	}
	if !m.takeAccountCheck() {
		t.Fatal("the check is not due at once")
	}
	now = start.Add(time.Second)
	m.CheckDriftSoon()
	now = start.Add(accountCheckFloor - time.Millisecond)
	if m.takeAccountCheck() {
		t.Fatal("a second check is due inside the floor's minute")
	}
	now = start.Add(accountCheckFloor)
	if !m.takeAccountCheck() {
		t.Fatal("the second check is not due once the floor's minute is up")
	}
}

// TestDriftIsCleanOnAnOlderStoreWithoutACertificateName: a store an older
// build wrote can have no render.cert_name. The baseline reads it as
// paramsFor does, as aw-rest, which is what the stored set names and the
// router serves, so www-ssl isn't reported as changed by hand.
func TestDriftIsCleanOnAnOlderStoreWithoutACertificateName(t *testing.T) {
	m, st, f := adoptedManager(t)
	setSetting(t, st, SettingCertName, "")
	if got := rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"]; got != "aw-rest" {
		t.Fatalf("the fixture's www-ssl serves %q, want aw-rest", got)
	}
	rep, err := m.CheckDrift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 0 {
		t.Errorf("drift on a store without a certificate name: %+v, want none", rep.Items)
	}
}

// TestDriftReadsAnOlderBuildsLeaseTimeAsTheRouterKeepsIt: an older Amberwall
// stored the main network's lease time as it was typed, 24h, in the document
// and in the set it applied, and the router has kept 1d ever since. Before
// anything is applied, the drift check finds nothing, and the leftovers pass
// finds nothing either.
func TestDriftReadsAnOlderBuildsLeaseTimeAsTheRouterKeepsIt(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	cur := currentVersion(t, st, "adopt")
	doc, err := intent.Load(cur.Intent)
	if err != nil {
		t.Fatal(err)
	}
	doc.Networks[0].DHCP.LeaseTime = "24h"
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	set, err := renderedOf(cur)
	if err != nil {
		t.Fatal(err)
	}
	objectIn(t, set, "/ip/dhcp-server", "net:main:dhcp").Props["lease-time"] = "24h"
	rendered, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	storeVersionLike(t, st, cur, func(nv *store.NewVersion) { nv.Intent, nv.Rendered = raw, rendered })
	if got := routerRow(f, "ip/dhcp-server", "aw:net:main:dhcp")["lease-time"]; got != "1d" {
		t.Fatalf("the router keeps main's lease time as %q, want 1d", got)
	}
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range rep.Items {
		t.Errorf("drift on the router an older Amberwall set up: %s %s: %s", d.Kind, d.Ident(), d.Summary)
	}
	for _, l := range rep.Leftovers {
		t.Errorf("a leftover on the router an older Amberwall set up: %s", l.Sentence)
	}
}

// TestADelegatedPrefixIsNeitherDriftNorAChange: once the pool holds a
// delegated prefix, RouterOS reports the main network's IPv6 address with
// the prefix in front. That is neither drift nor a change to review. A hand
// edit of the interface ID still is both, and the review puts ::1/64 back.
func TestADelegatedPrefixIsNeitherDriftNorAChange(t *testing.T) {
	ctx := context.Background()
	const lease = "/ip/dhcp-server set aw:net:main:dhcp lease-time=12h" // the draft's own change
	for _, c := range []struct {
		name, address string
		drift, ops    []string
	}{
		{"the delegated prefix", "fd00:7700::1/64", nil, []string{lease}},
		{"a hand edit of the interface ID", "fd00:7700::2/64",
			[]string{"changed /ipv6/address|net:main:address6 map[address:::2/64]"},
			[]string{lease, "/ipv6/address set aw:net:main:address6 address=::1/64"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, _, f := managedManager(t)
			row := routerRow(f, "ipv6/address", "aw:net:main:address6")
			if row["from-pool"] != "aw-pd" {
				t.Fatalf("the Fake's main IPv6 address row is %v, want one from the pool aw-pd", row)
			}
			row["address"] = c.address
			rep, err := m.CheckDrift(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var drift []string
			for _, d := range rep.Items {
				drift = append(drift, fmt.Sprintf("%s %s %v", d.Kind, d.Ident(), d.Live))
			}
			if !slices.Equal(drift, c.drift) {
				t.Errorf("drift is %q, want %q", drift, c.drift)
			}
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(slices.Values(p.Ops)); !slices.Equal(got, c.ops) {
				t.Errorf("the review's operations are %q, want %q", got, c.ops)
			}
		})
	}
}
