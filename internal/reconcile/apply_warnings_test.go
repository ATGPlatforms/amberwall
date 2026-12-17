package reconcile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// diskFull is the reason breakStore's refusals give.
const diskFull = "the disk is full"

// breakStore makes the store in dir refuse one kind of write, as a full disk
// would: when is a trigger's timing and table, with any WHEN clause, such as
// "BEFORE DELETE ON drafts". It opens the database beside the store's own
// connection, which sees the trigger from its next statement.
func breakStore(t *testing.T, dir, when string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TRIGGER broken " + when + " BEGIN SELECT RAISE(ABORT, '" + diskFull + "'); END"); err != nil {
		t.Fatal(err)
	}
}

// sameWarnings reports whether got says want's words, in order, each with a
// detail that holds want's: the store's words around breakStore's refusal are
// its driver's, so a detail is pinned by the reason it gives. A warning that
// wants no detail must have none.
func sameWarnings(got, want []Warning) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].Words != want[i].Words || (got[i].Detail == "") != (want[i].Detail == "") ||
			!strings.Contains(got[i].Detail, want[i].Detail) {
			return false
		}
	}
	return true
}

// noSnapshot is the warning every change that worked carries from a Manager
// with no secure shell.
var noSnapshot = Warning{Words: "Amberwall kept no copy of your router's own configuration with this change, " +
	"because it has no secure connection to your router."}

// TestTheStepsAfterAChangeWarnInHouseholdWords: each of the store's writes
// after a change can fail on its own, and each says what it means for the
// household in its own sentence, with the store's error as its detail. A
// change that failed is not "applied". An alert that went out, though its
// entry on the event timeline could not be stored, adds no warning.
func TestTheStepsAfterAChangeWarnInHouseholdWords(t *testing.T) {
	for _, tc := range []struct {
		name  string
		when  string // the write the store refuses (breakStore)
		fails bool   // the change itself fails: its protection cannot start
		// removeAdditions is the re-assert's choice to also remove anything
		// that was added, which rides beside the pending change.
		removeAdditions bool
		want            []Warning
	}{
		{name: "the change history cannot take a change that worked", when: "BEFORE INSERT ON versions",
			want: []Warning{{Words: historyKept, Detail: diskFull},
				noSnapshot, {Words: "Your router still differs from the configuration in 1 place."}}},
		{name: "the change history cannot take a change that failed", when: "BEFORE INSERT ON versions", fails: true,
			want: []Warning{{Words: "Amberwall could not add this change to the change history.", Detail: diskFull}}},
		{name: "the pending change cannot be cleared", when: "BEFORE DELETE ON drafts",
			want: []Warning{noSnapshot,
				{Words: "Amberwall could not clear the pending change, so it may still show as waiting.", Detail: diskFull}}},
		{name: "the choice to remove additions cannot be cleared", removeAdditions: true,
			when: "BEFORE DELETE ON settings WHEN OLD.key = '" + SettingRemoveAdditions + "'",
			want: []Warning{noSnapshot,
				{Words: "Amberwall could not clear the choice to also remove anything that was added.", Detail: diskFull}}},
		{name: "the alert about a change that failed cannot be raised", when: "BEFORE INSERT ON alarms", fails: true,
			want: []Warning{{Words: "Amberwall could not raise an alert about this, so no notification was sent.",
				Detail: diskFull}}},
		{name: "the alert goes out, but its event cannot be stored", when: "BEFORE INSERT ON events", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			m, st, _ := managedManagerIn(t, dir)
			if tc.removeAdditions {
				if err := st.Settings.Set(ctx, SettingRemoveAdditions, "1"); err != nil {
					t.Fatal(err)
				}
			}
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			g := &recordingGuard{kind: GuardSafeMode}
			if tc.fails {
				g.openErr = errors.New("safe mode is not available")
			}
			m.newGuard = func(GuardKind, int64) Guard { return g }
			breakStore(t, dir, tc.when)
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if state.Result.OK == tc.fails {
				t.Fatalf("apply = %+v, want ok %v", state.Result, !tc.fails)
			}
			if !sameWarnings(state.Result.Warnings, tc.want) {
				t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, tc.want)
			}
		})
	}
}

// historyKept, historyNewer and historyUnfinished are what an apply of the
// pending change says when it worked on the router but its version could not
// be fully recorded: the change it applied still waits, and recording it sends
// nothing; a newer change, saved while it ran, waits instead; or the pending
// change was discarded while it ran.
const (
	historyKept = "Amberwall could not finish recording this change in the change history, so it is still " +
		"waiting for your review. Your router already has it, so recording it sends nothing."
	historyNewer = "Amberwall could not finish recording this change in the change history. A newer change is " +
		"waiting for your review."
	historyUnfinished = "Amberwall could not finish recording this change in the change history."
)

// fixStore drops the trigger breakStore made in dir, as freeing the disk
// would.
func fixStore(t *testing.T, dir string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DROP TRIGGER broken"); err != nil {
		t.Fatal(err)
	}
}

// TestAPendingChangeWhoseVersionCannotBeStoredStaysWaiting: the pending
// change worked on the router, or the router already had it, and the store
// refuses its version: its row, making it current, or, once it is current,
// saving its number. The pending change stays, for any apply of it (owner's
// decision, 2026-11-12), and the warning says the change could not be fully
// recorded: its review, read again, has nothing to send, and recording it
// once the store takes writes again makes it the current version and
// consumes it.
func TestAPendingChangeWhoseVersionCannotBeStoredStaysWaiting(t *testing.T) {
	stillDiffers := Warning{Words: "Your router still differs from the configuration in 1 place."}
	for _, tc := range []struct {
		name string
		// routerHasIt gives the router the pending change's lease time
		// first, as a restart that kept the whole change would.
		routerHasIt bool
		ops         int
		// when is the write the store refuses (breakStore). stored and
		// current are the change history after it: whether the change's
		// version, number 2, was written, and which version is current.
		when    string
		stored  bool
		current int64
		want    []Warning
	}{
		{name: "a change with operations", ops: 1, when: "BEFORE INSERT ON versions", current: 1,
			want: []Warning{{Words: historyKept, Detail: diskFull}, noSnapshot, stillDiffers}},
		{name: "a change the router already has", routerHasIt: true, when: "BEFORE INSERT ON versions", current: 1,
			want: []Warning{{Words: historyKept, Detail: diskFull}, noSnapshot, stillDiffers}},
		{name: "a version stored but not made current", ops: 1, when: "BEFORE UPDATE ON versions",
			stored: true, current: 1,
			want: []Warning{{Words: historyKept, Detail: diskFull}, noSnapshot, stillDiffers}},
		{name: "a version made current whose number cannot be saved", ops: 1,
			when: "BEFORE UPDATE ON settings WHEN NEW.key = '" + SettingCurrentVersion + "'", stored: true, current: 2,
			want: []Warning{{Words: historyKept, Detail: diskFull}, noSnapshot}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			m, st, f := managedManagerIn(t, dir)
			if tc.routerHasIt {
				for _, row := range f.Tables["ip/dhcp-server"] {
					if row["comment"] == "aw:net:main:dhcp" {
						row["lease-time"] = "12h"
					}
				}
			}
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if p.OpCount != tc.ops {
				t.Fatalf("the review has %d changes, want %d: %v", p.OpCount, tc.ops, p.Ops)
			}
			// Safe mode needs a secure shell this Manager does not have.
			factory := m.newGuard
			if tc.ops > 0 {
				m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
			}
			breakStore(t, dir, tc.when)
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if !state.Result.OK || !sameWarnings(state.Result.Warnings, tc.want) {
				t.Fatalf("apply = ok %v, warnings %+v; want ok, %+v", state.Result.OK, state.Result.Warnings, tc.want)
			}
			if _, ok, _ := st.Drafts.Get(ctx); !ok {
				t.Fatal("the pending change was deleted, though its version was not recorded")
			}
			if _, found, err := st.Versions.Get(ctx, 2); err != nil || found != tc.stored {
				t.Fatalf("the change's version stored = %v (err %v), want %v", found, err, tc.stored)
			}
			if cur, _, _ := st.Versions.Current(ctx); cur.ID != tc.current {
				t.Fatalf("current version = %d, want %d", cur.ID, tc.current)
			}

			fixStore(t, dir)
			m.newGuard = factory
			again, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if again.OpCount != 0 {
				t.Fatalf("the review read again has %d changes, want none: %v", again.OpCount, again.Ops)
			}
			if err := m.StartApply(ctx, "ajay", again.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			state = waitForApply(t, m)
			if !state.Result.OK || !sameWarnings(state.Result.Warnings, []Warning{noSnapshot}) {
				t.Fatalf("record = ok %v, warnings %+v; want ok, only %+v", state.Result.OK, state.Result.Warnings, noSnapshot)
			}
			cur, ok, err := st.Versions.Current(ctx)
			if err != nil || !ok || cur.ID != state.Version {
				t.Fatalf("current version = %d (found %v, err %v), want the record's %d", cur.ID, ok, err, state.Version)
			}
			doc, err := intent.Load(cur.Intent)
			if err != nil {
				t.Fatal(err)
			}
			if got := doc.Networks[0].DHCP.LeaseTime; got != "12h" {
				t.Errorf("the recorded version's lease time = %q, want the pending change's 12h", got)
			}
			if _, ok, _ := st.Drafts.Get(ctx); ok {
				t.Error("recording the change must consume the pending change")
			}
		})
	}
}

// TestAnApplyWhoseVersionIsRefusedSaysWhichChangeWaits is the failed-save
// variant of TestAnApplyLeavesAChangeSavedWhileItRan: an apply of the pending
// change works, the store refuses its version, and a save that passed its
// busy check before the apply began lands while it runs. The save's change
// stays, and its review may have something to send, so the warning promises
// nothing about it: it says a newer change is waiting, or, when the save
// discarded the pending change, only what failed.
func TestAnApplyWhoseVersionIsRefusedSaysWhichChangeWaits(t *testing.T) {
	ctx := context.Background()
	stillDiffers := Warning{Words: "Your router still differs from the configuration in 1 place."}
	visited := 0
	for _, tc := range []struct {
		name string
		// putBack parks a Put back that leaves the additions alone, in place
		// of managedManager's pending change.
		putBack bool
		save    func(m *Manager) error
		want    []Warning
		// check reads the pending change after the apply: d, when found.
		check func(t *testing.T, st *store.Store, d store.Draft, found bool)
	}{
		{name: "a blocked domain", save: func(m *Manager) error { return saveRaceDomain(m)() },
			want: []Warning{{Words: historyNewer, Detail: diskFull}, noSnapshot, stillDiffers},
			check: func(t *testing.T, st *store.Store, _ store.Draft, found bool) {
				if !found {
					t.Fatal("the change saved while the apply ran is gone")
				}
				if doc := parkedDoc(t, st); !blocks(doc, raceDomain) {
					t.Errorf("the pending change is not the save's: blocked domains = %+v", doc.DNS.BlockedDomains)
				}
			}},
		// The two Put backs agree in every field of the draft's row: the same
		// person, the same second, the same version and the same document.
		// Only the choice tells them apart.
		{name: "Put back again in the same second, now also removing additions", putBack: true,
			save: pressPutBack("bea", true),
			want: []Warning{{Words: historyNewer, Detail: diskFull}, noSnapshot},
			check: func(t *testing.T, st *store.Store, d store.Draft, found bool) {
				if !found || d.Source != "reassert" {
					t.Fatalf("the pending change = %q (found %v), want the Put back", d.Source, found)
				}
				if v, _, err := st.Settings.Get(ctx, SettingRemoveAdditions); err != nil || v != "1" {
					t.Errorf("the Put back's choice to remove additions = %q, %v; want it kept", v, err)
				}
			}},
		{name: "the pending change discarded", save: func(m *Manager) error { return m.DeleteDraft(ctx) },
			want: []Warning{{Words: historyUnfinished, Detail: diskFull}, noSnapshot, stillDiffers},
			check: func(t *testing.T, _ *store.Store, d store.Draft, found bool) {
				if found {
					t.Errorf("the discarded pending change is back: %+v", d)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			m, st, f := managedManagerIn(t, dir)
			instantApply(t, m)
			if tc.putBack {
				// A rule edited in WinBox gives the Put back something to put
				// back.
				for i, row := range f.Tables["ip/firewall/filter"] {
					if row["comment"] == "aw:fw:in:established" {
						f.Tables["ip/firewall/filter"][i]["action"] = "drop"
					}
				}
				if err := pressPutBack("bea", false)(m); err != nil {
					t.Fatal(err)
				}
			}
			release, saved := saveDuringThePlan(t, m, f, func() error { return tc.save(m) }, nil)
			// The save lands the moment the apply is under way.
			m.cfg.ApplyStarted = func() {
				release()
				if err := <-saved; err != nil {
					t.Errorf("the save = %v", err)
				}
			}
			breakStore(t, dir, "BEFORE INSERT ON versions")
			ends := applyEnds(m)
			if err := m.StartApply(ctx, "ajay", "", false); err != nil {
				release()
				t.Fatal(err)
			}
			<-ends
			state := m.ApplyState()
			if state.Result == nil || !state.Result.OK || !sameWarnings(state.Result.Warnings, tc.want) {
				t.Fatalf("the apply = %+v; want ok, with warnings %+v", state.Result, tc.want)
			}
			d, found, err := st.Drafts.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, st, d, found)
			visited++
		})
	}
	if visited < 3 {
		t.Fatalf("visited %d saves, want all 3", visited)
	}
}

// TestAnInstantChangeWhoseVersionCannotBeStoredSaysSoPlainly: a pause has no
// pending change of its own, so a version the store refuses leaves nothing
// waiting to record, and its warning says only what failed. The household's
// own pending change stays, with the pause written into it, as after any
// pause that worked.
func TestAnInstantChangeWhoseVersionCannotBeStoredSaysSoPlainly(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m, st, _ := managedManagerIn(t, dir)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	breakStore(t, dir, "BEFORE INSERT ON versions")
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true), "pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	want := []Warning{{Words: "Amberwall could not add this change to the change history.", Detail: diskFull}, noSnapshot}
	if !state.Result.OK || !sameWarnings(state.Result.Warnings, want) {
		t.Fatalf("pause = ok %v, warnings %+v; want ok, %+v", state.Result.OK, state.Result.Warnings, want)
	}
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("the household's pending change is gone (found %v, err %v)", ok, err)
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if dev := doc.Device("kids-ipad"); dev == nil || !dev.Paused || doc.Networks[0].DHCP.LeaseTime != "12h" {
		t.Errorf("the pending change = paused %v, lease time %q; want the pause written in beside its own 12h",
			dev != nil && dev.Paused, doc.Networks[0].DHCP.LeaseTime)
	}
}

// TestAPauseWhoseVersionWasNotStoredIsRecordedByPausingAgain: a pause worked
// on the router, and the store refused its version, so the change history
// still has the device unpaused. Pausing it again finds the router already
// has the pause: it sends nothing, opens no guard, and records the pause.
func TestAPauseWhoseVersionWasNotStoredIsRecordedByPausingAgain(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m, st, _ := managedManagerIn(t, dir)
	factory := m.newGuard
	// Safe mode needs a secure shell this Manager does not have.
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	breakStore(t, dir, "BEFORE INSERT ON versions")
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true), "pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("pause = %+v", state.Result)
	}
	fixStore(t, dir)
	m.newGuard = factory
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true), "pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK || state.Result.Guard != GuardNothingToSend {
		t.Fatalf("pause again = %+v, want a change that worked with nothing to send", state.Result)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || cur.ID != state.Version {
		t.Fatalf("current version = %d (found %v, err %v), want the pause's %d", cur.ID, ok, err, state.Version)
	}
	doc, err := intent.Load(cur.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if d := doc.Device("kids-ipad"); d == nil || !d.Paused {
		t.Errorf("the recorded version does not have the device paused: %+v", d)
	}
}

// TestAnAddressIsSavedThoughTheVersionIsNot: the store refuses the version of
// a change that gave the router Amberwall's new address. The router names the
// new address all the same, so render.host_ip does too, or the next change
// would put the old one back. The pending change stays, as for any apply of
// it.
func TestAnAddressIsSavedThoughTheVersionIsNot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m, st, _ := managedManagerIn(t, dir)
	answerOwnSession(t, m, "192.168.88.61")
	putUnchangedDraft(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	breakStore(t, dir, "BEFORE INSERT ON versions")
	if err := m.StartApply(ctx, "ajay", "", false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	recordedHostIP(t, st, "192.168.88.61")
	if _, ok, _ := st.Drafts.Get(ctx); !ok {
		t.Error("the pending change was deleted, though its version was not stored")
	}
}

// TestAnAddressThatCannotBeSavedWarnsInHouseholdWords: a change that gives
// the router Amberwall's new address works, and the store refuses to save
// that address.
func TestAnAddressThatCannotBeSavedWarnsInHouseholdWords(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m, _, _ := managedManagerIn(t, dir)
	answerOwnSession(t, m, "192.168.88.61")
	putUnchangedDraft(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	breakStore(t, dir, "BEFORE UPDATE ON settings WHEN NEW.key = '"+SettingHostIP+"'")
	if err := m.StartApply(ctx, "ajay", "", false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	want := []Warning{{Words: "Amberwall could not save its own new address, so the next change may put the old one back.",
		Detail: diskFull}}
	if !sameWarnings(state.Result.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, want)
	}
}

// TestACertificateNameThatCannotBeRecordedWarnsInHouseholdWords: the
// certificate fix cannot record the new certificate's name, and, once the
// guard has put the change back, cannot record the old one either.
func TestACertificateNameThatCannotBeRecordedWarnsInHouseholdWords(t *testing.T) {
	for _, tc := range []struct {
		name      string
		when      string
		committed bool
		want      []Warning
	}{
		{name: "the new name", when: "BEFORE UPDATE ON settings WHEN NEW.key = '" + SettingCertName + "'", committed: true,
			want: []Warning{{Words: "Amberwall could not record your router's new certificate, so the next change may " +
				"put the old one back.", Detail: diskFull}}},
		{name: "the old name, after the change was put back",
			when: "BEFORE UPDATE ON settings WHEN NEW.key = '" + SettingCertName + "' AND NEW.value = 'aw-rest'",
			want: []Warning{{Words: "Amberwall could not record that your router went back to its old certificate, so " +
				"the next change may fail.", Detail: diskFull}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			m, _, _ := managedManagerIn(t, dir)
			m.cfg.RepinREST = func(context.Context, string, string) error { return nil }
			breakStore(t, dir, tc.when)
			probe, after := m.repinBeforeProbe(ctx, "aw-rest-20260903",
				func(context.Context) ProbeResult { return ProbeResult{OK: true} })
			if res := probe(ctx); !res.OK {
				t.Fatalf("probe = %+v, want it to pass", res)
			}
			if got := after(tc.committed); !sameWarnings(got, tc.want) {
				t.Errorf("warnings = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestAPauseThatCannotBeUndoneWarnsInHouseholdWords: a pause, or the end of
// one, fails in the background, and the store refuses the write that would
// put its row back as it was.
func TestAPauseThatCannotBeUndoneWarnsInHouseholdWords(t *testing.T) {
	kids := store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"}
	before := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	later := time.Date(2026, 9, 3, 13, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		// running is a pause that worked before the request, until before.
		running bool
		// prior is a pause's row in the store before the request, with no
		// pause on the router.
		prior *store.Pause
		when  string
		// act is the request whose change fails.
		act  func(context.Context, *Manager) error
		want Warning
	}{
		{name: "a new pause", when: "BEFORE DELETE ON pauses",
			act: func(ctx context.Context, m *Manager) error {
				return m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: kids, Until: &later})
			},
			want: Warning{Words: "Amberwall could not clear the pause after the change did not work, so it may " +
				"still show as paused.", Detail: diskFull}},
		{name: "a new end time for a pause's row",
			prior: &store.Pause{Kind: "device", Key: "kids-ipad", Until: &before, At: before.Add(-time.Hour)},
			when:  fmt.Sprintf("BEFORE UPDATE ON pauses WHEN NEW.until = %d", before.Unix()),
			act: func(ctx context.Context, m *Manager) error {
				return m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: kids, Until: &later})
			},
			want: Warning{Words: "Amberwall could not put the pause's end time back after the change did not work, " +
				"so the pause may not end when it was set to.", Detail: diskFull}},
		{name: "the end of a pause", running: true, when: "BEFORE INSERT ON pauses",
			act: func(ctx context.Context, m *Manager) error {
				return m.ClearPause(ctx, "ajay", "device", "kids-ipad")
			},
			want: Warning{Words: "Amberwall could not put the pause back after ending it did not work, so it may " +
				"not end by itself.", Detail: diskFull}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			m, st, _ := managedManagerIn(t, dir)
			if tc.running {
				m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
				if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: kids, Until: &before}); err != nil {
					t.Fatal(err)
				}
				if state := waitForApply(t, m); !state.Result.OK {
					t.Fatalf("the running pause's apply = %+v", state.Result)
				}
			}
			if tc.prior != nil {
				if err := st.Pauses.Set(ctx, *tc.prior); err != nil {
					t.Fatal(err)
				}
			}
			m.newGuard = func(GuardKind, int64) Guard {
				return &recordingGuard{kind: GuardSafeMode, openErr: errors.New("safe mode is not available")}
			}
			breakStore(t, dir, tc.when)
			if err := tc.act(ctx, m); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if state.Result.OK {
				t.Fatalf("apply = %+v, want a failure", state.Result)
			}
			if want := []Warning{tc.want}; !sameWarnings(state.Result.Warnings, want) {
				t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, want)
			}
		})
	}
}

// TestAPauseWithNoPendingChangeSaysNothingOfOne: a pause that works, with no
// pending change to write it into, adds no warning about one.
func TestAPauseWithNoPendingChangeSaysNothingOfOne(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	kids := store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: kids, Until: &until}); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if want := []Warning{noSnapshot}; !sameWarnings(state.Result.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, want)
	}
}

// TestFlipDraftSaysWhyItLeftThePendingChange: a pending change the instant
// change cannot be written into is left as it was, and the warning's detail
// is why. A pending change that cannot be read may not exist at all, so its
// warning says Amberwall could not check for one.
func TestFlipDraftSaysWhyItLeftThePendingChange(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want Warning // its Detail is part of the warning's
	}{
		{name: "a pending change the change cannot be written into", ctx: context.Background(),
			want: Warning{Words: "The pending change was left as it was, so applying it later may undo this change.",
				Detail: "kids-ipad is not in the configuration"}},
		{name: "a pending change that cannot be read", ctx: cancelled,
			want: Warning{Words: "Amberwall could not check for a pending change, so applying one later may " +
				"undo this change.", Detail: context.Canceled.Error()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := managedManager(t)
			got := m.flipDraft(tc.ctx, func(*intent.Document) error {
				return errors.New("kids-ipad is not in the configuration")
			})
			if got.Words != tc.want.Words || !strings.Contains(got.Detail, tc.want.Detail) {
				t.Errorf("warning = %+v, want %+v", got, tc.want)
			}
		})
	}
}
