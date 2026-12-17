package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// pauseDevice is the one-field flip every instant-apply test here uses. The
// fixture's kids-ipad starts unpaused, and pausing it renders exactly one
// extra object: a forward reject rule matched on its MAC, comment
// aw:pause:kids-ipad.
func pauseDevice(key string, paused bool) func(*intent.Document) error {
	return func(doc *intent.Document) error {
		d := doc.Device(key)
		if d == nil {
			return errors.New("no device " + key + " in this document")
		}
		d.Paused = paused
		return nil
	}
}

// TestStartInstantRecordsTheChangedDocument is spec §4.2 step 5, and the whole
// reason this path exists rather than reusing startMaintenance. That path
// records the version with the document unchanged; here the document is what
// changed, and recording the old one would leave the intent saying the device
// is not paused while the router holds its reject rule.
func TestStartInstantRecordsTheChangedDocument(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true),
		"pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if v.Source != "pause" {
		t.Errorf("source = %q, want pause", v.Source)
	}
	if len(v.Summary) != 1 || v.Summary[0] != "paused Kids iPad" {
		t.Errorf("summary = %q, want the caller's own household sentence", v.Summary)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	// The document the version records is the CURRENT one plus the flip,
	// never workingDoc's: a pending draft is somebody else's unreviewed
	// change, and an override must not carry it to the router behind their
	// back. managedManager's draft is a lease time of 12h; the fixture's own
	// is 1d.
	if got := doc.Networks[0].DHCP.LeaseTime; got != "1d" {
		t.Errorf("the recorded version's lease time = %q, want the current version's 1d: the instant path loaded the pending draft", got)
	}
	if d := doc.Device("kids-ipad"); d == nil || !d.Paused {
		t.Fatalf("the recorded version does not say the device is paused: %+v", d)
	}
}

// TestStartInstantFlipsTheSameFieldInsideAPendingDraft is spec §4.3 / D5.
// managedManager leaves a draft that changes the lease time; the instant
// apply must neither apply it nor delete it, must leave its own change
// intact, and must write the pause into it — otherwise applying that draft
// later would silently undo the override.
func TestStartInstantFlipsTheSameFieldInsideAPendingDraft(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true),
		"pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	// Every successful apply through managedManager carries the harness's
	// own warning that Amberwall kept no copy of the router's own
	// configuration, so what must not be here is flipDraft's warning: it
	// would mean the pending change was left as it was and applying it later
	// would undo the override.
	for _, w := range state.Result.Warnings {
		if strings.HasPrefix(w.Words, "The pending change was left as it was") {
			t.Errorf("warnings = %+v, want none about the pending change", state.Result.Warnings)
		}
	}
	info, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatalf("the pending change is gone: %v %v — an instant apply has no draft of its own to delete", ok, err)
	}
	if info.Source != "import" || info.BaseVersion != 1 {
		t.Errorf("draft = %+v, want its author's own source and base version untouched", info)
	}
	doc := mustLoad(t, info.Intent)
	if doc.Networks[0].DHCP.LeaseTime != "12h" {
		t.Errorf("the draft's own change was lost: lease time = %q", doc.Networks[0].DHCP.LeaseTime)
	}
	if d := doc.Device("kids-ipad"); d == nil || !d.Paused {
		t.Errorf("the draft did not gain the pause, so applying it would undo the override: %+v", d)
	}
}

// TestStartInstantKeepsAReassertDraftsRemoveAdditions is flipDraft's one
// subtlety. Re-assert's "also remove additions" choice is not part of
// store.Draft: it rides in settings, and putDraft resets it for every draft
// write except a reassert one that restates it. Flipping one field inside a
// re-assert draft must not quietly discard the household's choice about what
// that draft does.
func TestStartInstantKeepsAReassertDraftsRemoveAdditions(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("the pending change = %v %v", ok, err)
	}
	d.Source = "reassert"
	if err := m.putDraft(ctx, d, true); err != nil {
		t.Fatal(err)
	}
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true),
		"pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if v, ok, err := st.Settings.Get(ctx, SettingRemoveAdditions); err != nil || !ok || v != "1" {
		t.Errorf("draft.remove_additions = %q %v %v, want the re-assert draft's own choice kept", v, ok, err)
	}
	if flipped, _, err := st.Drafts.Get(ctx); err != nil || flipped.Source != "reassert" {
		t.Errorf("draft source = %q %v, want the author's own reassert", flipped.Source, err)
	}
}

// TestStartInstantFlipsNothingWhenTheApplyFails is §4.3's other half: the flip
// belongs to a SUCCESSFUL apply. An override that never committed must not be
// written into somebody else's pending change either — applying that draft
// later would then pause a device on the strength of an override that had
// already failed.
func TestStartInstantFlipsNothingWhenTheApplyFails(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard {
		return &recordingGuard{kind: GuardSafeMode, openErr: errors.New("safe mode is not available")}
	}
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true),
		"pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK {
		t.Fatalf("apply = %+v, want a failure", state.Result)
	}
	info, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatalf("the pending change is gone: %v %v", ok, err)
	}
	if d := mustLoad(t, info.Intent).Device("kids-ipad"); d == nil || d.Paused {
		t.Errorf("a failed apply wrote the pause into the pending change: %+v", d)
	}
}

// TestStartInstantRefusesAPendingRestore: a restore armed by an earlier,
// aborted apply means the router is about to reboot into its previous
// configuration on its own. Committing a pause on top of that would discard
// it silently, so this write is blocked exactly as StartApply and
// StartMaintenance are.
func TestStartInstantRefusesAPendingRestore(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	f.Tables["system/scheduler"] = []routeros.Object{
		{".id": "*1", "comment": guardComment, "on-event": "/system/reboot"}}
	err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true), "pause", "paused Kids iPad")
	if !errors.Is(err, ErrRestorePending) {
		t.Fatalf("= %v, want ErrRestorePending", err)
	}
	if m.ApplyState().Running {
		t.Error("a refused instant apply must not leave the lock held")
	}
	v, ok, verr := st.Versions.Current(ctx)
	if verr != nil || !ok || v.Source != "adopt" {
		t.Errorf("current version = %q %v %v, want the adoption still current", v.Source, ok, verr)
	}
}

// TestStartInstantRefusesWhileAnApplyRuns: an override is still an apply, and
// two applies must never overlap.
func TestStartInstantRefusesWhileAnApplyRuns(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.mu.Lock()
	m.state.Running = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.state.Running = false
		m.mu.Unlock()
	}()
	err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true), "pause", "paused Kids iPad")
	if !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("= %v, want ErrApplyInProgress", err)
	}
}

// TestStartInstantSaysSoWhenThereIsNothingToDo pins ErrNothingToApply, the
// one answer Task 10's callers have to be able to tell from a refusal: the
// two want opposite things done with the pause row behind them. The fixture's
// old-tv is already paused, so nothing is written and no version is recorded.
func TestStartInstantSaysSoWhenThereIsNothingToDo(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	err := m.StartInstant(ctx, "ajay", pauseDevice("old-tv", true), "pause", "paused Old TV")
	if !errors.Is(err, ErrNothingToApply) {
		t.Fatalf("= %v, want ErrNothingToApply", err)
	}
	if m.ApplyState().Running {
		t.Error("an override that changes nothing must not have started an apply")
	}
	v, ok, verr := st.Versions.Current(ctx)
	if verr != nil || !ok || v.Source != "adopt" {
		t.Errorf("current version = %q %v %v, want the adoption still current", v.Source, ok, verr)
	}
}

// pauseKidsIPadOps is everything pausing the fixture's kids-ipad plans on a
// router that holds exactly the current version: its reject rule, added and
// then moved to the head of the forward chain, ahead of old-tv's.
var pauseKidsIPadOps = []string{
	"/ip/firewall/filter add aw:pause:kids-ipad action=reject chain=forward comment=aw:pause:kids-ipad disabled=no reject-with=icmp-network-unreachable src-mac-address=AA:BB:CC:DD:EE:FF",
	"/ip/firewall/filter move aw:pause:kids-ipad before aw:pause:old-tv",
}

// TestAHandEditOnAnUnrelatedAmberwallRowSurvivesAPause is launch-safety spec
// O3's failing-first test. Somebody changed the main network's lease time on
// the router by hand. A pause plans only its own rows, so it leaves the edit
// where it is, and the drift check after it still reports the edit.
func TestAHandEditOnAnUnrelatedAmberwallRowSurvivesAPause(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	handEdit(t, f, "ip/dhcp-server", "aw:net:main:dhcp", "lease-time", "30m")
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true),
		"pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
		t.Errorf("ops = %q, want only the pause's own %q", state.Result.Ops, pauseKidsIPadOps)
	}
	if got := routerRow(f, "ip/dhcp-server", "aw:net:main:dhcp")["lease-time"]; got != "30m" {
		t.Errorf("the router's lease time = %q, want the hand edit's 30m kept", got)
	}
	if want := (Warning{Words: "Your router still differs from the configuration in 1 place."}); !slices.Contains(state.Result.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, want)
	}
	rep, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Menu != "/ip/dhcp-server" || rep.Items[0].Key != "net:main:dhcp" ||
		rep.Items[0].Kind != DriftChanged {
		t.Errorf("drift = %+v, want the hand-edited lease time alone", rep.Items)
	}
}

// instantPause runs one instant change that pauses or resumes kids-ipad, and
// returns the finished apply.
func instantPause(t *testing.T, m *Manager, paused bool) ApplyState {
	t.Helper()
	source, summary := "pause", "paused Kids iPad"
	if !paused {
		source, summary = "resume", "ended the pause on Kids iPad"
	}
	if err := m.StartInstant(context.Background(), "ajay", pauseDevice("kids-ipad", paused), source, summary); err != nil {
		t.Fatalf("%s: %v", source, err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("%s: apply = %+v", source, state.Result)
	}
	return state
}

// TestAPauseRowDeletedByHandIsAddedBackByTheNextPause: somebody deleted
// kids-ipad's reject rule on the router while it was paused. The resume has
// nothing left to remove, and still records the resumed document. So the next
// pause of the same device makes the rule its own row again, and adds it back
// in its place.
func TestAPauseRowDeletedByHandIsAddedBackByTheNextPause(t *testing.T) {
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	instantPause(t, m, true)
	dropRow(t, f, "ip/firewall/filter", "aw:pause:kids-ipad")
	if state := instantPause(t, m, false); len(state.Result.Ops) != 0 {
		t.Errorf("resume ops = %q, want none: the router no longer holds the rule", state.Result.Ops)
	}
	doc, err := intent.Load(currentVersion(t, st, "resume").Intent)
	if err != nil {
		t.Fatal(err)
	}
	if d := doc.Device("kids-ipad"); d == nil || d.Paused {
		t.Fatalf("the resume did not record the resumed document: %+v", d)
	}
	if state := instantPause(t, m, true); !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
		t.Errorf("ops = %q, want the rule added back in its place: %q", state.Result.Ops, pauseKidsIPadOps)
	}
}

// handMove moves the router's row tagged comment to just before the row
// tagged before, the way a person drags a rule in WinBox.
func handMove(t *testing.T, f *routeros.Fake, path, comment, before string) {
	t.Helper()
	tagged := func(c string) func(routeros.Object) bool {
		return func(r routeros.Object) bool { return r["comment"] == c }
	}
	i := slices.IndexFunc(f.Tables[path], tagged(comment))
	if i < 0 {
		t.Fatalf("the router has no %s row %s to move", path, comment)
	}
	row := f.Tables[path][i]
	rows := slices.Delete(f.Tables[path], i, i+1)
	j := slices.IndexFunc(rows, tagged(before))
	if j < 0 {
		t.Fatalf("the router has no %s row %s to move %s before", path, before, comment)
	}
	f.Tables[path] = slices.Insert(rows, j, row)
}

// commentsIn lists the comments on the router's rows at path, in the router's
// order.
func commentsIn(f *routeros.Fake, path string) []string {
	var out []string
	for _, r := range f.Tables[path] {
		out = append(out, r["comment"])
	}
	return out
}

// TestAPauseAfterAHandMovePutsOnlyItsOwnMenuBackInOrder: somebody dragged
// fasttrack to the head of the forward chain, ahead of the pause rules, where
// a pause stops nothing already open (bench finding 12), and moved a NAT rule.
// The pause's reject rule lands in its place, and the firewall goes back into
// Amberwall's order [DS2]. The NAT rules are not the pause's: they stay as
// they were moved, and the drift check reports their order.
func TestAPauseAfterAHandMovePutsOnlyItsOwnMenuBackInOrder(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	handMove(t, f, "ip/firewall/filter", "aw:fw:fwd:fasttrack", "aw:pause:old-tv")
	handMove(t, f, "ip/firewall/nat", "aw:fw:nat:dns-tcp", "aw:fw:nat:masquerade")
	nat := commentsIn(f, "ip/firewall/nat")
	state := instantPause(t, m, true)
	want := []string{
		pauseKidsIPadOps[0],
		"/ip/firewall/filter move aw:pause:kids-ipad before aw:fw:fwd:fasttrack",
		"/ip/firewall/filter move aw:pause:old-tv before aw:fw:fwd:fasttrack",
	}
	if !slices.Equal(state.Result.Ops, want) {
		t.Errorf("ops = %q, want %q", state.Result.Ops, want)
	}
	filter := commentsIn(f, "ip/firewall/filter")
	if i := slices.Index(filter, "aw:pause:kids-ipad"); i < 0 || i+2 >= len(filter) ||
		filter[i+1] != "aw:pause:old-tv" || filter[i+2] != "aw:fw:fwd:fasttrack" {
		t.Errorf("the router's firewall = %q, want kids-ipad's rule, then old-tv's, then fasttrack", filter)
	}
	if got := commentsIn(f, "ip/firewall/nat"); !slices.Equal(got, nat) {
		t.Errorf("the router's NAT = %q, want the hand order %q kept", got, nat)
	}
	rep, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Menu != "/ip/firewall/nat" || rep.Items[0].Kind != DriftOrder {
		t.Errorf("drift = %+v, want the NAT order alone", rep.Items)
	}
}

// TestAPauseWhoseNeighbourWasDeletedByHandLandsInPlace: somebody deleted
// old-tv's reject rule on the router, the rule kids-ipad's goes in front of.
// That row is not the pause's, so it is not added back. kids-ipad's rule is
// added at the end of the chain, then moved in front of fasttrack, the next
// row the router holds.
func TestAPauseWhoseNeighbourWasDeletedByHandLandsInPlace(t *testing.T) {
	m, _, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	dropRow(t, f, "ip/firewall/filter", "aw:pause:old-tv")
	state := instantPause(t, m, true)
	want := []string{
		pauseKidsIPadOps[0],
		"/ip/firewall/filter move aw:pause:kids-ipad before aw:fw:fwd:fasttrack",
	}
	if !slices.Equal(state.Result.Ops, want) {
		t.Errorf("ops = %q, want %q", state.Result.Ops, want)
	}
	filter := commentsIn(f, "ip/firewall/filter")
	if i := slices.Index(filter, "aw:pause:kids-ipad"); i < 0 || i+1 >= len(filter) || filter[i+1] != "aw:fw:fwd:fasttrack" {
		t.Errorf("the router's firewall = %q, want kids-ipad's rule in front of fasttrack", filter)
	}
	if slices.Contains(filter, "aw:pause:old-tv") {
		t.Errorf("the router's firewall = %q, want old-tv's rule left deleted", filter)
	}
}

// TestARulePauseAddsBackItsRuleDeletedByHand: somebody deleted the no-telnet
// rule on the router, and then the household paused it. The rule's row is the
// pause's own, so it is added back, switched off, and moved into its place
// ahead of guest isolation: an added row lands at the end of the chain.
func TestARulePauseAddsBackItsRuleDeletedByHand(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	dropRow(t, f, "ip/firewall/filter", "aw:rule:no-telnet")
	pauseRule := func(doc *intent.Document) error {
		for i := range doc.Rules {
			if doc.Rules[i].Key == "no-telnet" {
				doc.Rules[i].Enabled = false
			}
		}
		return nil
	}
	if err := m.StartInstant(ctx, "ajay", pauseRule, "pause", "paused No telnet anywhere"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	want := []string{
		"/ip/firewall/filter add aw:rule:no-telnet action=drop chain=forward comment=aw:rule:no-telnet disabled=yes dst-port=23 in-interface-list=!WAN protocol=tcp time=9h-17h,mon,tue,wed,thu,fri",
		"/ip/firewall/filter move aw:rule:no-telnet before aw:fw:fwd:guest-isolation",
	}
	if !slices.Equal(state.Result.Ops, want) {
		t.Errorf("ops = %q, want %q", state.Result.Ops, want)
	}
}

// TestAPauseAfterAnUpgradeLeavesWhatTheOlderAmberwallLeft: the version is an
// older Amberwall's (storeOlderVersion), and the router holds three of its
// leftovers to set and one row it wrote that this Amberwall no longer
// renders, behind fasttrack. Nobody reviews a pause, so it writes none of
// them (launch-safety spec O3): the old row stays where it is, and once the
// pause has recorded this Amberwall's version, the three show as drift
// instead of leftovers.
func TestAPauseAfterAnUpgradeLeavesWhatTheOlderAmberwallLeft(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	storeOlderVersion(t, st, f, true)
	rows := f.Tables["ip/firewall/filter"]
	i := slices.IndexFunc(rows, func(r routeros.Object) bool { return r["comment"] == "aw:fw:fwd:fasttrack" })
	f.Tables["ip/firewall/filter"] = slices.Insert(rows, i+1, routeros.Object{".id": "*f99", "chain": "forward",
		"action": "drop", "dst-address": "203.0.113.0/24", "comment": "aw:fw:fwd:old-block", "disabled": "false"})
	before, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Leftovers) != 4 {
		t.Fatalf("leftovers before the pause = %+v, want the three sets and the old row's removal", before.Leftovers)
	}
	if state := instantPause(t, m, true); !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
		t.Errorf("ops = %q, want the pause's own %q", state.Result.Ops, pauseKidsIPadOps)
	}
	filter := commentsIn(f, "ip/firewall/filter")
	if i := slices.Index(filter, "aw:fw:fwd:fasttrack"); i < 0 || i+1 >= len(filter) || filter[i+1] != "aw:fw:fwd:old-block" {
		t.Errorf("the router's firewall = %q, want the old row kept behind fasttrack", filter)
	}
	after, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var changed []string
	for _, item := range after.Items {
		if item.Kind == DriftChanged {
			changed = append(changed, item.Key)
		}
	}
	slices.Sort(changed)
	if want := []string{"fw:in:drop", "fw:in:established", "rule:no-tiktok-kids"}; !slices.Equal(changed, want) ||
		len(after.Items) != len(want) || len(after.Leftovers) != 0 {
		t.Errorf("after the pause: drift %+v, leftovers %+v; want the three sets as drift and no leftovers",
			after.Items, after.Leftovers)
	}
}

// lockoutWords is the sentence of a fatal finding the tests add through the
// predictor seam: the fixture's own pauses raise none.
const lockoutWords = "the rule that lets Amberwall talk to the router is missing or no longer first, so the router would stop answering Amberwall"

// predictAlso makes the predictor an instant change runs (predictInstant)
// raise extra beside its own findings, until the test ends.
func predictAlso(t *testing.T, extra ...Finding) {
	t.Helper()
	predictInstant = func(in PredictInput) []Finding { return append(Predict(in), extra...) }
	t.Cleanup(func() { predictInstant = Predict })
}

// TestAFatalFindingRefusesAPause is launch-safety spec O3's first predictor
// row: the predictor runs on a pause's plan, and a fatal finding refuses the
// pause with the finding's words, as StartApply refuses an apply. Nothing
// reaches the router, and the pause row goes with the refused pause.
func TestAFatalFindingRefusesAPause(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	instantApply(t, m)
	predictAlso(t, Finding{Level: "fatal", Rule: "mgmt-rule", Message: lockoutWords})
	calls := len(f.Calls)
	err := pauseKidsIPad(m)()
	if !errors.Is(err, ErrFatalFinding) || !strings.Contains(err.Error(), lockoutWords) {
		t.Fatalf("SetPause = %v, want ErrFatalFinding with the finding's words", err)
	}
	if _, ok, gerr := st.Pauses.Get(ctx, "device", "kids-ipad"); gerr != nil || ok {
		t.Errorf("the pause row: ok=%v err=%v, want it gone with the refused pause", ok, gerr)
	}
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Errorf("an apply ran for a refused pause: %+v", state)
	}
	if w := writesOf(f.Calls[calls:]); len(w) > 0 {
		t.Errorf("router writes = %q, want none", w)
	}
	currentVersion(t, st, "adopt")
}

// TestResumeDueKeepsARowAFatalFindingRefusesAndRaisesPauseStuck is O3's
// ResumeDue row: nobody pressed anything, so the timed resume's refusal is
// an alarm. The row stays for the next tick, the router keeps the pause, and
// pause_stuck carries the finding's words, filed under the device.
func TestResumeDueKeepsARowAFatalFindingRefusesAndRaisesPauseStuck(t *testing.T) {
	ctx := context.Background()
	m, st, f := pausedRouter(t) // Kids iPad, until 12:30
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
	predictAlso(t, Finding{Level: "fatal", Rule: "mgmt-rule", Message: lockoutWords})
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 31, 0, 0, time.UTC)); !errors.Is(err, ErrFatalFinding) {
		t.Fatalf("ResumeDue = %v, want the resume refused", err)
	}
	pauseRowKept(st)(t)
	if routerRow(f, "ip/firewall/filter", "aw:pause:kids-ipad") == nil {
		t.Error("the router lost the pause: a refused resume writes nothing")
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 {
		t.Fatalf("pause_stuck alarms = %d, want 1", len(alarms))
	}
	var payload map[string]string
	if err := json.Unmarshal(alarms[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["error"] != lockoutWords || payload["write"] != "resume" || payload["name"] != "Kids iPad" {
		t.Errorf("payload = %v, want the finding's words, write resume and the device's name", payload)
	}
	if alarms[0].DedupeKey != "device:kids-ipad" || alarms[0].DeviceID == nil || *alarms[0].DeviceID != dev.ID {
		t.Errorf("alarm = %+v, want it filed under Kids iPad", alarms[0])
	}
}

// TestAWarningDoesNotStopAPauseAndGoesIntoItsSummary is O3's last predictor
// row: a warning does not stop an instant change, because nobody is there to
// read it. Its words go into the version's summary, after the household
// sentence.
func TestAWarningDoesNotStopAPauseAndGoesIntoItsSummary(t *testing.T) {
	m, st, _ := managedManager(t)
	instantApply(t, m)
	const words = "remote access uses the same addresses as 'Home', which usually stops it from reaching anything at home"
	predictAlso(t, Finding{Level: "risky", Rule: "vpn-overlap", Message: words})
	if state := instantPause(t, m, true); !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
		t.Errorf("ops = %q, want the pause's own %q", state.Result.Ops, pauseKidsIPadOps)
	}
	if got := currentVersion(t, st, "pause").Summary; !slices.Equal(got, []string{"paused Kids iPad", words}) {
		t.Errorf("summary = %q, want the household sentence, then the warning's words", got)
	}
}

// TestAPauseAfterTheAddressChangedRaisesNoHostAddressChanged: the router now
// sees Amberwall at another address. A pause neither carries that change nor
// says it does (launch-safety spec T4's host-address-changed): its plan holds
// the pause's own row, its summary the household sentence alone, and
// render.host_ip keeps the address the router was last given. 10.9.0.7 is
// outside every network the configuration names, as an address the router
// lets in by hand would be: judged against a render that does not carry it,
// it would refuse the pause.
func TestAPauseAfterTheAddressChangedRaisesNoHostAddressChanged(t *testing.T) {
	for _, addr := range []string{"192.168.88.61", "10.9.0.7"} {
		t.Run(addr, func(t *testing.T) {
			m, st, _ := managedManager(t)
			instantApply(t, m)
			answerOwnSession(t, m, addr)
			if state := instantPause(t, m, true); !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
				t.Errorf("ops = %q, want the pause's own %q", state.Result.Ops, pauseKidsIPadOps)
			}
			if got := currentVersion(t, st, "pause").Summary; !slices.Equal(got, []string{"paused Kids iPad"}) {
				t.Errorf("summary = %q, want the household sentence alone", got)
			}
			recordedHostIP(t, st, "192.168.88.10")
		})
	}
}

// TestAPauseBesideSecureShellNarrowedByHandGoesAhead: somebody let only one
// laptop reach the router's secure shell, by hand, and the pause leaves that
// so. The predictor judges the render, not the router's own rows: judged
// against the router's row, that hand edit would refuse, with
// management-services' words, a pause that does not touch it.
func TestAPauseBesideSecureShellNarrowedByHandGoesAhead(t *testing.T) {
	m, st, f := managedManager(t)
	instantApply(t, m)
	var ssh routeros.Object
	for _, row := range f.Tables["ip/service"] {
		if row["name"] == "ssh" {
			ssh = row
		}
	}
	if ssh == nil {
		t.Fatal("the router has no ssh service row")
	}
	ssh["available-from"] = "192.168.88.20/32" // REST's name for address
	if state := instantPause(t, m, true); !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
		t.Errorf("ops = %q, want the pause's own %q", state.Result.Ops, pauseKidsIPadOps)
	}
	if got := ssh["available-from"]; got != "192.168.88.20/32" {
		t.Errorf("the router's ssh address = %q, want the hand edit kept", got)
	}
	currentVersion(t, st, "pause")
}

// TestAPauseBesideARouterAddressMovedByHandGoesAhead: somebody moved the
// router's main address by hand, and pointed Amberwall at the new one
// (router.host). A pause moves no address, and goes ahead: router-address,
// given router.host, would judge the render's address rows and refuse it.
func TestAPauseBesideARouterAddressMovedByHandGoesAhead(t *testing.T) {
	m, st, f := managedManager(t)
	instantApply(t, m)
	row := routerRow(f, "ip/address", "aw:net:main:address")
	if row == nil {
		t.Fatal("the router has no aw:net:main:address row")
	}
	row["address"] = "192.168.50.1/24"
	if err := st.Settings.Set(context.Background(), "router.host", "192.168.50.1"); err != nil {
		t.Fatal(err)
	}
	if state := instantPause(t, m, true); !slices.Equal(state.Result.Ops, pauseKidsIPadOps) {
		t.Errorf("ops = %q, want the pause's own %q", state.Result.Ops, pauseKidsIPadOps)
	}
	if got := row["address"]; got != "192.168.50.1/24" {
		t.Errorf("the router's main address = %q, want the hand edit kept", got)
	}
	currentVersion(t, st, "pause")
}

// TestPauseUntilTakesExactlyOneDuration is the one-of rule the API maps to
// 400: a pause body carrying two durations has no honest answer to "until
// when", and a negative one is a nonsense rather than a short pause.
func TestPauseUntilTakesExactlyOneDuration(t *testing.T) {
	now := time.Date(2026, 9, 16, 14, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		minutes  int
		tomorrow bool
		open     bool
	}{
		{"none of the three", 0, false, false},
		{"minutes and tomorrow", 30, true, false},
		{"tomorrow and open", 0, true, true},
		{"minutes and open", 60, false, true},
		{"all three", 60, true, true},
		{"negative minutes", -30, false, false},
		{"longer than a week", 7*24*60 + 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PauseUntil(now, tc.minutes, tc.tomorrow, tc.open); !errors.Is(err, ErrPauseDuration) {
				t.Fatalf("= %v, want ErrPauseDuration", err)
			}
		})
	}
}

// TestPauseUntilResolvesTomorrowInTheDaemonsTimezone is the boundary D13
// names: "until tomorrow" is the NEXT local 06:00, resolved when the pause is
// taken, so a pause taken at 05:30 ends half an hour later rather than a day
// and a half. A fixed zone rather than a named one so the test does not
// depend on a tz database being installed.
func TestPauseUntilResolvesTomorrowInTheDaemonsTimezone(t *testing.T) {
	zone := time.FixedZone("test", 2*60*60)
	for _, tc := range []struct {
		name      string
		now, want time.Time
	}{
		{"half an hour before six",
			time.Date(2026, 9, 16, 5, 30, 0, 0, zone),
			time.Date(2026, 9, 16, 6, 0, 0, 0, zone)},
		{"exactly six is already today's, so tomorrow's",
			time.Date(2026, 9, 16, 6, 0, 0, 0, zone),
			time.Date(2026, 9, 17, 6, 0, 0, 0, zone)},
		{"the middle of the evening",
			time.Date(2026, 9, 16, 21, 15, 0, 0, zone),
			time.Date(2026, 9, 17, 6, 0, 0, 0, zone)},
		{"just before midnight",
			time.Date(2026, 9, 16, 23, 59, 0, 0, zone),
			time.Date(2026, 9, 17, 6, 0, 0, 0, zone)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PauseUntil(tc.now, 0, true, false)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || !got.Equal(tc.want) {
				t.Fatalf("a pause taken at %s ends %v, want %s", tc.now, got, tc.want)
			}
		})
	}
}

func TestPauseUntilResolvesMinutesAndOpen(t *testing.T) {
	now := time.Date(2026, 9, 16, 14, 0, 0, 0, time.UTC)
	got, err := PauseUntil(now, 30, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || !got.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("thirty minutes = %v, want %v", got, now.Add(30*time.Minute))
	}
	if got, err := PauseUntil(now, 0, false, true); err != nil || got != nil {
		t.Fatalf(`"until I say" = %v %v, want a nil deadline and no error`, got, err)
	}
	// A week exactly is the boundary and is allowed.
	if _, err := PauseUntil(now, 7*24*60, false, false); err != nil {
		t.Fatalf("a week = %v, want it allowed", err)
	}
}

// TestSetPauseWritesTheRowAndApplies is the happy path of spec §6. The
// fixture already knows this MAC as kids-ipad, so promotion finds it rather
// than minting one.
func TestSetPauseWritesTheRowAndApplies(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until})
	if err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || !ok {
		t.Fatalf("the pause row = %v %v — it is written before the apply, so it exists by now", ok, err)
	}
	if row.Until == nil || !row.Until.Equal(until) {
		t.Errorf("deadline = %v, want %v", row.Until, until)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	// The document now says so, which is what stops the differ offering to
	// remove the reject rule for ever after.
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if d := mustLoad(t, string(v.Intent)).Device("kids-ipad"); d == nil || !d.Paused {
		t.Fatalf("the recorded document does not say the device is paused: %+v", d)
	}
	// And so does the router.
	found := false
	for _, r := range f.Tables["ip/firewall/filter"] {
		if r["comment"] == "aw:pause:kids-ipad" {
			found = true
		}
	}
	if !found {
		t.Fatal("the reject rule never reached the router")
	}
}

// TestSetPauseDeletesTheRowWhenTheApplyIsRefused is spec §12's first row. The
// row goes first so a pause can never outlive its own resume; a refusal has
// to take it away again or the screen would claim a pause nothing applied.
func TestSetPauseDeletesTheRowWhenTheApplyIsRefused(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.cfg.Client = func() (routeros.Client, error) {
		return nil, errors.New("dial tcp 192.168.88.1:443: connect: connection refused")
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until})
	if err == nil {
		t.Fatal("a pause against a router that cannot be reached must be refused")
	}
	if _, ok, gerr := st.Pauses.Get(ctx, "device", "kids-ipad"); gerr != nil || ok {
		t.Fatalf("the pause row survived a refused apply: %v %v", ok, gerr)
	}
}

// TestSetPauseOnARuleDisablesIt is D8: a paused rule IS a disabled rule. They
// render identically, and only the deadline row tells them apart.
func TestSetPauseOnARuleDisablesIt(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "rule", RuleKey: "no-tiktok-kids"}); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.Pauses.Get(ctx, "rule", "no-tiktok-kids")
	if err != nil || !ok {
		t.Fatalf("the pause row = %v %v", ok, err)
	}
	if row.Until != nil {
		t.Errorf(`until = %v, want nil for "until I say"`, row.Until)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, string(v.Intent))
	for _, r := range doc.Rules {
		if r.Key == "no-tiktok-kids" && r.Enabled {
			t.Fatal("a paused rule must read as a disabled rule")
		}
	}
}

// TestClearPauseResumesAndTakesTheRowAway is the round trip: pause, then
// resume by hand, as the device page's Resume button does.
func TestClearPauseResumesAndTakesTheRowAway(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause apply = %+v", state.Result)
	}
	if err := m.ClearPause(ctx, "ajay", "device", "kids-ipad"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
		t.Fatalf("the pause row survived the resume: %v %v", ok, err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the resume apply = %+v", state.Result)
	}
	v, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Source != "resume" {
		t.Errorf("source = %q, want resume", v.Source)
	}
	if d := mustLoad(t, string(v.Intent)).Device("kids-ipad"); d == nil || d.Paused {
		t.Fatalf("the recorded document still says the device is paused: %+v", d)
	}
	for _, r := range f.Tables["ip/firewall/filter"] {
		if r["comment"] == "aw:pause:kids-ipad" {
			t.Fatal("the reject rule is still on the router")
		}
	}
}

// TestAPauseAndItsEndReadInTheHistoryByName: the history names the device a
// pause started and ended on the way the household knows it, as a sentence
// (bench 2026-09-27 finding 40e). The end used to read "resumed kids-ipad",
// a key no screen shows. The name is resolved before the pause row is looked
// at, so an end with no row left behind still names the device; when nothing
// names it, its key stands in (pauseSubjectOf's fallback).
func TestAPauseAndItsEndReadInTheHistoryByName(t *testing.T) {
	for _, tc := range []struct {
		name            string
		named           bool // the store holds the device under the household's name
		dropRow         bool // the pause row is gone before the pause is ended
		paused, resumed string
	}{
		{"a named device", true, false, "Paused Kids iPad", "Ended the pause on Kids iPad"},
		{"a named device whose pause row is gone", true, true, "Paused Kids iPad", "Ended the pause on Kids iPad"},
		{"a device the store has no row for", false, false, "Paused Kids iPad", "Ended the pause on kids-ipad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
			dev := store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"}
			if tc.named {
				dev = storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
			}
			summary := func(what string) []string {
				t.Helper()
				if state := waitForApply(t, m); !state.Result.OK {
					t.Fatalf("the %s apply = %+v", what, state.Result)
				}
				v, ok, err := st.Versions.Current(ctx)
				if err != nil || !ok {
					t.Fatalf("current version = %v %v", ok, err)
				}
				return v.Summary
			}
			if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev}); err != nil {
				t.Fatal(err)
			}
			if got := summary("pause"); len(got) != 1 || got[0] != tc.paused {
				t.Errorf("the pause reads %q, want [%s]", got, tc.paused)
			}
			if tc.dropRow {
				if err := st.Pauses.Delete(ctx, "device", "kids-ipad"); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.ClearPause(ctx, "ajay", "device", "kids-ipad"); err != nil {
				t.Fatal(err)
			}
			if got := summary("resume"); len(got) != 1 || got[0] != tc.resumed {
				t.Errorf("the end of the pause reads %q, want [%s]", got, tc.resumed)
			}
		})
	}
}

// TestARulePauseAndItsEndReadInTheHistoryByName: a rule's pause and its end
// name the rule by the heading the Rules screen shows, never by its key, a
// slug no screen shows (bench 2026-09-27 finding 40e; pauseSubjectOf's rule
// branch). The fixture's rule no-tiktok-kids is named "No TikTok for kids".
func TestARulePauseAndItsEndReadInTheHistoryByName(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	summary := func(what string) []string {
		t.Helper()
		if state := waitForApply(t, m); !state.Result.OK {
			t.Fatalf("the %s apply = %+v", what, state.Result)
		}
		v, ok, err := st.Versions.Current(ctx)
		if err != nil || !ok {
			t.Fatalf("current version = %v %v", ok, err)
		}
		return v.Summary
	}
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "rule", RuleKey: "no-tiktok-kids"}); err != nil {
		t.Fatal(err)
	}
	if got, want := summary("pause"), "Paused No TikTok for kids"; len(got) != 1 || got[0] != want {
		t.Errorf("the pause reads %q, want [%s]", got, want)
	}
	if err := m.ClearPause(ctx, "ajay", "rule", "no-tiktok-kids"); err != nil {
		t.Fatal(err)
	}
	if got, want := summary("resume"), "Ended the pause on No TikTok for kids"; len(got) != 1 || got[0] != want {
		t.Errorf("the end of the pause reads %q, want [%s]", got, want)
	}
}

// TestResumeDueClearsAStaleRowAndAppliesNothing is spec §12 row 2 and §6's
// last sentence: a row the daemon died behind, or one a human resumed first,
// has an empty document change. It deletes the row and applies nothing —
// no version, no router round trip beyond the preflight.
func TestResumeDueClearsAStaleRowAndAppliesNothing(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// kids-ipad is not paused in the fixture, so this row describes a pause
	// that never reached the document.
	past := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "kids-ipad",
		Until: &past, At: past.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
		t.Fatalf("the stale row survived: %v %v", ok, err)
	}
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("an apply ran for a stale row: %+v", state)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || v.Source != "adopt" {
		t.Fatalf("current version = %q %v %v, want the adoption untouched", v.Source, ok, err)
	}
}

// TestSetPauseWritesTheRowBeforeTheApplyStarts is spec §6's ordering, proved
// rather than asserted after the fact. startInstant's own first act is
// m.cfg.Client(), and it happens on this goroutine, before a single operation
// has been handed to the apply's goroutine — so a row that is not on disk by
// then was written after the apply. That is the order that leaves a device
// paused with no automatic resume and nothing on screen to explain it, and
// nothing else in this file would notice it: a row written a moment later is
// still there by the time any caller can look.
func TestSetPauseWritesTheRowBeforeTheApplyStarts(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	var rowWhenApplying bool
	var stampWhenApplying time.Time
	dialled := false
	m.cfg.Client = func() (routeros.Client, error) {
		// The apply's own preflight probe dials a second time; the ordering
		// claim is about the first, which startInstant makes itself.
		if !dialled {
			dialled = true
			row, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
			if err != nil {
				t.Errorf("reading the pause row: %v", err)
			}
			rowWhenApplying, stampWhenApplying = ok, row.At
		}
		return f, nil
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until})
	if err != nil {
		t.Fatal(err)
	}
	if !dialled {
		t.Fatal("the apply never dialled, so the ordering was never observed")
	}
	if !rowWhenApplying {
		t.Fatal("the row was not on disk when the apply began: an apply that succeeds behind it leaves the device paused for ever")
	}
	if !stampWhenApplying.Equal(m.cfg.Now()) {
		t.Errorf("the row's own At = %v, want the daemon's clock %v — an unset At is a nonsense timestamp nothing needs", stampWhenApplying, m.cfg.Now())
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
}

// TestClearPauseTakesTheRowAwayBeforeTheResumeStarts is that same ordering in
// reverse, and it is what stops the resume tick finding the row again while
// the first resume is still running — two applies for one pause, the second
// of which would fight the first.
func TestClearPauseTakesTheRowAwayBeforeTheResumeStarts(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause apply = %+v", state.Result)
	}
	var rowWhenResuming, dialled bool
	m.cfg.Client = func() (routeros.Client, error) {
		if !dialled {
			dialled = true
			_, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
			if err != nil {
				t.Errorf("reading the pause row: %v", err)
			}
			rowWhenResuming = ok
		}
		return f, nil
	}
	if err := m.ClearPause(ctx, "ajay", "device", "kids-ipad"); err != nil {
		t.Fatal(err)
	}
	if !dialled {
		t.Fatal("the resume never dialled, so the ordering was never observed")
	}
	if rowWhenResuming {
		t.Fatal("the row was still on disk when the resume began: the tick would resume the same pause a second time")
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the resume apply = %+v", state.Result)
	}
}

// TestSetPauseTakesTheRowBackWhenTheApplyFailsLater is §12 row 1's other half.
// TestSetPauseDeletesTheRowWhenTheApplyIsRefused covers the refusal that
// happens before anything is handed over; this one fails inside the pipeline,
// after SetPause has already answered, so the row can only be cleared by the
// completion hook. Without it a device safe mode has just reverted stays
// listed as paused, with nothing on the router behind it.
func TestSetPauseTakesTheRowBackWhenTheApplyFailsLater(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard {
		return &recordingGuard{kind: GuardSafeMode, openErr: errors.New("safe mode is not available")}
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); state.Result.OK {
		t.Fatalf("apply = %+v, want a failure", state.Result)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
		t.Fatalf("the row outlived an apply that paused nothing: %v %v", ok, err)
	}
}

// TestClearPausePutsTheRowBackWhenTheResumeFails is §12 row 3: the row is
// what makes the tick retry, so a resume that fails after it answered has to
// leave the pause exactly as it found it — deadline included, since that
// deadline is the only thing that will try again.
func TestClearPausePutsTheRowBackWhenTheResumeFails(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause apply = %+v", state.Result)
	}
	m.newGuard = func(GuardKind, int64) Guard {
		return &recordingGuard{kind: GuardSafeMode, openErr: errors.New("safe mode is not available")}
	}
	if err := m.ClearPause(ctx, "ajay", "device", "kids-ipad"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); state.Result.OK {
		t.Fatalf("apply = %+v, want a failure", state.Result)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || !ok {
		t.Fatalf("the row was not put back, so the tick has forgotten a pause the router still holds: %v %v", ok, err)
	}
	if row.Until == nil || !row.Until.Equal(until) {
		t.Errorf("the restored deadline = %v, want %v", row.Until, until)
	}
}

// TestResumeDueThatWaitedForSafeModeChecksTheRouterAgain: a pause's timed end
// is an apply nobody watches, planned from a read of its own, and safe mode
// can be held when it runs. After the wait, an unchanged router ends the
// pause. One that changed while Amberwall waited is left as it is, and the
// pause's row stays, deadline and all, so the next tick tries again. The
// fixture's old-tv is already paused, so its deadline has something to end.
func TestResumeDueThatWaitedForSafeModeChecksTheRouterAgain(t *testing.T) {
	for _, c := range []struct {
		name    string
		changed bool // someone edits the router while Amberwall waits
	}{
		{name: "an unchanged router has the pause ended"},
		{name: "a router that changed while Amberwall waited keeps the pause for the next tick", changed: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := managedManager(t)
			noHeldWaits(t)
			h := &heldOnce{}
			if c.changed {
				h.during = func() { typedInWinbox(f) }
			}
			m.newGuard = h.guard
			due := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
			if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "old-tv", Until: &due, At: due}); err != nil {
				t.Fatal(err)
			}
			offset := len(f.Calls)
			if err := m.ResumeDue(ctx, m.cfg.Now()); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if h.takes != 2 || strings.Join(h.conn.calls, ",") != "commit" {
				t.Fatalf("%d takes, safe-mode calls %v; want held, then open, then one release", h.takes, h.conn.calls)
			}
			row, kept, err := st.Pauses.Get(ctx, "device", "old-tv")
			if err != nil {
				t.Fatal(err)
			}
			if !c.changed {
				if !state.Result.OK {
					t.Errorf("resume = %+v, want the pause ended", state.Result)
				}
				return
			}
			if state.Result.OK || state.Result.Error != changedWhileWaitingWords {
				t.Errorf("resume = OK %v, error %q; want %q", state.Result.OK, state.Result.Error, changedWhileWaitingWords)
			}
			if w := writesOf(f.Calls[offset:]); len(w) != 0 {
				t.Errorf("wrote %v to a router that changed while Amberwall waited, want nothing", w)
			}
			if !kept || row.Until == nil || !row.Until.Equal(due) {
				t.Errorf("row kept %v, deadline %v; want the pause kept until %v for the next tick", kept, row.Until, due)
			}
		})
	}
}

// TestSetPauseKeepsTheNewDeadlineOverAnAlreadyPausedSubject is §6's last
// sentence and the reason ErrNothingToApply had to exist as something other
// than a failure. old-tv is already paused in the fixture, so the document
// change comes out empty — but the household asked to re-date the pause, and
// the row IS that answer. Treating the empty change as a failure would delete
// the deadline it just wrote and report an error for a pause that is in
// force.
func TestSetPauseKeepsTheNewDeadlineOverAnAlreadyPausedSubject(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 3, MAC: "AA:BB:CC:DD:EE:01", Name: "Old TV"},
		Until:  &until})
	if err != nil {
		t.Fatalf("re-dating a pause the document already describes = %v, want success", err)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "old-tv")
	if err != nil || !ok {
		t.Fatalf("the pause row = %v %v, want the new deadline kept", ok, err)
	}
	if row.Until == nil || !row.Until.Equal(until) {
		t.Errorf("deadline = %v, want %v", row.Until, until)
	}
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("an apply ran for a change with nothing in it: %+v", state)
	}
	if v, _, err := st.Versions.Current(ctx); err != nil || v.Source != "adopt" {
		t.Fatalf("current version = %q (%v), want the adoption untouched", v.Source, err)
	}
}

// TestARefusedPauseKeepsTheRunningDeadline: a pause on something already
// paused writes its new end time first, like every pause, and a refusal used
// to delete the row that write had replaced. The running pause lost its end
// time: the device page read "Paused" with no end, and the pause never ended
// by itself. The undo now puts back the row the write replaced, with its end
// time and the time it was written.
func TestARefusedPauseKeepsTheRunningDeadline(t *testing.T) {
	ctx := context.Background()
	t1 := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 3, 13, 30, 0, 0, time.UTC)
	// Before the manager's clock (12:00), so a row written afresh shows.
	a1 := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	oldTV := store.Device{ID: 3, MAC: "AA:BB:CC:DD:EE:01", Name: "Old TV"}
	applyRunning := func(t *testing.T, m *Manager) {
		m.mu.Lock()
		m.state.Running = true
		m.mu.Unlock()
		t.Cleanup(func() {
			m.mu.Lock()
			m.state.Running = false
			m.mu.Unlock()
		})
	}
	for _, tc := range []struct {
		name   string
		until  *time.Time // the running pause's end time; nil is "until I say"
		refuse func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake)
		want   error // nil: any error
	}{
		{"an apply is running", &t1, func(t *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) {
			applyRunning(t, m)
		}, ErrApplyInProgress},
		{"the lists are syncing", &t1, func(t *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) {
			m.cfg.Feeds = &stubFeeds{assembly: &feeds.Assembly{}}
			started, done, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			m.listSyncBlock = func() {
				close(started)
				<-done
			}
			go func() {
				_ = m.SyncLists(context.Background())
				close(finished)
			}()
			<-started
			t.Cleanup(func() {
				close(done)
				<-finished
			})
		}, ErrListsSyncing},
		{"the router does not answer", &t1, func(_ *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) {
			m.cfg.Client = func() (routeros.Client, error) { return nil, errors.New("the router is not answering") }
		}, nil},
		{"another router is connected", &t1, func(t *testing.T, _ *Manager, st *store.Store, _ *routeros.Fake) {
			if err := st.Settings.Set(ctx, SettingRouterID, "serial:OTHER0000001"); err != nil {
				t.Fatal(err)
			}
		}, ErrDifferentRouter},
		{"a restore is pending", &t1, func(_ *testing.T, _ *Manager, _ *store.Store, f *routeros.Fake) {
			f.Tables["system/scheduler"] = []routeros.Object{
				{".id": "*1", "comment": guardComment, "on-event": "/system/reboot"}}
		}, ErrRestorePending},
		{"a pause with no end, while an apply is running", nil, func(t *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) {
			applyRunning(t, m)
		}, ErrApplyInProgress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
			running := store.Pause{Kind: "device", Key: "old-tv", Until: tc.until, At: a1}
			if err := st.Pauses.Set(ctx, running); err != nil {
				t.Fatal(err)
			}
			tc.refuse(t, m, st, f)
			err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: oldTV, Until: &t2})
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("SetPause = %v, want %v", err, tc.want)
			}
			row, ok, err := st.Pauses.Get(ctx, "device", "old-tv")
			if err != nil || !ok {
				t.Fatalf("the running pause's row = %v %v, want it kept", ok, err)
			}
			if diff := cmp.Diff(running, row); diff != "" {
				t.Errorf("the running pause's row (-want +got):\n%s", diff)
			}
		})
	}
	// A paused rule is a disabled rule with a row behind it, so without its
	// row the Rules screen shows it switched off for good.
	t.Run("a paused rule, while an apply is running", func(t *testing.T) {
		m, st, _ := managedManager(t)
		m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
		if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "rule", RuleKey: "no-tiktok-kids", Until: &t1}); err != nil {
			t.Fatal(err)
		}
		if state := waitForApply(t, m); !state.Result.OK {
			t.Fatalf("the first pause's apply = %+v", state.Result)
		}
		running, ok, err := st.Pauses.Get(ctx, "rule", "no-tiktok-kids")
		if err != nil || !ok {
			t.Fatalf("the running pause's row = %v %v", ok, err)
		}
		applyRunning(t, m)
		err = m.SetPause(ctx, "ajay", PauseRequest{Kind: "rule", RuleKey: "no-tiktok-kids", Until: &t2})
		if !errors.Is(err, ErrApplyInProgress) {
			t.Fatalf("SetPause = %v, want ErrApplyInProgress", err)
		}
		row, ok, err := st.Pauses.Get(ctx, "rule", "no-tiktok-kids")
		if err != nil || !ok {
			t.Fatalf("the running pause's row = %v %v, want it kept", ok, err)
		}
		if diff := cmp.Diff(running, row); diff != "" {
			t.Errorf("the running pause's row (-want +got):\n%s", diff)
		}
	})
}

// TestASecondPauseRefusedWhileTheFirstAppliesKeepsTheFirstDeadline: a second
// press, from another screen, while the first pause's apply is still running,
// is refused. Its undo used to delete the first press's row, so the apply
// that then succeeded left the device paused with no end.
func TestASecondPauseRefusedWhileTheFirstAppliesKeepsTheFirstDeadline(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	release := make(chan struct{})
	m.newGuard = func(GuardKind, int64) Guard { return &blockingGuard{release: release} }
	kidsIPad := store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"}
	t1 := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 3, 13, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: kidsIPad, Until: &t1}); err != nil {
		t.Fatal(err)
	}
	first, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || !ok {
		t.Fatalf("the first press's row = %v %v", ok, err)
	}
	err = m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: kidsIPad, Until: &t2})
	close(release)
	if !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("the second press = %v, want ErrApplyInProgress", err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the first press's apply = %+v", state.Result)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad")
	if err != nil || !ok {
		t.Fatalf("the pause's row = %v %v, want the first press's: without it the pause never ends", ok, err)
	}
	if diff := cmp.Diff(first, row); diff != "" {
		t.Errorf("the pause's row (-want +got):\n%s", diff)
	}
}

// TestAPauseThatFailsLaterPutsTheRunningDeadlineBack: pausing a device that
// is already paused is a real change when an address has been merged into it
// since, and when that apply failed the undo deleted the running pause's row.
// It puts the row back instead.
func TestAPauseThatFailsLaterPutsTheRunningDeadlineBack(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	tablet := storeDevice(t, st, "AA:BB:CC:00:00:41", "Ella's iPad", &grp.ID)
	t1 := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 3, 13, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: tablet, Until: &t1}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the first pause's apply = %+v", state.Result)
	}
	running, ok, err := st.Pauses.Get(ctx, "device", "ella-s-ipad")
	if err != nil || !ok {
		t.Fatalf("the running pause's row = %v %v", ok, err)
	}
	// An address merged into the tablet since: pausing it again promotes and
	// pauses that address too.
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:42", "", nil)
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.140", time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, tablet.ID); err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard {
		return &recordingGuard{kind: GuardSafeMode, openErr: errors.New("safe mode is not available")}
	}
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: tablet, Until: &t2}); err != nil {
		t.Fatalf("SetPause = %v, want the apply under way", err)
	}
	if state := waitForApply(t, m); state.Result.OK {
		t.Fatalf("apply = %+v, want a failure", state.Result)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "ella-s-ipad")
	if err != nil || !ok {
		t.Fatalf("the running pause's row = %v %v, want it put back", ok, err)
	}
	if diff := cmp.Diff(running, row); diff != "" {
		t.Errorf("the running pause's row (-want +got):\n%s", diff)
	}
}

// TestSetPauseRaisesPauseStuckWhenItCannotPutTheDeadlineBack: when the undo
// that puts the running pause's row back fails too, the alarm names that
// write, "restore", not the "clear" of a pause with no row before it. The
// pause's own new row stays, so the pause still ends, at the new time.
func TestSetPauseRaisesPauseStuckWhenItCannotPutTheDeadlineBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := managedManager(t)
	oldTV := storeDevice(t, st, "AA:BB:CC:DD:EE:01", "Old TV", nil)
	t1 := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 3, 13, 30, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "old-tv", Until: &t1,
		At: time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	// The request's context is cancelled at the one seam between the row's
	// write and its undo, so the put-back fails on the very next store call.
	m.cfg.Client = func() (routeros.Client, error) {
		cancel()
		return nil, errors.New("the router is not answering")
	}
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: oldTV, Until: &t2}); err == nil {
		t.Fatal("SetPause = nil, want the router's failure joined with the undo's own")
	}
	alarms, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 1 || alarms[0].DedupeKey != "device:old-tv" {
		t.Fatalf("pause_stuck alarms = %+v, want exactly one, for device:old-tv", alarms)
	}
	var payload map[string]string
	if err := json.Unmarshal(alarms[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["write"] != "restore" || payload["name"] != "Old TV" || payload["error"] == "" {
		t.Errorf("payload = %v, want the put-back named as the write that failed, on Old TV", payload)
	}
	row, ok, err := st.Pauses.Get(context.Background(), "device", "old-tv")
	if err != nil || !ok || row.Until == nil || !row.Until.Equal(t2) {
		t.Errorf("the row = %+v %v %v, want the new pause's own, so the pause still ends", row, ok, err)
	}
}

// TestResumeDueLeavesAnOpenEndedPauseAlone is D13's "until I say": it has no
// deadline, so no sweep may ever end it — only a human can. old-tv IS paused
// in the document, so a sweep that picked the row up would find real work to
// do and quietly resume a device the household parked on purpose.
func TestResumeDueLeavesAnOpenEndedPauseAlone(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "old-tv",
		At: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if err := m.ResumeDue(ctx, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "old-tv")
	if err != nil || !ok {
		t.Fatalf("the open-ended pause was swept: %v %v", ok, err)
	}
	if row.Until != nil {
		t.Errorf("until = %v, want nil", row.Until)
	}
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("an apply ran for an open-ended pause: %+v", state)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || v.Source != "adopt" {
		t.Fatalf("current version = %q %v %v, want the adoption untouched", v.Source, ok, err)
	}
	if d := mustLoad(t, string(v.Intent)).Device("old-tv"); d == nil || !d.Paused {
		t.Fatalf("the device is no longer paused: %+v", d)
	}
}

// TestResumeDueAfterAConnectToAnotherRouterWritesNothing is O1's
// failing-first test (launch-safety spec §4): after a Disconnect and a
// Connect to another router, a due timed resume writes nothing. Disconnect
// deletes every router.* setting and keeps the versions and the pause rows;
// Connect stores the new router's. Before O1 the resume ended the pause on
// whichever router was connected, with the first router's configuration.
func TestResumeDueAfterAConnectToAnotherRouterWritesNothing(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	// old-tv is paused in the fixture. Its pause ran out an hour ago.
	past := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "old-tv",
		Until: &past, At: past.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// Disconnect, as cmd/amberwalld's does it: every router.* setting goes.
	if err := st.Settings.DeletePrefix(ctx, "router."); err != nil {
		t.Fatal(err)
	}
	// Connect to another router that holds the same rows, and store what
	// Connect stores for it.
	other := twinOf(f)
	m.cfg.Client = func() (routeros.Client, error) { return other, nil }
	for k, v := range map[string]string{
		"router.host": "192.168.88.2", "router.user": "amberwall",
		"router.rest_fingerprint": "other-rest-fingerprint",
		"router.ssh_fingerprint":  "SHA256:other-host-key",
		"router.id":               "serial:OTHER0000001",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-other-routers-password"); err != nil {
		t.Fatal(err)
	}

	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("ResumeDue = %v, want nil: on a router Amberwall does not manage it makes no resume attempt", err)
	}
	if m.ApplyState().Running {
		waitForApply(t, m)
	}
	if w := writesOf(other.Calls); len(w) > 0 {
		t.Errorf("the other router got %v: a timed resume must write nothing to a router Amberwall does not manage", w)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "old-tv"); err != nil || !ok {
		t.Errorf("the pause row: ok=%v err=%v, want it kept for the router it was made on", ok, err)
	}
}

// twinOf is a second router that holds exactly what f holds.
func twinOf(f *routeros.Fake) *routeros.Fake {
	other := routeros.NewFake()
	for path, rows := range f.Tables {
		copied := make([]routeros.Object, len(rows))
		for i, row := range rows {
			copied[i] = maps.Clone(row)
		}
		other.Tables[path] = copied
	}
	return other
}

// writesOf is every call in calls, as a Fake records them, that changes the
// router: everything but a print, and a radio's monitor, a command that only
// reads.
func writesOf(calls []string) []string {
	var out []string
	for _, c := range calls {
		if !strings.HasPrefix(c, "print ") && c != "command interface/wifi/monitor" {
			out = append(out, c)
		}
	}
	return out
}

// TestSetPausePromotesAnUnknownDeviceAndItsGroup is D9's silent promotion,
// end to end: the intent has never met this MAC, so the key the row is filed
// under is minted here, and the mutate closure has to arrive at that same key
// against a document it loads for itself. The store row also carries a group,
// which has to reach the intent first (D11) or the device lands outside it.
func TestSetPausePromotesAnUnknownDeviceAndItsGroup(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Guest WiFi", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err = m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 5, MAC: "AA:BB:CC:00:00:0C", Name: "Ella's iPad", GroupID: &grp.ID},
		Until:  &until})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "ella-s-ipad"); err != nil || !ok {
		t.Fatalf("the row is not filed under the minted key: %v %v", ok, err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, string(v.Intent))
	d := doc.Device("ella-s-ipad")
	if d == nil || !d.Paused {
		t.Fatalf("the document did not gain the paused device: %+v", d)
	}
	if d.MAC != "AA:BB:CC:00:00:0C" || d.Group != "guest-wifi" {
		t.Errorf("promoted device = %+v, want that MAC filed under the minted group", d)
	}
	found := false
	for _, r := range f.Tables["ip/firewall/filter"] {
		if r["comment"] == "aw:pause:ella-s-ipad" {
			found = true
		}
	}
	if !found {
		t.Fatal("the reject rule never reached the router under the minted key")
	}
}

// TestSetPauseRefusesARequestItCannotResolve guards the two ways a request
// carries no subject: a kind that is neither a device nor a rule, and a rule
// the document does not have. The first never reaches the pipeline at all —
// handing startInstant a nil mutate would panic the daemon on a malformed
// body — and neither may leave a row behind for a resume tick to chase.
func TestSetPauseRefusesARequestItCannotResolve(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		req  PauseRequest
	}{
		{"a kind that is neither a device nor a rule", PauseRequest{Kind: "network", Until: &until}},
		{"a rule with no key", PauseRequest{Kind: "rule", Until: &until}},
		{"a rule the document does not have", PauseRequest{Kind: "rule", RuleKey: "no-such-rule", Until: &until}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := m.SetPause(ctx, "ajay", tc.req); !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("= %v, want ErrInvalidIntent", err)
			}
		})
	}
	if rows, err := st.Pauses.List(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("a refused request left a pause behind: %+v %v", rows, err)
	}
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("a refused request started an apply: %+v", state)
	}
}

// TestSetPauseGivesADeviceARuleScopeReachesAnAddress is the configuration this
// milestone's own fixture ships: no-tiktok-kids scopes the kids group, so any
// device filed under that group is reached by a rule and intent.Validate
// demands a reservedIp for it. Promotion files a store device under its store
// group (D11), so without an allocation it is the pause of a device that has
// just joined a scoped group that fails — with "reservedIp is required because
// the device is used as a rule scope", verbatim on the card, for the one
// configuration the milestone creates.
func TestSetPauseGivesADeviceARuleScopeReachesAnAddress(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0D", "Ella's iPad", &grp.ID)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err = m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until})
	if err != nil {
		t.Fatalf("pausing a device in a group an existing rule scopes to = %v, want success", err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	doc := mustLoad(t, string(v.Intent))
	d := doc.Device("ella-s-ipad")
	if d == nil || !d.Paused {
		t.Fatalf("the document did not gain the paused device: %+v", d)
	}
	if d.Group != "kids" {
		t.Fatalf("group = %q, want the store group's own intent counterpart", d.Group)
	}
	// The lowest free address in the main network's band: the Amberwall host's
	// own .10 and the fixture's two reservations .50 and .51 are taken, so the
	// walk stops at .2.
	if d.ReservedIP != "192.168.88.2" {
		t.Errorf("reservedIp = %q, want 192.168.88.2 — the address validation requires because no-tiktok-kids reaches this device", d.ReservedIP)
	}
	found := false
	for _, r := range f.Tables["ip/firewall/filter"] {
		if r["comment"] == "aw:pause:ella-s-ipad" {
			found = true
		}
	}
	if !found {
		t.Fatal("the reject rule never reached the router under the minted key")
	}
}

// leaseAppearsOnce answers the FIRST lease print with a bound lease for mac,
// and every print after that with the Fake's own table untouched. It is how
// "the table is read once, before the closure is built" is observable: the
// pause's mutate closure runs twice — once against the document being applied,
// and once against the pending draft, in finishApply's flip — and a closure
// that read the table for itself would see it WITHOUT the lease the request
// saw.
type leaseAppearsOnce struct {
	*routeros.Fake
	mac, address string
	mu           sync.Mutex
	read         bool
}

func (c *leaseAppearsOnce) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	rows, err := c.Fake.Print(ctx, path, opts)
	if err != nil || path != "ip/dhcp-server/lease" {
		return rows, err
	}
	c.mu.Lock()
	first := !c.read
	c.read = true
	c.mu.Unlock()
	if !first {
		return rows, nil
	}
	return append(rows, routeros.Object{".id": "*l1", "mac-address": c.mac,
		"address": c.address, "status": "bound"}), nil
}

// TestSetPauseKeepsTheAddressTheRouterAlreadyHolds: pausing a device files it
// under its store group (D11), which can put it under a rule that scopes that
// group — and then validation demands a fixed address for it. That address is
// the one the router already leases it now (D2, 2026-09-19 bench round), so
// the device does not move when the household pauses it.
//
// The draft half is the read-once proof: the table is read ONCE, before the
// closure is built, and the flip into the pending draft runs that closure a
// second time with no context and no store to ask — against a document the
// apply never read the table for. A closure that read the table for itself
// would reserve the band address the second time round, and the draft would
// then undo the address the router is actually serving on the next apply.
func TestSetPauseKeepsTheAddressTheRouterAlreadyHolds(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0D", "Ella's iPad", &grp.ID)
	m.cfg.Client = func() (routeros.Client, error) {
		return &leaseAppearsOnce{Fake: f, mac: "AA:BB:CC:00:00:0D", address: "192.168.88.253"}, nil
	}

	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until}); err != nil {
		t.Fatalf("pausing a device in a group an existing rule scopes to = %v, want success", err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	d := mustLoad(t, string(v.Intent)).Device("ella-s-ipad")
	if d == nil || !d.Paused {
		t.Fatalf("the document did not gain the paused device: %+v", d)
	}
	if d.ReservedIP != "192.168.88.253" {
		t.Errorf("reservedIp = %q, want 192.168.88.253 — the address the router already holds for this device", d.ReservedIP)
	}
	draft, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("pending change = %v %v", ok, err)
	}
	flipped := mustLoad(t, string(draft.Intent)).Device("ella-s-ipad")
	if flipped == nil {
		t.Fatalf("the pending change was not flipped: %+v", mustLoad(t, string(draft.Intent)).Devices)
	}
	if flipped.ReservedIP != "192.168.88.253" {
		t.Errorf("the pending change gave the device %q, want 192.168.88.253 — the closure reads the table once, not once per run", flipped.ReservedIP)
	}
}

// TestSetPauseFlipsADraftWhoseOwnRuleReachesTheDevice is §4.3's chain, and the
// worse half of the same defect. A group-scoped rule in the DRAFT only reaches
// nothing in the applied version, so the pause applies cleanly — and the flip
// into the draft is then what has to allocate, because against the draft that
// rule does reach the device. Without it the flip fails validation, the draft
// is left alone with a warning, and the router holds a reject rule while the
// device page reads "not paused": for "Until I say" there is no automatic
// recovery and no control on any screen that would fix it.
func TestSetPauseFlipsADraftWhoseOwnRuleReachesTheDevice(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Groups = append(d.Groups, intent.Group{Key: "guest-wifi", Name: "Guest WiFi"})
		d.Rules = append(d.Rules, intent.Rule{Key: "no-games", Name: "No games",
			Enabled: true, Action: "block", Direction: "outbound",
			Target: intent.Target{Type: "domain", Value: "games.example"},
			Scope:  intent.Scope{Type: "group", Ref: "guest-wifi"}})
	})
	grp, err := st.Groups.Create(ctx, "Guest WiFi", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0F", "Ella's iPad", &grp.ID)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until}); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	for _, w := range state.Result.Warnings {
		if strings.HasPrefix(w.Words, "The pending change was left as it was") {
			t.Fatalf("the draft flip failed: %+v", w)
		}
	}
	info, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatalf("the pending change is gone: %v %v", ok, err)
	}
	d := mustLoad(t, info.Intent).Device("ella-s-ipad")
	if d == nil || !d.Paused {
		t.Fatalf("the draft did not gain the pause, so applying it would undo the override: %+v", d)
	}
	if d.ReservedIP == "" {
		t.Fatalf("the flip wrote a document the rule reaches with no address: %+v", d)
	}
	// What the device page reads: withIntent resolves the WORKING document, so
	// this is the same answer the card would show.
	devs, err := m.DeviceIntents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := devs["AA:BB:CC:00:00:0F"]; !ok || !got.Paused {
		t.Fatalf("the device page would read this device as not paused: %+v", got)
	}
}

// TestSetPauseReadsTheLeasesForADraftThatScopesTheDevice is the other half of
// the read-once rule, and the interleaving finding 13 lives in. The closure
// runs a second time against the PENDING CHANGE, and a parked rule that scopes
// the device's group only there is enough to make that run allocate — so the
// table has to be read for the draft's answer too, before the closure is
// built, and read there by the request, never by the closure.
//
// Read against the applied version alone, the flip reserves a band address
// while the router is serving the device on its own lease, and applying that
// draft later renumbers it: the rule is saved, reaches nothing, and the screen
// says it is on. That is exactly the defect this round closes.
func TestSetPauseReadsTheLeasesForADraftThatScopesTheDevice(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	// The rule that reaches this device exists ONLY in the parked change:
	// nothing in the APPLIED version scopes guest-wifi.
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Groups = append(d.Groups, intent.Group{Key: "guest-wifi", Name: "Guest WiFi"})
		d.Rules = append(d.Rules, intent.Rule{Key: "no-games", Name: "No games",
			Enabled: true, Action: "block", Direction: "outbound",
			Target: intent.Target{Type: "domain", Value: "games.example"},
			Scope:  intent.Scope{Type: "group", Ref: "guest-wifi"}})
	})
	grp, err := st.Groups.Create(ctx, "Guest WiFi", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0F", "Ella's iPad", &grp.ID)
	// leaseAppearsOnce answers only the FIRST lease print with the lease, so a
	// value that survives the closure's second run is one the request read.
	m.cfg.Client = func() (routeros.Client, error) {
		return &leaseAppearsOnce{Fake: f, mac: "AA:BB:CC:00:00:0F", address: "192.168.88.253"}, nil
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until}); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	for _, w := range state.Result.Warnings {
		if strings.HasPrefix(w.Words, "The pending change was left as it was") {
			t.Fatalf("the draft flip failed: %+v", w)
		}
	}
	// The applied version really is the half that needs no address: no rule
	// reaches this device there.
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if d := mustLoad(t, string(v.Intent)).Device("ella-s-ipad"); d == nil || d.ReservedIP != "" {
		t.Errorf("the applied version = %+v, want the device with no fixed address: no rule reaches it there", d)
	}
	info, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatalf("the pending change is gone: %v %v", ok, err)
	}
	d := mustLoad(t, info.Intent).Device("ella-s-ipad")
	if d == nil || !d.Paused {
		t.Fatalf("the draft did not gain the pause: %+v", d)
	}
	if d.ReservedIP != "192.168.88.253" {
		t.Errorf("the flipped draft reserved %q, want the address the router already holds for this device — "+
			"the table is read once, for every document the closure lands on", d.ReservedIP)
	}
}

// TestSetPauseIgnoresADraftItCannotParse pins the other branch of that
// decision. A pending change that will not parse is not this pause's to fail:
// flipDraft leaves such a draft exactly as it was and says so on the apply's
// result, and the pause goes ahead on the current document's answer, which is
// the only one it can be sure of. The row is parked straight into the store,
// past PutDraft's validation, because that is the only way such a draft can
// exist.
func TestSetPauseIgnoresADraftItCannotParse(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := st.Drafts.Put(ctx, store.Draft{At: m.cfg.Now(), User: "ajay",
		Source: "rules", BaseVersion: 1, Intent: []byte("schemaVersion: 2\n  devices: [")}); err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:10", "Ella's iPad", nil)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until}); err != nil {
		t.Fatalf("pausing with a pending change that will not parse = %v, want the pause to go ahead", err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	left := false
	for _, w := range state.Result.Warnings {
		if strings.HasPrefix(w.Words, "The pending change was left as it was") {
			left = true
		}
	}
	if !left {
		t.Errorf("warnings = %+v, want the one that says the pending change was left as it was", state.Result.Warnings)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if d := mustLoad(t, string(v.Intent)).Device("ella-s-ipad"); d == nil || !d.Paused {
		t.Fatalf("the pause never landed: %+v", d)
	}
}

// TestSetPauseSaysARuleIsWaitingInTheDraft. The Rules screen lists the WORKING
// document (spec §7) and this path resolves against the version that is
// actually applied (§4.2), so a household that has just added a rule can press
// Pause on something the router has never heard of. "no rule %q" reads as
// though the rule had never existed, to somebody looking at it on screen; the
// sentence has to say the change is still waiting to be applied.
func TestSetPauseSaysARuleIsWaitingInTheDraft(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Rules = append(d.Rules, intent.Rule{Key: "no-games", Name: "No games",
			Enabled: true, Action: "block", Direction: "outbound",
			Target: intent.Target{Type: "domain", Value: "games.example"},
			Scope:  intent.Scope{Type: "all"}})
	})
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "rule", RuleKey: "no-games", Until: &until})
	if !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("= %v, want ErrInvalidIntent", err)
	}
	if !strings.Contains(err.Error(), "apply") {
		t.Errorf("refusal = %q, want it to say the change it is in has not been applied", err)
	}
	if strings.Contains(err.Error(), "no rule") {
		t.Errorf("refusal = %q, want the household's sentence rather than the internal one", err)
	}
	if rows, err := st.Pauses.List(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("a refused pause left a row behind: %+v %v", rows, err)
	}
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("a refused pause started an apply: %+v", state)
	}
}

// TestResumeDueResumesOneRowPerSweep pins the behaviour the deferral that left
// this alone assumed away. Each resume launches an apply of its own, so the
// second due row in one sweep meets applyBusy, is refused, and keeps its row
// for the next tick: N rows due at once take N sweeps, each with a warning,
// rather than one sweep that resumes them all. Nothing is lost — the refused
// row is put back by ClearPause's own mirror of §6's ordering — and the sweep
// after this one does the work the assumption expected it to have done.
func TestResumeDueResumesOneRowPerSweep(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	later := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 1, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
		Until:  &later}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the first pause = %+v", state.Result)
	}
	// The fixture's old-tv is ALREADY paused, so this one writes its row and
	// finds nothing to apply — the cheapest way to have two rows due at once.
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: store.Device{ID: 2, MAC: "AA:BB:CC:DD:EE:01", Name: "Old TV"},
		Until:  &later}); err != nil {
		t.Fatal(err)
	}
	due := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	for _, key := range []string{"kids-ipad", "old-tv"} {
		if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: key, Until: &due, At: due}); err != nil {
			t.Fatal(err)
		}
	}
	// Due orders by deadline and then by key, so kids-ipad is resumed first and
	// old-tv is the row the second, refused resume gives back.
	err := m.ResumeDue(ctx, m.cfg.Now())
	if !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("= %v, want the second row's refusal reported to the caller", err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
		t.Fatalf("the first row = %v %v, want it resumed and its row gone", ok, err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "old-tv"); err != nil || !ok {
		t.Fatalf("the refused row = %v %v, want it put back for the next tick", ok, err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the first resume's apply = %+v", state.Result)
	}
	// And the next sweep does the row this one could not.
	if err := m.ResumeDue(ctx, m.cfg.Now()); err != nil {
		t.Fatalf("the next sweep = %v, want the refused row resumed then", err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "old-tv"); err != nil || ok {
		t.Fatalf("the second row = %v %v, want it resumed on the next sweep", ok, err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the second resume's apply = %+v", state.Result)
	}
}

// TestSetPauseAddressesAGuestDeviceOnItsOwnNetwork is the same defect on the
// pause path, which allocates for a different reason: promotion files the
// device under its store group (D11), the fixture's no-tiktok-kids scopes that
// group, and validation then demands an address. It also exercises the
// constraint the Observed type exists for — the mutate closure runs a second
// time against the pending draft, in finishApply's flip, so the observed map
// has to have been captured by value before the closure was built, exactly as
// hostIP and storeGroupOf are.
func TestSetPauseAddressesAGuestDeviceOnItsOwnNetwork(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0E", "Ella's iPad", &grp.ID)
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.20.150",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	d := mustLoad(t, string(v.Intent)).Device("ella-s-ipad")
	if d == nil || !d.Paused {
		t.Fatalf("the document did not gain the paused device: %+v", d)
	}
	if d.ReservedIP != "192.168.20.2" {
		t.Errorf("reservedIp = %q, want 192.168.20.2 — a lease on the wrong DHCP server never binds", d.ReservedIP)
	}
	// The same flip went into the pending draft (D5), from a closure that had
	// no store to ask: the address there has to be the guest one too.
	info, had, err := m.Draft(ctx)
	if err != nil || !had {
		t.Fatalf("draft = %v %v, want the pending change still parked", had, err)
	}
	if dd := mustLoad(t, info.Intent).Device("ella-s-ipad"); dd == nil || dd.ReservedIP != "192.168.20.2" {
		t.Errorf("the draft's copy = %+v, want the same guest address", dd)
	}
}

// TestDevicePromoterFilesEveryMergedAliasUnderTheSameGroup is decision 7 in
// the one function that turns a store row into intent keys. Merging says two
// rows are one physical device and does NOT replace one hardware address with
// another: spike S10 confirmed a laptop holds several permanently valid ones
// at once, one per SSID. So each alias becomes a configured device of its own,
// keeping its own address, filed under the subject's group — which is what
// lets a pause, a bedtime and a group-scoped rule cover the whole laptop
// instead of one network of it.
func TestDevicePromoterFilesEveryMergedAliasUnderTheSameGroup(t *testing.T) {
	doc := &intent.Document{Networks: []intent.Network{mainNetwork(), guestNetwork()}}
	grp := store.Group{ID: 7, Name: "Kids"}
	subject := store.Device{ID: 1, MAC: "AA:BB:CC:00:00:31", Name: "Tim's laptop"}
	aliases := []store.Device{{ID: 2, MAC: "AA:BB:CC:00:00:32"}}
	keys := devicePromoter(subject, &grp, aliases)(doc)
	if len(keys) != 2 {
		t.Fatalf("keys = %v, want the subject's and its one alias's", keys)
	}
	if keys[0] != "tim-s-laptop" {
		t.Errorf("keys[0] = %q, want the subject's own key first — every caller reads it as the subject", keys[0])
	}
	if keys[1] != "dev-000032" {
		t.Errorf("keys[1] = %q, want the MAC fallback: nobody has ever named this row", keys[1])
	}
	a := doc.Device(keys[1])
	if a == nil {
		t.Fatalf("the alias is not in the document: %+v", doc.Devices)
	}
	if a.MAC != "AA:BB:CC:00:00:32" {
		t.Errorf("the alias's mac = %q, want its OWN kept — merging replaces neither", a.MAC)
	}
	if a.Group != "kids" {
		t.Errorf("the alias's group = %q, want the subject's own, or no group-scoped rule reaches it", a.Group)
	}
	// Promotion is deterministic and idempotent: a second save must return the
	// same keys and mint nothing, or the document would grow an entry per save.
	again := devicePromoter(subject, &grp, aliases)(doc)
	if len(doc.Devices) != 2 || again[0] != keys[0] || again[1] != keys[1] {
		t.Errorf("a second promotion = %v against %d devices, want %v against 2", again, len(doc.Devices), keys)
	}
	// No group at all is still legal: the subject and its aliases are promoted
	// ungrouped rather than refused.
	bare := &intent.Document{}
	if got := devicePromoter(subject, nil, aliases)(bare); len(got) != 2 || bare.Device(got[1]).Group != "" {
		t.Errorf("an ungrouped promotion = %v, %+v", got, bare.Devices)
	}
}

// TestSetPausePausesEveryMergedAddress is the headline feature not being
// defeatable by switching wireless network. The renderer emits one forward
// reject rule per paused device, matched on that device's own
// src-mac-address, so a pause that flips one of a merged device's entries
// stops at the SSID that MAC joined — a child's tablet paused on the house
// network simply rejoins on the guest one with the internet on.
//
// It also pins the rest of the promotion, because all of it is one apply: the
// alias is filed under the subject's group (so no-tiktok-kids reaches it) and
// given a reservation out of its OWN network (so the lease binds at all).
func TestSetPausePausesEveryMergedAddress(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	tablet := storeDevice(t, st, "AA:BB:CC:00:00:41", "Ella's iPad", &grp.ID)
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:42", "", nil)
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.140", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, tablet.ID); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: tablet, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	doc := mustLoad(t, string(v.Intent))
	subject := doc.Device("ella-s-ipad")
	if subject == nil || !subject.Paused || subject.Group != "kids" {
		t.Fatalf("the subject = %+v, want it paused and under the kids group", subject)
	}
	alias := doc.Device("dev-000042")
	if alias == nil {
		t.Fatalf("the merged address was not promoted: %+v", doc.Devices)
	}
	if alias.MAC != "AA:BB:CC:00:00:42" {
		t.Errorf("the alias's mac = %q, want its own kept — merging replaces neither", alias.MAC)
	}
	if alias.Group != "kids" {
		t.Errorf("the alias's group = %q, want the subject's own, or no-tiktok-kids never reaches it", alias.Group)
	}
	if alias.ReservedIP != "192.168.20.2" {
		t.Errorf("the alias's reservedIp = %q, want 192.168.20.2 — the SSID that MAC is seen on", alias.ReservedIP)
	}
	if !alias.Paused {
		t.Fatal("the merged address is not paused, so the device rejoins on the other SSID with the internet on")
	}
	// And the router holds a reject rule for each, which is the fact the
	// document is only a promise about.
	rules := map[string]bool{}
	for _, r := range f.Tables["ip/firewall/filter"] {
		rules[r["comment"]] = true
	}
	for _, c := range []string{"aw:pause:ella-s-ipad", "aw:pause:dev-000042"} {
		if !rules[c] {
			t.Errorf("the router has no reject rule %s", c)
		}
	}
}

// TestSetPauseOnAMergedRowPausesTheDevice is SetPause's second door onto
// decision 7, and the only one a caller can walk through unresolved.
// TestSetPausePausesEveryMergedAddress hands over the target's own row, so
// pauseMutation reading the store device and handing it to storeGroupOf,
// ObservedOf and devicePromoter is safe today only because of that. A row
// merged into another is one of the addresses the same physical device holds,
// and ObservedOf asks for an alias's OWN aliases — which the merge guard
// guarantees are the empty set — so the wrong answer arrives as a smaller
// correct-looking one and never as an error: the alias is promoted as its own
// subject under no group, and the device the household paused stays online.
//
// The assertion is over the whole document rather than over the subject,
// because the subject is the one thing the defect gets right.
func TestSetPauseOnAMergedRowPausesTheDevice(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	tablet := storeDevice(t, st, "AA:BB:CC:00:00:41", "Ella's iPad", &grp.ID)
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:42", "", nil)
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.140", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, tablet.ID); err != nil {
		t.Fatal(err)
	}
	// The row as the caller holds it: a pause set from the alias is a pause
	// set from a row carrying MergedInto, and that is the whole of what says
	// this is an alias.
	alias, ok, err := st.Devices.Get(ctx, onGuest.ID)
	if err != nil || !ok || alias.MergedInto == nil {
		t.Fatalf("re-reading the alias = %v %v %+v", ok, err, alias)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: alias, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause apply = %+v", state.Result)
	}
	// The row is filed under the device: that key is what every screen shows
	// the pause by, what a resume names, and what the deadline belongs to. A
	// row on the alias's own key is a pause on a row no screen lists.
	if _, ok, err := st.Pauses.Get(ctx, "device", "ella-s-ipad"); err != nil || !ok {
		t.Fatalf("the pause row = %v %v, want it filed under the device the alias is merged into", ok, err)
	}
	if _, ok, _ := st.Pauses.Get(ctx, "device", "dev-000042"); ok {
		t.Errorf("the pause row is filed under the alias's own key, where no screen would show it")
	}
	// Whole document: which addresses the router is about to reject. A pause
	// that flipped only the device's own MAC stops at the SSID that MAC
	// joined, and the tablet rejoins on the other one with the internet on.
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	doc := mustLoad(t, string(v.Intent))
	var paused []string
	for _, d := range doc.Devices {
		if d.Paused {
			paused = append(paused, d.Key)
		}
	}
	slices.Sort(paused)
	if got := strings.Join(paused, ","); got != "dev-000042,ella-s-ipad,old-tv" {
		t.Fatalf("paused = %q, want the device, the address merged into it, and the "+
			"fixture's own old-tv — anything else is an address the pause missed", got)
	}
}

// TestClearPauseResumesEveryMergedAddress is the other half of Step 4's, and
// the more dangerous half. A resume that cleared only the key its row is filed
// under would leave every other address of the same physical device paused for
// EVER: the row is gone, so no tick will ever come back for it, and no screen
// shows an alias. That is exactly the state decision 5's alarm exists for — a
// household cut off with no control that fixes it — reached by an ordinary
// resume rather than by a double failure.
//
// It asserts over the whole document rather than over the subject, because an
// assertion about the subject passes against the bug. old-tv is paused in the
// fixture on purpose and has nothing to do with this device; anything else
// left paused is an address the resume missed.
func TestClearPauseResumesEveryMergedAddress(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	tablet := storeDevice(t, st, "AA:BB:CC:00:00:41", "Ella's iPad", nil)
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:42", "", nil)
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.140", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, tablet.ID); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: tablet, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause apply = %+v", state.Result)
	}
	if err := m.ClearPause(ctx, "ajay", "device", "ella-s-ipad"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the resume apply = %+v", state.Result)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	doc := mustLoad(t, string(v.Intent))
	var paused []string
	for _, d := range doc.Devices {
		if d.Paused {
			paused = append(paused, d.Key)
		}
	}
	if got := strings.Join(paused, ","); got != "old-tv" {
		t.Fatalf("still paused after the resume: %q, want only the fixture's own old-tv", got)
	}
	for _, r := range f.Tables["ip/firewall/filter"] {
		if c := r["comment"]; c == "aw:pause:ella-s-ipad" || c == "aw:pause:dev-000042" {
			t.Errorf("the reject rule %s is still on the router", c)
		}
	}
}

// TestResumeDuePrunesARowWhoseSubjectHasLeftTheConfiguration closes the gap a
// deadline already covers for every other row. A row with a deadline is
// deleted when it expires and a resume with nothing to do deletes its own, so
// every row a household can see on a screen is cleaned up — but an open-ended
// ("until I say") row whose device or rule was removed by an edit on Maintain
// stays for ever. It is invisible on every screen, and it would read as a
// pause on whatever later took that key.
func TestResumeDuePrunesARowWhoseSubjectHasLeftTheConfiguration(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// Older than the current version: the configuration has moved on since
	// these were written and still does not name them.
	gone := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	for _, p := range []store.Pause{
		{Kind: "device", Key: "ghost-tablet", At: gone},
		{Kind: "rule", Key: "ghost-rule", At: gone},
		// old-tv IS in the fixture and IS paused: an open-ended row for a
		// subject that is still there must survive untouched (D13).
		{Kind: "device", Key: "old-tv", At: gone},
	} {
		if err := st.Pauses.Set(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "ghost-tablet"); err != nil || ok {
		t.Errorf("the orphaned device row = %v %v, want it pruned", ok, err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "rule", "ghost-rule"); err != nil || ok {
		t.Errorf("the orphaned rule row = %v %v, want it pruned", ok, err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "old-tv"); err != nil || !ok {
		t.Fatalf("a row whose subject is still configured = %v %v, want it left alone", ok, err)
	}
	// Pruning is a store write and nothing else: no version, no router.
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("the prune started an apply: %+v", state)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || v.Source != "adopt" {
		t.Fatalf("current version = %q %v %v, want the adoption untouched", v.Source, ok, err)
	}
}

// TestResumeDueKeepsARowWhoseSubjectIsOnlyInTheDraft is the first thing the
// prune must not do. A household can add a device or a rule, park it as the
// pending change and pause it before that change is applied — pauseMutation
// has a whole sentence for that state — so the current version does not name
// the subject and will not until the draft is applied. Judging the row on the
// current version alone deletes a legitimate pause, and for an open-ended one
// there is no automatic recovery and no control on any screen that fixes it.
func TestResumeDueKeepsARowWhoseSubjectIsOnlyInTheDraft(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Devices = append(d.Devices, intent.Device{Key: "new-tablet",
			MAC: "AA:BB:CC:00:00:51", Name: "New tablet", Icon: "tablet"})
		d.Rules = append(d.Rules, intent.Rule{Key: "new-rule", Name: "No games",
			Enabled: true, Action: "block", Direction: "outbound",
			Target: intent.Target{Type: "domain", Value: "games.example"},
			Scope:  intent.Scope{Type: "all"}})
	})
	gone := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	for _, p := range []store.Pause{
		{Kind: "device", Key: "new-tablet", At: gone},
		{Kind: "rule", Key: "new-rule", At: gone},
	} {
		if err := st.Pauses.Set(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "new-tablet"); err != nil || !ok {
		t.Errorf("a device that exists only in the pending change = %v %v, want its row kept", ok, err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "rule", "new-rule"); err != nil || !ok {
		t.Errorf("a rule that exists only in the pending change = %v %v, want its row kept", ok, err)
	}
}

// TestResumeDueKeepsARowWhoseSubjectLeavesInThePendingChange is the third
// thing the prune must not do, and the one the sibling above cannot see. A
// household can park a change that REMOVES a subject — DELETE /rules/{key}, or
// any YAML paste on Maintain — while that subject is still in the version the
// router is running and still paused. The row is then absent from the draft
// and present in the current document, and a prune that judged it on the draft
// alone would clear the deadline of a pause the router goes on enforcing: a
// thirty-minute pause becomes open-ended and silent, which is the harm the
// whole prune exists to avoid, reached through the one door that needs only
// the CURRENT version to be right.
//
// The fixture deliberately does not lean on managedManager's parked draft.
// That draft is the whole fixture with one lease time changed, so any subject
// the current version names is in the draft too and the draft check alone
// keeps the row — which is exactly why the disjunct this test exists for went
// unpinned. The two documents have to differ for this test to mean what it
// says: putWorkingDoc parks a working document with both subjects removed.
func TestResumeDueKeepsARowWhoseSubjectLeavesInThePendingChange(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Devices = slices.DeleteFunc(d.Devices, func(dev intent.Device) bool { return dev.Key == "old-tv" })
		d.Rules = slices.DeleteFunc(d.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	})
	gone := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	for _, p := range []store.Pause{
		{Kind: "device", Key: "old-tv", At: gone},
		{Kind: "rule", Key: "no-telnet", At: gone},
	} {
		if err := st.Pauses.Set(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "old-tv"); err != nil || !ok {
		t.Errorf("a device the current version still names = %v %v, want its row kept", ok, err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "rule", "no-telnet"); err != nil || !ok {
		t.Errorf("a rule the current version still names = %v %v, want its row kept", ok, err)
	}
	// Pruning is a store write and nothing else: no version, no router.
	if state := m.ApplyState(); state.Running || state.Result != nil {
		t.Fatalf("the prune started an apply: %+v", state)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || v.Source != "adopt" {
		t.Fatalf("current version = %q %v %v, want the adoption untouched", v.Source, ok, err)
	}
}

// TestResumeDuePrunesNothingWhileAnApplyRuns is the second thing the prune
// must not do. SetPause writes its row FIRST and applies after (§6, and the
// ordering is load-bearing), so while that apply runs the current version does
// not name the device it is promoting. A sweep landing there would delete the
// row the ordering exists to protect and leave a device paused on the router
// with nothing on screen to explain it.
func TestResumeDuePrunesNothingWhileAnApplyRuns(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	gone := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "ghost-tablet", At: gone}); err != nil {
		t.Fatal(err)
	}
	// What startInstant sets the moment it takes the apply lock.
	m.mu.Lock()
	m.state = ApplyState{Running: true, StartedAt: m.cfg.Now(), Progress: Progress{Phase: "started"}}
	m.mu.Unlock()
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "ghost-tablet"); err != nil || !ok {
		t.Fatalf("a row judged mid-apply = %v %v, want it left for the next tick", ok, err)
	}
}

// TestResumeDueKeepsARowWrittenSinceTheCurrentVersion closes the window the
// check above leaves. SetPause writes its row BEFORE it takes the apply lock,
// so there is a moment in which the row is on disk, nothing is running and the
// configuration has not caught up. A row is therefore only pruned once the
// configuration has moved on without it — which is what a genuine orphan, left
// behind by an edit on Maintain, always looks like.
func TestResumeDueKeepsARowWrittenSinceTheCurrentVersion(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// The adoption recorded its version at m.cfg.Now(); this row is written at
	// the same instant, which is the closest a test can stand to that window.
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "ghost-tablet",
		At: m.cfg.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Pauses.Get(ctx, "device", "ghost-tablet"); err != nil || !ok {
		t.Fatalf("a row no version has had the chance to describe = %v %v, want it kept", ok, err)
	}
}

// TestResumeDueLeavesARowRewrittenDuringTheSweep is the third thing the prune
// must not do, and the narrowest: device keys are minted from a display name,
// so a household that replaces a device and reuses its old name mints the very
// key an orphan row still holds. The pass lists the table, and when a new
// pause on that key lands before its delete runs, an unconditional delete by
// kind and key takes the NEW row away. The document flip and the router rule
// are untouched, so the device really is paused — but the deadline behind it
// is gone, nothing will ever resume it, and no later prune is eligible because
// the subject is present again. A thirty-minute pause becomes permanent,
// silently, with nothing on screen to say so.
func TestResumeDueLeavesARowRewrittenDuringTheSweep(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	gone := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "ghost-tablet", At: gone}); err != nil {
		t.Fatal(err)
	}
	// What the household asked for while the sweep was between its listing
	// and its deletes: the row it read is no longer the row in the table.
	deadline := m.cfg.Now().Add(30 * time.Minute)
	m.pruneListBlock = func() {
		if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "ghost-tablet",
			Until: &deadline, At: m.cfg.Now()}); err != nil {
			t.Error(err)
		}
	}
	if err := m.ResumeDue(ctx, m.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.Pauses.Get(ctx, "device", "ghost-tablet")
	if err != nil || !ok {
		t.Fatalf("the row a new pause wrote = %v %v, want it left alone", ok, err)
	}
	if row.Until == nil || !row.Until.Equal(deadline) {
		t.Errorf("the surviving row = %+v, want the new pause's own deadline", row)
	}
}

// TestSetPauseRaisesPauseStuckWhenItsUndoFails is decision 5 (2026-09-17).
// §6's row-first ordering rests on being able to DELETE the row when the
// apply behind it fails; when that delete fails too, an open-ended pause has
// no automatic recovery and nothing on screen says why. A warning in a log
// reaches nobody, so it is an alarm.
//
// The failure is injected through the one seam that sits between the row
// write and its undo: ManagerConfig.Client, which startInstant calls right
// after its busy check and before it touches the store again. Cancelling the
// request's own context there is the commonest real cause of exactly this
// double failure — the browser went away mid-request — and it makes
// Pauses.Delete fail on the very next line.
func TestSetPauseRaisesPauseStuckWhenItsUndoFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := managedManager(t)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
	m.cfg.Client = func() (routeros.Client, error) {
		cancel()
		return nil, errors.New("the router is not answering")
	}
	err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev})
	if err == nil {
		t.Fatal("SetPause = nil, want the router's failure joined with the undo's own")
	}
	if !strings.Contains(err.Error(), "the router is not answering") {
		t.Errorf("SetPause = %v, want the router's own failure inside it", err)
	}
	// context.Background(), not ctx: the request's context is cancelled, which
	// is the whole point, and this read must not fail for that reason.
	alarms, lerr := st.Alarms.List(context.Background(),
		store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(alarms) != 1 {
		t.Fatalf("pause_stuck alarms = %d, want exactly 1: a pause whose undo also failed "+
			"leaves a device paused on the router with nothing on screen to say why", len(alarms))
	}
	if alarms[0].DedupeKey != "device:kids-ipad" {
		t.Errorf("dedupe key = %q, want device:kids-ipad", alarms[0].DedupeKey)
	}
	var payload map[string]string
	if uerr := json.Unmarshal(alarms[0].Payload, &payload); uerr != nil {
		t.Fatal(uerr)
	}
	if payload["kind"] != "device" || payload["key"] != "kids-ipad" ||
		payload["write"] != "clear" || payload["error"] == "" {
		t.Errorf("payload = %v, want the subject and which compensating write failed", payload)
	}
	// Fix round 1: the row and the push both have to say WHICH device. The
	// Alerts row's bold half is payload.name (Alerts.tsx's own fallback
	// chain), and the device id is its only route to the thing to un-pause.
	if payload["name"] != "Kids iPad" {
		t.Errorf("payload name = %q, want the name a household reads", payload["name"])
	}
	if alarms[0].DeviceID == nil || *alarms[0].DeviceID != dev.ID {
		t.Errorf("device id = %v, want %d: without it the Alerts row has nothing to "+
			"open", alarms[0].DeviceID, dev.ID)
	}
}

// TestSetPauseNamesTheDeviceInItsStuckPauseAlarmFromAMergedRow is the naming
// above, asked from an alias. A stuck pause is the one moment somebody has to
// FIND the device, and the row and the push name it from the store device
// pauseMutation resolved the key FROM: unresolved, that is the alias — which
// has no name, no row on the Devices screen, and an id no screen offers to
// open. Naming the write and not the thing that REPORTS on the write is
// exactly the asymmetry the last milestone's fix wave caught on the resume
// path; since this milestone's fix wave the two cannot come from different
// resolves at all (SetPause takes the device pauseMutation hands back), so
// what this pins is that the one resolve is the merge target.
//
// The compensating write is made to fail through the same seam the test above
// uses: ManagerConfig.Client, which startInstant calls before it touches the
// store again, with the request's own context cancelled behind it.
//
// The alarm's DEDUPE KEY is deliberately not asserted here: that is
// pauseMutation's key, and TestSetPauseOnAMergedRowPausesTheDevice already
// pins it as the row's own key. Asserting it here would make this test fail
// for a reason that has nothing to do with the site it guards — the subject
// the report is built from.
func TestSetPauseNamesTheDeviceInItsStuckPauseAlarmFromAMergedRow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := managedManager(t)
	// Neither row is filed under a group a rule reaches, so this pause has no
	// address to allocate and never asks the router for its leases (D2). A
	// device that DID need one is refused a step earlier, before the row is
	// written and with nothing left stuck — a different test. What this one is
	// about is the alarm.
	tablet := storeDevice(t, st, "AA:BB:CC:00:00:41", "Ella's iPad", nil)
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:42", "", nil)
	if err := st.Devices.Merge(ctx, onGuest.ID, tablet.ID); err != nil {
		t.Fatal(err)
	}
	alias, ok, err := st.Devices.Get(ctx, onGuest.ID)
	if err != nil || !ok || alias.MergedInto == nil {
		t.Fatalf("re-reading the alias = %v %v %+v", ok, err, alias)
	}
	m.cfg.Client = func() (routeros.Client, error) {
		cancel()
		return nil, errors.New("the router is not answering")
	}
	if err := m.SetPause(ctx, "ajay",
		PauseRequest{Kind: "device", Device: alias}); err == nil {
		t.Fatal("SetPause = nil, want the router's failure joined with the undo's own")
	}
	alarms, lerr := st.Alarms.List(context.Background(),
		store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(alarms) != 1 {
		t.Fatalf("pause_stuck alarms = %d, want exactly 1", len(alarms))
	}
	// The name and the id, and only those: they are what SetPause's own
	// resolve decides, and the alias's are a MAC string and a row no screen
	// lists.
	var payload map[string]string
	if uerr := json.Unmarshal(alarms[0].Payload, &payload); uerr != nil {
		t.Fatal(uerr)
	}
	if payload["name"] != "Ella's iPad" {
		t.Errorf("payload name = %q, want the name a household reads: the alias row is "+
			"nameless and is on no screen", payload["name"])
	}
	if alarms[0].DeviceID == nil || *alarms[0].DeviceID != tablet.ID {
		t.Errorf("device id = %v, want %d — the device, not the row it is merged into, "+
			"or the Alerts row opens something the Devices screen does not list",
			alarms[0].DeviceID, tablet.ID)
	}
}

// TestSetPauseNamesTheRuleInItsStuckPauseAlarm is the rule half of the naming
// above: a rule has no MAC and no device store row, so the name is the one the
// household reads on the Rules screen, and there is nothing to link to.
func TestSetPauseNamesTheRuleInItsStuckPauseAlarm(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := managedManager(t)
	m.cfg.Client = func() (routeros.Client, error) {
		cancel()
		return nil, errors.New("the router is not answering")
	}
	if err := m.SetPause(ctx, "ajay",
		PauseRequest{Kind: "rule", RuleKey: "no-tiktok-kids"}); err == nil {
		t.Fatal("SetPause = nil, want the router's failure joined with the undo's own")
	}
	alarms, lerr := st.Alarms.List(context.Background(),
		store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(alarms) != 1 {
		t.Fatalf("pause_stuck alarms = %d, want exactly 1", len(alarms))
	}
	if alarms[0].DedupeKey != "rule:no-tiktok-kids" {
		t.Errorf("dedupe key = %q, want rule:no-tiktok-kids", alarms[0].DedupeKey)
	}
	var payload map[string]string
	if uerr := json.Unmarshal(alarms[0].Payload, &payload); uerr != nil {
		t.Fatal(uerr)
	}
	if payload["kind"] != "rule" || payload["name"] != "No TikTok for kids" {
		t.Errorf("payload = %v, want the rule's own name: its key is a slug no "+
			"screen shows", payload)
	}
	if alarms[0].DeviceID != nil {
		t.Errorf("device id = %v, want nil: a rule is not a device to open", *alarms[0].DeviceID)
	}
}

// TestClearPauseRaisesPauseStuckWhenItsRestoreFails is the mirror of the test
// above, and the worse of the two states: the row is already GONE, the apply
// that would have justified taking it away has failed, and the put-back
// failed as well — so the router still holds the pause, nothing will resume
// it, and a paused rule and an off rule render identically (D8).
func TestClearPauseRaisesPauseStuckWhenItsRestoreFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := managedManager(t)
	// The store row the resume path has to name the subject from: a resume
	// arrives with a kind and a key and nothing else.
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "kids-ipad",
		At: m.cfg.Now()}); err != nil {
		t.Fatal(err)
	}
	m.cfg.Client = func() (routeros.Client, error) {
		cancel()
		return nil, errors.New("the router is not answering")
	}
	err := m.ClearPause(ctx, "ajay", "device", "kids-ipad")
	if err == nil {
		t.Fatal("ClearPause = nil, want the router's failure joined with the restore's own")
	}
	if _, had, gerr := st.Pauses.Get(context.Background(), "device", "kids-ipad"); gerr != nil || had {
		t.Fatalf("the row is back (had=%v, err=%v); this test is not exercising a failed restore", had, gerr)
	}
	alarms, lerr := st.Alarms.List(context.Background(),
		store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(alarms) != 1 {
		t.Fatalf("pause_stuck alarms = %d, want exactly 1: the row is gone, the router still "+
			"holds the pause, and nothing will resume it", len(alarms))
	}
	if alarms[0].DedupeKey != "device:kids-ipad" {
		t.Errorf("dedupe key = %q, want device:kids-ipad", alarms[0].DedupeKey)
	}
	var payload map[string]string
	if uerr := json.Unmarshal(alarms[0].Payload, &payload); uerr != nil {
		t.Fatal(uerr)
	}
	if payload["write"] != "restore" {
		t.Errorf("payload write = %q, want restore: the alarm must say WHICH compensating "+
			"write failed, because the two leave opposite states behind", payload["write"])
	}
	if payload["name"] != "Kids iPad" {
		t.Errorf("payload name = %q, want the name a household reads", payload["name"])
	}
	if alarms[0].DeviceID == nil || *alarms[0].DeviceID != dev.ID {
		t.Errorf("device id = %v, want %d: the resume path has to resolve the same "+
			"subject the pause path knows", alarms[0].DeviceID, dev.ID)
	}
}

// TestClearPauseNamesTheKeyWhenNothingElseCan is the fallback: a subject that
// has left the configuration, or one the store never held, cannot be given a
// name, and the name is what the alarm's whole sentence hangs off. The intent
// key stands in rather than nothing at all — every screen already files the
// subject under exactly that string.
func TestClearPauseNamesTheKeyWhenNothingElseCan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := managedManager(t)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "ghost-tablet",
		At: m.cfg.Now()}); err != nil {
		t.Fatal(err)
	}
	m.cfg.Client = func() (routeros.Client, error) {
		cancel()
		return nil, errors.New("the router is not answering")
	}
	if err := m.ClearPause(ctx, "ajay", "device", "ghost-tablet"); err == nil {
		t.Fatal("ClearPause = nil, want the router's failure joined with the restore's own")
	}
	alarms, lerr := st.Alarms.List(context.Background(),
		store.AlarmFilter{Type: "pause_stuck", State: "new"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(alarms) != 1 {
		t.Fatalf("pause_stuck alarms = %d, want exactly 1", len(alarms))
	}
	var payload map[string]string
	if uerr := json.Unmarshal(alarms[0].Payload, &payload); uerr != nil {
		t.Fatal(uerr)
	}
	if payload["name"] != "ghost-tablet" {
		t.Errorf("payload name = %q, want the key: an empty name reads as a sentence "+
			"with its middle missing", payload["name"])
	}
	if alarms[0].DeviceID != nil {
		t.Errorf("device id = %v, want nil: there is no device row to link to", *alarms[0].DeviceID)
	}
}

// TestResumeDueReturnsAPruneFailureAsItself is the manager's half of the
// engine's log line for a failed sweep, and the reason that line may not name
// a resume. The sweep prunes first and resumes second, then hands back the
// FIRST failure of either — so an error coming out of here does not say which
// half it was, and during a prune failure nothing has resumed at all. The
// manager is the one that can tell the halves apart, and it logs the prune's
// own failure itself, on its way out.
func TestResumeDueReturnsAPruneFailureAsItself(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// One row, so the pass reaches the documents at all: pruneOrphans returns
	// early on an empty table, having nothing to judge.
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "ghost-tablet",
		At: time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	// A draft that will not parse. draftDoc reports this rather than reading it
	// as "there is no draft" precisely because the prune's answer is acted on by
	// deleting a row, where "there is no draft" and "I could not tell" must not
	// be the same answer.
	if err := st.Drafts.Put(ctx, store.Draft{At: time.Date(2026, 9, 3, 11, 30, 0, 0, time.UTC),
		User: "ajay", Source: "import", Intent: json.RawMessage("devices: [")}); err != nil {
		t.Fatal(err)
	}
	logs := captureSlog(t)
	perr := m.pruneOrphans(ctx)
	if perr == nil {
		t.Fatal("the fixture did not make the prune fail")
	}
	err := m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC))
	if err == nil {
		t.Fatal("the prune's failure did not reach the caller: a sweep that could not read " +
			"a document is not a sweep that succeeded")
	}
	if !strings.Contains(err.Error(), perr.Error()) {
		t.Errorf("ResumeDue = %q, want the prune's own failure %q carried through unaltered", err, perr)
	}
	// The accurate line, already in the stream when the engine logs the
	// returned error under a sentence that names neither half.
	if !strings.Contains(logs.String(), "pause rows whose subjects have gone could not be cleared") {
		t.Errorf("the manager did not log the prune's failure itself: %q", logs.String())
	}
}

// TestSetPauseEndsTheDevicesOpenConnections is D1 (b) of the 2026-09-19 bench
// round. Task 1's reject rule stops every NEW connection the moment it reaches
// the router, but the flow the iPhone already held open stayed fasttracked and
// went on receiving megabytes for 80 s after the pause: fasttracked packets
// never reach the forward chain, so no rule there can see them. Dropping the
// device's entries from /ip/firewall/connection is what ends them — the next
// packet of a connection the table no longer knows is not "established", so it
// meets the pause row on the way through.
//
// The device is a merged pair and BOTH of its addresses are asserted, because
// a pause reaches every address the physical device holds (decision 7). A
// flush naming only the subject would leave a flow on the alias's own address
// running — the same "rejoins on the other SSID" gap
// TestSetPausePausesEveryMergedAddress closes for the reject rules.
// 192.168.88.25's row is the other trap: it must survive, because that
// address is a prefix of the paused device's.
func TestSetPauseEndsTheDevicesOpenConnections(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	phone := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", nil)
	onGuest := storeDevice(t, st, "AA:BB:CC:00:00:72", "", nil)
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.140", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, phone.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.253", at); err != nil {
		t.Fatal(err)
	}
	f.Tables["ip/firewall/connection"] = append(connRows(), routeros.Object{
		".id": "*5", "src-address": "192.168.20.140", "src-port": "50001",
		"dst-address": "172.217.141.200", "dst-port": "443", "protocol": "tcp",
		"fasttrack": "true", "tcp-state": "established", "timeout": "23h59m57s"})
	logs := captureSlog(t)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: phone, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*3,*4" {
		t.Fatalf("surviving connections = %q, want *3,*4: the paused device's three flows, "+
			"on both of its addresses, and nothing else", got)
	}
	// The count is the flush's own answer, so a line saying 3 is evidence the
	// alias's address was named too — and that the prefix row was not.
	if !strings.Contains(logs.String(), "a paused device's open connections were ended") ||
		!strings.Contains(logs.String(), "connections=3") {
		t.Errorf("log = %q, want the flush reported with its count", logs.String())
	}
}

// TestSetPauseWarnsWhenTheOpenConnectionsCouldNotBeEnded is the best-effort
// half: the flush can fail, and the pause must not. managedManager's Fake has
// no ip/firewall/connection at all, which is the 404 a router answers for a
// menu it does not have, so the household gets the reject rule it asked for
// plus a warning that says what may carry on and why.
func TestSetPauseWarnsWhenTheOpenConnectionsCouldNotBeEnded(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	phone := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", nil)
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.253",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: phone, Until: &until}); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("the pause must stand whatever the flush did: %+v", state.Result)
	}
	warned := false
	for _, w := range state.Result.Warnings {
		if w.Words == "Amberwall could not end the device's open connections, "+
			"so something already playing may carry on for a while." &&
			strings.Contains(w.Detail, "404") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("warnings = %+v, want one saying what could not be ended, with the router's own error as its detail",
			state.Result.Warnings)
	}
	// And the row the household asked for is on the router regardless.
	paused := false
	for _, r := range f.Tables["ip/firewall/filter"] {
		if r["comment"] == "aw:pause:bench-phone" {
			paused = true
		}
	}
	if !paused {
		t.Error("the pause row never reached the router")
	}
}

// TestSetPauseWarnsWhenTheOpenConnectionsRanOutOfTime is the partial case's
// sentence, and it is deliberately not the failure's: there is no router error
// to quote at the household, only the time that ran out, and "could not be
// ended in time" is a true thing to say about a device whose remaining flows
// outlived the flush's own 15 s. The pause stands exactly as it does for the
// failure — the reject rule is what stops the next packet, and it is on the
// router. The deadline is injected small here; the count the flush tells its
// caller is pinned by that function's own test.
func TestSetPauseWarnsWhenTheOpenConnectionsRanOutOfTime(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	phone := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", nil)
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.253",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	f.Tables["ip/firewall/connection"] = connRows()
	// The phone's two flows: the first remove never answers, so the deadline
	// passes while it is in flight and the second row is left untried.
	m.cfg.Client = func() (routeros.Client, error) { return &blockingRemoves{Fake: f, from: 1}, nil }
	old := connFlushTimeout
	connFlushTimeout = 20 * time.Millisecond
	defer func() { connFlushTimeout = old }()

	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: phone, Until: &until}); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("the pause must stand whatever the flush did: %+v", state.Result)
	}
	warned := false
	for _, w := range state.Result.Warnings {
		if w == (Warning{Words: "Amberwall could not end all of the device's open connections in time, " +
			"so something already playing may carry on for a while."}) {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("warnings = %+v, want the partial sentence: the flush ran out of time "+
			"with rows left, which is not the same sentence as a remove that failed",
			state.Result.Warnings)
	}
	paused := false
	for _, r := range f.Tables["ip/firewall/filter"] {
		if r["comment"] == "aw:pause:bench-phone" {
			paused = true
		}
	}
	if !paused {
		t.Error("the pause row never reached the router")
	}
}

// TestSetPauseEndsTheConnectionsOnTheLeaseTheRouterHolds is finding 2 of the
// whole-branch review. The flush ran on device_ips — what the store last
// OBSERVED, and which HeldLeases' own doc comment describes as holding
// addresses the router has since re-leased to somebody else — so the round's
// one destructive operation could end the wrong household's connections in
// the window between a re-lease and the next poll. Where this request read the
// router's own lease table, that table decides the address; device_ips is only
// the fallback for a request that had no reason to read it.
//
// The device is in a group a rule scopes, so this pause needs a reservation
// and the lease table is read for exactly the reason D2 reads it.
func TestSetPauseEndsTheConnectionsOnTheLeaseTheRouterHolds(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0D", "Ella's iPad", &grp.ID)
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.99",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	f.Tables["ip/dhcp-server/lease"] = []routeros.Object{
		{".id": "*l1", "mac-address": "AA:BB:CC:00:00:0D",
			"address": "192.168.88.253", "status": "bound"}}
	f.Tables["ip/firewall/connection"] = append(connRows(), routeros.Object{
		".id": "*6", "src-address": "192.168.88.99", "src-port": "50001",
		"dst-address": "172.217.141.200", "dst-port": "443", "protocol": "tcp",
		"fasttrack": "true", "tcp-state": "established", "timeout": "23h59m57s"})
	logs := captureSlog(t)

	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: dev, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*3,*4,*6" {
		t.Fatalf("surviving connections = %q, want *3,*4,*6: *1 and *2 are on the address "+
			"the router leases this device NOW, and .99's row belongs to whoever the router "+
			"re-leased it to", got)
	}
	if !strings.Contains(logs.String(), "connections=2") {
		t.Errorf("log = %q, want the flush's count of the lease's own rows", logs.String())
	}
}

// TestSetPauseEndsTheConnectionsOnTheObservedAddressWithNoLease is the other
// half of that preference: the lease table was read (this device is in a group
// a rule scopes, so the request needed a reservation) and holds no entry for
// this MAC, so the observed address is the only address there is to name. A
// flush that read "no lease row" as "no address" would leave something playing
// the pause's own rule never reaches.
func TestSetPauseEndsTheConnectionsOnTheObservedAddressWithNoLease(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", &grp.ID)
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.253",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	// A table with somebody else in it, so "read and this MAC is not in it"
	// is the state under test rather than "there was no table at all".
	f.Tables["ip/dhcp-server/lease"] = []routeros.Object{
		{".id": "*l1", "mac-address": "AA:BB:CC:00:00:FF",
			"address": "192.168.88.254", "status": "bound"}}
	f.Tables["ip/firewall/connection"] = connRows()
	logs := captureSlog(t)

	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: dev, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*3,*4" {
		t.Fatalf("surviving connections = %q, want *3,*4: with no lease of its own, "+
			"the address the store observed is the one this device holds", got)
	}
	if !strings.Contains(logs.String(), "connections=2") {
		t.Errorf("log = %q, want the flush to have named the observed address", logs.String())
	}
}

// TestSetPauseSaysNothingWhenTheDeviceHoldsNoConnections pins the other half
// of the log line: the count it carries is the flush's own answer, so a pause
// that found nothing to end has nothing to report. Here the table is there and
// the device is named, but every one of its flows has already timed out.
func TestSetPauseSaysNothingWhenTheDeviceHoldsNoConnections(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	phone := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", nil)
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.253",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	f.Tables["ip/firewall/connection"] = connRows()[2:] // *3 and *4 only: the phone's flows have gone
	logs := captureSlog(t)
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: phone, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*3,*4" {
		t.Fatalf("surviving connections = %q, want *3,*4 — somebody else's, left alone", got)
	}
	if strings.Contains(logs.String(), "open connections were ended") {
		t.Errorf("log = %q, want no report when nothing was ended", logs.String())
	}
}

// TestClearPauseEndsNoConnections is "not on resume". A resume puts the
// device's internet back; what it holds open then, and what it still held from
// before, is not a resume's business. Ending them would be a connection the
// household never asked to end — the mirror of the gap this round is closing.
func TestClearPauseEndsNoConnections(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	phone := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", nil)
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.253",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: phone, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause apply = %+v", state.Result)
	}
	// The table as it stands while the pause is on the router: seeded after
	// the pause, so nothing about the pause's own flush can pass this test.
	f.Tables["ip/firewall/connection"] = connRows()
	if err := m.ClearPause(ctx, "ajay", "device", "bench-phone"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the resume apply = %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*1,*2,*3,*4" {
		t.Fatalf("surviving connections = %q, want all four left alone: a resume ends nothing", got)
	}
}

// TestSetPauseOnARuleEndsNoConnections is "not for a rule pause". A rule has
// no device behind it and no address in device_ips, and the rule it disables
// may well be about somebody else's connection — the flush has nothing to
// name, and naming a whole network's addresses would be a different and much
// larger act than pausing one rule.
func TestSetPauseOnARuleEndsNoConnections(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	f.Tables["ip/firewall/connection"] = connRows()
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "rule",
		RuleKey: "no-tiktok-kids"}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*1,*2,*3,*4" {
		t.Fatalf("surviving connections = %q, want all four left alone: a rule pause ends nothing", got)
	}
}

// TestSetPauseEndsNoConnectionsWhenTheApplyFails pins the ok half of the
// completion hook. The filter refused the pause's own row, so the apply failed
// and safe mode put the router back: there is no reject rule for ended
// connections to meet, and ending them would cost the household every flow it
// had open at the one moment nothing stops the device reopening them.
func TestSetPauseEndsNoConnectionsWhenTheApplyFails(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	phone := storeDevice(t, st, "AA:BB:CC:00:00:71", "Bench phone", nil)
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.253",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	f.Tables["ip/firewall/connection"] = connRows()
	m.cfg.Client = func() (routeros.Client, error) {
		return &failingClient{Client: f, failOn: 1}, nil
	}
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	if err := m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
		Device: phone, Until: &until}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); state.Result.OK {
		t.Fatalf("the fixture was meant to fail the apply: %+v", state.Result)
	}
	if got := strings.Join(connIDs(f), ","); got != "*1,*2,*3,*4" {
		t.Fatalf("surviving connections = %q, want all four: a pause that never applied ends nothing", got)
	}
}

// TestResumeDueLogsThePauseItEnded pins D3's resume line. On the bench three
// resumes fired, one of them driven by the tick, and the log said nothing
// about any of them (finding 14) — "an automatic resume that changes a
// household's router in the middle of the night with no line in the log is the
// sharpest case of it". The fixture's old-tv is already paused, so this
// deadline has something to end; the sweep after it has nothing due and must
// say nothing.
func TestResumeDueLogsThePauseItEnded(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	due := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "old-tv", Until: &due, At: due}); err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	if err := m.ResumeDue(ctx, m.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the resume's apply = %+v", state.Result)
	}
	lines := logLines(buf, "a pause ended: its deadline passed")
	if len(lines) != 1 {
		t.Fatalf("%d resume lines, want exactly one: %q", len(lines), buf.String())
	}
	for _, want := range []struct{ key, value string }{
		{"kind", "device"},
		{"key", "old-tv"},
	} {
		if got := logAttr(t, lines[0], want.key); got != want.value {
			t.Errorf("%s = %q, want %q in %q", want.key, got, want.value, lines[0])
		}
	}
	// A resume is an apply of its own and says so: source "resume", not the
	// draft path's "import" (migration 0010 names both).
	applyLines := logLines(buf, "a change to the router finished")
	if len(applyLines) != 1 {
		t.Fatalf("%d apply lines for one resume, want one: %q", len(applyLines), buf.String())
	}
	if got := logAttr(t, applyLines[0], "source"); got != "resume" {
		t.Errorf("source = %q, want resume in %q", got, applyLines[0])
	}
	// Nothing is due on the next sweep, so the log gains nothing.
	if err := m.ResumeDue(ctx, m.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	if n := len(logLines(buf, "a pause ended: its deadline passed")); n != 1 {
		t.Errorf("%d resume lines after a sweep with nothing due, want the one: %q", n, buf.String())
	}
}

// TestAChangeThatWorksCountsOnlyDriftThatIsNotIgnored: drift the household
// chose to ignore is not a difference to report after every change that
// works, and one that is not ignored is counted, in places.
func TestAChangeThatWorksCountsOnlyDriftThatIsNotIgnored(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	handEdit(t, f, "ip/dhcp-server", "aw:net:main:dhcp", "lease-time", "30m")
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 {
		t.Fatalf("drift = %+v, want the hand-edited lease time alone", rep.Items)
	}
	if _, err := m.IgnoreDrift(ctx, rep.Items[0].Menu, rep.Items[0].Key, "", "kept by hand"); err != nil {
		t.Fatal(err)
	}
	state := instantPause(t, m, true)
	for _, w := range state.Result.Warnings {
		if strings.HasPrefix(w.Words, "Your router still differs from the configuration") {
			t.Errorf("warnings = %+v, want no difference reported for ignored drift", state.Result.Warnings)
		}
	}
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "true")
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	state = instantPause(t, m, false)
	if want := (Warning{Words: "Your router still differs from the configuration in 1 place."}); !slices.Contains(state.Result.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, want)
	}
}

// TestStillDiffersWarningCountsOnlyItemsNotIgnored: no items says nothing, an
// ignored item says nothing, and the rest are counted, in places.
func TestStillDiffersWarningCountsOnlyItemsNotIgnored(t *testing.T) {
	item := func(ignored bool) DriftItem { return DriftItem{Ignored: ignored} }
	for _, c := range []struct {
		name  string
		items []DriftItem
		want  string
	}{
		{"no items", nil, ""},
		{"one ignored item", []DriftItem{item(true)}, ""},
		{"one item and one ignored", []DriftItem{item(false), item(true)},
			"Your router still differs from the configuration in 1 place."},
		{"two items", []DriftItem{item(false), item(false)},
			"Your router still differs from the configuration in 2 places."},
		{"three items and one ignored", []DriftItem{item(false), item(false), item(false), item(true)},
			"Your router still differs from the configuration in 3 places."},
	} {
		if got := stillDiffersWarning(c.items); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
