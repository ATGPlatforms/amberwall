package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/google/go-cmp/cmp"
)

func TestVersionDiffIsComputedWithoutTouchingTheRouter(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	p, _ := m.Preview(ctx)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	before := len(f.Calls)

	lines, err := m.VersionDiff(ctx, state.Version, 0) // 0 = against the predecessor
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != before {
		t.Fatal("a version diff must not contact the router")
	}
	joined := ""
	for _, l := range lines {
		joined += l.Text + "\n"
	}
	if !strings.Contains(joined, "addresses now last 12h") {
		t.Fatalf("diff = %q", joined)
	}
	// A version diff is read entirely from stored rendered sets, which still
	// carry a Wi-Fi passphrase's real value (P7's write-only exception exists
	// for the applier's benefit, via Options.Previous) — so the describer's
	// own masking (changeSummary's passphrase case, Op.Line's MaskSecrets) is
	// the only thing standing between this and a leak. Checked over every
	// line's Text and Detail, not just the ones already inspected above.
	for _, l := range lines {
		if strings.Contains(l.Text+l.Detail, "correct horse battery") {
			t.Fatalf("a version diff must never leak a passphrase: %+v", l)
		}
	}
	// an explicit "against" works too, and reverses cleanly
	back, err := m.VersionDiff(ctx, 1, state.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) == 0 {
		t.Fatal("the reverse diff must not be empty")
	}
	// diffing a version against itself is empty
	same, err := m.VersionDiff(ctx, state.Version, state.Version)
	if err != nil || len(same) != 0 {
		t.Fatalf("self diff = %d lines %v", len(same), err)
	}
	if _, err := m.VersionDiff(ctx, 999, 0); !errors.Is(err, ErrVersionNotFound) {
		t.Errorf("unknown version = %v, want ErrVersionNotFound", err)
	}
	if _, err := m.VersionDiff(ctx, state.Version, 999); !errors.Is(err, ErrVersionNotFound) {
		t.Errorf("unknown against = %v, want ErrVersionNotFound", err)
	}
	_ = st
}

// TestVersionDiffOfTheFirstVersionListsEverythingItConfigures is fix round 1,
// item 1 (CRITICAL, part b): version 1 has no predecessor, so VersionDiff(1,
// 0) has no real prior state to diff against at all. Before this fix, that
// empty base still went through the ordinary Diff: every non-singleton menu
// with no live rows was skipped outright ("the device does not have this
// menu"), so every keyed object silently vanished, while a Singleton menu
// stayed present-with-no-rows, failed match(), and — being non-addable — was
// reported as DriftMissing with an empty aw: key, describing as literal
// nonsense like "clock setting () is missing from the router". Neither is
// true: there is simply nothing before version 1. This is reachable from the
// web UI's unconditional "What changed?" on the oldest history row.
func TestVersionDiffOfTheFirstVersionListsEverythingItConfigures(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	lines, err := m.VersionDiff(ctx, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 {
		t.Fatal("version 1 configures plenty; the diff from nothing must not be empty")
	}
	joined := ""
	sawAdd, sawChange := false, false
	for _, l := range lines {
		joined += l.Text + "\n"
		if strings.HasPrefix(l.Text, "Add ") {
			sawAdd = true
		}
		if strings.HasPrefix(l.Text, "Change ") {
			sawChange = true // a singleton setting (clock/DNS/identity) is always described as a Change
		}
	}
	if !sawAdd {
		t.Errorf("expected at least one \"Add …\" line for a keyed object (e.g. a Wi-Fi network or DHCP server), got %q", joined)
	}
	if !sawChange {
		t.Errorf("expected at least one \"Change …\" line for a singleton setting (clock/DNS/identity), got %q", joined)
	}
	if strings.Contains(joined, "missing from the router") {
		t.Errorf("a diff from nothing must never say something is missing: %q", joined)
	}
	if strings.Contains(joined, "()") {
		t.Errorf("a diff from nothing must never carry an empty label: %q", joined)
	}
}

func TestRollbackFillsTheDraftAndTheOrdinaryPipelineDoesTheRest(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	p, _ := m.Preview(ctx)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	v2 := waitForApply(t, m).Version

	info, _, err := m.Rollback(ctx, "ajay", 1)
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "rollback:1" || info.BaseVersion != v2 {
		t.Fatalf("draft = %+v", info)
	}
	// preview of the rollback undoes exactly the change that was applied
	p2, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p2.OpCount == 0 {
		t.Fatal("rolling back must produce work to do")
	}
	if err := m.StartApply(ctx, "ajay", p2.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("rollback apply = %+v", state.Result)
	}
	cur, _, _ := st.Versions.Current(ctx)
	if cur.ID != state.Version || cur.Source != "rollback:1" {
		t.Fatalf("current = %+v", cur)
	}
	// history is never rewritten: three rows, the original still there
	list, _ := st.Versions.List(ctx, 10)
	if len(list) != 3 {
		t.Fatalf("versions = %d, want three (adopt, change, rollback)", len(list))
	}
	// and the rolled-back state matches version 1's rendered set exactly
	back, err := m.VersionDiff(ctx, cur.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 0 {
		t.Fatalf("a rollback to version 1 must render identically to version 1: %+v", back)
	}
}

func TestRollbackToAFailedVersionIsRefused(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	v, err := st.Versions.Create(ctx, storeNewFailedVersion())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Rollback(ctx, "ajay", v.ID); !errors.Is(err, ErrVersionNotApplied) {
		t.Fatalf("rollback of a never-applied version = %v, want ErrVersionNotApplied", err)
	}
}

// TestRollbackIsBlockedWhileAnApplyIsRunning is I3 (whole-branch review):
// Rollback fills the draft with an older version's intent; doing that while
// an unrelated apply is already running would land in the same
// snapshotted-and-then-discarded trap as any other draft write.
func TestRollbackIsBlockedWhileAnApplyIsRunning(t *testing.T) {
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

	if _, _, err := m.Rollback(ctx, "ajay", 1); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("Rollback during an apply = %v, want ErrApplyInProgress", err)
	}

	close(release)
	waitForApply(t, m)
}

// twoVersions adopts the fixture as the current version — the harness
// TestRollbackFillsTheDraftAndTheOrdinaryPipelineDoesTheRest runs — then
// records a second applied version whose document is the fixture with edit
// applied, as an older Amberwall wrote it down. Its source is "import": the
// store's source enum has no "edit" (store/versions.go's validVersionSources),
// and Create refuses an unknown one. Both intents are stored via
// doc.CanonicalJSON, so the older version's part is whatever edit left. The
// second version never becomes current — Create does not call SetCurrent — so
// the adopt stays the router's part today.
func twoVersions(t *testing.T, fixture string, edit func(*intent.Document)) (*Manager, *store.Store, store.Version, store.Version) {
	t.Helper()
	ctx := context.Background()
	m, st, _ := managedManager(t)
	older := loadDoc(t, fixture)
	edit(older)
	id := storeVersionFromDoc(ctx, t, m, st, "import", older)
	v, ok, err := st.Versions.Get(ctx, id)
	if err != nil || !ok {
		t.Fatalf("version %d = %v %v", id, ok, err)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	return m, st, cur, v
}

// TestRollbackGraftsTheCurrentVersionsPart is this task's failing-first
// test: the draft a rollback parks carries the current version's hardware
// part, not the version's own (Any MikroTik spec D1) — so rolling back to a
// version whose stored part names ports this router lacks is refused, in
// place, rather than parked to fail at the apply.
func TestRollbackGraftsTheCurrentVersionsPart(t *testing.T) {
	ctx := context.Background()
	m, _, _, older := twoVersions(t, "hap-ax3-home.yaml", func(d *intent.Document) {
		// The older version was written when the router had a sixth port.
		d.Router.Hardware.Ports = append(d.Router.Hardware.Ports, "ether6")
		d.Networks[0].Ports = append(d.Networks[0].Ports, "ether6")
	})
	_, _, err := m.Rollback(ctx, "ajay", older.ID)
	if err == nil {
		t.Fatal("a version that uses a port the router lacks must be refused")
	}
	if !strings.Contains(err.Error(), "This router has no port called 'ether6'") {
		t.Fatalf("err = %v, want the port refusal in place", err)
	}
}

// TestRollbackRefusesAnotherInternetPort: the one way to meet this is a
// rollback across a fresh take-over that chose another internet port
// (spec D1, R6).
func TestRollbackRefusesAnotherInternetPort(t *testing.T) {
	ctx := context.Background()
	m, _, _, older := twoVersions(t, "hap-ax3-home.yaml", func(d *intent.Document) {
		d.WAN.Interface = "ether3"
		// The internet port leaves the main network as it moves, or
		// Validate's port-is-internet refuses the document at render time
		// and the version can never be recorded.
		d.Networks[0].Ports = slices.DeleteFunc(d.Networks[0].Ports, func(p string) bool { return p == "ether3" })
	})
	_, _, err := m.Rollback(ctx, "ajay", older.ID)
	if err == nil || !strings.Contains(err.Error(), "The internet port is fixed once the router is set up") {
		t.Fatalf("err = %v, want the wan-interface-moved refusal", err)
	}
}

// TestRollbackParksTheDocumentWithTheCurrentPart: when nothing is missing,
// the parked draft is the version's document with the current part — board
// included.
func TestRollbackParksTheDocumentWithTheCurrentPart(t *testing.T) {
	ctx := context.Background()
	m, st, _, older := twoVersions(t, "hap-ax3-home.yaml", func(d *intent.Document) {
		d.Router.Hardware.Board = "An Older Spelling"
	})
	info, _, err := m.Rollback(ctx, "ajay", older.ID)
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("draft = %v %v", ok, err)
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Router.Hardware.Board == "An Older Spelling" {
		t.Error("the parked draft must carry the current version's part, board included")
	}
	if !strings.Contains(info.Intent, "identity:") {
		t.Error("the parked draft is the version's document")
	}
}

// TestVersionDiffOfARenameCarriesTheReconnectWarning pins Op.Prev's source:
// the differ derives it from the live row's own props (prevOf in diff.go), so
// LiveFromRendered must carry every non-write-only prop from the older
// rendered set — not just the ones that happen to differ — or a rename's
// version diff loses the old broadcast name renameText (describe.go) needs to
// phrase "devices on '<old>' will need to reconnect". This is the same
// warning manager_network_test.go's TestPatchNetworkRenameCarriesTheReconnect
// Warning already pins for a live preview; here it must survive being read
// back purely from two stored rendered sets, with no router involved.
func TestVersionDiffOfARenameCarriesTheReconnectWarning(t *testing.T) {
	noProbeWaits(t)
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home 2")}}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	lines, err := m.VersionDiff(ctx, state.Version, 0)
	if err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, l := range lines {
		joined += l.Text + "\n"
	}
	if !strings.Contains(joined, "will need to reconnect") {
		t.Fatalf("diff = %q, want the reconnect warning", joined)
	}
}

// TestVersionDiffOfANewSSIDDescribesThePhysicalRadioAsAChange is fix round 2:
// a projection diff has no router in the room, so "missing from the router"
// is meaningless there. Version A is what an Amberwall older than M5b stored
// for an intent with zero SSIDs (schema-valid — intent.Validate never
// requires one): its renderer returned before writing any Wi-Fi row. Today's
// renderer always states the radios (M5b spec §5.1), so A is built here as
// today's render with its Wi-Fi rows taken out, a synthetic stand-in for that
// older output. Version B is the same intent with its first SSID restored.
// Its radio rows are emitted only via a Set (render/wifi.go's b.setp, never
// b.add — allowAdd stays false), and nothing in A matches them. Before this
// fix, match() found no live row for them and, since this is a real Diff call
// with Previous set (round 1 made every menu present, even with zero rows),
// they fell into DriftMissing and were described as "… is missing from the
// router" — for something that was never live at all.
func TestVersionDiffOfANewSSIDDescribesThePhysicalRadioAsAChange(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)

	docA := loadDoc(t, "hap-ax3-home.yaml")
	docA.Wifi.SSIDs = nil
	older := mustRender(t, docA)
	older.Objects = slices.DeleteFunc(older.Objects, func(o render.Object) bool {
		return strings.HasPrefix(o.Menu, "/interface/wifi")
	})
	vA := storeRenderedVersion(ctx, t, st, m.cfg.Now(), "import", docA, older)

	docB := loadDoc(t, "hap-ax3-home.yaml")
	docB.Wifi.SSIDs = docB.Wifi.SSIDs[:1] // "home" only — the sole SSID, so it masters every band
	vB := storeVersionFromDoc(ctx, t, m, st, "import", docB)

	lines, err := m.VersionDiff(ctx, vB, vA)
	if err != nil {
		t.Fatal(err)
	}
	const radioLine = "Switch on the 2.4 GHz radio, which now carries 'MyHome'; Amberwall relabels it too"
	joined := ""
	sawAdd, sawRadioChange := false, false
	for _, l := range lines {
		joined += l.Text + "\n"
		if strings.HasPrefix(l.Text, "Add ") {
			sawAdd = true
		}
		if l.Text == radioLine {
			sawRadioChange = true
		}
	}
	if !sawAdd {
		t.Errorf("expected at least one \"Add …\" line for the new SSID's configuration, got %q", joined)
	}
	if !sawRadioChange {
		t.Errorf("expected %q for the radio the older version never stated, got %q", radioLine, joined)
	}
	if strings.Contains(joined, "missing from the router") {
		t.Errorf("a projection diff must never say something is missing from the router: %q", joined)
	}
	if strings.Contains(joined, "()") {
		t.Errorf("a projection diff must never carry an empty label: %q", joined)
	}

	// The reverse direction (Wi-Fi disappearing) is untouched by this fix —
	// only the "wanted but never matched" branch changes; an unclaimed LIVE
	// row was already an intended removal regardless of whether it could
	// ever have been added — so it must still describe real removals, never
	// drift. Going back, A is today's render of the same intent: an older
	// renderer's output never follows a newer one in the history.
	back, err := m.VersionDiff(ctx, storeVersionFromDoc(ctx, t, m, st, "import", docA), vB)
	if err != nil {
		t.Fatal(err)
	}
	sawRemove := false
	backJoined := ""
	for _, l := range back {
		backJoined += l.Text + "\n"
		if strings.HasPrefix(l.Text, "Remove ") {
			sawRemove = true
		}
		if l.Kind == "untagged" || l.Kind == "changed" || l.Kind == "missing" || l.Kind == "order" {
			t.Errorf("the reverse diff must describe removals, not drift: %+v", l)
		}
	}
	if !sawRemove {
		t.Errorf("expected \"Remove …\" lines when Wi-Fi disappears between versions, got %q", backJoined)
	}
}

// TestVersionDiffDoesNotDescribeAnUpgradedRendererAsATurnOn is the whole-branch
// review's item B. VersionDiff compares two STORED rendered sets, so the older
// side is an older renderer's output and not a router: a version written before
// M4a sweep 2's Task 1 carries no `disabled` key at all on a rule row that was
// on, while the same configuration rendered after it carries disabled=no.
// changedProps walks the desired side, so unless the older side's missing
// disabled reads as "no" (Menu.AbsentMeans, M5b spec §3.4) every such row
// yields a lone disabled change, and a lone disabled change is phrased "turn
// on" (describe.go's changeSummary). The household presses "What changed?" on
// the newest change and reads that Amberwall turned two protection rules on,
// about rules nothing happened to — and version history is never rewritten, so
// the line would be permanent.
//
// The base is built by stripping disabled=no from the stored set rather than by
// rendering an older document: the two sides have to carry the same
// configuration for "no operation" to mean anything, and a different document
// would put real changes in the diff beside the phantom ones.
func TestVersionDiffDoesNotDescribeAnUpgradedRendererAsATurnOn(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("the adopted fixture has no current version: %v", err)
	}
	old, err := st.Versions.Create(ctx, store.NewVersion{At: cur.At.Add(-time.Hour), User: "ajay",
		Source: "protect", State: "applied", Intent: cur.Intent,
		Rendered: withoutValue(t, cur.Rendered, "disabled", "no")})
	if err != nil {
		t.Fatal(err)
	}
	lines, err := m.VersionDiff(ctx, cur.ID, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 0 {
		t.Fatalf("the same configuration either side of a renderer change reads as %d change(s): %+v",
			len(lines), lines)
	}
}

// withoutValue returns a stored rendered set with prop removed wherever it
// has value: what an older renderer emitted when it stated prop only in its
// other state. rule() once wrote disabled only for a rule that was off; a rule
// that was off always said so.
func withoutValue(t *testing.T, rendered []byte, prop, value string) []byte {
	t.Helper()
	var set render.ResourceSet
	if err := json.Unmarshal(rendered, &set); err != nil {
		t.Fatal(err)
	}
	for i := range set.Objects {
		if v, ok := set.Objects[i].Props[prop]; ok && v == value {
			delete(set.Objects[i].Props, prop)
		}
	}
	out, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withoutProp returns a stored rendered set with one property removed from
// every object that carries it: what the renderer emitted for the same
// configuration before it wrote that property at all.
func withoutProp(t *testing.T, rendered []byte, prop string) []byte {
	t.Helper()
	var set render.ResourceSet
	if err := json.Unmarshal(rendered, &set); err != nil {
		t.Fatal(err)
	}
	for i := range set.Objects {
		delete(set.Objects[i].Props, prop)
	}
	out, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// storeVersionFromDoc renders doc and stores it as a new applied version under
// the given source, returning its id. A direct store write (rather than routing
// through Adopt/PutDraft/Apply) so the test controls exactly what each version
// contains and what its own label says — a version whose label is `pause` and
// one whose label is `network` can carry the very same document.
func storeVersionFromDoc(ctx context.Context, t *testing.T, m *Manager, st *store.Store, source string, doc *intent.Document) int64 {
	t.Helper()
	set := mustRender(t, doc)
	rendered, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay", Source: source,
		State: "applied", Intent: raw, Rendered: rendered})
	if err != nil {
		t.Fatal(err)
	}
	return v.ID
}

// TestRollbackSaysWhatComesBackWithTheDocument is the M4a sweep's Task 8
// (2026-09-17), with the deadline question fix round 1 added. A rollback
// replays the whole historical document, and the document is cumulative: any
// version recorded while a pause was open carries that paused device, whatever
// the version's own source says. Restoring it brings the pause back with no
// deadline behind it — a deadline lives in the pauses table and never in the
// document (internal/api/devices.go:65-68) — and the parked draft's own diff
// cannot show that absence. The sentence is what says it.
//
// The DOCUMENT is asked first and stays first: the "ordinary edit" case below
// is the one a source-keyed warning is blind to, and it is the whole reason
// this is computed server-side from the document rather than from the
// version's label. The PAUSES TABLE is asked second, because a restored flag
// with a deadline still behind it is a pause that ends by itself — warning
// about that one is the lie that devalues every true warning here.
func TestRollbackSaysWhatComesBackWithTheDocument(t *testing.T) {
	ctx := context.Background()
	const (
		// The tail is one sentence for every shape; only the subject clause
		// changes, so a household reads the same promise whatever came back.
		oneWarn = "Old TV is paused in that change, and the pause comes back with it. " +
			"It has no end time, so it stays paused until somebody presses Resume."
		// Document order, which is how the configuration itself lists them —
		// the fixture's kids-ipad comes first, old-tv second.
		twoWarn = "Kids iPad and Old TV are paused in that change, and their pauses come back with it. " +
			"They have no end time, so they stay paused until somebody presses Resume."
		threeWarn = "3 devices are paused in that change, and their pauses come back with it. " +
			"They have no end time, so they stay paused until somebody presses Resume."
	)
	for _, tc := range []struct {
		name string
		// source is the version's own label. Only the "ordinary edit" case
		// below carries one that is not a pause, which is the point of it.
		source string
		// pauseRow is the row the pauses table holds for the fixture's paused
		// device before the undo, built from the manager's own clock so that
		// "still ahead" means what it says. nil is a table holding none, which
		// is the state the warning exists for.
		pauseRow func(now time.Time) *store.Pause
		breakIt  func(*intent.Document)
		want     string
	}{
		{
			// A pause's own version. The fixture's old-tv is the paused one.
			name:   "a pause's own version names the one subject it brings back",
			source: "pause",
			want:   oneWarn,
		},
		{
			// A second pause on a school night: the document is cumulative,
			// so this version carries both.
			name:   "two subjects are both named",
			source: "pause",
			breakIt: func(d *intent.Document) {
				d.Device("kids-ipad").Paused = true
			},
			want: twoWarn,
		},
		{
			// Three is where a list of names stops being a sentence.
			name:   "three subjects give the count instead",
			source: "pause",
			breakIt: func(d *intent.Document) {
				d.Device("kids-ipad").Paused = true
				d.Devices = append(d.Devices, intent.Device{Key: "old-phone",
					MAC: "AA:BB:CC:DD:EE:02", Name: "Old phone", Paused: true})
			},
			want: threeWarn,
		},
		{
			// THE CASE THIS EXISTS FOR: an ordinary edit — a Wi-Fi rename, a
			// protection change, anything — made between a pause and its
			// resume. Its own source says nothing about a pause and its
			// document carries one, which is what a source-keyed warning
			// would be silent about. Same document as the first case, so the
			// same sentence comes back for a different label.
			name:   "an ordinary edit recorded while a pause was open still warns",
			source: "network",
			want:   oneWarn,
		},
		{
			// THE CASE FIX ROUND 1 ADDED, and the one the sentence would lie
			// about: paused in the document, and the pause is still running
			// because its row is still there with its deadline still ahead.
			// Undoing touches no row, so the pause ends at nine exactly as it
			// would have.
			name:   "a pause with a deadline still ahead says nothing",
			source: "network",
			pauseRow: func(now time.Time) *store.Pause {
				until := now.Add(3 * time.Hour)
				return &store.Pause{Kind: "device", Key: "old-tv", Until: &until, At: now}
			},
			want: "",
		},
		{
			// FIX ROUND 2, and the case that keeps the deadline rule honest: a
			// deadline that has already passed is not "ahead of the clock", but
			// it is still the thing that ends this pause — the sweep is what
			// acts on a row, and it acts on a row whose deadline has gone by.
			// So this is silent for the same reason the case above it is, and a
			// comparison against the clock instead would flip this one to
			// warning while every other case in this table stayed green: a test
			// passing for the wrong reason is exactly what this branch is
			// about.
			name:   "a deadline that has already passed says nothing",
			source: "network",
			pauseRow: func(now time.Time) *store.Pause {
				until := now.Add(-time.Hour)
				return &store.Pause{Kind: "device", Key: "old-tv", Until: &until, At: now.Add(-2 * time.Hour)}
			},
			want: "",
		},
		{
			// "Until I say" (D13): a row, with no deadline in it. Nothing but a
			// human will ever end this pause, which is what the sentence says,
			// so this is still worth warning about. The label is a pause's own
			// version — this case is about the deadline and not the label, and
			// keeping it off the "ordinary edit" case's ground leaves the
			// source-keyed mutation one case to fail, which is the case that
			// exists to catch it.
			name:   "an open-ended pause still warns",
			source: "pause",
			pauseRow: func(now time.Time) *store.Pause {
				return &store.Pause{Kind: "device", Key: "old-tv", At: now}
			},
			want: oneWarn,
		},
		{
			// Nothing paused in the document at all — a version that only
			// ever saw a resume. Nothing to say, and `warning` stays off the
			// wire entirely.
			name:   "nothing paused in it says nothing",
			source: "resume",
			breakIt: func(d *intent.Document) {
				d.Device("old-tv").Paused = false
			},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			doc := loadDoc(t, "hap-ax3-home.yaml")
			if tc.breakIt != nil {
				tc.breakIt(doc)
			}
			if tc.pauseRow != nil {
				if err := st.Pauses.Set(ctx, *tc.pauseRow(m.cfg.Now())); err != nil {
					t.Fatal(err)
				}
			}
			id := storeVersionFromDoc(ctx, t, m, st, tc.source, doc)
			info, notes, err := m.Rollback(ctx, "ajay", id)
			if err != nil {
				t.Fatal(err)
			}
			// The draft is parked exactly as any other rollback's is: the
			// warning never refuses and never changes what comes back.
			if info.Source != "rollback:"+strconv.FormatInt(id, 10) {
				t.Errorf("draft = %+v", info)
			}
			if notes.Warning != tc.want {
				t.Errorf("warning = %q, want %q", notes.Warning, tc.want)
			}
		})
	}
}

// TestRollbackNamesAMergedDeviceOnce is the whole-branch review's item E. The
// gap was recorded as "one physical device named twice" and deferred as
// occasional; run against the real shapes it is worse than a double count. A
// pause flips EVERY address of the device (pauseMutation's closure), so the
// document carries the subject and each alias as its own paused entry. The
// subject is named; the alias is not — a second address is the row that
// reliably has no household name — so the fallback lands on its intent key,
// and the household reads "Old TV and dev-000042 are paused in that change"
// about one television.
//
// The alias is a real store row merged through the store's own Merge, and the
// document entry comes from the real promoter, so the key in the sentence is
// the key the product mints rather than one this test chose.
func TestRollbackNamesAMergedDeviceOnce(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// The same television on a second network: the fixture's old-tv gets the
	// store row a household's own router would have given it, the second
	// address is merged into it, and that second row is unnamed — which is
	// what a row for a second network reliably is.
	subject, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:DD:EE:01", At: m.cfg.Now()})
	if err != nil {
		t.Fatal(err)
	}
	alias, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:42", At: m.cfg.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, alias.ID, subject.ID); err != nil {
		t.Fatal(err)
	}

	// The document a pause writes: the subject's own entry is already there
	// (the fixture's old-tv, paused), and the promoter files the address
	// merged into it under the same physical device — paused too, because the
	// pause flips every address the device holds.
	doc := loadDoc(t, "hap-ax3-home.yaml")
	aliasKey, _ := PromoteDevice(doc, alias, "")
	if d := doc.Device(aliasKey); d == nil {
		t.Fatalf("the promoter filed no device under %q", aliasKey)
	} else {
		d.Paused = true
	}
	if aliasKey != "dev-000042" {
		t.Fatalf("the alias key is %q, and this test is about the sentence a household reads: it expects the key the promoter mints from the MAC", aliasKey)
	}

	id := storeVersionFromDoc(ctx, t, m, st, "pause", doc)
	_, notes, err := m.Rollback(ctx, "ajay", id)
	if err != nil {
		t.Fatal(err)
	}
	want := "Old TV is paused in that change, and the pause comes back with it. " +
		"It has no end time, so it stays paused until somebody presses Resume."
	if notes.Warning != want {
		t.Errorf("warning = %q, want %q — one television is paused, and its second address is the same television", notes.Warning, want)
	}
}

// TestRenderedOfReadsAnOlderLeaseTimeAsRouterOSKeepsIt: an older Amberwall
// stored a DHCP server's lease time as it was typed, and renderedOf reads it
// as RouterOS keeps it. Everything else reads as it was stored: the server's
// other properties, a property of the same name on another menu, and a
// server that states no lease time, which gains none.
func TestRenderedOfReadsAnOlderLeaseTimeAsRouterOSKeepsIt(t *testing.T) {
	stored := func(main string) []render.Object {
		return []render.Object{
			{Menu: "/ip/dhcp-server", Op: "add", Key: "net:main:dhcp", Props: map[string]string{"name": "aw-dhcp-main", "lease-time": main}},
			{Menu: "/ip/dhcp-server", Op: "add", Key: "net:guest:dhcp", Props: map[string]string{"name": "aw-dhcp-guest"}},
			{Menu: "/ip/dhcp-server/lease", Op: "add", Key: "lease:printer", Props: map[string]string{"lease-time": "24h"}},
		}
	}
	raw, err := json.Marshal(render.ResourceSet{Objects: stored("24h")})
	if err != nil {
		t.Fatal(err)
	}
	set, err := renderedOf(store.Version{Rendered: raw})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(stored("1d"), set.Objects); diff != "" {
		t.Errorf("the stored set reads (-want +got):\n%s", diff)
	}
}
