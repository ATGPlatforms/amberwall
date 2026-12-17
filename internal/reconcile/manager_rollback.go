package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// renderedOf decodes a version's stored rendered set. A rule's schedule is
// read as RouterOS keeps it (render.CanonicalTime): an older Amberwall wrote
// its days in the week's order, and the router has kept them Sunday first
// ever since, so read as written the rule would be drift until the next
// apply. So is a DHCP server's lease time (intent.CanonicalLeaseTime): an
// older Amberwall wrote it as typed, and the router keeps 24h as 1d.
func renderedOf(v store.Version) (*render.ResourceSet, error) {
	set := &render.ResourceSet{}
	if len(v.Rendered) == 0 {
		return set, nil
	}
	if err := jsonUnmarshal(v.Rendered, set); err != nil {
		return nil, err
	}
	for _, o := range set.Objects {
		if t, ok := o.Props["time"]; ok && o.Menu == "/ip/firewall/filter" {
			o.Props["time"] = render.CanonicalTime(t)
		}
		if l, ok := o.Props["lease-time"]; ok && o.Menu == "/ip/dhcp-server" {
			o.Props["lease-time"] = intent.CanonicalLeaseTime(l)
		}
	}
	return set, nil
}

// inputsOf decodes the render inputs a version recorded (M5b spec §6.1). Nil
// is a version that recorded none, as every version saved before M5b did.
func inputsOf(v store.Version) (*render.Inputs, error) {
	if len(v.Inputs) == 0 {
		return nil, nil
	}
	in := &render.Inputs{}
	if err := jsonUnmarshal(v.Inputs, in); err != nil {
		return nil, fmt.Errorf("reconcile: version %d's recorded inputs: %w", v.ID, err)
	}
	return in, nil
}

// predecessorOf is the newest version older than id, or 0. A thin wrapper
// over the store's own query (M4, whole-branch review): a List(ctx, 500)
// scan used to silently stop finding a predecessor past the 500th version.
func (m *Manager) predecessorOf(ctx context.Context, id int64) (int64, error) {
	return m.cfg.Store.Versions.PredecessorOf(ctx, id)
}

// VersionDiff describes the difference between two stored versions. It reads
// only the database: no router is contacted (spec §5).
func (m *Manager) VersionDiff(ctx context.Context, id, against int64) ([]Line, error) {
	v, ok, err := m.cfg.Store.Versions.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: version %d", ErrVersionNotFound, id)
	}
	if against == 0 {
		if against, err = m.predecessorOf(ctx, id); err != nil {
			return nil, err
		}
	}
	var base *render.ResourceSet
	if against == 0 {
		base = &render.ResourceSet{} // the first version: everything is new
	} else {
		bv, ok, err := m.cfg.Store.Versions.Get(ctx, against)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: version %d", ErrVersionNotFound, against)
		}
		if base, err = renderedOf(bv); err != nil {
			return nil, err
		}
	}
	set, err := renderedOf(v)
	if err != nil {
		return nil, err
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		return nil, err
	}
	// An empty base — no predecessor, or a stored version whose own rendered
	// set is empty because it never actually applied — has no real prior
	// state to diff against at all (fix round 1, item 1b). Diff's rules all
	// assume a genuine previous configuration: a menu with no live rows is
	// skipped outright as "the device does not have this menu", and an
	// unmatched, non-addable object (every Singleton, and the odd set-only
	// keyed one) becomes DriftMissing instead — which for a Singleton means
	// an empty aw: key and a description like "clock setting () is missing
	// from the router". Neither is true; there is simply nothing before this
	// version. Describe every object it configures directly instead.
	if len(base.Objects) == 0 {
		return Describe(Plan{Ops: opsForWholeSet(set)}, doc), nil
	}
	// Projection: true (fix round 2) — this base is real, but it can still
	// have nothing at all for one whole menu (e.g. no Wi-Fi configured yet).
	// There is still no router in the room, so an unmatched, non-addable
	// object must describe as a Change, never as DriftMissing's "missing from
	// the router" (see Options.Projection's doc comment and Diff's own i < 0
	// handling).
	plan := Diff(LiveFromRendered(base, "b"), set, Options{Previous: base, Projection: true})
	return Describe(plan, doc), nil
}

// opsForWholeSet describes every object a rendered set configures as if all
// of it were newly created: one Add per non-Singleton (keyed or named)
// object, one Set per Singleton object (Prev empty — there is nothing to
// compare it against). Each carries only its non-write-only properties: this
// plan is only ever fed to Describe, never applied, so there is no applier
// left to need the real write-only value the way a genuine Diff-produced Op
// does — the same reasoning LiveFromRendered already applies to the live
// side. desiredMenu does the same add+set merge LiveFromRendered's byName
// fallback exists for for a real object addressed by more than one rendered
// command, and — via RefOf — already excludes raw (take-over-only) objects.
func opsForWholeSet(set *render.ResourceSet) []Op {
	var ops []Op
	for _, m := range render.Managed() {
		for _, d := range desiredMenu(m, set) {
			props := map[string]string{}
			for k, v := range d.props {
				if m.IsWriteOnly(k) || v == render.NotSet {
					continue
				}
				props[k] = v
			}
			kind := OpAdd
			if m.Identity == render.Singleton {
				kind = OpSet
			}
			ops = append(ops, Op{Kind: kind, Menu: m.Script, Path: m.Path, Ref: d.ref.String(), Props: props})
		}
	}
	return ops
}

// RollbackNotes is what a rollback says out loud beside the draft it parks, on
// the model of PatchNotes: a rollback replays a whole historical document, and
// one thing that document brings back cannot be seen in the draft's own diff.
type RollbackNotes struct {
	Warning string `json:"warning,omitempty"`
}

// restoredPauseWarning is what a rollback has to say about the pauses the
// document it restores carries (M4a sweep Task 8, 2026-09-17; the deadline
// question is fix round 1).
//
// Two questions, and a device has to answer yes to both. The DOCUMENT is asked
// first and is never left out: it is cumulative, so a version recorded while a
// pause was open carries the paused device whatever that version's own source
// says — that is every edit made between a pause and its resume — and keyed on
// the source this would be silent for exactly those. The PAUSES TABLE is asked
// second, because the document cannot answer it: a deadline renders to nothing
// and lives only there (D6, internal/api/devices.go:65-68). The same restored
// flag means "ends at nine" for a pause that is still running and "never ends"
// for one whose row has gone — and the school-night shape is the first: a
// device paused until nine, an edit at half past eight, an undo at quarter to
// nine. The pause really does end at nine, so the sentence would be a lie
// about it, and a warning that cries wolf is worth nothing in the case the
// warning exists for.
//
// So a device is worth warning about only when it is paused in the restored
// document AND has no end behind it: no row at all, or a row with no deadline
// ("until I say", D13, which only a human ever ends). A row that does carry a
// deadline ends its pause on its own when that deadline arrives — spent or
// still ahead, the sweep is what acts on it — so the sentence is not about
// that one.
//
// The row is found by the intent key it is filed under, which is also how
// internal/api resolves a device's deadline for the wire (devices.go:78) — and
// no household-facing screen shows that answer for a merged row: the device
// page hides the whole pause and bedtime card for a row that has merged into
// another and says why (web/src/screens/DeviceDetail.tsx:213-231), because the
// alias row's own pausedUntil is not the device's. That miss is why the count
// below is of ADDRESSES resolved through the store rather than of intent keys.
// The document carries one entry per address — devicePromoter files the
// subject and every alias — so an extra address of the same laptop is paused
// by the same physical pause and carries no row of its own: counted, it warns
// as a second device, and named it falls back to its intent key, because a
// merged row is the one that reliably has no household name. Either way the
// sentence reads as two devices where one is paused, and the shape the review
// measured was "Old TV and dev-000042". ONE List with IncludeMerged answers
// which addresses fold into another, and those entries are skipped, so what is
// left is one entry per physical device.
//
// A SNAPSHOT, deliberately: the deadline could pass, and its row be swept,
// between parking this change and applying it. The sentence describes what
// would happen if the restored configuration were applied now.
//
// Devices only, and deliberately: a paused rule IS a disabled rule in the
// document (D8), indistinguishable from one the household switched off, so no
// reading of the document can warn about a restored rule pause at all — the
// deadline row is the only thing that tells the two apart. Known gap.
func (m *Manager) restoredPauseWarning(ctx context.Context, doc *intent.Document) (string, error) {
	rows, err := m.cfg.Store.Pauses.List(ctx)
	if err != nil {
		return "", err
	}
	hasDeadline := map[string]bool{}
	for _, p := range rows {
		if p.Kind == "device" && p.Until != nil {
			hasDeadline[p.Key] = true
		}
	}
	// One list, merged rows included, and it is the flag this needs rather than
	// an inconvenience: the plain List hides the very rows the question is
	// about. An address whose store row folds into another is the same
	// physical device, so its document entry must not be counted or named —
	// see this function's own doc comment.
	devices, err := m.cfg.Store.Devices.List(ctx, store.DeviceFilter{IncludeMerged: true})
	if err != nil {
		return "", err
	}
	alias := map[string]bool{}
	for _, d := range devices {
		if d.MergedInto != nil {
			alias[strings.ToUpper(d.MAC)] = true
		}
	}
	names := make([]string, 0, 2)
	paused := 0
	for _, d := range doc.Devices {
		if !d.Paused || hasDeadline[d.Key] || alias[strings.ToUpper(d.MAC)] {
			continue
		}
		paused++
		if len(names) < 2 {
			// The key is the fallback, exactly as pauseSubject.Name's is: a
			// device the household never named still has to be something they
			// can go and find.
			names = append(names, firstNonEmpty(d.Name, d.Key))
		}
	}
	switch paused {
	case 0:
		return "", nil
	case 1:
		return names[0] + " is paused in that change, and the pause comes back with it. " +
			"It has no end time, so it stays paused until somebody presses Resume.", nil
	case 2:
		return names[0] + " and " + names[1] + " are paused in that change, and their pauses come back with it. " +
			"They have no end time, so they stay paused until somebody presses Resume.", nil
	default:
		return strconv.Itoa(paused) + " devices are paused in that change, and their pauses come back with it. " +
			"They have no end time, so they stay paused until somebody presses Resume.", nil
	}
}

// Rollback fills the draft with an older version's intent. The ordinary
// preview → apply path then produces a *new* version whose content equals the
// old one, so history is never rewritten (master §7.6).
//
// The notes describe what the replayed document brings back — its own
// configuration, and whether the pauses in it still have an end behind them.
// That is the part a rollback does not otherwise say: see restoredPauseWarning.
func (m *Manager) Rollback(ctx context.Context, user string, id int64) (DraftInfo, RollbackNotes, error) {
	unlock := m.lockDraft()
	defer unlock()
	// I3, whole-branch review: the draft is frozen while an APPLY runs (see
	// PutDraft's doc comment in manager.go) — not while the list sync holds
	// the same lock, which touches no draft (decision P40).
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, RollbackNotes{}, err
	}
	v, ok, err := m.cfg.Store.Versions.Get(ctx, id)
	if err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	if !ok {
		return DraftInfo{}, RollbackNotes{}, fmt.Errorf("%w: version %d", ErrVersionNotFound, id)
	}
	if v.State != "applied" {
		return DraftInfo{}, RollbackNotes{}, fmt.Errorf("%w: version %d", ErrVersionNotApplied, id)
	}
	// The version's stored document is already in hand. The warning needs one
	// more read — the pauses table — because the document cannot say whether a
	// pause still has an end behind it: see restoredPauseWarning. It happens
	// before the draft is parked, so a table that cannot be read leaves the
	// pending change exactly as it was.
	doc, err := intent.Load(v.Intent)
	if err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	warning, err := m.restoredPauseWarning(ctx, doc)
	if err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	// The current router, not the router as the version wrote it down (Any
	// MikroTik spec D1): the part is grafted from the current version, and
	// the replay is refused — every problem in place — when the version then
	// uses a port or radio this router lacks, or another internet port. No
	// other strict rule runs: a version Amberwall once applied isn't held to
	// rules written since, as today.
	cur, ok, err := m.cfg.Store.Versions.Current(ctx)
	if err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	if !ok {
		return DraftInfo{}, RollbackNotes{}, fmt.Errorf("rollback: no current version to take the router's hardware from")
	}
	current, err := intent.Load(cur.Intent)
	if err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	doc.Router.Hardware = current.Router.Hardware
	if problems := append(intent.HardwareProblems(doc), intent.WANMoved(current, doc)...); len(problems) > 0 {
		return DraftInfo{}, RollbackNotes{}, refuse(problems)
	}
	base := int64(0)
	if cur, ok, err := m.cfg.Store.Versions.Current(ctx); err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	} else if ok {
		base = cur.ID
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "rollback:" + strconv.FormatInt(id, 10), BaseVersion: base, Intent: raw}, false); err != nil {
		return DraftInfo{}, RollbackNotes{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, RollbackNotes{Warning: warning}, err
}
