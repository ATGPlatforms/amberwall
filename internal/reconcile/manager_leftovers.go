package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Leftover is one earlier change that never reached the router (M5b spec
// §6.2), as the drift report carries it: the menu and row it is on, the
// operation that finishes it, and the review's sentence for it. Its
// properties stay in the store. A clear is spelled there with the marker, and
// the household reads the sentence.
type Leftover struct {
	Menu     string `json:"menu"`
	Ref      string `json:"ref"`
	Op       string `json:"op"`
	Sentence string `json:"sentence"`
}

// reRender is a version's choices rendered again by this Amberwall, for the
// leftovers pass (M5b spec §6.1).
type reRender struct {
	doc           *intent.Document
	stored, fresh *render.ResourceSet
	// recorded is true when fresh was rendered from the inputs the version
	// recorded. A version saved before M5b recorded none, and fresh used
	// today's.
	recorded bool
	// older is true when this Amberwall writes the version's choices
	// differently from the set the version stored. A version without inputs
	// is always older.
	older bool
}

// reRenderOf renders v's choices again, from the inputs v recorded and with
// today's secrets, which no version records. With recorded inputs it reads
// the two passwords and nothing else (M5c spec §5.4, B2): paramsFor would
// also need the host address and the lists, and can store an admin password,
// and the pass only looks. A version saved before M5b recorded no inputs, so
// its choices are rendered from today's, which paramsFor reads.
//
// An error names the step that failed, for instance a render that failed on
// an intent a later Validate refuses: the pass skips that check and logs it,
// and the drift check itself goes on.
func (m *Manager) reRenderOf(ctx context.Context, v store.Version) (reRender, error) {
	doc, err := intent.Load(v.Intent)
	if err != nil {
		return reRender{}, fmt.Errorf("the version's choices could not be read: %w", err)
	}
	stored, err := renderedOf(v)
	if err != nil {
		return reRender{}, fmt.Errorf("the configuration the version stored could not be read: %w", err)
	}
	in, err := inputsOf(v)
	if err != nil {
		return reRender{}, fmt.Errorf("the version's recorded inputs could not be read: %w", err)
	}
	var p render.Params
	if in != nil {
		if p, err = m.recordedParams(ctx, *in); err != nil {
			return reRender{}, err
		}
	} else if p, err = m.paramsFor(ctx, doc); err != nil {
		return reRender{}, fmt.Errorf("today's inputs could not be read: %w", err)
	}
	fresh, err := render.Render(doc, p)
	if err != nil {
		return reRender{}, fmt.Errorf("the version no longer renders: %w", err)
	}
	return reRender{doc: doc, stored: stored, fresh: fresh, recorded: in != nil,
		older: in == nil || Older(stored, fresh)}, nil
}

// recordedParams is the render parameters for a version that recorded its
// inputs: those inputs, with today's two passwords, which no version records.
// It reads the two secrets and nothing else, and it writes nothing. A missing
// one reads as empty: both are write-only properties, which Older and the
// stored leftovers leave out, so their values never change what the pass
// finds.
func (m *Manager) recordedParams(ctx context.Context, in render.Inputs) (render.Params, error) {
	s := m.cfg.Store.Settings
	routerPW, _, err := s.GetSecret(ctx, SettingRouterPassword)
	if err != nil {
		return render.Params{}, fmt.Errorf("the router password could not be read: %w", err)
	}
	adminPW, _, err := s.GetSecret(ctx, SettingAdminPassword)
	if err != nil {
		return render.Params{}, fmt.Errorf("the admin password could not be read: %w", err)
	}
	return in.Params(routerPW, adminPW), nil
}

// leftoversOf runs the leftovers pass (M5b spec §6.1–§6.3) over the router
// read the drift check has just made. A current version that is not older
// has none. ok is false when the version could not be rendered again: the
// pass is skipped, the log names the step that failed (M5c spec §5.4, B2),
// and the check leaves the stored leftovers as they were, as a failed check
// does.
//
// Each row's sentence is Describe's line for its operation, so it reads
// exactly as the review will. Its properties are stored without the
// write-only ones: an add carries the whole row, secrets and all, and the
// leftovers are not sealed.
func (m *Manager) leftoversOf(ctx context.Context, cur store.Version, live Live) ([]store.LeftoverRow, bool) {
	rr, err := m.reRenderOf(ctx, cur)
	if err != nil {
		slog.Warn("earlier changes were not looked for", "version", cur.ID, "err", err)
		return nil, false
	}
	if !rr.older {
		return nil, true
	}
	ops := Leftovers(live, rr.fresh, rr.stored, rr.recorded)
	lines := Describe(Plan{Ops: ops}, rr.doc)
	rows := make([]store.LeftoverRow, 0, len(ops))
	for i, op := range ops {
		menu, _ := render.MenuFor(op.Menu)
		props, _ := json.Marshal(dropWriteOnly(menu, op.Props))
		rows = append(rows, store.LeftoverRow{Menu: op.Menu, Ref: op.Ref, Op: string(op.Kind),
			Props: props, Sentence: lines[i].Text})
	}
	return rows, true
}

// currentIsOlder reports whether the current version was saved by an older
// Amberwall (M5b spec §6.1), for Run's check at startup. A router Amberwall
// does not manage has no version, and a version whose choices no longer
// render cannot be looked at, so neither is.
func (m *Manager) currentIsOlder(ctx context.Context) bool {
	_, cur, err := m.currentDoc(ctx)
	if err != nil {
		return false
	}
	rr, err := m.reRenderOf(ctx, cur)
	return err == nil && rr.older
}

// leftoversHash is the unfinished_changes dedupe key (M5b spec §6.4): SHA-256
// over the sorted identities of the leftovers, as DriftHash is config_drift's.
// A leftover's identity is its operation, menu and row. Its properties and
// sentence are not part of it.
func leftoversHash(rows []store.LeftoverRow) string {
	idents := make([]string, 0, len(rows))
	for _, r := range rows {
		idents = append(idents, r.Op+" "+r.Menu+"|"+r.Ref)
	}
	sort.Strings(idents)
	h := sha256.New()
	for _, id := range idents {
		fmt.Fprintln(h, id)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// updateLeftoversAlarm runs the unfinished_changes/unfinished_changes_cleared
// pair (M5b spec §6.4) as updateDriftAlarm runs config_drift's, with the
// lasting acknowledgement (M5c spec §5.1). prev and rows are the leftovers
// before and after this check. No leftovers retires every unfinished_changes
// alarm and, when one was still open, leaves an unfinished_changes_cleared
// event. Otherwise every unfinished_changes alarm under another key is
// retired, and one under the set's hash is raised unless it is already new
// or acknowledged. It counts every leftover and names the first three in the
// review's words.
func (m *Manager) updateLeftoversAlarm(ctx context.Context, at time.Time, prev, rows []store.LeftoverRow) error {
	prevHash, hash := leftoversHash(prev), leftoversHash(rows)
	if len(rows) == 0 {
		n, err := m.cfg.Store.Alarms.RetireExcept(ctx, "unfinished_changes", "")
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		return m.cfg.Store.Events.Append(ctx, "unfinished_changes_cleared", map[string]string{"hash": prevHash})
	}
	if _, err := m.cfg.Store.Alarms.RetireExcept(ctx, "unfinished_changes", hash); err != nil {
		return err
	}
	var sentences []string
	for _, r := range rows[:min(3, len(rows))] {
		sentences = append(sentences, r.Sentence)
	}
	payload := map[string]string{
		"count":   strconv.Itoa(len(rows)),
		"summary": strings.Join(sentences, "; "),
	}
	return m.raiseUnlessSeen(ctx, store.NewAlarm{Type: "unfinished_changes", DedupeKey: hash, At: at, Payload: payload})
}

// ErrDraftPending is Finish's refusal while a change is waiting for review
// (M5b spec §6.5): finishing would overwrite it. Applying that change
// finishes the earlier ones too, since every apply renders the whole
// document.
var ErrDraftPending = errors.New("reconcile: a change is waiting for review")

// Finish fills the draft with the current version's own choices (M5b spec
// §6.5), as Reassert does for Put back, so the household reviews and applies
// the earlier changes that never reached the router. It never removes
// additions. It refuses while an apply runs, as Reassert does, and while a
// change is waiting for review, which it would overwrite.
func (m *Manager) Finish(ctx context.Context, user string) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	// Reassert's gate (I3, P40) comes first: during an apply the applied
	// draft is still stored, and the household must hear that a change is
	// being applied, not that one is waiting for review.
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	// O1: the leftovers card compares the router with the current version.
	if err := m.comparesRouter(ctx); err != nil {
		return DraftInfo{}, err
	}
	_, pending, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	if pending {
		return DraftInfo{}, ErrDraftPending
	}
	_, cur, err := m.currentDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "finish", BaseVersion: cur.ID, Intent: cur.Intent}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}
