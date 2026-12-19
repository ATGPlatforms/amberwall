package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// SettingRemoveAdditions carries re-assert's "also remove additions" choice
// from the click to the apply: store.Draft has no options column, and the
// flag must survive the preview step in between. It is set/cleared by
// Reassert, cleared again once the draft is applied (finishApply) or
// discarded (DeleteDraft), so it can never leak into an unrelated draft.
const SettingRemoveAdditions = "draft.remove_additions"

// driftDebounceDefault is spec §6's 30 s: a check runs 30 s after the last
// "logged in" line, so one WinBox session produces one check, not twenty.
const driftDebounceDefault = 30 * time.Second

// Anyone on the LAN can send a line as the router (launch-safety spec S2),
// so account lines get a floor and a cap. accountCheckFloor is the least
// time between two checks that account lines start: each one reads every
// managed menu. loginDelayMax is the most a run of "logged in" lines can put
// a check off, from the first of them.
const (
	accountCheckFloor = time.Minute
	loginDelayMax     = 5 * time.Minute
)

// DriftReport is GET /drift and the "drift" SSE payload. Error is set only
// on the "drift" SSE event Run emits after a check that failed to complete
// (I6, whole-branch review): CheckedAt/Items/Ignores/Leftovers/Hash are then
// the unchanged, previously-stored report, never a synthetic clean one — a
// failed check must not look like a clean one just because nothing new was
// found. GET /drift itself (Manager.Drift) never sets it: the stored report
// has no notion of a failure, only the live event announcing one does.
//
// Leftovers are the earlier changes the last check found never reached the
// router (M5b spec §6.3). They are not drift: Hash, the config_drift alarm,
// the drift card and the audit never count them.
type DriftReport struct {
	CheckedAt time.Time   `json:"checkedAt"`
	Items     []DriftItem `json:"items"`
	Ignores   []Ignore    `json:"ignores"`
	Leftovers []Leftover  `json:"leftovers"`
	Hash      string      `json:"hash"`
	Error     string      `json:"error,omitempty"`
}

func (m *Manager) ignores(ctx context.Context) ([]Ignore, error) {
	rows, err := m.cfg.Store.Drift.Ignores(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Ignore, 0, len(rows))
	for _, r := range rows {
		out = append(out, Ignore{ID: r.ID, Menu: r.Menu, Key: r.Key, Fingerprint: r.Fingerprint, Note: r.Note})
	}
	return out, nil
}

// Drift returns the stored result of the last check.
func (m *Manager) Drift(ctx context.Context) (DriftReport, error) {
	rows, checkedAt, hash, err := m.cfg.Store.Drift.List(ctx)
	if err != nil {
		return DriftReport{}, err
	}
	rep := DriftReport{CheckedAt: checkedAt, Hash: hash, Items: []DriftItem{}, Leftovers: []Leftover{}}
	for _, r := range rows {
		item := DriftItem{Menu: r.Menu, Kind: DriftKind(r.Kind), Key: r.Key,
			Fingerprint: r.Fingerprint, Ignored: r.Ignored, Summary: r.Summary}
		_ = json.Unmarshal(r.Detail, &item.Live)
		rep.Items = append(rep.Items, item)
	}
	if rep.Ignores, err = m.ignores(ctx); err != nil {
		return DriftReport{}, err
	}
	left, err := m.cfg.Store.Leftovers.List(ctx)
	if err != nil {
		return DriftReport{}, err
	}
	for _, l := range left {
		rep.Leftovers = append(rep.Leftovers, Leftover{Menu: l.Menu, Ref: l.Ref, Op: l.Op, Sentence: l.Sentence})
	}
	return rep, nil
}

// CheckDrift runs the differ read-only against the current version, stores
// the result, and raises or closes the config_drift alarm (spec §6).
//
// It is a no-op while an apply is running (Task 20 review): an apply logs in
// over SSH for its safe-mode PTY, so an account syslog line — and therefore a
// debounced drift check — routinely arrives during every apply, and the
// pollers are paused for that same span while the router is mid-transaction.
// Reading the router here would race the write the apply is making, and any
// half-applied state it saw would be reported as drift against a version that
// has not even been recorded yet. It returns whatever Drift(ctx) already has
// stored, completely untouched: no router read, no alarm change.
func (m *Manager) CheckDrift(ctx context.Context) (DriftReport, error) {
	if m.ApplyState().Running {
		return m.Drift(ctx)
	}
	return m.checkDriftNow(ctx)
}

// withAdoptedCertificate is a copy of set in which www-ssl's /ip/service
// object serves name. set itself is left as it was.
func withAdoptedCertificate(set *render.ResourceSet, name string) *render.ResourceSet {
	out := &render.ResourceSet{Objects: slices.Clone(set.Objects)}
	for i, o := range out.Objects {
		if o.Menu == "/ip/service" && o.Target == amberwallService {
			props := make(map[string]string, len(o.Props)+1)
			maps.Copy(props, o.Props)
			props["certificate"] = name
			out.Objects[i].Props = props
		}
	}
	return out
}

// driftBaseline is the set a drift check and a review measure the router
// against: the current version's rendered set, with www-ssl's certificate as
// render.cert_name names it now. A set stored before the certificate was
// adopted still names the one it replaced, and measuring against it would
// report the adopted certificate as changed by hand on every check; once an
// apply has stored a set with the adopted name, the overlay changes nothing.
func (m *Manager) driftBaseline(ctx context.Context, cur store.Version) (*render.ResourceSet, error) {
	set, err := renderedOf(cur)
	if err != nil {
		return nil, err
	}
	name, err := storedCertName(ctx, m.cfg.Store.Settings)
	if err != nil {
		return nil, err
	}
	return withAdoptedCertificate(set, name), nil
}

// checkDriftNow is CheckDrift's real work, without the running-apply gate.
// finishApply calls this directly, never CheckDrift: by the time it runs, the
// router transaction itself (guard.Open .. Commit) has already finished — the
// Result is already decided — even though ApplyState().Running is not
// cleared until runApply's own deferred cleanup runs, strictly after
// finishApply returns (that ordering is deliberate: Running must clear
// exactly once, from exactly one place, however runApply exits, including a
// panic — see runApply's own comment). Gating this internal call the same way
// CheckDrift gates every other caller would make the one trigger Task 20
// exists to serve — spec §6's "after every apply" — permanently a no-op.
func (m *Manager) checkDriftNow(ctx context.Context) (DriftReport, error) {
	m.driftCheckMu.Lock()
	defer m.driftCheckMu.Unlock()
	// O1: a drift check compares the router with the current version, so it
	// refuses a router Amberwall does not manage.
	if err := m.comparesRouter(ctx); err != nil {
		return DriftReport{}, err
	}
	doc, cur, err := m.currentDoc(ctx)
	if err != nil {
		return DriftReport{}, err
	}
	set, err := m.driftBaseline(ctx, cur)
	if err != nil {
		return DriftReport{}, err
	}
	ignores, err := m.ignores(ctx)
	if err != nil {
		return DriftReport{}, err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return DriftReport{}, err
	}
	live, err := ReadLive(ctx, c, renderManaged())
	if err != nil {
		return DriftReport{}, err
	}
	plan := Diff(live, set, Options{Previous: set, Ignores: ignores})
	lines := Describe(Plan{Drift: plan.Drift}, doc)
	hash := DriftHash(plan.Drift)
	rows := make([]store.DriftRow, 0, len(plan.Drift))
	for i, d := range plan.Drift {
		detail, _ := json.Marshal(d.Live)
		summary := ""
		if i < len(lines) {
			summary = lines[i].Text
		}
		rows = append(rows, store.DriftRow{Menu: d.Menu, Kind: string(d.Kind), Key: d.Key,
			Fingerprint: d.Fingerprint, Summary: summary, Detail: detail, Ignored: d.Ignored})
	}
	now := m.cfg.Now()
	_, _, prevHash, err := m.cfg.Store.Drift.List(ctx)
	if err != nil {
		return DriftReport{}, err
	}
	if err := m.cfg.Store.Drift.Replace(ctx, now, hash, rows); err != nil {
		return DriftReport{}, err
	}
	if err := m.updateDriftAlarm(ctx, now, prevHash, hash, rows); err != nil {
		return DriftReport{}, err
	}
	// The leftovers pass reads the same router read (M5b spec §6.1). A pass
	// that could not run leaves the stored leftovers, and their alarm, as they
	// were.
	if left, ok := m.leftoversOf(ctx, cur, live); ok {
		prev, err := m.cfg.Store.Leftovers.List(ctx)
		if err != nil {
			return DriftReport{}, err
		}
		if err := m.cfg.Store.Leftovers.Replace(ctx, left); err != nil {
			return DriftReport{}, err
		}
		if err := m.updateLeftoversAlarm(ctx, now, prev, left); err != nil {
			return DriftReport{}, err
		}
	}
	rep, err := m.Drift(ctx)
	if err != nil {
		return DriftReport{}, err
	}
	m.emit(Event{Name: "drift", Data: rep})
	return rep, nil
}

// updateDriftAlarm runs the config_drift/drift_cleared paired state machine
// (spec §6, the same paired semantics M1 adopted for WAN and presence), with
// the lasting acknowledgement (M5c spec §5.1). A clean set (open == 0)
// retires every config_drift alarm and, when one was still open, leaves a
// drift_cleared event. A non-empty set retires every config_drift alarm
// under another key, then raises one under hash unless it is already new or
// acknowledged. So an acknowledged drift stays quiet until it changes, and an
// alarm a failed check left open under an older key (M2) is closed by the
// next. prevHash/hash are the dedupe key before and after this update; rows
// carry the freshly recomputed Ignored flags the caller already persisted.
//
// Shared between checkDriftNow (a real, router-read check) and
// applyIgnoresToStoredReport (an ignore/un-ignore, Task 20 review, defect 1)
// — the state machine itself does not care which produced the rows, only
// what is now open.
func (m *Manager) updateDriftAlarm(ctx context.Context, at time.Time, prevHash, hash string, rows []store.DriftRow) error {
	open := 0
	for _, r := range rows {
		if !r.Ignored {
			open++
		}
	}
	switch open {
	case 0:
		if prevHash == "" {
			return nil
		}
		n, err := m.cfg.Store.Alarms.RetireExcept(ctx, "config_drift", "")
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		return m.cfg.Store.Events.Append(ctx, "drift_cleared", map[string]string{"hash": prevHash})
	default:
		if _, err := m.cfg.Store.Alarms.RetireExcept(ctx, "config_drift", hash); err != nil {
			return err
		}
		summaries := []string{}
		for _, r := range rows {
			if !r.Ignored && len(summaries) < 3 {
				summaries = append(summaries, r.Summary)
			}
		}
		payload := map[string]string{
			"count":   strconv.Itoa(open),
			"summary": strings.Join(summaries, "; "),
		}
		return m.raiseUnlessSeen(ctx, store.NewAlarm{Type: "config_drift", DedupeKey: hash, At: at, Payload: payload})
	}
}

// Reassert fills the draft with the current version's own intent so the
// ordinary pipeline can put the router back (spec §6).
func (m *Manager) Reassert(ctx context.Context, user string, removeAdditions bool) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	// I3, whole-branch review: the draft is frozen while an APPLY runs (see
	// PutDraft's doc comment in manager.go) — without this, a re-assert
	// drafted mid-apply keeps its draft row but loses
	// draft.remove_additions the instant that unrelated apply's finishApply
	// clears the setting, silently turning "also remove anything that was
	// added" into "leave the additions alone". A list sync clears no
	// setting and touches no draft, so it does not freeze this (P40).
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	// O1: putting the router back compares it with the current version.
	if err := m.comparesRouter(ctx); err != nil {
		return DraftInfo{}, err
	}
	_, cur, err := m.currentDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "reassert", BaseVersion: cur.ID, Intent: cur.Intent}, removeAdditions); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// IgnoreDrift whitelists one item until it changes again, and immediately
// re-marks the stored report and the alarm to match (applyIgnoresToStoredReport).
//
// The API handler validates a well-formed request itself and answers 400
// with a plain sentence before ever calling this (Task 20 review) — a bare
// manager error must never reach an HTTP caller as the client-facing
// message. This check is kept only as a defensive fallback for any other
// caller, wrapped in ErrInvalidIntent so a caller that does reach
// reconcileError still maps to 400, without a bare "reconcile: " prefix.
func (m *Manager) IgnoreDrift(ctx context.Context, menu, key, fingerprint, note string) (int64, error) {
	if menu == "" || (key == "" && fingerprint == "") {
		return 0, fmt.Errorf("%w: choose what to ignore: a menu and either a key or a fingerprint", ErrInvalidIntent)
	}
	id, err := m.cfg.Store.Drift.AddIgnore(ctx, store.DriftIgnore{Menu: menu, Key: key,
		Fingerprint: fingerprint, Note: note, At: m.cfg.Now()})
	if err != nil {
		return 0, err
	}
	if err := m.applyIgnoresToStoredReport(ctx); err != nil {
		return 0, err
	}
	return id, nil
}

// UnignoreDrift removes an ignore, and immediately re-marks the stored
// report and the alarm to match (applyIgnoresToStoredReport).
func (m *Manager) UnignoreDrift(ctx context.Context, id int64) error {
	if err := m.cfg.Store.Drift.DeleteIgnore(ctx, id); err != nil {
		return err
	}
	return m.applyIgnoresToStoredReport(ctx)
}

// applyIgnoresToStoredReport re-marks every stored drift row's Ignored flag
// against the current ignore list, recomputes the alarm-dedupe hash over the
// non-ignored items, and runs the same alarm state machine checkDriftNow
// does — entirely from what is already stored, with no router read (Task 20
// review, defect 1). Ignoring or un-ignoring an item is a purely local
// decision (spec §6): the web UI only ever GETs /drift, it never re-runs
// CheckDrift, so without this the stored report and the open config_drift
// alarm would silently stay stale — showing the item as still "changed", and
// keeping the alarm open — until some unrelated trigger (worst case the
// daily schedule, up to 24 h later) happened to run a real check.
//
// checkedAt is deliberately left exactly as it was (re-supplied to Replace
// unchanged): this is not a new read of the router, so it must not look like
// one. Recomputing every row against the whole ignore list, rather than
// patching just the one identity IgnoreDrift/UnignoreDrift was called with,
// sidesteps a real edge case: a tagged item's Fingerprint is always populated
// too (Diff sets it regardless of Kind), so a fingerprint-only ignore could
// coincidentally also match a *different* tagged item's identity — reusing
// the differ's own ignored() predicate over the full list is the only way to
// get that right in every case, the same way Diff itself does.
func (m *Manager) applyIgnoresToStoredReport(ctx context.Context) error {
	m.driftCheckMu.Lock()
	defer m.driftCheckMu.Unlock()
	rows, checkedAt, prevHash, err := m.cfg.Store.Drift.List(ctx)
	if err != nil {
		return err
	}
	ignores, err := m.ignores(ctx)
	if err != nil {
		return err
	}
	items := make([]DriftItem, len(rows))
	for i, r := range rows {
		items[i] = DriftItem{Menu: r.Menu, Kind: DriftKind(r.Kind), Key: r.Key, Fingerprint: r.Fingerprint}
		items[i].Ignored = ignored(ignores, items[i])
		rows[i].Ignored = items[i].Ignored
	}
	hash := DriftHash(items)
	if err := m.cfg.Store.Drift.Replace(ctx, checkedAt, hash, rows); err != nil {
		return err
	}
	if err := m.updateDriftAlarm(ctx, checkedAt, prevHash, hash, rows); err != nil {
		return err
	}
	rep, err := m.Drift(ctx)
	if err != nil {
		return err
	}
	m.emit(Event{Name: "drift", Data: rep})
	return nil
}

// NoteAccountEvent is called by serve for every account syslog line. A login
// schedules a check driftDebounce (spec §6: 30 s) after the last one, so a
// single WinBox session produces one check, not twenty, but never more than
// loginDelayMax after the first login since the last check; the matching
// logout schedules an immediate one. Either way the check waits until
// accountCheckFloor has passed since the last one account lines started
// (launch-safety spec S2). at is the line's arrival time, and it is not
// read: the due time is measured on driftClock, a seam separate from cfg.Now
// (Task 20 review). Tests elsewhere in this package freeze cfg.Now for
// deterministic version timestamps (helpers_test.go's testManager); if the
// debounce were measured against that same frozen clock, Run could never
// observe it elapsing.
func (m *Manager) NoteAccountEvent(_ context.Context, event string, _ time.Time) {
	m.driftMu.Lock()
	now := m.clock()
	var due time.Time
	switch event {
	case "router_login":
		if m.firstPendingLogin.IsZero() {
			m.firstPendingLogin = now
		}
		due = now.Add(m.debounce())
		if latest := m.firstPendingLogin.Add(loginDelayMax); due.After(latest) {
			due = latest
		}
	case "router_logout":
		due = now
	default:
		m.driftMu.Unlock()
		return
	}
	if floor := m.lastAccountCheck.Add(accountCheckFloor); due.Before(floor) {
		due = floor
	}
	m.driftDueAt = due
	m.driftMu.Unlock()
	select {
	case m.driftPoke <- struct{}{}:
	default:
	}
}

// CheckDriftSoon asks Run for a drift check now, or once accountCheckFloor
// has passed since the last check account lines started, as a "logged out"
// line does. serve calls it when the router check adopts the certificate
// www-ssl serves (AdoptCertName): a check measured against the name before
// found www-ssl changed by hand, and that item would otherwise stay until
// the daily check.
func (m *Manager) CheckDriftSoon() {
	m.driftMu.Lock()
	due := m.clock()
	if floor := m.lastAccountCheck.Add(accountCheckFloor); due.Before(floor) {
		due = floor
	}
	m.driftDueAt = due
	m.driftMu.Unlock()
	select {
	case m.driftPoke <- struct{}{}:
	default:
	}
}

// clock is the driftClock seam, defended against a Manager somehow built
// without NewManager (there should be none in practice, but a nil func value
// here must never panic).
func (m *Manager) clock() time.Time {
	if m.driftClock != nil {
		return m.driftClock()
	}
	return time.Now()
}

func (m *Manager) debounce() time.Duration {
	if m.driftDebounce > 0 {
		return m.driftDebounce
	}
	return driftDebounceDefault
}

// takeAccountCheck reports whether the check account lines asked for is due
// on driftClock. When it is, it clears it, and the floor's minute and the
// next run of logins start from now. Run asks on every wake-up.
func (m *Manager) takeAccountCheck() bool {
	m.driftMu.Lock()
	defer m.driftMu.Unlock()
	now := m.clock()
	if m.driftDueAt.IsZero() || now.Before(m.driftDueAt) {
		return false
	}
	m.driftDueAt, m.firstPendingLogin, m.lastAccountCheck = time.Time{}, time.Time{}, now
	return true
}

// dueDaily reports whether the daily check is due at now given the last run.
func (m *Manager) dueDaily(now, last time.Time) bool {
	hh, mm, ok := parseHHMM(m.cfg.DailyAt)
	if !ok {
		return false
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
	if now.Before(today) {
		return false
	}
	return last.Before(today)
}

func parseHHMM(s string) (int, int, bool) {
	h, m, found := strings.Cut(s, ":")
	if !found {
		return 0, 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, 0, false
	}
	return hh, mm, true
}

// Run drives the daily schedule and the syslog debounce until ctx ends.
//
// The debounce due-time (driftDueAt) is checked on every wake-up, tick or
// poke alike, against driftClock. The daily schedule is checked only on a
// tick, never on a poke (Task 20 review, the corollary of moving the
// debounce to driftClock): dueDaily compares against cfg.Now, which the
// package's tests routinely freeze at a fixed time of day for deterministic
// version timestamps (helpers_test.go's testManager) — with lastDaily
// starting at its zero value, that frozen "now" reads as perpetually due,
// so checking it on the very first NoteAccountEvent poke would fire a daily
// check immediately and race the debounce this same method exists to prove.
// A tick fires every second regardless, so gating dueDaily on it costs at
// most one second of latency in production and changes nothing about when a
// real deployment's daily check actually runs.
//
// A tick also checks whether Amberwall's own address has moved, once every
// hostAddressCheckEvery (checkHostAddress).
func (m *Manager) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastDaily time.Time
	lastHost := m.clock()
	// runCheck's failure path emits whatever is already stored — untouched —
	// with Error set, rather than a synthetic empty-but-clean report (I6,
	// whole-branch review): the stored report and the config_drift alarm are
	// deliberately left alone on a failed check (checkDriftNow's own
	// contract), and the SSE payload must say so rather than imply "the
	// router matches" moments after failing to read it. If even the stored
	// report cannot be read, there is nothing trustworthy to emit at all —
	// leave whatever the UI already has rather than replace it with a
	// second, unrelated failure.
	runCheck := func() {
		_, err := m.CheckDrift(ctx)
		if err == nil || errorsIsNotManaged(err) {
			return
		}
		rep, derr := m.Drift(ctx)
		if derr != nil {
			return
		}
		rep.Error = err.Error()
		m.emit(Event{Name: "drift", Data: rep})
	}
	// A version an older Amberwall saved gets its first check straight away
	// (M5b spec §6.1): its leftovers must not wait for a login, or a day for
	// the daily check. One this Amberwall saved waits, as it always has.
	if m.currentIsOlder(ctx) {
		runCheck()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.driftPoke:
			if m.takeAccountCheck() {
				runCheck()
			}
		case <-m.listPoke:
			if err := m.SyncLists(ctx); err != nil && ctx.Err() == nil &&
				!errors.Is(err, ErrApplyInProgress) && !errorsIsNotManaged(err) {
				slog.Error("the router's lists could not be updated", "err", err)
			}
		case <-tick.C:
			now := m.cfg.Now()
			due := m.takeAccountCheck()
			daily := false
			if !due && m.dueDaily(now, lastDaily) {
				due, lastDaily, daily = true, now, true
			}
			if due {
				runCheck()
				if daily {
					// The audit runs after the daily drift check (design §6,
					// ruling R37): two of its items read the drift result, so
					// running it first would report yesterday's firewall. It
					// is paired only with the *daily* trigger here, not the
					// syslog-debounced one above — spec §6 schedules a check
					// after an apply and daily, not on every login-driven
					// drift check.
					m.dailyAudit(ctx)
				}
			}
			if at := m.clock(); at.Sub(lastHost) >= hostAddressCheckEvery {
				lastHost = at
				m.checkHostAddress(ctx)
			}
		}
	}
}

// dailyAudit runs the daily security check and says why it failed, unless
// there was nothing to say.
func (m *Manager) dailyAudit(ctx context.Context) {
	switch _, err := m.Audit(ctx); {
	case errors.Is(err, ErrApplyInProgress):
		// A change was running, so the audit refused rather
		// than describe a half-changed router — and that apply
		// ends with an audit of its own. Nothing to say.
	case errorsIsNotManaged(err):
		// No router of Amberwall's to check: before a take-over, or with
		// another router connected (comparesRouter reads that as not
		// managed). The drift check just before keeps quiet for the same
		// reason, and Maintain's banner says when another router is connected.
	case err != nil:
		slog.Warn("daily security check failed", "err", err)
	}
}
