package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// intentDocForProbe is an alias used only to keep the probe seam's signature
// readable; it is the same document the plan was rendered from.
type intentDocForProbe = intent.Document

// draftPlan is everything Preview and StartApply both need: the draft
// rendered, read against the router, diffed, predicted and given a guard.
//
// The last three fields let a plan come from somewhere other than the draft
// table (plan decision P13, the audit's maintenance-kind fixes). Everything
// downstream of buildDraftPlan already works on the plan alone, which is what
// makes StartMaintenance a seam rather than a second write pipeline.
type draftPlan struct {
	doc *intent.Document
	set *render.ResourceSet
	// inputs are the render parameters set was rendered with, which the
	// version records (M5b spec §6.1). Nil records none: startMaintenance
	// records the current version's own set, and so its inputs, and a version
	// saved before M5b has none.
	inputs   *render.Inputs
	live     Live
	plan     Plan
	source   string
	findings []Finding
	guard    GuardKind
	refusal  string
	summary  []string // when set, used instead of Summary(Describe(...))
	noDraft  bool     // true when there is no draft row to delete on success
	// draft is the pending change this plan was built from, and
	// re-assert's choice beside it, as buildDraftPlan read them together
	// under the draft lock (pendingChange). finishApply clears the pending
	// change only while it is still this one, choice and all (M5c spec
	// §5.5, ⚑5).
	draft draftRead
	// flip, when set, is an instant change's own mutate (manager_pause.go).
	// When the apply succeeds, finishApply runs it against the pending
	// change, under the draft lock and before the drift check (spec §4.3,
	// D5; M5c spec §5.5), so applying that change later cannot silently
	// undo this one.
	flip func(*intent.Document) error
	// afterApply, when set, runs inside finishApply once the outcome is
	// known, and returns whatever needs saying about it. It is how an
	// instant change's caller hangs its own work off an apply that is
	// otherwise finished with that caller: StartInstant returns the moment
	// the goroutine is launched, so there is nowhere else that work could
	// run. It is called for a FAILED apply too — Task 10's pause row has to
	// be taken away again when the apply it justified never committed (spec
	// §12) — which is why it takes the outcome rather than being called only
	// on success. It runs after the drift check, with no lock held: a
	// pause's connection flush reads the router.
	afterApply func(ctx context.Context, ok bool) []Warning
	// certPin, when set, names the certificate this plan's operations pointed
	// /ip/service www-ssl at. Replacing that certificate invalidates the
	// fingerprint Amberwall's own REST session is pinned to, so between the
	// last operation and the probe the name is stored (SettingCertName, so
	// the next render keeps pointing at it rather than setting www-ssl back)
	// and the fingerprint re-learned through Config.RepinREST. Doing it there
	// and not in finishApply is deliberate: every read after the ops — the
	// probe, the version's /export, the post-apply drift check — goes over
	// the connection the ops just re-keyed.
	certPin string

	// hostIP is the address Amberwall's own address changed to at this
	// review (hostAddress, launch-safety spec T4), and "" when it did not
	// change. The plan carries it; finishApply records it in render.host_ip
	// only when the apply succeeds (⚑).
	hostIP string
}

// ResetDeviceMode forgets the cached device-mode. Exported so
// cmd/amberwalld's routerManager can call it whenever the router connection
// changes (Connect and a confirmed re-pin rebuild the client with a fresh
// dial — fix round 1, item 2), so a re-pinned device's mode is read again, not
// carried over from before; tests use it the same way. It also moves the
// generation, so a read already under way when the connection changed
// answers its own caller but is not cached (M5c spec §5.4, B4).
func (m *Manager) ResetDeviceMode() {
	m.mu.Lock()
	m.deviceMode, m.deviceModeKnown = nil, false
	m.deviceModeGen++
	m.mu.Unlock()
}

// deviceModeOf reads /system/device-mode once and caches it: it decides
// whether the scheduler fallback guard is available at all (spec §4.1). Both
// "mode" and "scheduler" are requested, not "mode" alone, so
// SchedulerAvailable can read the same two-key rule the audit's own
// unrestricted read of this menu already sees.
//
// nil comes back by two routes, and both mean "could not be confirmed"
// rather than "available" (decision 13, 2026-09-11). A menu that is not there
// at all — the CHR answers 404, routeros.IsNotFound — is cached, because
// asking again would answer the same way for ever. A read that failed for any
// other reason is not cached, because the next apply may well get an answer.
// SchedulerAvailable fails closed on both, so a plan past MaxSafeModeOps
// refuses without --force instead of running behind a guard nobody has
// confirmed exists: a transient error then costs a retry, where the other
// reading costs a router.
func (m *Manager) deviceModeOf(ctx context.Context, c routeros.Client) routeros.Object {
	m.mu.Lock()
	if m.deviceModeKnown {
		mode := m.deviceMode
		m.mu.Unlock()
		return mode
	}
	gen := m.deviceModeGen
	m.mu.Unlock()
	var mode routeros.Object
	if rows, err := c.Print(ctx, "system/device-mode", &routeros.PrintOptions{PropList: []string{"mode", "scheduler"}}); err == nil && len(rows) > 0 {
		mode = rows[0]
	} else if err != nil && !routeros.IsNotFound(err) {
		return nil // could not be confirmed, and not cached: the next read may answer
	}
	if m.deviceModeReadBlock != nil {
		m.deviceModeReadBlock()
	}
	// A reset while the router was answering means this answer came over
	// the connection the reset replaced (M5c spec §5.4, B4). It still
	// answers this caller, whose plan was read over that same connection,
	// but it is not cached: the next read asks the router again.
	m.mu.Lock()
	if m.deviceModeGen == gen {
		m.deviceMode, m.deviceModeKnown = mode, true
	}
	m.mu.Unlock()
	return mode
}

// buildDraftPlan renders the draft, reads the router, diffs, predicts and
// picks a guard. It touches nothing on the router. It holds the draft lock
// only while it reads the pending change and its choice (pendingChange),
// and lets it go before it reads the router (M5c spec §5.5, R6).
func (m *Manager) buildDraftPlan(ctx context.Context, force bool) (draftPlan, error) {
	d, err := m.pendingChange(ctx)
	if err != nil {
		return draftPlan{}, err
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		return draftPlan{}, err
	}
	var prev *render.ResourceSet
	if cur, ok, err := m.cfg.Store.Versions.Current(ctx); err != nil {
		return draftPlan{}, err
	} else if ok {
		// Read as the drift check reads it (driftBaseline), with www-ssl on
		// the certificate render.cert_name names now: the drift a review
		// shows is measured against it.
		if prev, err = m.driftBaseline(ctx, cur); err != nil {
			return draftPlan{}, err
		}
	}
	// Ignores ride along with re-assert's choice (pendingChange): an item the
	// user told Amberwall to leave alone must survive "also remove anything
	// that was added" exactly as it survives an ordinary drift check; without
	// them here, RemoveUntagged would strip every untagged row
	// unconditionally, ignore list or not.
	ignores, err := m.ignores(ctx)
	if err != nil {
		return draftPlan{}, err
	}
	params, err := m.paramsFor(ctx, doc)
	if err != nil {
		return draftPlan{}, err
	}
	// Amberwall's own address, read again at every review (launch-safety
	// spec T4). The plan renders with the address the router sees now, and
	// the version records it (Inputs, below). render.host_ip keeps the
	// address the router was last given until an apply carrying this one
	// succeeds (finishApply).
	recorded := params.HostIP
	addr, fresh := m.hostAddress(ctx)
	params.HostIP = addr
	set, live, plan, err := m.planWith(ctx, doc, params, prev, Options{RemoveUntagged: d.removeAdditions, Ignores: ignores})
	if err != nil {
		return draftPlan{}, err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return draftPlan{}, err
	}
	// Amberwall's own log action is on no menu Diff walks, so the review
	// compares it with this set, which renders the address the router sees
	// now, and carries the one set that points it back at Amberwall. It is
	// added before the plan is sized, so it counts toward the guard.
	plan.Ops = append(plan.Ops, logTargetOps(ctx, c, set)...)
	inputs := params.Inputs()
	dp := draftPlan{doc: doc, set: set, inputs: &inputs, live: live, plan: plan, source: d.Source, draft: d}
	hostIPWas := ""
	if addr != recorded {
		dp.hostIP, hostIPWas = addr, recorded
	}
	size := plan.OpCount()
	if m.planSizeOverride > 0 {
		size = m.planSizeOverride // test seam for the 80-op gate
	}
	kind, gerr := SelectGuard(size, SchedulerAvailable(m.deviceModeOf(ctx, c)), force)
	if gerr != nil {
		dp.refusal = "too large for a protected apply: " + tooLargeMessage(size)
	}
	dp.guard = kind
	// The review judges exactly as the forced apply will (M5c spec §4.1). A
	// plan SelectGuard refuses can only go ahead forced, and forced it runs
	// unguarded (GuardNone), so its findings are judged as an unguarded
	// apply's here too: a promoted rule the review showed as "Check this"
	// would otherwise refuse the moment the household forced it.
	strict := kind == GuardNone || gerr != nil
	// router-address (M5c spec §4.3) needs the address Amberwall dials the
	// router at. A failed read leaves it empty, and an empty one never blocks:
	// a read that fails is "unknown", never a failed review (§4.4).
	routerHost, _, _ := m.cfg.Store.Settings.Get(ctx, "router.host")
	// The Wi-Fi warnings name the devices seen there lately (M5c spec §4.5).
	// A failed read names nobody; it never fails the review (§4.4).
	stations, err := m.stationsSeen(ctx, live)
	if err != nil {
		slog.Warn("the devices on Wi-Fi could not be read; the review names nobody under its warnings", "err", err)
	}
	// Where the Amberwall computer is attached, and the devices behind the
	// router's ports (M5c spec §4.3-§4.5). The one router read this makes is
	// the bridge host table, and only for a change that adds or removes a
	// network port. What cannot be read is unknown, and an unknown attachment
	// never blocks (§4.4).
	host, wired, err := m.attachments(ctx, c, live, plan, params.HostIP)
	if err != nil {
		slog.Warn("where the Amberwall computer is attached could not be read in full; the review does not block on what it could not read", "err", err)
	}
	dp.findings = Predict(PredictInput{Doc: doc, Desired: set, Live: live, Plan: plan,
		HostIP: params.HostIP, HostIPWas: hostIPWas, HostIPUnread: !fresh,
		RouterHost: routerHost, Strict: strict, Stations: stations, Host: host, Wired: wired})
	return dp, nil
}

// pendingChange reads the pending change, and re-assert's "also remove
// additions" choice beside it, together under the draft lock (M5c spec
// §5.5). The choice rides in settings, not in the draft's row, so a save
// that landed between the two reads would pair this change with the save's
// choice: a re-assert that left the additions alone would remove them, and
// one that asked to remove them would keep them. The lock is let go before
// the plan reads the router (R6).
func (m *Manager) pendingChange(ctx context.Context) (draftRead, error) {
	unlock := m.lockDraft()
	defer unlock()
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil {
		return draftRead{}, err
	}
	if !ok {
		return draftRead{}, ErrNoDraft
	}
	if m.draftReadBlock != nil {
		m.draftReadBlock()
	}
	// A choice that cannot be read removes nothing, as it always has.
	removeAdditions, _ := m.removeAdditionsOf(ctx, d)
	return draftRead{Draft: d, removeAdditions: removeAdditions}, nil
}

// removeAdditionsOf reads re-assert's "also remove additions" choice for
// d. It rides in settings (SettingRemoveAdditions's own doc comment):
// store.Draft has no options column, so it has to ride along somewhere
// between the click and the plan.
//
// The Source == "reassert" check is belt and braces (Task 20 review,
// defect 4): putDraft already clears the setting for every non-reassert
// draft write, so in the ordinary case it is never "1" here for anything
// else — but honouring it only for the draft it was actually written for
// costs nothing and closes the gap for good, rather than relying solely on
// every future draft-writing call site remembering to clear it.
func (m *Manager) removeAdditionsOf(ctx context.Context, d store.Draft) (bool, error) {
	if d.Source != "reassert" {
		return false, nil
	}
	v, _, err := m.cfg.Store.Settings.Get(ctx, SettingRemoveAdditions)
	if err != nil {
		return false, err
	}
	return v == "1", nil
}

// Preview is what the user confirms (spec §4, "Preview contents").
func (m *Manager) Preview(ctx context.Context) (Preview, error) {
	// O1: a preview compares the router with the pending change, so it
	// refuses a router Amberwall does not manage, as StartApply does.
	if err := m.ownsRouterForPending(ctx); err != nil {
		return Preview{}, err
	}
	dp, err := m.buildDraftPlan(ctx, false)
	if err != nil {
		return Preview{}, err
	}
	p := buildPreview(dp.plan, dp.doc, dp.live.Hash(), dp.findings)
	// The cache line is appended after the op lines rather than woven among
	// them: it does not describe a single operation, and the first len(Ops)
	// lines are the ones the UI pairs with Ops (buildPreview).
	if line, warning, ok := cacheSizeNote(dp.plan); ok {
		p.Lines = append(p.Lines, line)
		if warning != nil {
			p.Findings = append(p.Findings, *warning)
		}
	}
	p.Guard = dp.guard
	p.Refused = dp.refusal
	if dp.guard != "" {
		p.GuardText = m.newGuard(dp.guard, 0).Describe()
	}
	return p, nil
}

// StartApply validates the request, takes the apply lock and runs the
// pipeline in the background; progress arrives on Events() and ApplyState.
func (m *Manager) StartApply(ctx context.Context, user, liveHash string, force bool) error {
	// Fail fast on a second concurrent apply without a router round-trip; the
	// authoritative check is the atomic one further down (this is purely an
	// optimisation for the common case, not a substitute for it).
	if err := m.applyBusy(); err != nil {
		return err
	}
	// O1: only the router Amberwall manages is written to, or the router
	// Adopt is converging (ownsRouterForPending).
	if err := m.ownsRouterForPending(ctx); err != nil {
		return err
	}
	// Pending-restore preflight (fix round 1, item 1): guard-agnostic and
	// synchronous, before a guard is even chosen and before the pollers are
	// touched. A restore armed by an earlier, aborted apply must block every
	// new apply — including a retry that now fits under the safe-mode gate,
	// which would otherwise commit right before that old restore reboots the
	// router back to it, silently discarding the commit. force never bypasses
	// this: it is unrelated to the size gate force exists for, and the
	// restore is already armed on the router regardless of what Amberwall
	// does next.
	c, err := m.cfg.Client()
	if err != nil {
		return err
	}
	if pending, perr := RestorePending(ctx, c); perr != nil {
		return perr
	} else if pending {
		return ErrRestorePending
	}
	dp, err := m.buildDraftPlan(ctx, force)
	if err != nil {
		return err
	}
	if dp.refusal != "" && !force {
		return fmt.Errorf("%w: %s", ErrTooLarge, tooLargeMessage(dp.plan.OpCount()))
	}
	if HasFatal(dp.findings) {
		return fmt.Errorf("%w: %s", ErrFatalFinding, firstFatal(dp.findings))
	}
	// Stale-preview check (spec §4.3): re-read and compare before anything is
	// written, so an edit made in WinBox while the preview was on screen
	// cannot be silently overwritten. An empty liveHash (no Preview call in
	// front of this StartApply) skips the check rather than always failing it.
	if liveHash != "" && liveHash != dp.live.Hash() {
		return ErrStaleHash
	}
	m.mu.Lock()
	if m.state.Running {
		err := ErrApplyInProgress
		if m.state.Progress.Phase == "lists" {
			err = ErrListsSyncing
		}
		m.mu.Unlock()
		return err
	}
	m.state = ApplyState{Running: true, StartedAt: m.cfg.Now(), Progress: Progress{Phase: "started"}}
	m.mu.Unlock()
	// ApplyStarted, before the go — not inside runApply itself (M6,
	// whole-branch review): called here, synchronously, in this goroutine,
	// so a caller using it as a WaitGroup's Add(1) cannot have its Wait
	// return before this apply is even counted.
	if m.cfg.ApplyStarted != nil {
		m.cfg.ApplyStarted()
	}
	// context.WithoutCancel: the apply must outlive the request that started
	// it (StartApply returns immediately; the caller polls ApplyState), but it
	// still carries whatever values ctx has. Apply's own ApplyBound timeout is
	// what actually bounds it.
	go m.runApply(context.WithoutCancel(ctx), user, dp)
	return nil
}

// HoldApply takes the apply lock on behalf of a caller outside this package —
// internal/takeover, which holds it from the reset until the audit so a
// take-over and an apply can never overlap (plan decision P1) — and, as of
// M3b, the list sync (spec §5). It is the same check-and-set StartApply
// performs, and it fires the same ApplyStarted / ApplyFinished callbacks, so
// serve's shutdown already waits for a running take-over exactly as it waits
// for a running apply.
//
// message is what GET /apply/current reports while the lock is held. It is a
// parameter rather than a constant because the two holders are doing visibly
// different things: "setting the router up from scratch" and "updating the
// router's lists", and a sync that borrowed the take-over's sentence would
// tell a household its router was being rebuilt.
//
// It is deliberately absent from internal/api's Reconciler interface: the API
// never holds the lock itself, cmd/amberwalld wires the concrete
// *reconcile.Manager into takeover.Config, and widening the interface out of
// symmetry would only make every API test fake carry a method nothing calls.
//
// The returned release takes the outcome to record. A take-over is not an
// apply — there is no plan, no guard and no op list — but it holds this lock,
// and ApplyState is what GET /apply/current answers with, so a release that
// only cleared Running would leave every client reading "an apply started and
// never finished" for the rest of the process's life. Recording the holder's
// own result is what makes that answer honest, and it is the holder that knows
// whether the router ended up healthy.
//
// It is idempotent, and the first outcome is the one that stands: the job
// defers it and also calls it on its own error paths. The order — the result,
// then ApplyFinished, then Running — is runApply's own (a caller polling
// Running as a completion signal must never see it clear before the shutdown
// hook has run), and ApplyFinished is called with m.mu released so a hook that
// reads ApplyState cannot deadlock against it.
func (m *Manager) HoldApply(message string) (func(Result), error) {
	return m.holdApply(message, "started")
}

// holdApply is HoldApply with the progress phase as well, so the sync can
// report Phase "lists" from the instant it takes the lock rather than a tick
// later — which is what StartApply reads to tell ErrListsSyncing from
// ErrApplyInProgress.
//
// A sync's hold also RESTORES what it displaced (fix round 1, F5). GET
// /apply/current is how every client answers "what did the last change to my
// router do", and a sync is not a change to the router's configuration: it
// has no plan, no guard, no ops and no version. A sync that recorded its own
// Result there would overwrite the last real apply's outcome four times a day
// — a household that came back an hour after a failed apply would find the
// failure gone and a bare success in its place. The sync's own outcome lives
// on router_lists, on the "protect" event and on the Threats card, which is
// where a household looks for it.
func (m *Manager) holdApply(message, phase string) (func(Result), error) {
	m.mu.Lock()
	if m.state.Running {
		err := ErrApplyInProgress
		if m.state.Progress.Phase == "lists" {
			err = ErrListsSyncing
		}
		m.mu.Unlock()
		return nil, err
	}
	prev := m.state // what GET /apply/current answered a moment ago
	m.state = ApplyState{Running: true, StartedAt: m.cfg.Now(),
		Progress: Progress{Phase: phase, Message: message}}
	m.mu.Unlock()
	if m.cfg.ApplyStarted != nil {
		m.cfg.ApplyStarted()
	}
	var once sync.Once
	return func(res Result) {
		once.Do(func() {
			var restored Progress
			m.mu.Lock()
			if phase == "lists" {
				// Put back the last real apply's version, progress and
				// result. The sync reported Progress{Phase: "lists"} on its
				// way through, which every client saw on the "apply" kind;
				// restoring the previous progress and emitting it below is
				// what tells them the span is over, and it is exactly what a
				// page reload would have shown all along.
				m.state = prev
				m.state.Running = true // cleared below, in runApply's own order
				restored = m.state.Progress
				// Marked on the copy that goes out, and only there: a client
				// must not read the last apply's outcome as a change that
				// just ended, and GET /apply/current answers as it always has.
				restored.Restored = true
			} else {
				// The same two phases finishApply reports, so a client that
				// reads this state cannot tell (and need not care) which kind
				// of write it was watching.
				phaseOut := "done"
				if !res.OK {
					phaseOut = "aborted"
				}
				// Publish a copy, never &res itself (m2b.md carry-forward):
				// res is this closure's own parameter, still in scope for the
				// rest of the function, and a pointer to it published into
				// m.state would let any later line here that touches res
				// corrupt a Result a reader may already hold. Copying it
				// makes that impossible to introduce by accident.
				// Masked as well (launch-safety spec S5): GET
				// /apply/current serves both to every signed-in browser.
				published := res.masked()
				m.state.Result = &published
				m.state.Progress = Progress{Phase: phaseOut, Message: published.Error}
			}
			m.mu.Unlock()
			if phase == "lists" {
				m.emit(Event{Name: "apply", Data: restored})
			}
			if m.cfg.ApplyFinished != nil {
				m.cfg.ApplyFinished()
			}
			m.mu.Lock()
			m.state.Running = false
			m.mu.Unlock()
		})
	}, nil
}

// applyBusy reports why a new apply cannot start, or nil. A list sync holds
// the same lock an apply does (spec §5) and has to say so in its own words:
// "a change is already being applied" about a list sync is not true, and the
// Maintain screen would offer a retry that fails the same way.
func (m *Manager) applyBusy() error {
	return ApplyBusyError(m.ApplyState())
}

// ApplyBusyError is applyBusy's rule for a state already in hand, so a caller
// outside this package that refuses up front says what applyBusy would: nil
// while nothing holds the apply lock, ErrListsSyncing while a list sync holds
// it, and ErrApplyInProgress for anything else.
func ApplyBusyError(st ApplyState) error {
	if !st.Running {
		return nil
	}
	if st.Progress.Phase == "lists" {
		return ErrListsSyncing
	}
	return ErrApplyInProgress
}

// StartMaintenance applies a fixed, rendered op list through the ordinary
// pipeline with no draft row behind it (plan decision P13). It exists for the
// audit's maintenance-kind fixes: menus the differ never manages, so there is
// nothing in the intent to change and nothing for a preview to diff — but
// every other property of an apply still holds. Guard selection by op count,
// the probe, the version row, the SSE events and the post-apply drift check
// are the same code the draft path runs.
func (m *Manager) StartMaintenance(ctx context.Context, user string, ops []Op, summary []string) error {
	return m.startMaintenance(ctx, user, ops, summary, "")
}

// startMaintenance is StartMaintenance with the one extra fact only the
// certificate fix knows: the name of the certificate its operations point
// /ip/service www-ssl at (see draftPlan.certPin). It is unexported because
// nothing outside this package may ask the pipeline to re-key the connection
// it is running over.
func (m *Manager) startMaintenance(ctx context.Context, user string, ops []Op, summary []string, certPin string) error {
	if len(ops) == 0 {
		return ErrNothingToFix
	}
	// Fail fast on a second concurrent apply without a router round-trip; the
	// authoritative check is the atomic one further down.
	if err := m.applyBusy(); err != nil {
		return err
	}
	// O1: only the router Amberwall manages is written to.
	if err := m.ownsRouter(ctx); err != nil {
		return err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return err
	}
	// The same pending-restore preflight StartApply performs, and for the
	// same reason: a restore armed by an earlier, aborted apply must block
	// every new write, or this one commits right before the router reboots
	// back to the state it was armed against.
	if pending, perr := RestorePending(ctx, c); perr != nil {
		return perr
	} else if pending {
		return ErrRestorePending
	}
	doc, cur, err := m.currentDoc(ctx)
	if err != nil {
		return err
	}
	set, err := renderedOf(cur)
	if err != nil {
		return err
	}
	inputs, err := inputsOf(cur)
	if err != nil {
		return err
	}
	live, err := ReadLive(ctx, c, render.Managed())
	if err != nil {
		return err
	}
	kind, gerr := SelectGuard(len(ops), SchedulerAvailable(m.deviceModeOf(ctx, c)), false)
	if gerr != nil {
		return gerr
	}
	dp := draftPlan{doc: doc, set: set, inputs: inputs, live: live, plan: Plan{Ops: ops},
		source: "audit-fix", guard: kind, summary: summary, noDraft: true, certPin: certPin}
	m.mu.Lock()
	if m.state.Running {
		err := ErrApplyInProgress
		if m.state.Progress.Phase == "lists" {
			err = ErrListsSyncing
		}
		m.mu.Unlock()
		return err
	}
	m.state = ApplyState{Running: true, StartedAt: m.cfg.Now(), Progress: Progress{Phase: "started"}}
	m.mu.Unlock()
	if m.cfg.ApplyStarted != nil {
		m.cfg.ApplyStarted()
	}
	go m.runApply(context.WithoutCancel(ctx), user, dp)
	return nil
}

// repinBeforeProbe wraps a probe so the REST session is re-keyed to the
// certificate the operations just installed, in the one place that can work:
// after the last operation and before anything reads the router again.
//
// It stores the new name first, so the next ordinary apply's diff points
// /ip/service www-ssl at the certificate the router is actually serving
// instead of setting it straight back to the old one, and then asks
// Config.RepinREST to re-learn the fingerprint, which the router must
// confirm is the certificate named (M5c §3.7). A re-pin that fails fails the
// probe: REST really is broken at that point, or the router did not confirm
// the certificate the fix made, and the guard reverting is exactly the right
// answer. The rollback's re-pin expects the old certificate back, and is
// handed the fingerprint pinned when the fix began: a rollback that confirms
// it raises no alarm, and the fix's own is retired (ruling PW-67).
//
// A nil RepinREST is a probe failure, not a warning (fix round 1, critical
// 1): REST pinning is per connection, so a probe served over a connection
// that was already open would pass while every new one failed the pin, and
// the guard would commit a change that locks Amberwall out for good. The fix
// itself refuses before it starts for the same reason, so this branch should
// be unreachable; it fails closed rather than trusting that.
//
// The returned func is called once the apply is over: it puts the settings
// back if the apply did not commit (the guard reverted the certificate with
// everything else), and returns whatever needs saying either way.
func (m *Manager) repinBeforeProbe(ctx context.Context, name string, probe func(context.Context) ProbeResult) (func(context.Context) ProbeResult, func(bool) []Warning) {
	before, _, readErr := m.cfg.Store.Settings.Get(ctx, SettingCertName)
	// A read that failed says nothing about what the name was, so a rollback
	// must leave the stored one alone rather than write "" over it (fix round
	// 1, minor 7).
	beforeKnown := readErr == nil
	// pinnedBefore is the fingerprint Amberwall trusted when the fix began,
	// for the rollback's re-pin (ruling PW-67). It is read now, before the
	// fix's first operation: the fix's own re-pin writes the new
	// certificate's fingerprint over the stored pin. A read that fails
	// leaves it "", which no re-pin confirms, so the rollback's is then
	// reported as any other.
	pinnedBefore, _, _ := m.cfg.Store.Settings.Get(ctx, "router.rest_fingerprint")
	var warnings []Warning
	pinned := false
	wrapped := func(pctx context.Context) ProbeResult {
		if m.cfg.RepinREST == nil {
			return ProbeResult{Failed: "router answers", Checks: []ProbeCheck{{Name: "router answers",
				Detail: "Amberwall has no way to re-learn the router's new certificate, so it cannot tell whether it can still reach it"}}}
		}
		pinned = true
		switch {
		case !beforeKnown:
			// Nothing is written when the old name is unknown. Writing the new
			// one would be the worst of both: the rollback below skips itself
			// on exactly this condition, so an apply the guard reverts would
			// leave the setting naming a certificate that is no longer on the
			// router, and the next apply would render certificate=<gone> and
			// fail. Leaving the setting alone leaves it naming a certificate
			// that is still there.
			warnings = append(warnings, errorWarning("Amberwall could not read which certificate your router was "+
				"using, so it has not recorded the new one, and the next change will put the old one back.", readErr))
		default:
			if serr := m.storeCertNames(pctx, name, before); serr != nil {
				warnings = append(warnings, errorWarning("Amberwall could not record your router's new certificate, "+
					"so the next change may put the old one back.", serr))
			}
		}
		if rerr := m.cfg.RepinREST(pctx, name, ""); rerr != nil {
			check := failedCheck("router answers", rerr)
			check.Detail = "could not re-learn the router's new certificate: " + check.Detail
			return ProbeResult{Failed: "router answers", Checks: []ProbeCheck{check}}
		}
		return probe(pctx)
	}
	return wrapped, func(ok bool) []Warning {
		if !pinned || ok || !beforeKnown {
			return warnings
		}
		// The apply did not commit, so the guard put the old certificate
		// back: the stored names have to go back with it.
		if serr := m.storeCertNames(ctx, before, ""); serr != nil {
			warnings = append(warnings, errorWarning("Amberwall could not record that your router went back to its "+
				"old certificate, so the next change may fail.", serr))
		}
		if rerr := m.cfg.RepinREST(ctx, before, pinnedBefore); rerr != nil {
			warnings = append(warnings, errorWarning("Amberwall could not re-learn your router's certificate after "+
				"the change was put back.", rerr))
		}
		return warnings
	}
}

// storeCertNames records the certificate Amberwall's REST session is pinned
// to and, when the fix superseded a different one that is still on the
// router, its name — so the audit's CA-bundle item knows that certificate is
// Amberwall's own rather than somebody's certificate authority. A prev that
// is empty or the same as name means nothing was superseded, and the
// remembered name is cleared rather than left to go stale.
func (m *Manager) storeCertNames(ctx context.Context, name, prev string) error {
	if err := m.cfg.Store.Settings.Set(ctx, SettingCertName, name); err != nil {
		return err
	}
	if prev == "" || prev == name {
		return m.cfg.Store.Settings.Delete(ctx, SettingPrevCertName)
	}
	return m.cfg.Store.Settings.Set(ctx, SettingPrevCertName, prev)
}

func firstFatal(f []Finding) string {
	for _, x := range f {
		if x.Level == "fatal" {
			return x.Message
		}
	}
	return ""
}

// ApplyState is the running or last apply.
func (m *Manager) ApplyState() ApplyState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Manager) setProgress(p Progress) {
	// Apply's "failed" and "aborted" carry Result.Error, and GET
	// /apply/current serves the progress too: masked like the Result.
	p.Message = MaskSecrets(p.Message)
	m.mu.Lock()
	m.state.Progress = p
	m.mu.Unlock()
	m.emit(Event{Name: "apply", Data: p})
}

// runApply is the write path of spec §3. Pollers are paused from the first
// operation until the probe has passed (master §4.5) — resume is deferred so
// it fires exactly once even if Apply panics or returns early. Running is
// cleared by its own defer for the same reason (fix round 1, item 4): a
// panic anywhere below must not leave ApplyState reporting an apply that
// will never finish — and, since M6's whole-branch review fix, no longer
// takes the whole daemon down with it either: applyRecovered turns a panic
// inside Apply into an ordinary Result, by the stage its guard had reached:
// a change already kept stays kept. ApplyFinished is deferred
// second, so LIFO order runs it *before* Running is cleared: a caller
// polling ApplyState().Running (exactly what waitForApply/ApplyState
// consumers do) must never be able to observe "no longer running" before
// ApplyFinished — the shutdown-WaitGroup hook — has actually completed, or a
// caller using it to synchronise (a test, or a future consumer) could race
// it. ApplyFinished itself is unconditional on how runApply exits, panic or
// not, for the same "however this exits" reasoning.
func (m *Manager) runApply(ctx context.Context, user string, dp draftPlan) {
	// The apply's own clock, for the one line it leaves behind (D3): the
	// duration it reports is how long the change to the router took, so it is
	// read here rather than after the manager's own bookkeeping.
	started := time.Now()
	defer func() {
		m.mu.Lock()
		m.state.Running = false
		m.mu.Unlock()
	}()
	if m.cfg.ApplyFinished != nil {
		defer m.cfg.ApplyFinished()
	}
	if m.cfg.Pause != nil {
		m.cfg.Pause()
	}
	resumed := false
	resume := func() {
		if !resumed && m.cfg.Resume != nil {
			m.cfg.Resume()
		}
		resumed = true
	}
	defer resume()

	c, err := m.cfg.Client()
	if err != nil {
		m.finishApply(ctx, user, dp, Result{Error: err.Error(), Outcome: OutcomeNotStarted}, started)
		return
	}
	guard := m.newGuard(dp.guard, m.cfg.Now().Unix())
	// The router can change while someone else holds safe mode, so an apply
	// that had to wait for it reads the router again first (waitedGuard).
	if guard.Kind() == GuardSafeMode {
		guard = checkAfterWaiting(guard, c, dp.live)
	}
	probe, before := m.probeFor(ctx, dp.doc, dp.plan)
	var afterPin func(ok bool) []Warning
	if dp.certPin != "" {
		probe, afterPin = m.repinBeforeProbe(ctx, dp.certPin, probe)
	}
	res := m.applyRecovered(ctx, c, dp.plan, guard, probe, before, !dp.noDraft)
	if afterPin != nil {
		res.Warnings = append(res.Warnings, afterPin(res.OK)...)
	}
	if res.OK {
		resume() // telemetry may flow again the moment the probe has passed
	}
	if dp.guard == GuardNone {
		res.Warnings = append(res.Warnings, Warning{Words: "This change was made without protection, because it was " +
			"too large for safe mode and Amberwall could not confirm that your router allows a scheduled restore."})
	}
	m.finishApply(ctx, user, dp, res, started)
}

// versionGuard is the guard a version records for an apply run under kind. A
// change with nothing to send opened no guard, so it records none, as an
// adoption does: the store's column takes only the guards that open
// (store.validVersionGuards).
func versionGuard(kind GuardKind) string {
	if kind == GuardNothingToSend {
		return ""
	}
	return string(kind)
}

// applyRecovered runs Apply and turns a panic anywhere inside it — an
// operation, the guard, the probe — into an ordinary Result instead of
// taking the whole daemon down with it (M6, whole-branch review): an
// unrecovered panic in any goroutine, not only the main one, crashes the
// entire Go process. What the Result says follows the stage g had reached
// (GuardStage). An open guard is given the same chance to Abort that
// apply.go's own fail() gives it on an ordinary failure, so a half-open
// safe-mode session is not left stranded purely because of where the panic
// happened to occur. draft marks Apply's events as those of the change
// waiting for review (Progress.Draft).
func (m *Manager) applyRecovered(ctx context.Context, c routeros.Client, plan Plan, g Guard, probe func(context.Context) ProbeResult, before func(context.Context), draft bool) (res Result) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		panicked := fmt.Sprintf("apply recovered from a panic: %v", r)
		res = Result{Guard: g.Kind(), Error: panicked}
		switch g.Stage() {
		case StageNotOpened:
			res.Outcome = OutcomeNotStarted
		case StageOpened:
			// Abort asks the router to put the change back, but nothing reads
			// what it did, so safe mode's put-back stays unconfirmed.
			res.Outcome = guardOutcome(g.Kind())
			if t := g.RestoreAt(); !t.IsZero() {
				res.RestoreAt = &t
			}
			if aerr := g.Abort(ctx); aerr != nil {
				res.Warnings = append(res.Warnings, errorWarning(releaseFailedWords, aerr))
			}
		case StageKeepingBegun:
			res.Outcome = OutcomeReleaseFailed
			if t := g.RestoreAt(); !t.IsZero() {
				res.RestoreAt = &t
			}
		case StageRestoreRemoved:
			res = Result{OK: true, Guard: g.Kind(), Warnings: []Warning{restorePointLeft(panicked)}}
		case StageKept:
			res = Result{OK: true, Guard: g.Kind(),
				Warnings: []Warning{{Words: "Amberwall stopped unexpectedly after keeping the change.",
					Detail: panicked}}}
		}
	}()
	progress := func(p Progress) {
		p.Draft = draft
		m.setProgress(p)
	}
	return Apply(ctx, c, plan, g, probe, progress, before)
}

// defaultProbe builds the probe closure for a document. ProbeSpecFor needs
// the *rendered* set — Wi-Fi interface names live there, not on the intent
// document (its own doc comment) — but the probeFor seam takes only ctx, doc
// and the plan (manager_apply_test.go asserts that shape), so this renders the
// document again to recover it. render.Render is pure and paramsFor is
// idempotent once the admin password exists (its only side effect, generating
// one, already happened at adopt/import time), so the repeat render costs
// nothing beyond CPU.
//
// The second closure is the reading Apply takes before the change's first
// write: the radios that had already failed, which the probe then does not
// blame the change for.
//
// Of the plan, the probe needs only whether the change writes under
// /interface/wifi: such a change's Wi-Fi check waits for the fourth look.
func (m *Manager) defaultProbe(ctx context.Context, doc *intent.Document, plan Plan) (func(context.Context) ProbeResult, func(context.Context)) {
	fail := func(err error) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			return ProbeResult{Failed: "router answers", Checks: []ProbeCheck{failedCheck("router answers", err)}}
		}, nil
	}
	params, err := m.paramsFor(ctx, doc)
	if err != nil {
		return fail(err)
	}
	set, err := render.Render(doc, params)
	if err != nil {
		return fail(err)
	}
	// The router answers a name lookup only from its own networks; from
	// anywhere else the check would undo every change, so it is skipped, and
	// the log says why, once per apply. AW_PROBE_DNS=off skips it quietly.
	addr := m.lookupAddr(ctx, doc)
	if addr == "" && m.cfg.DNSAddr != nil && m.cfg.DNSAddr() != "" {
		slog.Info("the after-change name lookup is skipped: Amberwall is not on one of the router's own networks",
			"address", m.knownHostAddress(ctx))
	}
	spec := ProbeSpecFor(doc, set, func() string { return addr })
	spec.WritesWifi = writesWifi(plan)
	before := func(ctx context.Context) {
		if c, err := m.cfg.Client(); err == nil {
			spec.FailedBefore = failedRadios(ctx, c, spec.Radios)
		}
	}
	return func(ctx context.Context) ProbeResult {
		c, err := m.cfg.Client()
		if err != nil {
			return ProbeResult{Failed: "router answers", Checks: []ProbeCheck{failedCheck("router answers", err)}}
		}
		return Probe(ctx, c, spec)
	}, before
}

// finishApply records the version, promotes or keeps the draft, raises
// apply_failed on a loss, publishes the outcome and logs one line about it.
//
// started is runApply's own clock, so the line's duration is how long the
// change to the router took rather than how long this function's own
// bookkeeping (the version row, the drift check, the audit after a success)
// went on for afterwards.
func (m *Manager) finishApply(ctx context.Context, user string, dp draftPlan, res Result, started time.Time) {
	// "aborted" is the default for any non-OK result: both an operation
	// failure and a probe failure explicitly revert through the guard's own
	// Abort (apply.go's fail helper). "failed" is the narrower case where
	// FailedOp is nil and the probe never reported a failure of its own: the
	// guard never opened, commit itself errored after a passing probe, or a
	// panic stopped the apply (applyRecovered still asks an open guard to put
	// the change back).
	state := "aborted"
	if res.OK {
		state = "applied"
	} else if res.FailedOp == nil && res.Error != "" && res.Probe.Failed == "" {
		state = "failed"
	}
	lines := Describe(dp.plan, dp.doc)
	summary := Summary(lines)
	if len(dp.summary) > 0 {
		// A maintenance fix touches menus the describer has no household
		// phrase for, so the caller's own words are better than
		// "set /system/logging/action".
		summary = dp.summary
	}
	// The configuration snapshot the version keeps is a read of the router,
	// so it is made before anything below takes the draft lock (M5c spec
	// §5.5, R6).
	export, exportWarning := "", Warning{}
	if state == "applied" {
		export, exportWarning = m.liveExport(ctx)
	}
	// The draft lock, from recording the version through the pending
	// change's flip or clear (M5c spec §5.5). A save that passed its busy
	// check before this apply began may still be between its read and its
	// write: this waits for it, so the flip builds on it and the clear sees
	// it. Only the store is touched until unlock; the drift check, which
	// reads the router, comes after (R6).
	unlock := m.lockDraft()
	v, err := m.recordVersion(ctx, versionInput{
		user: user, source: dp.source, state: state, guard: versionGuard(dp.guard),
		liveHash: dp.live.Hash(), doc: dp.doc, set: dp.set, inputs: dp.inputs, ops: dp.plan.Ops,
		probe: res.Probe, summary: summary, export: export,
	})
	// A pending change whose version was not recorded stays (owner's decision,
	// 2026-11-12), for every apply of it: its review, read again, has nothing
	// left to send, so Record this change stores it in one press. The words
	// say so only while it is still the change this apply read
	// (keptChangeWords).
	recorded := err == nil
	if err != nil {
		words := "Amberwall could not add this change to the change history."
		if res.OK && !dp.noDraft {
			words = m.keptChangeWords(ctx, dp.draft)
		}
		res.Warnings = append(res.Warnings, errorWarning(words, err))
	}
	if exportWarning.Words != "" {
		res.Warnings = append(res.Warnings, exportWarning)
	}
	if res.OK {
		// The router now names Amberwall's new address, so render.host_ip
		// does too (launch-safety spec T4, ⚑). Only here: a review, and an
		// apply that is refused or fails, leave it as it was.
		if dp.hostIP != "" {
			if err := m.cfg.Store.Settings.Set(ctx, SettingHostIP, dp.hostIP); err != nil {
				res.Warnings = append(res.Warnings, errorWarning("Amberwall could not save its own new address, "+
					"so the next change may put the old one back.", err))
			}
		}
		// §4.3 / D5: an instant change's flip goes into the pending change
		// too, or applying that change later would silently undo this one.
		if dp.flip != nil {
			if w := m.flipDraft(ctx, dp.flip); w.Words != "" {
				res.Warnings = append(res.Warnings, w)
			}
		}
		// A maintenance fix has no draft of its own, so it must not delete
		// somebody else's pending change (plan decision P13). The address and
		// the flip above follow the router, so they are made whether or not
		// the version was stored; the pending change goes only with its
		// version.
		if !dp.noDraft && recorded {
			res.Warnings = append(res.Warnings, m.clearAppliedDraft(ctx, dp.draft)...)
		}
	}
	unlock()
	// D3 (bench finding 14). The router's own log records every change the
	// daemon makes — "raw rule added by api:amberwall@…" — and the daemon's
	// recorded none of them: sixteen changes in one bench evening, three
	// pauses, three resumes and six protection applies among them, and not a
	// line. This is that line. The version number is what the change history
	// and the stored operation log are keyed by, so the household sentence
	// stays out of it: ops and version are enough to find the rest.
	slog.Info("a change to the router finished",
		"source", dp.source, "version", v.ID, "guard", string(dp.guard),
		"operations", dp.plan.OpCount(), "duration", time.Since(started).Round(time.Millisecond),
		"outcome", state)
	if res.OK {
		// The real drift check (Task 20), replacing the old verifyConverged:
		// checkDriftNow, not CheckDrift — ApplyState().Running is still true
		// here (runApply's own deferred clear has not run yet), and this is
		// the one call that must not be gated by that (see checkDriftNow's
		// doc comment).
		if rep, derr := m.checkDriftNow(ctx); derr != nil {
			res.Warnings = append(res.Warnings, errorWarning("Amberwall could not check that your router matches the "+
				"configuration after the change.", derr))
		} else if w := stillDiffersWarning(rep.Items); w != "" {
			res.Warnings = append(res.Warnings, Warning{Words: w})
		}
	} else {
		// The draft is deliberately left in place here (spec §5): a failed or
		// aborted apply must stay retryable after the user fixes whatever
		// went wrong, so only the success path above ever deletes it.
		//
		// The error is masked as GET /apply/current serves it: notify.Format
		// puts it in the push, which goes to a third-party service
		// (launch-safety spec S5). The operation needs nothing more:
		// maskedFailedOp built FailedOp, and Line masks every secret by key.
		//
		// The push words the failure by its outcome (notify.Format), and says
		// when the scheduler guard's restore runs.
		payload := map[string]string{
			"version": strconv.FormatInt(v.ID, 10),
			"error":   MaskSecrets(res.Error),
			"guard":   string(dp.guard),
			"outcome": string(res.Outcome),
		}
		if res.FailedOp != nil {
			payload["operation"] = res.FailedOp.Line()
		}
		if res.RestoreAt != nil {
			payload["restoreAt"] = res.RestoreAt.Format(time.RFC3339)
		}
		// m.raise, not a bare Store.Alarms.Raise (Task 20 review, defect 3):
		// server.go's notification dispatch only ever listens for the
		// "alarms" event, which only m.raise emits.
		// An alert whose timeline entry alone failed went out with its
		// notification, so the household is told nothing more.
		if aerr := m.raise(ctx, store.NewAlarm{Type: "apply_failed",
			DedupeKey: strconv.FormatInt(v.ID, 10), At: m.cfg.Now(), Payload: payload}); errors.Is(aerr, errAlarmNotLogged) {
			slog.Warn("the alert about a change that did not work went out, but its event could not be stored",
				"version", v.ID, "err", aerr)
		} else if aerr != nil {
			res.Warnings = append(res.Warnings, errorWarning("Amberwall could not raise an alert about this, "+
				"so no notification was sent.", aerr))
		}
	}
	if dp.afterApply != nil {
		res.Warnings = append(res.Warnings, dp.afterApply(ctx, res.OK)...)
	}
	m.mu.Lock()
	m.state.Version = v.ID
	// Same reasoning as holdApply's own publish above: res is finishApply's
	// parameter, and nothing after this point may be able to reach into it
	// and change what was just published. Masked, because GET /apply/current
	// serves it to every signed-in browser (launch-safety spec S5).
	published := res.masked()
	m.state.Result = &published
	m.mu.Unlock()
	phase := "done"
	if !res.OK {
		phase = "aborted"
	}
	// The last event carries the outcome, the words and every warning, for
	// the screens, and says whether the change was the one waiting for review.
	m.emit(Event{Name: "apply", Data: Progress{Phase: phase, Total: dp.plan.OpCount(),
		Index: dp.plan.OpCount(), Message: published.Error, Outcome: published.Outcome,
		Words: published.Words, Warnings: published.Warnings, RestoreAt: published.RestoreAt,
		Draft: !dp.noDraft}})
	// The audit runs after every successful apply, after the drift check
	// (design §6): two of its items read the drift result, so running it first
	// would report yesterday's firewall. It runs after the apply's own "done"
	// event above, not before (fix round 1, minor 4): it is a full router
	// re-read, and running it earlier would hold a client on "Applying…" for
	// that whole extra read instead of showing the apply itself as finished
	// the moment it is. ApplyStarted/ApplyFinished still bracket this: they
	// wrap the whole of runApply, of which this call is still a part.
	if res.OK {
		// The applied document is the one the feeds service must work from,
		// and a list that was just switched on has never been fetched — so it
		// is fetched now rather than up to six hours from now (spec §9). It
		// goes FIRST, before the audit's own full router re-read: the hook is
		// a disk read and a channel send, while the audit is seconds of REST
		// calls, and every lookup logged in that window would otherwise be
		// classified against the enabled set this apply has just replaced.
		m.refreshNewLists(ctx, dp.doc)
		if _, aerr := m.auditNow(ctx); aerr != nil {
			slog.Warn("the security check could not run after this change", "err", aerr)
		}
	}
}

// stillDiffersWarning is what a change that worked says when the router still
// differs from the configuration: the number of drifted items the household
// has not ignored, in places, and nothing when none is left. An ignored item
// is the household's own decision to leave the router as it is, so it is not
// a difference to report after every change.
func stillDiffersWarning(items []DriftItem) string {
	open := 0
	for _, it := range items {
		if !it.Ignored {
			open++
		}
	}
	switch open {
	case 0:
		return ""
	case 1:
		return "Your router still differs from the configuration in 1 place."
	}
	return fmt.Sprintf("Your router still differs from the configuration in %d places.", open)
}

// clearAppliedDraft clears the pending change an apply has just applied, and
// re-assert's "also remove additions" choice with it, but only while they
// are still the change and the choice the apply read (M5c spec §5.5, ⚑5). A
// save that passed its busy check before the apply began, and landed while
// it ran, is the household's newer change: it stays, with the choice that
// rides beside it, to be reviewed and applied in its turn. The caller holds
// the draft lock, so no save lands between this check and the delete.
func (m *Manager) clearAppliedDraft(ctx context.Context, applied draftRead) []Warning {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil {
		return []Warning{errorWarning(draftNotClearedWords, err)}
	}
	if !ok {
		return nil
	}
	removeAdditions, err := m.removeAdditionsOf(ctx, d)
	if err != nil {
		return []Warning{errorWarning(draftNotClearedWords, err)}
	}
	if !sameDraft(draftRead{Draft: d, removeAdditions: removeAdditions}, applied) {
		return nil
	}
	var warnings []Warning
	if err := m.cfg.Store.Drafts.Delete(ctx); err != nil {
		warnings = append(warnings, errorWarning(draftNotClearedWords, err))
	}
	// re-assert's "also remove additions" choice belongs to the draft that
	// just applied; it must not silently carry over to whatever unrelated
	// draft comes next (same reasoning as DeleteDraft's own clear).
	if err := m.cfg.Store.Settings.Delete(ctx, SettingRemoveAdditions); err != nil {
		warnings = append(warnings, errorWarning("Amberwall could not clear the choice to also remove anything "+
			"that was added.", err))
	}
	return warnings
}

// keptChangeWords is what an apply of the pending change says when the change
// worked and recordVersion returned an error, so the pending change was not
// cleared. The version may be partly recorded: recordVersion creates it, makes
// it current and saves the settings that go with it, one write at a time. The
// words promise that recording sends nothing only while the pending change is
// still the change this apply read, by the check clearAppliedDraft makes: a
// save that landed while the apply ran is a newer change, with a review of its
// own. A pending change, or a choice beside it, that cannot be read promises
// nothing. The caller holds the draft lock.
func (m *Manager) keptChangeWords(ctx context.Context, applied draftRead) string {
	// Get reports no pending change with every error it returns.
	d, ok, _ := m.cfg.Store.Drafts.Get(ctx)
	if !ok {
		return historyUnfinishedWords
	}
	removeAdditions, err := m.removeAdditionsOf(ctx, d)
	if err != nil {
		return historyUnfinishedWords
	}
	if sameDraft(draftRead{Draft: d, removeAdditions: removeAdditions}, applied) {
		return historyKeptWords
	}
	return historyNewerWords
}

// The words keptChangeWords chooses from: the change this apply read is still
// waiting, and its review has nothing left to send; a newer change is waiting
// instead; or no pending change can be read.
const (
	historyKeptWords = "Amberwall could not finish recording this change in the change history, so it is still " +
		"waiting for your review. Your router already has it, so recording it sends nothing."
	historyNewerWords = "Amberwall could not finish recording this change in the change history. A newer change " +
		"is waiting for your review."
	historyUnfinishedWords = "Amberwall could not finish recording this change in the change history."
)

// draftNotClearedWords is what an apply says when the pending change it
// applied could not be cleared.
const draftNotClearedWords = "Amberwall could not clear the pending change, so it may still show as waiting."

// draftRead is one read of the pending change: the draft's row, and
// re-assert's "also remove additions" choice, which rides beside it in
// settings (SettingRemoveAdditions).
type draftRead struct {
	store.Draft
	removeAdditions bool
}

// sameDraft reports whether two reads of the pending change read the same
// save. Every save writes the whole row, its time, author, source, base and
// document, and sets or clears the choice beside it (putDraft). Two reads
// that agree on all six read the same change: two saves that agree on all
// six cannot be told apart, and they are the same change.
func sameDraft(a, b draftRead) bool {
	return a.At.Equal(b.At) && a.User == b.User && a.Source == b.Source &&
		a.BaseVersion == b.BaseVersion && bytes.Equal(a.Intent, b.Intent) &&
		a.removeAdditions == b.removeAdditions
}

var errNoJSON = errors.New("reconcile: empty JSON payload")

// jsonUnmarshal is json.Unmarshal with an explicit error for an empty
// payload, instead of encoding/json's own "unexpected end of JSON input"
// (a version's Rendered is always non-empty in practice — recordVersion
// marshals a real ResourceSet — but buildDraftPlan must not panic on a
// pathological stored row).
func jsonUnmarshal(data []byte, v any) error {
	if len(data) == 0 {
		return errNoJSON
	}
	return json.Unmarshal(data, v)
}
