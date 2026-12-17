package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// ErrNothingToApply is StartInstant's answer when mutate left the current
// document exactly as it found it. It is not a failure: an override that asks
// for the state the document already describes has got what it asked for, and
// Task 10's callers treat it as success. It exists so they can tell "already
// done" from "refused", because the two want opposite things done with the
// pause row behind them (spec §6, §12).
var ErrNothingToApply = errors.New("reconcile: the router already matches that change")

// StartInstant applies the current version with mutate applied, through the
// ordinary pipeline, with no draft of its own (spec §4.2, D4). It writes the
// change's own rows and nothing else (launch-safety spec O3). It is a sibling
// of startMaintenance and shares runApply with it.
//
// The one difference from startMaintenance is the whole reason this exists.
// That path records its version with the document UNCHANGED, which is right
// for an audit fix: the fix touches menus the intent never describes, so the
// document really did not move. Here the document is exactly what moved, and
// recording the unchanged one would leave the intent saying a device is not
// paused while the router holds its reject rule — and the differ would offer
// to remove that rule for ever after.
//
// source is "pause" or "resume" (migration 0010 admits both). summary is the
// one household sentence the version list shows in place of Describe's
// RouterOS phrasing, which for a raw reject rule says nothing a household
// would recognise. The words of a warning the predictor raises follow it
// (launch-safety spec O3).
func (m *Manager) StartInstant(ctx context.Context, user string,
	mutate func(*intent.Document) error, source, summary string) error {
	return m.startInstant(ctx, user, mutate, source, summary, nil)
}

// startInstant is StartInstant with the one extra fact only this file's own
// callers know: what to do once the apply has finished. It is unexported for
// the same reason startMaintenance is — nothing outside this package may hang
// work off the pipeline's completion — and shaped the same way, so the two
// read as the pair they are.
func (m *Manager) startInstant(ctx context.Context, user string,
	mutate func(*intent.Document) error, source, summary string,
	onFinish func(ctx context.Context, ok bool) []Warning) error {
	// Fail fast on a second concurrent apply without a router round-trip; the
	// authoritative check is the atomic one further down. Unlike PatchProtect
	// this does NOT exempt a running list sync: that exemption exists because
	// a sync writes no draft and reads no document, which has nothing to say
	// about a path that writes to the router itself.
	if err := m.applyBusy(); err != nil {
		return err
	}
	// O1: only the router Amberwall manages is written to. This one check
	// covers a pause, a resume, the timed resume and the VPN's peers.
	if err := m.ownsRouter(ctx); err != nil {
		return err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return err
	}
	// The same pending-restore preflight StartApply and startMaintenance both
	// perform, for the same reason: a restore armed by an earlier, aborted
	// apply must block every new write, or this one commits right before the
	// router reboots back to the state that restore was armed against.
	if pending, perr := RestorePending(ctx, c); perr != nil {
		return perr
	} else if pending {
		return ErrRestorePending
	}
	// The CURRENT version's document, never workingDoc's: a pending draft is
	// somebody else's unreviewed change, and an override must not carry it to
	// the router behind their back.
	cur, v, err := m.currentDoc(ctx)
	if err != nil {
		return err
	}
	before, err := cur.CanonicalJSON()
	if err != nil {
		return err
	}
	// intent.Load of that canonical JSON is the deep copy. mutate must not be
	// able to reach the document `before` was taken from, or the
	// nothing-to-do comparison below would be comparing a value with itself.
	doc, err := intent.Load(before)
	if err != nil {
		return err
	}
	if err := mutate(doc); err != nil {
		return err
	}
	// The normalisation every write gets (spec §2.2), before the comparison:
	// a mutate that writes "" for an automatic channel has changed nothing.
	intent.Normalise(doc)
	changed, err := doc.CanonicalJSON()
	if err != nil {
		return err
	}
	if bytes.Equal(before, changed) {
		return ErrNothingToApply
	}
	// Strict on change, against the current version (spec §2.1, ⚑7): a
	// problem it already has is not this change's, so a pause or a resume
	// still goes through beside one. mutate never sees cur, so cur still
	// holds exactly the problems the change started from.
	if problems := intent.CheckChange(cur, doc); len(problems) > 0 {
		return refuse(problems)
	}
	prev, err := renderedOf(v)
	if err != nil {
		return err
	}
	ignores, err := m.ignores(ctx)
	if err != nil {
		return err
	}
	params, err := m.paramsFor(ctx, doc)
	if err != nil {
		return err
	}
	// Nobody reviews this apply, so it keeps the DNS cache size the current
	// version was applied with (bench finding 32): a list refresh since then
	// is the next reviewed apply's to land, with its memory note.
	recorded, err := inputsOf(v)
	if err != nil {
		return err
	}
	params.DNSCacheKiB = appliedCacheKiB(recorded, prev, params.DNSCacheKiB)
	// Nobody reviews this apply either, so it changes the change's own rows
	// and nothing else (launch-safety spec O3). Both renders take the same
	// parameters, so the projection between them holds the change alone. A
	// hand edit to any other row stays on the router, and the drift check
	// after the apply still reports it.
	was, err := render.Render(cur, params)
	if err != nil {
		return err
	}
	set, err := render.Render(doc, params)
	if err != nil {
		return err
	}
	live, err := ReadLive(ctx, c, render.Managed())
	if err != nil {
		return err
	}
	plan := Diff(live, scopedTarget(was, set, live), Options{Previous: prev, Ignores: ignores})
	inputs := params.Inputs()
	// A pause is one operation, far under MaxSafeModeOps, so this is safe mode
	// every time in practice. SelectGuard is still asked rather than assumed:
	// a mutate that somehow grew must meet the same gate every other apply
	// does, and force is false because nothing here is worth an unprotected
	// apply.
	kind, gerr := SelectGuard(plan.OpCount(), SchedulerAvailable(m.deviceModeOf(ctx, c)), false)
	if gerr != nil {
		return gerr
	}
	// The predictor judges this plan as it judges a reviewed one (launch-safety
	// spec O3). A fatal finding refuses the change, as StartApply refuses one.
	// Nobody reviews it, so a warning's words go into the version's summary,
	// after the household sentence.
	findings := m.instantFindings(ctx, c, doc, set, live, plan, params.HostIP, kind)
	if HasFatal(findings) {
		return fmt.Errorf("%w: %s", ErrFatalFinding, firstFatal(findings))
	}
	lines := []string{summary}
	for _, f := range findings {
		lines = append(lines, f.Message)
	}
	// §4.3 / D5: the same flip goes into the pending draft, or applying that
	// draft later would silently undo this override. finishApply makes it
	// under the draft lock and before the drift check (M5c spec §5.5), and
	// runs onFinish after the drift check.
	dp := draftPlan{doc: doc, set: set, inputs: &inputs, live: live, plan: plan, source: source,
		guard: kind, summary: lines, noDraft: true, flip: mutate, afterApply: onFinish}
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
	// context.WithoutCancel for startMaintenance's own reason: the apply must
	// outlive the request that started it, since this returns the moment the
	// goroutine is launched and the caller answers 202.
	go m.runApply(context.WithoutCancel(ctx), user, dp)
	return nil
}

// predictInstant is the predictor an instant change runs on its plan
// (launch-safety spec O3). It is Predict. A test replaces it to add the
// findings it needs.
var predictInstant = Predict

// instantFindings runs the predictor on an instant change's plan with the
// inputs buildDraftPlan passes (launch-safety spec O3), less Amberwall's
// fresh address and router.host: the document, its render, the router as
// read, the plan, the devices seen on Wi-Fi lately, where the Amberwall
// computer is attached, and Strict from the guard.
//
// hostIP is the address both renders carry, render.host_ip, and not a fresh
// read (hostAddress). The plan never carries an address change, so
// host-address-changed's sentence would be untrue. And a fresh address the
// render does not carry would be judged against it: an address the router
// lets in by hand, outside every network the configuration names, would
// refuse a pause with host-network and management-services, though the pause
// changes neither.
//
// RouterHost stays empty. router-address refuses a change that moves the
// address Amberwall dials the router at, and an instant change moves no
// address. Given router.host, it would judge the render's address rows: a
// router address moved by hand to the one router.host names would refuse a
// pause that does not touch it.
//
// Desired is the render, not the plan's target: the target holds the
// router's own value for every row the change leaves alone, and a hand edit
// there, such as secure shell narrowed to one laptop's address, would refuse
// a pause that does not touch it.
func (m *Manager) instantFindings(ctx context.Context, c routeros.Client, doc *intent.Document,
	set *render.ResourceSet, live Live, plan Plan, hostIP string, kind GuardKind) []Finding {
	// A read that fails leaves what it could not read unknown, and the
	// unknown never blocks (M5c spec §4.4), as in buildDraftPlan.
	stations, err := m.stationsSeen(ctx, live)
	if err != nil {
		slog.Warn("the devices on Wi-Fi could not be read; the change names nobody under its warnings", "err", err)
	}
	host, wired, err := m.attachments(ctx, c, live, plan, hostIP)
	if err != nil {
		slog.Warn("where the Amberwall computer is attached could not be read in full; the change does not block on what it could not read", "err", err)
	}
	return predictInstant(PredictInput{Doc: doc, Desired: set, Live: live, Plan: plan, HostIP: hostIP,
		Strict: kind == GuardNone, Stations: stations, Host: host, Wired: wired})
}

// flipDraft writes the same mutate into the pending draft (§4.3, D5). The
// draft's BaseVersion, user and timestamp are all deliberately left alone: it
// is still the change its author made against the version they started from,
// and only one field inside it moved.
//
// A draft the mutation cannot be applied to — it no longer holds the device,
// or the result would not validate — is left exactly as it was, and the
// reason comes back as a warning on the apply's own Result. A valid override
// must never be blocked by somebody else's unrelated invalid draft.
//
// Its caller, finishApply, holds the draft lock (M5c spec §5.5), so neither
// a save nor a discard can land between this read of the pending change and
// its write.
func (m *Manager) flipDraft(ctx context.Context, mutate func(*intent.Document) error) Warning {
	const left = "The pending change was left as it was, so applying it later may undo this change."
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil {
		// Amberwall can't tell whether there is a pending change at all.
		return errorWarning("Amberwall could not check for a pending change, so applying one later may "+
			"undo this change.", err)
	}
	if !ok {
		return Warning{}
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		return errorWarning(left, err)
	}
	if err := mutate(doc); err != nil {
		return errorWarning(left, err)
	}
	// Every problem's sentence, and no path: this warning is read beside
	// the apply's result, never placed on a form (spec §2.4).
	if problems := intent.Validate(doc); len(problems) > 0 {
		msgs := make([]string, len(problems))
		for i, p := range problems {
			msgs[i] = p.Message
		}
		return Warning{Words: left + " " + strings.Join(msgs, " ")}
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return errorWarning(left, err)
	}
	// putDraft, not Drafts.Put: it is the single place every draft write goes
	// through. Its re-assert "also remove additions" flag lives in settings
	// and is cleared by every write that does not restate it, so the flag this
	// draft already carries is read back and passed straight through —
	// flipping one field inside a re-assert draft must not quietly discard the
	// household's choice about what that draft does.
	removeAdditions := false
	if v, _, gerr := m.cfg.Store.Settings.Get(ctx, SettingRemoveAdditions); gerr == nil && v == "1" {
		removeAdditions = true
	}
	d.Intent = raw
	if err := m.putDraft(ctx, d, removeAdditions); err != nil {
		return errorWarning(left, err)
	}
	return Warning{}
}

// draftNeedsAddresses reports whether the pending change, if there is one,
// would need a fixed address for anything promote reaches in it (P3, D2).
//
// A pause's mutate closure runs TWICE: against the version being applied, and
// again against the pending change, from finishApply once the apply has
// succeeded (flipDraft). A draft that scopes a rule to the device's group reaches the
// device even when the applied version does not — the pause itself is what
// files the device under that group — so that second run is a run that needs
// an address. Deciding here, before the closure is built, is what keeps that
// address the one the router already holds: the closure has no context and no
// store to ask for either.
//
// A draft that cannot be read or cannot be parsed answers no, and the pause
// goes ahead on the current document's answer: flipDraft leaves a draft in
// that state exactly as it was, with a warning on the apply's result. A draft
// that MOVES between this read and the flip is a race this request cannot win,
// and flipDraft re-reads it anyway.
func (m *Manager) draftNeedsAddresses(ctx context.Context, promote func(*intent.Document) []string) bool {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil || !ok {
		return false
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		return false
	}
	return leasesNeeded(doc, promote(doc)...)
}

// ErrPauseDuration is returned when a pause body does not carry exactly one
// duration. The API maps it to 400 with these words; they are the household's
// question, not the schema's.
var ErrPauseDuration = errors.New("reconcile: say how long for")

// maxPauseMinutes bounds the explicit-minutes form to a week (spec §9). Past
// that a household wants a rule or a bedtime, not an override, and a pause
// measured in months is a configuration change nobody reviewed.
const maxPauseMinutes = 7 * 24 * 60

// PauseUntil resolves a pause body to a deadline. Exactly one of minutes,
// untilTomorrow and open must be set; ErrPauseDuration otherwise — the same
// one-of rule, for the same reason, that PatchProtect applies to its sections:
// a body carrying two has no honest answer to "until when".
//
// It is pure, and takes now rather than reading a clock, so the whole of D13
// can be tested without a store or a router. Its one caller is the API's
// pauseDeadline (internal/api/rules.go), which passes time.Now() — the real
// wall clock, because the API holds no clock of its own. In production that is
// the same function ManagerConfig.Now defaults to and so the same zone, but
// this function cannot see that seam and will not follow it: a daemon wired to
// a different clock or zone would still resolve "until tomorrow" against the
// real one, and nothing here would say so.
func PauseUntil(now time.Time, minutes int, untilTomorrow, open bool) (*time.Time, error) {
	given := 0
	// minutes != 0, not minutes > 0: a body carrying a negative minutes AND
	// another form must be refused rather than have the nonsense silently
	// ignored. A negative on its own falls through to the bound below.
	for _, present := range []bool{minutes != 0, untilTomorrow, open} {
		if present {
			given++
		}
	}
	if given != 1 {
		return nil, ErrPauseDuration
	}
	switch {
	case open:
		// "Until I say": no deadline, so the resume tick never picks it up and
		// only a human clears it.
		return nil, nil
	case untilTomorrow:
		// The NEXT local 06:00, resolved here rather than at render time, so a
		// pause taken at 05:30 ends half an hour later rather than a day and a
		// half (D13). now.Location() is the daemon's own zone, which is what
		// "local" means to the household reading the card.
		//
		// time.Date in a real zone also gets the clock changes right: it
		// resolves 06:00 as that morning's 06:00 whatever happened overnight,
		// which is what "tomorrow morning at six" means to a household — an
		// arithmetic +24h would land at 05:00 or 07:00 twice a year.
		six := time.Date(now.Year(), now.Month(), now.Day(), 6, 0, 0, 0, now.Location())
		if !six.After(now) {
			six = six.AddDate(0, 0, 1)
		}
		return &six, nil
	default:
		if minutes < 1 || minutes > maxPauseMinutes {
			return nil, fmt.Errorf("%w: between one minute and a week", ErrPauseDuration)
		}
		until := now.Add(time.Duration(minutes) * time.Minute)
		return &until, nil
	}
}

// PauseRequest names the subject of a pause in the caller's own terms. The
// screens speak store rows, never intent keys, so a device arrives as its
// whole store row and the intent key is worked out here (D9: promotion is
// silent; the household never meets the idea of an "intent device"). A rule
// already has an intent key, because that is what PATCH /rules/{key} is
// keyed by and what the Rules screen holds.
type PauseRequest struct {
	Kind    string       // "device" | "rule"
	Device  store.Device // when Kind == "device"
	RuleKey string       // when Kind == "rule"
	Until   *time.Time   // nil = "until I say"
}

// storeGroupOf reads a store device's group ONCE, so the mutate closures
// below can capture the row itself rather than the store. That matters
// because a mutate closure is run a second time, inside finishApply, against
// the pending draft (§4.3) — by which point the request's own context is long
// cancelled and a store read inside the closure would fail for a reason that
// has nothing to do with the draft.
//
// A group row deleted between the screen reading it and this call is not a
// reason to refuse a pause: the device simply has no group.
func (m *Manager) storeGroupOf(ctx context.Context, dev store.Device) (*store.Group, error) {
	if dev.GroupID == nil {
		return nil, nil
	}
	g, ok, err := m.cfg.Store.Groups.Get(ctx, *dev.GroupID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return &g, nil
}

// devicePromoter returns the closure that files dev AND its merged aliases
// into any document and hands back their intent keys, the subject's first. It
// promotes the group before the devices, so PromoteDevice has a key to file
// them under (D11: store groups are mirrored into the intent, not replaced by
// it). It is the one place the pause path, the bedtime path and the rules path
// turn a store row into an intent key, so the three can never disagree about
// which key a device has.
//
// Every alias is promoted too, under the SAME group, keeping its OWN hardware
// address (decision 7, 2026-09-17, extended by the owner on tracing it through
// the pause and the bedtime). Merging says two store rows are one physical
// device; it does not replace one MAC with another, and spike S10 confirmed on
// the bench that one laptop holds several permanently valid MACs at once, one
// per SSID it has joined. The renderer emits one src-mac-address reject rule
// per paused device and one /ip/kid-control/device per scheduled one, so an
// address the configuration does not carry is an address the pause and the
// bedtime do not reach — the device simply rejoins on the other SSID.
//
// A DEVICE-scoped rule is the case this does not close. render/firewall.go's
// scopeMatcher emits src-address-list=aw-dev-<ref>, and that list holds the
// subject's own membership row — firewall()'s dev:<ref>:member, written from
// the device's reservation — so the alias gets its reservation and its group
// but the rule still matches the subject alone. Closing that needs one
// configured device to carry a list of addresses, which decision 7 defers as
// a schema change with a migration.
//
// The subject's key is keys[0] and every caller depends on that: it is what
// the pause row is filed under, what the rule's scope names, and which device
// the Bedtime card reads back.
//
// It closes over values only, never over ctx or the store, for the reason
// storeGroupOf explains.
func devicePromoter(dev store.Device, grp *store.Group, aliases []store.Device) func(*intent.Document) []string {
	return func(doc *intent.Document) []string {
		groupKey := ""
		if grp != nil {
			groupKey, _ = PromoteGroup(doc, *grp)
		}
		keys := make([]string, 0, 1+len(aliases))
		key, _ := PromoteDevice(doc, dev, groupKey)
		keys = append(keys, key)
		for _, a := range aliases {
			ak, _ := PromoteDevice(doc, a, groupKey)
			keys = append(keys, ak)
		}
		return keys
	}
}

// pauseMutation resolves a request to the intent key its row is filed under
// and the one-field flip that puts the subject into state paused.
//
// It hands back the store row it resolved for a device — nil for a rule —
// because SetPause's alarm has to name the same device the key was minted
// from: a second, best-effort resolve is one that can answer differently from
// this one, and then one alarm describes two subjects.
//
// The key is worked out here, up front, against the CURRENT document, and
// that is what lets SetPause write its row before the apply. Promotion is
// deterministic — a known MAC returns the key it already has, and an unknown
// one mints from the same name against the same taken set — so the key this
// returns is the key the mutate closure arrives at a moment later, against
// the same version.
//
// It also hands back the hook the pause's apply runs when it SUCCEEDS: for a
// device, ending the connections it already holds open (D1 b), and nil for a
// rule, which has no address to name.
func (m *Manager) pauseMutation(ctx context.Context, req PauseRequest) (string, *store.Device,
	func(*intent.Document) error, func(ctx context.Context, ok bool) []Warning, error) {
	switch req.Kind {
	case "device":
		// A row merged into another is the same physical device, and a pause
		// is the device's. Resolve here rather than trusting the caller:
		// today's one caller resolves first, which makes this free and makes a
		// second caller safe. MergedTarget returns immediately for an unmerged
		// device, with no query at all. applyScopePatch's device case does the
		// same, for the same reason.
		//
		// Here, and not inside the closure below: that closure is replayed
		// against a pending draft with no context and no store to ask, so
		// everything it needs is resolved before it is built. req is a value,
		// so this assignment cannot surprise the caller.
		dev, ok, err := m.cfg.Store.Devices.MergedTarget(ctx, req.Device)
		if err != nil {
			return "", nil, nil, nil, err
		}
		if !ok {
			return "", nil, nil, nil, fmt.Errorf("%w: no device %d", ErrInvalidIntent, req.Device.ID)
		}
		req.Device = dev
		grp, err := m.storeGroupOf(ctx, req.Device)
		if err != nil {
			return "", nil, nil, nil, err
		}
		// The host's own address is read ONCE, here, and captured by value:
		// this closure is run a second time against the pending draft, from
		// finishApply's flip, when the request's own context is long
		// cancelled — the rule storeGroupOf above follows for the group.
		hostIP, _, err := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
		if err != nil {
			return "", nil, nil, nil, err
		}
		// And the address the device is actually on, for the same reason and
		// with the same lifetime: the closure below has no store to ask, and
		// without this the address it allocates comes off the main network
		// whatever network the device lives on.
		obs, aliases, err := m.ObservedOf(ctx, req.Device)
		if err != nil {
			return "", nil, nil, nil, err
		}
		promote := devicePromoter(req.Device, grp, aliases)
		// currentDoc parses a fresh document on every call, so promoting into
		// this one purely to learn the key costs nothing: it is dropped on the
		// next line and startInstant loads its own.
		doc, _, err := m.currentDoc(ctx)
		if err != nil {
			return "", nil, nil, nil, err
		}
		keys := promote(doc)
		// The router's own lease table, read ONCE, here, and only when the
		// closure below really has an address to give — in the version being
		// applied OR in the pending change it is also run against (D2,
		// 2026-09-19 bench round). A device a rule reaches through the group
		// it is about to be filed under needs one, and the address it gets is
		// the one the router already leases it. Captured by value, exactly as
		// hostIP and obs are: the closure runs a second time against the
		// pending draft, from finishApply's flip, and a read there
		// would be a second answer to a question this request has already
		// asked.
		var held HeldLeases
		if leasesNeeded(doc, keys...) || m.draftNeedsAddresses(ctx, promote) {
			if held, err = m.heldLeases(ctx); err != nil {
				return "", nil, nil, nil, err
			}
		}
		// D1 (b), the 2026-09-19 bench round: the reject rule stops NEW
		// connections the moment the apply lands, but a flow the device
		// already holds open is fasttracked, so its packets never reach the
		// filter and something already playing carries on. Dropping this
		// device's entries from the router's connection table is what ends
		// them — the next packet of a flow the table no longer knows is not
		// "established", so it meets the pause row on its way through — and
		// it names EVERY address the pause reaches, the subject's and every
		// merged alias's, the same set the reject rules cover.
		//
		// Built here, where obs and held are, and closing over values only, for
		// storeGroupOf's reason: this runs from the apply's completion hook,
		// after the request's own context is long gone. It does nothing when
		// the apply FAILED — a pause that never landed has no rule for an
		// ended connection to meet, and safe mode has put the router back.
		// The flush itself is best effort: its failure is a warning on the
		// result, never a failure of the pause.
		//
		// The address for each MAC is the router's OWN answer where this
		// request read the lease table: device_ips is what the store last
		// OBSERVED, which is what HeldLeases' doc comment warns about — it
		// holds addresses the router has since re-leased to somebody else —
		// and this is the one operation in the round that ENDS connections.
		// With no lease entry (or no read: held is nil when nothing needed an
		// address) the observed address is the only one there is to name.
		endConnections := func(ctx context.Context, ok bool) []Warning {
			if !ok {
				return nil
			}
			addrs := make([]string, 0, len(obs))
			for mac, ip := range obs {
				if leased, has := held[mac]; has {
					ip = leased
				}
				addrs = append(addrs, ip)
			}
			failed := func(err error) []Warning {
				slog.Warn("the device's open connections could not be ended",
					"device", keys[0], "err", err)
				return []Warning{errorWarning("Amberwall could not end the device's open connections, "+
					"so something already playing may carry on for a while.", err)}
			}
			c, cerr := m.cfg.Client()
			if cerr != nil {
				return failed(cerr)
			}
			removed, ferr := flushConnections(ctx, c, addrs)
			var out flushOutOfTime
			switch {
			case errors.As(ferr, &out):
				// The flush ran out of its own 15 s with rows it never tried.
				// Nothing went wrong at the router — there is no error to quote
				// — so the household hears the partial sentence rather than
				// the failure's: the same fact (something already playing may
				// carry on) without a reason that would be a lie.
				slog.Warn("the device's open connections could not all be ended in time",
					"device", keys[0], "removed", removed, "left", out.left)
				return []Warning{{Words: "Amberwall could not end all of the device's open connections in time, " +
					"so something already playing may carry on for a while."}}
			case ferr != nil:
				return failed(ferr)
			case removed > 0:
				slog.Info("a paused device's open connections were ended",
					"device", keys[0], "connections", removed)
			}
			return nil
		}
		return keys[0], &dev, func(doc *intent.Document) error {
			keys := promote(doc)
			d := doc.Device(keys[0])
			if d == nil {
				return fmt.Errorf("%w: %s is not in the configuration", ErrInvalidIntent, req.Device.MAC)
			}
			// A rule can already reach this device — and every address merged
			// into it — through the group they are about to be filed under
			// (D11), and validation demands a fixed address for every device a
			// scope reaches. Promotion is what puts them under that group, so
			// this is where the addresses have to come from.
			for _, k := range keys {
				if _, aerr := allocateIfScoped(doc, k, hostIP, obs, held); aerr != nil {
					return aerr
				}
			}
			// EVERY address, not just the subject's. The renderer emits one
			// src-mac-address reject rule per paused device, so a pause that
			// flipped only keys[0] would stop at the SSID that MAC joined and
			// the device would rejoin on another, unpaused. d is still keys[0]
			// and is what the pause row is filed under.
			for _, k := range keys {
				if kd := doc.Device(k); kd != nil {
					kd.Paused = true
				}
			}
			return nil
		}, endConnections, nil
	case "rule":
		if req.RuleKey == "" {
			return "", nil, nil, nil, fmt.Errorf("%w: say which rule to pause", ErrInvalidIntent)
		}
		key := req.RuleKey
		// The Rules screen lists the WORKING document (§7) while this path
		// resolves against the version that is actually applied (§4.2), so a
		// household that has just added a rule can press Pause on something
		// the router has never heard of. That gap is resolved here, where
		// there is a live context and a store to ask, rather than inside the
		// closure below: finishApply's flip runs that a second time
		// against the pending draft, with no store access of its own.
		cur, _, err := m.currentDoc(ctx)
		if err != nil {
			return "", nil, nil, nil, err
		}
		if !hasRule(cur, key) {
			inDraft, derr := m.draftHasRule(ctx, key)
			if derr != nil {
				return "", nil, nil, nil, derr
			}
			if inDraft {
				return "", nil, nil, nil, fmt.Errorf("%w: %q is still waiting in the change you have not applied — review and apply it, then pause the rule", ErrInvalidIntent, key)
			}
			return "", nil, nil, nil, fmt.Errorf("%w: there is no rule %q", ErrInvalidIntent, key)
		}
		return key, nil, func(doc *intent.Document) error {
			for i := range doc.Rules {
				if doc.Rules[i].Key == key {
					// D8: a paused rule IS a disabled rule. Pause and off
					// render identically, and the deadline row is the only
					// thing that tells them apart — which is also why a rule
					// that was already off, then paused, then resumed, comes
					// back on. The screen says which state it is in.
					doc.Rules[i].Enabled = false
					return nil
				}
			}
			return fmt.Errorf("%w: there is no rule %q", ErrInvalidIntent, key)
		}, nil, nil
	default:
		return "", nil, nil, nil, fmt.Errorf("%w: a pause is for a device or a rule", ErrInvalidIntent)
	}
}

// pauseWriteClear and pauseWriteRestore name the compensating write in a
// pause_stuck alarm's payload: the delete that undoes a pause whose apply
// failed, and the put-back that undoes a resume whose apply failed, or a
// pause whose write had replaced a running pause's row.
// pauseWriteResume names the timed resume itself, when a fatal finding
// refused it (launch-safety spec O3).
const (
	pauseWriteClear   = "clear"
	pauseWriteRestore = "restore"
	pauseWriteResume  = "resume"
)

// pauseSubject is the thing a stuck pause hangs off, resolved so the alarm can
// SAY WHICH ONE: the name a household reads, the intent key behind it, and the
// device id when that thing is a device — Alerts.tsx turns a nil id into no
// link at all, and an unnamed subject into the word "Router", which is how a
// row that says "press Resume" stops saying what to press it on.
type pauseSubject struct {
	Kind     string // "device" or "rule"
	Key      string // the intent key, which is what the row is filed under
	Name     string // never empty: the key is the fallback
	DeviceID *int64 // nil for a rule
}

// pauseSubjectOf resolves what a pause_stuck alarm should call the thing its
// row is filed under.
//
// SetPause already holds the store device it was handed and passes it in as
// known; ClearPause has only the kind and the key, which is what this lookup
// exists for — the resume path must name the same subject the pause path
// knows, and it arrives with nothing but a row.
//
// It is best effort, like aliasMACsOf and for the same reason: a subject
// that has left the configuration, a store row that was never there, or a
// router this cannot read all fall back to the intent key. That is never
// nothing and it is the string every screen already files the subject under,
// which is the whole of what the alarm needs. Nothing here may fail a resume:
// wording is worth less than the resume the household asked for.
func (m *Manager) pauseSubjectOf(ctx context.Context, kind, key string, known *store.Device) pauseSubject {
	s := pauseSubject{Kind: kind, Key: key, Name: key}
	if kind == "rule" {
		// A rule's own name is the heading on the Rules screen (Rules.tsx
		// shows rule.name); the key is a slug no screen ever shows.
		doc, _, err := m.currentDoc(ctx)
		if err != nil {
			return s
		}
		for i := range doc.Rules {
			if doc.Rules[i].Key == key {
				s.Name = firstNonEmpty(doc.Rules[i].Name, key)
				return s
			}
		}
		return s
	}
	dev := known
	if dev == nil {
		// The same key → MAC → store row path aliasMACsOf walks, for the
		// same reason: the document knows the key, and only the store knows
		// what the household calls the device.
		doc, _, err := m.currentDoc(ctx)
		if err != nil {
			return s
		}
		d := doc.Device(key)
		if d == nil {
			return s
		}
		got, ok, derr := m.cfg.Store.Devices.GetByMAC(ctx, strings.ToUpper(d.MAC))
		if derr != nil || !ok {
			return s
		}
		dev = &got
	}
	s.Name = firstNonEmpty(dev.Name, dev.Hostname, dev.MAC, key)
	if dev.ID > 0 {
		id := dev.ID
		s.DeviceID = &id
	}
	return s
}

// compensate performs a pause row's compensating write and, when THAT write
// fails too, raises pause_stuck (decision 5, 2026-09-17).
//
// Both orderings in this file rest on the compensating write succeeding:
// SetPause writes the row first and deletes it when the apply fails,
// ClearPause deletes it first and puts it back when the apply fails. A double
// failure leaves an open-ended pause with no automatic recovery and a device
// paused on the router with nothing on screen to explain it. It is the only
// state in this milestone where a household can be cut off with no control
// that fixes it, which is what alarms are for; the warning that was already
// here reaches nobody, so it stays and the alarm is added beside it.
//
// The alarm carries the subject's resolved name and, for a device, its id, on
// top of the kind/key/write/error the payload already had: without them the
// Alerts row reads "Router" and the push says "has a stuck pause" of nobody in
// particular, and neither is a sentence a household can act on. The shape is
// threat_alarms.go's — payload "name" plus NewAlarm.DeviceID — rather than a
// second invention of the same two fields.
//
// The dedupe key is the subject, so a device that gets stuck, is fixed by
// hand and gets stuck again raises a second alarm only once the first has
// been acknowledged — store.AlarmsRepo.Raise's own semantics, the same ones
// config_drift relies on.
//
// context.WithoutCancel is load-bearing on the synchronous path and a no-op on
// the background one. SetPause's and ClearPause's default branches run on the
// request's own context, and the commonest reason a compensating write fails
// is that context dying under it — raising on it there would lose the alarm
// for precisely the reason it was needed. Every path that launches an apply —
// startInstant, StartApply, startMaintenance — hands runApply a
// context.WithoutCancel, so the completion hooks run on one already and
// raiseStuck's wrap is a no-op there. It is written this way anyway because
// this function cannot tell the two paths apart, and the cost of being wrong
// the other way is an alarm nobody ever sees.
func (m *Manager) compensate(ctx context.Context, s pauseSubject, write string,
	fn func(context.Context) error) error {
	err := fn(ctx)
	if err == nil {
		return nil
	}
	m.raiseStuck(ctx, s, write, err.Error())
	return err
}

// raiseStuck raises pause_stuck for s: write names what did not happen, and
// why says why. It raises on context.WithoutCancel(ctx), for compensate's
// reason, and logs a raise that fails.
func (m *Manager) raiseStuck(ctx context.Context, s pauseSubject, write, why string) {
	if rerr := m.raise(context.WithoutCancel(ctx), store.NewAlarm{
		Type: "pause_stuck", DedupeKey: s.Kind + ":" + s.Key, At: m.cfg.Now(),
		DeviceID: s.DeviceID,
		Payload: map[string]string{"kind": s.Kind, "key": s.Key, "name": s.Name,
			"write": write, "error": why}}); rerr != nil {
		slog.Warn("a stuck pause could not be raised as an alarm",
			"kind", s.Kind, "key", s.Key, "write", write, "err", rerr)
	}
}

// SetPause pauses a device or a rule (spec §6).
//
// THE ORDER IS LOAD-BEARING. The row is written FIRST, then the apply runs,
// and the write is undone if the apply is refused or fails: the row is
// deleted again, or, when the write replaced a running pause's row, that row
// is put back as it was, with its end time and the time it was written. The
// reverse order is worse: an apply that succeeded with no row behind it
// leaves a device paused with no automatic resume and nothing on screen to
// explain it, and the household's only way back is to find the pause and
// clear it by hand. A row with no apply behind it is the harmless failure —
// the next resume tick finds a row whose document change is empty, deletes
// it and applies nothing (§12, row 2).
//
// It returns as soon as the apply is under way, like every other write path
// here; the outcome rides the existing "apply" event, and the row's own undo
// rides startInstant's completion hook.
func (m *Manager) SetPause(ctx context.Context, user string, req PauseRequest) error {
	key, dev, mutate, endConnections, err := m.pauseMutation(ctx, req)
	if err != nil {
		return err
	}
	// What the write below replaces, read under the key it writes:
	// pauseMutation's, never one from the request, which on a merged row
	// names the alias while the row is filed under the merge target.
	prior, hadPrior, err := m.cfg.Store.Pauses.Get(ctx, req.Kind, key)
	if err != nil {
		return err
	}
	if err := m.cfg.Store.Pauses.Set(ctx, store.Pause{Kind: req.Kind, Key: key,
		Until: req.Until, At: m.cfg.Now()}); err != nil {
		return err
	}
	// The alarm names the device, and a stuck pause is the one moment somebody
	// has to find it. dev is the row pauseMutation resolved the key FROM — the
	// same resolve, so the alarm's key, its name and its device id cannot
	// describe two subjects. A second, best-effort resolve could: its failure
	// left the alarm filed under the merge target's key while its name and id
	// came from the alias. A rule resolves no device and passes nil, and
	// pauseSubjectOf answers a rule from the document itself.
	subj := m.pauseSubjectOf(ctx, req.Kind, key, dev)
	// The undo half of §12 row 1: an apply that FAILS in the background undoes
	// the row's write, because safe mode has already reverted the router. With
	// no row before, the row goes: one left behind would claim a pause that is
	// not there. With a running pause's row before, that row comes back as it
	// was: without it, that pause would never end by itself. An undo that
	// fails too is decision 5's alarm, raised inside compensate. The refusal
	// below undoes the same way.
	undoRow := func(ctx context.Context) error {
		return m.cfg.Store.Pauses.Delete(ctx, req.Kind, key)
	}
	write, warning := pauseWriteClear, "Amberwall could not clear the pause after the change did not work, "+
		"so it may still show as paused."
	if hadPrior {
		undoRow = func(ctx context.Context) error { return m.cfg.Store.Pauses.Set(ctx, prior) }
		write, warning = pauseWriteRestore, "Amberwall could not put the pause's end time back after the change "+
			"did not work, so the pause may not end when it was set to."
	}
	undo := func(ctx context.Context, ok bool) []Warning {
		if ok {
			return nil
		}
		if derr := m.compensate(ctx, subj, write, undoRow); derr != nil {
			return []Warning{errorWarning(warning, derr)}
		}
		return nil
	}
	// One hook, two outcomes: the row's undo runs when the apply FAILED, and
	// a device pause's connection flush runs when it succeeded (D1 b). A rule
	// pause has no addresses and no flush, so its hook is nil.
	finish := undo
	if endConnections != nil {
		finish = func(ctx context.Context, ok bool) []Warning {
			return append(undo(ctx, ok), endConnections(ctx, ok)...)
		}
	}
	err = m.startInstant(ctx, user, mutate, "pause", "Paused "+subj.Name, finish)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNothingToApply):
		// The document already reads that way — a pause somebody set by hand,
		// or one this request is merely re-dating. The subject is in the state
		// that was asked for and the row is the new deadline, so this is a
		// success with nothing to do.
		return nil
	default:
		if derr := m.compensate(ctx, subj, write, undoRow); derr != nil {
			return errors.Join(err, derr)
		}
		return err
	}
}

// resumeUser is who the version says did it when the tick resumes a pause.
// Nobody pressed anything; the deadline simply arrived.
const resumeUser = "amberwall"

// resumeMutation is pauseMutation's inverse, keyed by the intent key alone: a
// resume names a row that already exists, so there is nothing left to promote
// and no store row to read. That is also why it needs no context.
//
// A subject that has left the configuration while it was paused is not an
// error. The document has nothing to un-pause, the change comes out empty,
// and deleting the row IS the whole of the resume.
//
// macs are the hardware addresses merged into the subject, resolved by the
// caller (aliasMACsOf) and captured by value like everything else these
// closures need. They are here because pauseMutation pauses EVERY address a
// physical device holds — one src-mac-address reject rule each — and a resume
// that cleared only the key its row is filed under would leave the rest paused
// for ever: the row is gone, so no tick comes back for it, and no screen shows
// an alias. That is decision 5's "cut off with no control that fixes it",
// reached by an ordinary resume.
//
// The aliases are matched by MAC rather than by key because the MAC is what
// the store knows and what survives a document this closure has never seen —
// it runs a second time against the pending draft.
func resumeMutation(kind, key string, macs []string) (func(*intent.Document) error, error) {
	switch kind {
	case "device":
		return func(doc *intent.Document) error {
			if d := doc.Device(key); d != nil {
				d.Paused = false
			}
			for _, mac := range macs {
				for i := range doc.Devices {
					if strings.EqualFold(doc.Devices[i].MAC, mac) {
						doc.Devices[i].Paused = false
					}
				}
			}
			return nil
		}, nil
	case "rule":
		return func(doc *intent.Document) error {
			for i := range doc.Rules {
				if doc.Rules[i].Key == key {
					doc.Rules[i].Enabled = true
				}
			}
			return nil
		}, nil
	default:
		return nil, fmt.Errorf("%w: a pause is for a device or a rule", ErrInvalidIntent)
	}
}

// aliasMACsOf resolves the hardware addresses merged into the device a pause
// row is filed under, as the store knows them NOW.
//
// It is resolved here, before the mutate closure is built, and captured by
// value: that closure runs a second time against the pending draft, from
// finishApply's flip, and has no store to ask.
//
// Re-resolving at resume time rather than recording the addresses in the
// pauses table is deliberate. The row stays a DEADLINE record rather than a
// state record (D6), and nothing needs a migration. The cost is that it is
// best effort: a merge undone, or a device deleted from the inventory while it
// was paused, leaves an entry this cannot name and which stays paused in the
// document. Do not try to make it exact. What that residue gets instead is the
// orphan prune, which stops the pauses table accumulating a row nothing will
// ever resume; the entry itself stays visible in the configuration on Maintain
// and on the router as aw:pause:<key>, and decision 5's alarm is what says a
// compensating write did not land.
//
// A rule pause has no addresses at all, and a key with no store row behind it
// answers with none rather than failing: a resume must not be refused because
// the inventory has moved on.
func (m *Manager) aliasMACsOf(ctx context.Context, kind, key string) ([]string, error) {
	if kind != "device" {
		return nil, nil
	}
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		if errors.Is(err, ErrNotManaged) {
			return nil, nil
		}
		return nil, err
	}
	d := doc.Device(key)
	if d == nil {
		return nil, nil
	}
	dev, ok, err := m.cfg.Store.Devices.GetByMAC(ctx, strings.ToUpper(d.MAC))
	if err != nil || !ok {
		return nil, err
	}
	aliases, err := m.cfg.Store.Devices.Aliases(ctx, dev.ID)
	if err != nil {
		return nil, err
	}
	macs := make([]string, 0, len(aliases))
	for _, a := range aliases {
		macs = append(macs, strings.ToUpper(a.MAC))
	}
	return macs, nil
}

// ClearPause resumes a paused device or rule (spec §6).
//
// The row moves FIRST here too, for the mirror of SetPause's reason: the row
// is always written to the state the household just asked for, and put back
// only if the apply that would have justified it fails, so §12's "the row
// stays, the tick retries on the next pass" holds. Taking it away up front is
// also what stops the resume tick firing a second time while this apply is
// still running.
//
// A resume whose document change is EMPTY — a stale row the daemon died
// behind, or a household that switched the rule back on by hand — deletes the
// row and applies nothing. That is the whole recovery story for §12's "pause
// row written, daemon dies before the apply", and it is why ErrNothingToApply
// exists as something other than a failure.
func (m *Manager) ClearPause(ctx context.Context, user, kind, key string) error {
	macs, err := m.aliasMACsOf(ctx, kind, key)
	if err != nil {
		return err
	}
	mutate, err := resumeMutation(kind, key, macs)
	if err != nil {
		return err
	}
	row, had, err := m.cfg.Store.Pauses.Get(ctx, kind, key)
	if err != nil {
		return err
	}
	// A resume arrives with a kind and a key and nothing else, so the subject
	// is resolved from them, whether or not there is a row: the version's
	// summary names it (bench 2026-09-27 finding 40e), and a resume with no row
	// left behind still records a version. The alarm a failed put-back raises
	// names it too: that alarm lands when the device is cut off with no
	// control that fixes it, and "a stuck pause" on its own names nobody.
	subj := m.pauseSubjectOf(ctx, kind, key, nil)
	if had {
		if err := m.cfg.Store.Pauses.Delete(ctx, kind, key); err != nil {
			return err
		}
	}
	putBack := func(ctx context.Context) error { return m.cfg.Store.Pauses.Set(ctx, row) }
	restore := func(ctx context.Context, ok bool) []Warning {
		if ok || !had {
			return nil
		}
		if serr := m.compensate(ctx, subj, pauseWriteRestore, putBack); serr != nil {
			return []Warning{errorWarning("Amberwall could not put the pause back after ending it did not "+
				"work, so it may not end by itself.", serr)}
		}
		return nil
	}
	err = m.startInstant(ctx, user, mutate, "resume", "Ended the pause on "+subj.Name, restore)
	switch {
	case err == nil, errors.Is(err, ErrNothingToApply):
		return nil
	default:
		if had {
			if serr := m.compensate(ctx, subj, pauseWriteRestore, putBack); serr != nil {
				return errors.Join(err, serr)
			}
		}
		return err
	}
}

// pruneOrphans deletes pause rows whose subject has left the configuration.
//
// A row with a deadline is deleted when it expires, and a resume with nothing
// to do deletes its own, so every row a household can see on a screen is
// cleaned up already. An open-ended ("until I say") row whose device or rule
// was removed by an edit on Maintain is the one that stays for ever: it is
// invisible on every screen, and it would read as a pause on whatever later
// took that key.
//
// Four things decide whether a row may go, and each of them exists because
// getting it wrong deletes a legitimate row.
//
// NOT WHILE AN APPLY IS IN FLIGHT. SetPause writes its row FIRST and applies
// after (spec §6), so mid-apply the current version does not name a newly
// promoted device yet. A busy manager prunes nothing at all; the next tick is
// fifteen seconds away and an orphan has waited for ever already.
//
// NOT A ROW WRITTEN SINCE THE CURRENT VERSION. That is the window the check
// above leaves: the row is on disk before the apply lock is taken, so there is
// a moment in which nothing is running and the row is still ahead of the
// configuration. A genuine orphan is always older than the version that
// removed its subject.
//
// NOT A SUBJECT THAT IS ONLY IN THE PENDING DRAFT. A household can add a
// device or a rule, park it as a draft and pause it before the draft is
// applied — pauseMutation has a sentence for exactly that state. The current
// version does not name it and will not until the draft is applied.
//
// NOT A ROW THAT HAS MOVED ON SINCE THE LISTING. kind and key are not a row's
// identity in time: a device key is minted from a display name, so a household
// that replaces a device and reuses its name mints the key an orphan row still
// holds, and this pass would be holding the older row when the newer one
// appears. The delete is therefore conditional on the row still carrying the
// write time this pass read, and a row rewritten underneath it is left alone;
// that pause is not this pass's to end.
//
// A failure deletes nothing further and is reported; the next tick tries
// again.
func (m *Manager) pruneOrphans(ctx context.Context) error {
	if err := m.applyBusy(); err != nil {
		return nil
	}
	rows, err := m.cfg.Store.Pauses.List(ctx)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	// pruneListBlock is a test seam: it holds the pass open between the
	// listing above and the deletes below, which is the window a row can be
	// rewritten in.
	if m.pruneListBlock != nil {
		m.pruneListBlock()
	}
	cur, v, err := m.currentDoc(ctx)
	if err != nil {
		// An unmanaged router has no configuration to judge a row against, and
		// that is not a failure of this pass.
		if errors.Is(err, ErrNotManaged) {
			return nil
		}
		return err
	}
	draft, err := m.draftDoc(ctx)
	if err != nil {
		return err
	}
	for _, p := range rows {
		if !p.At.Before(v.At) {
			continue
		}
		if pauseSubjectIn(cur, p) || pauseSubjectIn(draft, p) {
			continue
		}
		cleared, derr := m.cfg.Store.Pauses.DeleteIfUnchanged(ctx, p)
		if derr != nil {
			return fmt.Errorf("clearing the pause on %s %s: %w", p.Kind, p.Key, derr)
		}
		if !cleared {
			// The row is no longer the one this pass read: it was rewritten
			// while the pass ran, and the pause it describes now is not this
			// pass's to end.
			continue
		}
		slog.Info("a pause whose subject has left the configuration was cleared",
			"kind", p.Kind, "key", p.Key)
	}
	return nil
}

// pauseSubjectIn reports whether doc still carries a pause row's subject. A
// nil doc — there is no pending draft — carries nothing.
//
// A kind nothing writes answers yes, so the row is left alone: a pass that
// deletes must not delete a row it does not understand.
func pauseSubjectIn(doc *intent.Document, p store.Pause) bool {
	if doc == nil {
		return false
	}
	switch p.Kind {
	case "device":
		return doc.Device(p.Key) != nil
	case "rule":
		return hasRule(doc, p.Key)
	}
	return true
}

// draftDoc is the pending change's document, or nil when there is none.
//
// Unlike draftHasRule, a draft that will not parse is REPORTED rather than
// treated as absent. That function only ever chose between two sentences for a
// pause being refused either way; this one's answer is acted on by deleting a
// row, so "there is no draft" and "I could not tell" must not be the same
// answer.
func (m *Manager) draftDoc(ctx context.Context) (*intent.Document, error) {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil || !ok {
		return nil, err
	}
	return intent.Load(d.Intent)
}

// ResumeDue resumes every pause whose deadline has passed (D7). The engine's
// tick calls it once a minute, which is the granularity the product promises,
// and a deadline that passed while the daemon was down is picked up by the
// first tick after start — because Due asks the table, not a timer.
//
// The sweep also prunes, before it resumes: a pause row whose device or rule
// has left the configuration has no deadline to expire and nothing on any
// screen to clear it, so this tick is the only thing that ever will. Pruning
// goes first so it sees a quiet manager — each resume below launches an apply
// of its own, and pruneOrphans refuses to run while one is in flight.
//
// One failure does not stop the pass: each row is tried, the failure is
// logged once per row per pass (§12 row 3), and the row stays for the next
// tick to retry. The first error is returned for a caller that wants one; the
// tick itself only logs it.
//
// The error returned is whichever half failed first, and it does not say
// which: a prune that could not clear an orphaned row and a resume that could
// not be applied are one error each, and each is logged accurately here before
// it goes out. A caller that logs it must therefore not describe it as a
// failed resume — during a prune failure no resume is attempted at all.
//
// One resume per sweep, in practice. Each row it resumes launches an apply of
// its own, so a sweep that finds several due rows resumes the first and
// refuses the rest with ErrApplyInProgress — the refused row is put back by
// ClearPause's own mirror of §6's ordering, and the next tick resumes the next
// one. N rows due together therefore take N sweeps, each with a warning. That
// is fine at a household's scale, and whatever changes it has to keep the
// retry: TestResumeDueResumesOneRowPerSweep pins both halves.
//
// It writes only to the router Amberwall manages (launch-safety spec O1).
// While another router is connected, or none Amberwall manages, it returns
// nil, keeps every row, and says once that timed resumes are waiting
// (resumesWait). Overdue pauses end on the first tick after the router
// Amberwall manages is connected again.
//
// A resume a fatal finding refuses (launch-safety spec O3) keeps its row, as
// any failed resume does, and raises pause_stuck with the finding's words:
// nobody pressed anything, so nobody saw the refusal. While that alarm is
// new, the next tick's refusal raises nothing (Raise's dedupe); once it is
// acknowledged, the next refusal raises it again, because the device is
// still paused.
func (m *Manager) ResumeDue(ctx context.Context, now time.Time) error {
	// O1, once for the whole sweep: on a router Amberwall does not manage the
	// rows stay and their resumes wait. Without this, ClearPause would delete
	// each due row, be refused, and put it back, on every tick.
	if err := m.ownsRouter(ctx); err != nil {
		if errors.Is(err, ErrDifferentRouter) || errors.Is(err, ErrNotManaged) {
			return m.resumesWait(ctx, now)
		}
		return err
	}
	m.resumesWaiting.Store(false)
	var first error
	if perr := m.pruneOrphans(ctx); perr != nil {
		slog.Warn("pause rows whose subjects have gone could not be cleared", "err", perr)
		first = perr
	}
	due, err := m.cfg.Store.Pauses.Due(ctx, now)
	if err != nil {
		return errors.Join(first, err)
	}
	for _, p := range due {
		if rerr := m.ClearPause(ctx, resumeUser, p.Kind, p.Key); rerr != nil {
			slog.Warn("a pause could not be resumed", "kind", p.Kind, "key", p.Key, "err", rerr)
			if errors.Is(rerr, ErrFatalFinding) {
				m.raiseStuck(ctx, m.pauseSubjectOf(ctx, p.Kind, p.Key, nil), pauseWriteResume,
					strings.TrimPrefix(rerr.Error(), ErrFatalFinding.Error()+": "))
			}
			if first == nil {
				first = rerr
			}
		} else {
			// D3 (bench finding 14): nobody pressed anything and the router
			// changed, which is exactly the change a household most needs the
			// log to name.
			slog.Info("a pause ended: its deadline passed", "kind", p.Kind, "key", p.Key)
		}
	}
	return first
}

// hasRule reports whether doc carries a rule with this key.
func hasRule(doc *intent.Document, key string) bool {
	return slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == key }) >= 0
}

// draftHasRule reports whether the pending change, if there is one, carries a
// rule with this key. It only ever chooses between two sentences for a pause
// that is being refused either way, so an absent draft answers no, and a draft
// that cannot be parsed answers no as well: PutDraft validates every document
// on the way in, so a draft in that state is not one this product reaches. A
// store that will not answer at all is a different thing and is reported, not
// guessed at.
func (m *Manager) draftHasRule(ctx context.Context, key string) (bool, error) {
	d, ok, err := m.cfg.Store.Drafts.Get(ctx)
	if err != nil || !ok {
		return false, err
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		return false, nil
	}
	return hasRule(doc, key), nil
}
