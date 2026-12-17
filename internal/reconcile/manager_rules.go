package reconcile

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// RulesPatch is PATCH /rules and PATCH /devices/{id}/schedule. Exactly one
// section is present per request — the same rule PATCH /protect and PATCH
// /network follow, for the same reason: a patch carrying two sections has no
// honest error message when the second one is the invalid half.
type RulesPatch struct {
	Rule     *RulePatch     `json:"rule,omitempty"`     // add, edit or remove one rule
	Schedule *SchedulePatch `json:"schedule,omitempty"` // one device's bedtime
}

// RulePatch adds, edits or removes one rule. An empty Key is an addition, and
// its key is minted from Name against the keys already in the working
// document. Keys are immutable once minted (master §5), so a rename never
// moves one and a rendered comment=aw:rule:<key> never has to follow it.
type RulePatch struct {
	Key      string         `json:"key,omitempty"` // empty = add
	Name     *string        `json:"name,omitempty"`
	Enabled  *bool          `json:"enabled,omitempty"`
	Action   *string        `json:"action,omitempty"` // block | allow
	Target   *TargetPatch   `json:"target,omitempty"`
	Scope    *ScopePatch    `json:"scope,omitempty"`
	Schedule *RuleTimePatch `json:"schedule,omitempty"`
	Remove   bool           `json:"remove,omitempty"`
}

// TargetPatch is what a rule matches. Type "list" is not offered (D15):
// custom target lists are Phase 2 and nothing in the product creates those
// lists, so a rule pointed at one would render a matcher against an address
// list that never exists.
type TargetPatch struct {
	Type              string  `json:"type"` // domain | ip | cidr | port
	Value             string  `json:"value"`
	IncludeSubdomains *bool   `json:"includeSubdomains,omitempty"`
	Protocol          *string `json:"protocol,omitempty"` // tcp | udp, port targets
}

// ScopePatch names the subject in the caller's own terms. The screens know
// store rows, not intent keys, so the manager resolves and promotes: a
// DeviceID or GroupID becomes an intent key, minting the entry and allocating
// a fixed address when the scope needs one (§5). Type "all" carries neither
// id.
type ScopePatch struct {
	Type     string `json:"type"` // all | group | device
	DeviceID *int64 `json:"deviceId,omitempty"`
	GroupID  *int64 `json:"groupId,omitempty"`
}

// RuleTimePatch is a rule's own time window. A patch whose Days, From and To
// are all empty CLEARS the schedule: a nil pointer and an absent JSON field
// are the same value once decoded, so "send null to clear it" is not
// expressible, and the emptied window is the clear instead.
type RuleTimePatch struct {
	Days []string `json:"days"` // mon..sun
	From string   `json:"from"` // HH:MM
	To   string   `json:"to"`   // HH:MM
}

// SchedulePatch is one device's bedtime (D12). Task 12 handles it.
type SchedulePatch struct {
	DeviceID int64   `json:"deviceId"` // a store device; promoted if needed
	Enabled  *bool   `json:"enabled,omitempty"`
	Weekdays *string `json:"weekdays,omitempty"` // "07:00-20:00", or "" to allow all day
	Weekends *string `json:"weekends,omitempty"`
}

// PatchNotes is what a save says out loud beside the draft it parks, because
// a save now carries two things the screen reads aloud rather than one.
// Addressed keeps its name and its place on the wire so nothing already
// reading it breaks (D10, spec §5).
type PatchNotes struct {
	Addressed int `json:"addressed"`

	// NextJoin names the devices this save gave a BAND address to, because
	// the router holds no usable lease for them (D2, 2026-09-19 bench round).
	// Such a device is not on that address yet: a rule scoped to it reaches
	// it only when it next speaks DHCP, and the screen says so. Omitted when
	// there are none, so a caller never has to tell [] apart from absent.
	NextJoin []string `json:"nextJoin,omitempty"`

	Warning string `json:"warning,omitempty"`
}

// blocklistWarning is decision 6 (2026-09-17). It WARNS and never refuses:
// blocking a name for one group, or at some times, is a real thing to want,
// and so is allowing one for every device, so a refusal would block a
// legitimate case; the household is told at the point of saving. (A website
// allow for one group, the case decision 6 was first written for, is refused
// by the strict tier since O5 of the launch-safety spec.)
//
// The un-blocking is a property of what the renderer emits, so this asks the
// same question the renderer does (internal/render/firewall.go's rule, through
// intent.Rule.LookupRow): a domain target renders an /ip/dns/static FWD row
// when the rule is ENABLED and is anything but a block for every device with
// no times — an allow, a block for a group or a device, or a block with times.
// That row wins over the adlist that had the name blocked for everyone, at
// every hour: a lookup row has no time. A disabled rule renders no lookup row
// at all, whatever its action or scope; a block for every device with no
// times renders NXDOMAIN instead and un-blocks nothing. Both say nothing.
//
// A nil Feeds — which is what most of this package's manager tests hold — and
// a nil Matcher, which is what the service holds before its first fetch cycle
// completes, both mean "no warning". Matcher.Match is already nil-safe
// (internal/feeds/matcher.go), so the only guard needed here is the interface
// field itself.
func (m *Manager) blocklistWarning(r *intent.Rule) string {
	// An empty value is belt-and-braces and CANNOT change an outcome:
	// Matcher.Match (internal/feeds/matcher.go) already answers ("", false)
	// for an empty string, so the lookup below says "no warning" for such a
	// rule whether this guard names it or not. It stays because "a rule with
	// no target says nothing" reads at the top, beside the other reasons this
	// function has nothing to say — do not write a test for it, there is no
	// branch here to reach.
	if r == nil || r.Target.Type != "domain" || r.Target.Value == "" {
		return ""
	}
	// A disabled rule renders no lookup row at all now, so it shadows nothing
	// and there is nothing to warn about. This function's comment above says
	// it asks the same question the renderer does; that is what keeps it true.
	// Reachable ordinarily: the Rules screen never sends `enabled` on an edit,
	// so renaming a paused rule arrives here with Enabled still false.
	if !r.Enabled {
		return ""
	}
	if r.LookupRow() == intent.LookupRefuse {
		return ""
	}
	if m.cfg.Feeds == nil {
		return ""
	}
	// The website as the rule will carry it: every write normalises it
	// (intent.Normalise), and the router looks up that name.
	site := intent.NormaliseDomain(r.Target.Value)
	key, ok := m.cfg.Feeds.Matcher().Match(site)
	if !ok {
		return ""
	}
	// A curated list has a name a household recognises; a custom one is shown
	// by its key, which is what the household typed (M3a decision P24, the rule
	// internal/api's listNameFor already follows).
	list := key
	if e, curated := feeds.Curated(key); curated {
		list = e.Name
	}
	// The second sentence is the one that can mislead: for a scope of every
	// device the set of devices the rule does not cover is EMPTY by
	// construction, so "every device it does not cover" would imply a shield
	// that is not there (M4a review; ruled 2026-09-17). A block with times
	// stops the name inside them only: at every other hour its FWD row lets
	// the name through for the devices it covers as well.
	head := site + " is already blocked for every device by " + list +
		". This rule makes it reachable again for every device"
	withTimes := r.Action != "allow" && r.Schedule != nil
	switch {
	case withTimes && r.Scope.Type == "all":
		return head + " outside the times it blocks."
	case withTimes:
		return head + " it does not cover, and for the ones it covers outside the times it blocks."
	case r.Scope.Type == "all":
		return head + "."
	}
	return head + " it does not cover."
}

// PatchRules merges exactly one section into the working document — the
// pending draft if one exists, else the current version — validates it and
// parks it as the draft with source "rules". It mirrors PatchProtect, and
// deliberately: the Rules screen's Save has to behave exactly as the Protect
// and Network screens' Saves already do.
//
// The notes are what the web says before the draft is parked: how many devices
// were given a fixed address on the way (D10), and — decision 6 — whether the
// rule's own target is a name a blocklist already covered.
func (m *Manager) PatchRules(ctx context.Context, user string, p RulesPatch) (DraftInfo, PatchNotes, error) {
	info, notes, err := m.patchRulesWith(ctx, user, p, nil)
	if !errors.Is(err, errLeasesNeeded) {
		return info, notes, err
	}
	// A device this save reaches needs a fixed address, and that address is
	// the one the router already leases it (D2). The lease table is a read of
	// the router, which the draft lock never spans (M5c spec §5.5, R6), so it
	// is read here with the lock released, and the save starts again from the
	// top with the table in hand. The router is still asked at most once, and
	// only when an address is needed (P3).
	held, err := m.heldLeases(ctx)
	if err != nil {
		return DraftInfo{}, PatchNotes{}, err
	}
	return m.patchRulesWith(ctx, user, p, held)
}

// errLeasesNeeded stops a rules save that has a device to address and no
// lease table to address it from. PatchRules reads the table, outside the
// draft lock, and saves again; the error never leaves this package.
var errLeasesNeeded = errors.New("reconcile: the save needs the router's address leases")

// patchRulesWith is PatchRules under the draft lock, held from the busy
// check through the write. held is the router's lease table, or nil when it
// has not been read: a save that turns out to need it stops with
// errLeasesNeeded before it writes anything.
func (m *Manager) patchRulesWith(ctx context.Context, user string, p RulesPatch, held HeldLeases) (DraftInfo, PatchNotes, error) {
	unlock := m.lockDraft()
	defer unlock()
	// The draft is frozen while an APPLY runs — this is reachable from a
	// second tab or another household member's phone — but not while the list
	// sync holds the same lock (decision P40): a sync writes no draft and
	// reads no document, and a three-minute first sync that refused every Save
	// would be telling a household something untrue.
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, PatchNotes{}, err
	}
	sections := 0
	for _, present := range []bool{p.Rule != nil, p.Schedule != nil} {
		if present {
			sections++
		}
	}
	switch sections {
	case 0:
		return DraftInfo{}, PatchNotes{}, ErrNothingToChange
	case 1:
	default:
		return DraftInfo{}, PatchNotes{}, fmt.Errorf("%w: send one section at a time", ErrInvalidIntent)
	}
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return DraftInfo{}, PatchNotes{}, err
	}
	before, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, PatchNotes{}, err
	}
	var notes PatchNotes
	if p.Rule != nil {
		if notes, err = m.applyRulePatch(ctx, doc, p.Rule, held); err != nil {
			return DraftInfo{}, PatchNotes{}, err
		}
	}
	if p.Schedule != nil {
		if err = m.applySchedulePatch(ctx, doc, p.Schedule, held); err != nil {
			return DraftInfo{}, PatchNotes{}, err
		}
	}
	after, err := checkedChange(before, doc)
	if err != nil {
		return DraftInfo{}, PatchNotes{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "rules", BaseVersion: base, Intent: after}, false); err != nil {
		return DraftInfo{}, PatchNotes{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, notes, err
}

// applyRulePatch adds, edits or removes one rule, and reports what the save
// has to say out loud: how many devices its scope had to be given a fixed
// address for, and whether a blocklist already covers its target. held is
// PatchRules' lease table, handed on to the scope (addressDevices).
func (m *Manager) applyRulePatch(ctx context.Context, doc *intent.Document, p *RulePatch, held HeldLeases) (PatchNotes, error) {
	if p.Remove {
		if p.Key == "" {
			return PatchNotes{}, fmt.Errorf("%w: say which rule to remove", ErrInvalidIntent)
		}
		idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == p.Key })
		if idx < 0 {
			return PatchNotes{}, fmt.Errorf("%w: no rule %q", ErrInvalidIntent, p.Key)
		}
		doc.Rules = slices.Delete(doc.Rules, idx, idx+1)
		// A removal un-blocks nothing: the FWD row goes away with the rule.
		return PatchNotes{}, nil
	}
	var r *intent.Rule
	if p.Key == "" {
		name := ""
		if p.Name != nil {
			name = strings.TrimSpace(*p.Name)
		}
		if name == "" {
			return PatchNotes{}, fmt.Errorf("%w: a rule needs a name", ErrInvalidIntent)
		}
		taken := map[string]bool{}
		for _, ex := range doc.Rules {
			taken[ex.Key] = true
		}
		// The defaults a new rule starts from: on, blocking, outbound, every
		// device. Direction is not a patch field at all — inbound port allows
		// are port forwards, which intent.Validate refuses here on purpose.
		doc.Rules = append(doc.Rules, intent.Rule{
			Key: MintKey(name, "rule", taken), Name: name, Enabled: true,
			Action: "block", Direction: "outbound", Scope: intent.Scope{Type: "all"}})
		r = &doc.Rules[len(doc.Rules)-1]
	} else {
		idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == p.Key })
		if idx < 0 {
			return PatchNotes{}, fmt.Errorf("%w: no rule %q", ErrInvalidIntent, p.Key)
		}
		r = &doc.Rules[idx]
	}
	// Name moves; the key never does (master §5).
	if p.Name != nil {
		r.Name = strings.TrimSpace(*p.Name)
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.Action != nil {
		r.Action = *p.Action
	}
	if p.Target != nil {
		if p.Target.Type == "list" {
			return PatchNotes{}, fmt.Errorf("%w: a list target is not offered — nothing in Amberwall creates those lists yet", ErrInvalidIntent)
		}
		// The whole target is replaced, not merged: includeSubdomains means
		// nothing on a port target and a protocol means nothing on a domain
		// one, so carrying either across a type change would leave a matcher
		// the household never asked for.
		r.Target = intent.Target{Type: p.Target.Type, Value: strings.TrimSpace(p.Target.Value)}
		if p.Target.IncludeSubdomains != nil {
			r.Target.IncludeSubdomains = *p.Target.IncludeSubdomains
		}
		if p.Target.Protocol != nil {
			r.Target.Protocol = *p.Target.Protocol
		}
	}
	if p.Schedule != nil {
		if len(p.Schedule.Days) == 0 && p.Schedule.From == "" && p.Schedule.To == "" {
			r.Schedule = nil
		} else {
			r.Schedule = &intent.RuleSchedule{Days: append([]string{}, p.Schedule.Days...),
				From: p.Schedule.From, To: p.Schedule.To}
		}
	}
	if p.Scope == nil {
		return PatchNotes{Warning: m.blocklistWarning(r)}, nil
	}
	notes, err := m.applyScopePatch(ctx, doc, r, p.Scope, held)
	if err != nil {
		return PatchNotes{}, err
	}
	// After the scope is applied, never before: whether the rule un-blocks the
	// name depends on the scope this very patch just set.
	notes.Warning = m.blocklistWarning(r)
	return notes, nil
}

// applyScopePatch resolves a scope in store terms to one in intent terms,
// promoting whatever it names, and gives every device the new scope reaches a
// fixed address if it has none.
//
// The addressing is not optional and cannot be deferred: intent.Validate
// requires a reservedIp on any device a rule scopes to directly OR through
// its group (internal/intent/validate.go's scopedDevices), so a scope set
// without one would make the whole document invalid and the Save would be
// refused for a reason the household did not cause. It happens here, before
// PatchRules validates, and what the addressing has to say comes back so the
// form can say how many devices are about to be given one (D10) and which of
// them the router holds no lease for yet.
func (m *Manager) applyScopePatch(ctx context.Context, doc *intent.Document, r *intent.Rule, p *ScopePatch, held HeldLeases) (PatchNotes, error) {
	switch p.Type {
	case "all":
		// Every LAN device, including the ones on dynamic leases, so nothing
		// needs a fixed address at all.
		r.Scope = intent.Scope{Type: "all"}
		return PatchNotes{}, nil
	case "device":
		if p.DeviceID == nil {
			return PatchNotes{}, fmt.Errorf("%w: say which device this applies to", ErrInvalidIntent)
		}
		dev, ok, err := m.cfg.Store.Devices.Get(ctx, *p.DeviceID)
		if err != nil {
			return PatchNotes{}, err
		}
		if !ok {
			return PatchNotes{}, fmt.Errorf("%w: no device %d", ErrInvalidIntent, *p.DeviceID)
		}
		// The scope names the DEVICE, not the way the household got to it: a
		// row merged into another is one of the addresses the same physical
		// device holds (decision 7), so the rule is filed against the target
		// and its merged addresses ride along under the same group. Without
		// this the rule names the alias's own key and applies on the SSID that
		// MAC joined and nowhere else. One hop, because Merge refuses to build
		// a chain.
		dev, ok, err = m.cfg.Store.Devices.MergedTarget(ctx, dev)
		if err != nil {
			return PatchNotes{}, err
		}
		if !ok {
			return PatchNotes{}, fmt.Errorf("%w: no device %d", ErrInvalidIntent, *p.DeviceID)
		}
		grp, err := m.storeGroupOf(ctx, dev)
		if err != nil {
			return PatchNotes{}, err
		}
		obs, aliases, err := m.ObservedOf(ctx, dev)
		if err != nil {
			return PatchNotes{}, err
		}
		keys := devicePromoter(dev, grp, aliases)(doc)
		// The rule names the subject; its merged addresses ride along under the
		// same group and take reservations of their own. A device-scoped rule
		// still matches aw-dev-<subject> alone — see devicePromoter — so this
		// is the reservation and the group membership, not a wider match.
		r.Scope = intent.Scope{Type: "device", Ref: keys[0]}
		return m.addressDevices(ctx, doc, keys, obs, held)
	case "group":
		if p.GroupID == nil {
			return PatchNotes{}, fmt.Errorf("%w: say which group this applies to", ErrInvalidIntent)
		}
		g, ok, err := m.cfg.Store.Groups.Get(ctx, *p.GroupID)
		if err != nil {
			return PatchNotes{}, err
		}
		if !ok {
			return PatchNotes{}, fmt.Errorf("%w: no group %d", ErrInvalidIntent, *p.GroupID)
		}
		groupKey, _ := PromoteGroup(doc, g)
		r.Scope = intent.Scope{Type: "group", Ref: groupKey}
		members, err := m.cfg.Store.Devices.List(ctx, store.DeviceFilter{GroupID: p.GroupID})
		if err != nil {
			return PatchNotes{}, err
		}
		keys := make([]string, 0, len(members))
		// One Observed for the whole group: each member's own network, so the
		// walk below hands each one an address out of the right band rather
		// than piling the whole group onto the main network.
		obs := Observed{}
		// The plain filter hides merged rows, so an alias is never listed as a
		// member of the group its subject is in. That is exactly why each
		// member's own aliases have to be pulled in here (decision 7).
		for _, dev := range members {
			one, aliases, oerr := m.ObservedOf(ctx, dev)
			if oerr != nil {
				return PatchNotes{}, oerr
			}
			for mac, ip := range one {
				obs[mac] = ip
			}
			keys = append(keys, devicePromoter(dev, &g, aliases)(doc)...)
		}
		// Devices the intent already files under this group but the store no
		// longer has a row for — a device deleted from the inventory while a
		// rule still scopes to its group. scopedDevices counts them too, so
		// they need an address just as much. Nothing can see them, so they are
		// absent from obs and fall back to the main network.
		for i := range doc.Devices {
			if doc.Devices[i].Group == groupKey {
				keys = append(keys, doc.Devices[i].Key)
			}
		}
		return m.addressDevices(ctx, doc, keys, obs, held)
	default:
		return PatchNotes{}, fmt.Errorf("%w: a rule applies to every device, one group or one device", ErrInvalidIntent)
	}
}

// addressDevices gives each named device a fixed address, if it has none, and
// reports what the save has to say about them: how many were changed, and the
// names of the ones given a BAND address because the router holds no usable
// lease for them (NextJoin).
//
// The address is reserveFor's: the one the router already leases the device
// when it has one (D2, 2026-09-19 bench round), else the lowest free address
// in the device's own band. Allocation walks the keys in the order they were
// given, writing each address into the document as it goes, so the next call
// sees it as taken.
//
// A device that already has an address keeps it: an address the household has
// seen on the Devices screen, or that a DHCP client has cached, must not move
// because a rule was scoped somewhere.
//
// obs is each device's currently observed address, keyed by upper-case MAC
// (Observed), and is what decides which network a BAND address comes from. A
// key that is not in it — a device the intent files under this group but the
// store no longer has a row for — falls back to the main network, which is the
// only honest answer for a device nothing can see.
//
// The router's lease table is held. PatchRules reads it at most once, outside
// the draft lock, and only when the walk finds a device it actually has to
// address (P3), so a scope whose devices all carry a reservation already
// asks the router nothing. held is nil until then, and a walk that meets
// such a device with no table stops with errLeasesNeeded.
func (m *Manager) addressDevices(ctx context.Context, doc *intent.Document, keys []string, obs Observed, held HeldLeases) (PatchNotes, error) {
	hostIP, _, err := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	if err != nil {
		return PatchNotes{}, err
	}
	notes := PatchNotes{}
	seen := map[string]bool{}
	for _, key := range keys {
		if seen[key] {
			continue
		}
		seen[key] = true
		d := doc.Device(key)
		if d == nil || d.ReservedIP != "" {
			continue
		}
		if held == nil {
			return PatchNotes{}, errLeasesNeeded
		}
		addr, nextJoin, aerr := reserveFor(doc, key, hostIP, obs, held)
		if aerr != nil {
			// ErrNoFreeAddress travels unwrapped so the API can turn it into a
			// sentence naming the network and its range (§12).
			return PatchNotes{}, aerr
		}
		d.ReservedIP = addr
		notes.Addressed++
		if nextJoin {
			notes.NextJoin = append(notes.NextJoin, deviceLabel(d))
		}
	}
	return notes, nil
}

// deviceLabel is what a screen calls a device: its own name when it has one,
// else the key minted for it. It is the rule everywhere a NextJoin entry is
// built, and nextJoin's entries are all the Rules screen gets — "" is not a
// name, and the sentence would read "This rule reaches  when it next joins
// the network". The key is never empty (MintKey falls back to the MAC's last
// octets) and is what a device nobody has named is called everywhere else.
func deviceLabel(d *intent.Device) string {
	if d.Name != "" {
		return d.Name
	}
	return d.Key
}

// weekdayKey and weekendKey are the two windows the bedtime editor offers
// (D12), which are two of the three range keys render/firewall.go's
// kidControlDays already expands. The intent models all seven days and the
// renderer handles every one of them; the per-day form stays reachable
// through the YAML paste on Maintain, and the card offers the two a
// household actually thinks in.
const (
	weekdayKey = "mon-fri"
	weekendKey = "sat-sun"
)

// applySchedulePatch writes one device's bedtime (D12), promoting the store
// device first so a household can set a bedtime on anything the inventory has
// seen.
//
// An EMPTY window string means "allow all day", and that is represented by
// the key being ABSENT from the map rather than by an empty window. Both
// halves of the stack insist on it: kidControlDays starts every day at
// "0s-1d" and narrows only the days the map names, and intent.Validate's
// schedule check refuses any window that is not HH:MM-HH:MM with from before
// to — which "" is not.
//
// Enabled false keeps the windows and stops the Kid-Control objects being
// rendered at all, so switching a bedtime off and on again does not make the
// household retype it.
//
// No address is needed for the bedtime itself: /ip/kid-control/device matches
// the device's mac-address, so a device no rule reaches is promoted with none.
// A device a rule DOES reach through its group is the exception, and it is not
// this function's to choose: validation demands a reservedIp on every device a
// scope reaches, and this is the path that files the device under that group
// (D11). Leaving it without one would refuse the Save with "reservedIp is
// required because the device is used as a rule scope" — a sentence about
// somebody else's rule, on a card about bedtime.
func (m *Manager) applySchedulePatch(ctx context.Context, doc *intent.Document, p *SchedulePatch, held HeldLeases) error {
	dev, ok, err := m.cfg.Store.Devices.Get(ctx, p.DeviceID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: no device %d", ErrInvalidIntent, p.DeviceID)
	}
	// A row merged into another is the same physical device, and a bedtime is
	// the device's. Resolve here rather than trusting the caller: today's one
	// caller resolves first, which makes this free and makes a second caller
	// safe. MergedTarget returns immediately for an unmerged device, with no
	// query at all. applyScopePatch's device case does the same, for the same
	// reason.
	dev, ok, err = m.cfg.Store.Devices.MergedTarget(ctx, dev)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: no device %d", ErrInvalidIntent, p.DeviceID)
	}
	grp, err := m.storeGroupOf(ctx, dev)
	if err != nil {
		return err
	}
	// The host's own address, read once: allocateIfScoped below needs it, and
	// skips it for the same reason addressDevices does — it is the address
	// the house's own screen answers on.
	hostIP, _, err := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	if err != nil {
		return err
	}
	// And where the store has actually seen this device, so the address
	// allocateIfScoped may hand out comes from its own network.
	obs, aliases, err := m.ObservedOf(ctx, dev)
	if err != nil {
		return err
	}
	keys := devicePromoter(dev, grp, aliases)(doc)
	d := doc.Device(keys[0])
	if d == nil {
		return fmt.Errorf("%w: %s is not in the configuration", ErrInvalidIntent, dev.MAC)
	}
	// The router's own lease table, which PatchRules reads ONCE, outside the
	// draft lock, and only when this patch really has an address to give: the
	// device may be joining a group an existing rule scopes to, and validation
	// then demands a fixed address of it — which is the address the router
	// already leases it, not a new one (D2). With no table yet, the save stops
	// here with errLeasesNeeded, and PatchRules reads it and saves again. held
	// stays nil when nothing needs an address, and the router is not asked.
	//
	// nextJoin is deliberately dropped: the Bedtime card never reads the
	// save's address notes (web/src/api.ts's patchDeviceSchedule: "addressed
	// is always 0"), so plumbing a value nobody reads would be dead code.
	if held == nil && leasesNeeded(doc, keys...) {
		return errLeasesNeeded
	}
	for _, k := range keys {
		if _, err := allocateIfScoped(doc, k, hostIP, obs, held); err != nil {
			return err
		}
	}
	// EVERY address the physical device holds. /ip/kid-control/device matches
	// one mac-address, so a bedtime written to one of a merged device's MACs
	// covers the SSID that MAC joined and no other — the same defect as a
	// pause that covers one network, on the same devices. The card still reads
	// keys[0]'s own schedule, so the household sees one bedtime.
	for _, k := range keys {
		applyBedtime(doc.Device(k), p)
	}
	return nil
}

// applyBedtime writes one bedtime patch into one device. It is split out of
// applySchedulePatch so the same windows can be written to every address a
// merged device holds without repeating that function's store lookups, and so
// the whole of D12's shape is testable against a hand-built device.
//
// A nil device is ignored rather than refused: the caller walks promoted keys
// and a key that is not in the document has already been reported by the
// caller's own check on keys[0].
func applyBedtime(d *intent.Device, p *SchedulePatch) {
	if d == nil {
		return
	}
	if d.Schedule == nil {
		// Created by the first patch that touches it, switched on: a household
		// that has just typed a bedtime window means it to apply. The card's
		// switch sends Enabled explicitly whenever it means otherwise.
		d.Schedule = &intent.Schedule{Enabled: true}
	}
	if d.Schedule.Allow == nil {
		d.Schedule.Allow = map[string][]string{}
	}
	setWindow := func(day string, w *string) {
		if w == nil {
			return // this row was not part of the patch
		}
		window := strings.TrimSpace(*w)
		if window == "" {
			delete(d.Schedule.Allow, day)
			return
		}
		// One window per day is all Phase 1 models and all intent.Validate
		// allows, so this replaces rather than appends. A fresh slice per
		// device, so two entries of one merged device never alias one window.
		d.Schedule.Allow[day] = []string{window}
	}
	setWindow(weekdayKey, p.Weekdays)
	setWindow(weekendKey, p.Weekends)
	// Last, so a patch that both retypes a window and switches the bedtime off
	// keeps the window it was given.
	if p.Enabled != nil {
		d.Schedule.Enabled = *p.Enabled
	}
}

// targetPhrase is one rule target in the words a household uses (spec §7).
// No RouterOS vocabulary reaches a label here: "and everything under it",
// never "match-subdomain"; "ports 23 over TCP", never "dst-port=23
// protocol=tcp". Pure, so every shape is table-testable against a
// hand-built Target.
func targetPhrase(t intent.Target) string {
	switch t.Type {
	case "domain":
		if t.IncludeSubdomains {
			return t.Value + " and everything under it"
		}
		return t.Value
	case "port":
		// Plural because the value is a RouterOS port spec and may be a
		// list or a range ("5000-5100,6000"); "ports 23" reads fine for the
		// single case and "port 5000-5100,6000" would not.
		if t.Protocol == "" {
			return "ports " + t.Value
		}
		return "ports " + t.Value + " over " + strings.ToUpper(t.Protocol)
	case "list":
		// D15: the rule form never offers a list target, but a document
		// pasted on Maintain can carry one and this view still has to name
		// it rather than show a bare key.
		return "the " + t.Value + " list"
	}
	// ip and cidr, and anything a later schema adds: the value already reads
	// as itself.
	return t.Value
}

// dayOrder is Monday-first, so a listed set of days always reads in the order
// a week is lived rather than in whatever order the document happened to
// store them.
var dayOrder = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

var dayNames = map[string]string{"mon": "Mon", "tue": "Tue", "wed": "Wed",
	"thu": "Thu", "fri": "Fri", "sat": "Sat", "sun": "Sun"}

// daysPhrase names a set of days the way a household would: the two sets that
// have their own word get it, all seven are "every day", and anything else is
// listed. "" when no day is named at all, which leaves schedulePhrase with a
// bare window.
func daysPhrase(days []string) string {
	set := map[string]bool{}
	for _, d := range days {
		set[strings.ToLower(strings.TrimSpace(d))] = true
	}
	switch {
	case len(set) == 0:
		return ""
	case len(set) == 7:
		return "every day"
	case len(set) == 5 && set["mon"] && set["tue"] && set["wed"] && set["thu"] && set["fri"]:
		return "weekdays"
	case len(set) == 2 && set["sat"] && set["sun"]:
		return "weekends"
	}
	out := make([]string, 0, len(set))
	for _, d := range dayOrder {
		if set[d] {
			out = append(out, dayNames[d])
		}
	}
	if len(out) == 0 {
		return "" // every day named was one this schema does not have
	}
	if len(out) == 1 {
		return out[0]
	}
	return strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
}

// schedulePhrase is a rule's window in household words: "09:00 to 17:00,
// weekdays" (spec §7). "" for a rule with no schedule, which the screen shows
// as nothing at all rather than as the word "always" — a rule with no window
// is not a rule that runs all the time in any sense a household needs told.
func schedulePhrase(s *intent.RuleSchedule) string {
	if s == nil {
		return ""
	}
	window := s.From + " to " + s.To
	days := daysPhrase(s.Days)
	if days == "" {
		return window
	}
	return window + ", " + days
}

// scopeParts is one rule's scope as the Rules screen reads it: the household
// phrasing, the kind the form's radio group needs, and the STORE id behind
// it so the form can pre-select the right row (spec §4.1 — every screen in
// M4a speaks store ids, never intent keys).
//
// deviceIDs and groupIDs are intent key → store id, and labels is intent key
// → the store row's name and hostname, all built by storeIDsFor. A key with
// no store row behind it is simply absent from them, which is what gives
// ScopeID its null: a device deleted from the inventory keeps its key and
// shows its INTENT name, because the document is the only place that name
// still exists.
func scopeParts(s intent.Scope, doc *intent.Document, deviceIDs, groupIDs map[string]int64,
	labels map[string]storeLabel) (text, kind string, id *int64) {
	switch s.Type {
	case "group":
		for _, g := range doc.Groups {
			if g.Key != s.Ref {
				continue
			}
			if v, ok := groupIDs[g.Key]; ok {
				id = &v
			}
			return "the " + g.Name + " group", "group", id
		}
		// Validation refuses a rule whose scope names a group the document
		// does not carry, so this is unreachable through any supported
		// door. It still has to read as a sentence rather than panic: a
		// document restored from an older version, or hand-edited on
		// Maintain between two saves, can arrive here.
		return "a group that is no longer listed", "group", nil
	case "device":
		for _, d := range doc.Devices {
			if d.Key != s.Ref {
				continue
			}
			if v, ok := deviceIDs[d.Key]; ok {
				id = &v
			}
			return deviceText(d, labels[d.Key]), "device", id
		}
		return "a device that is no longer listed", "device", nil
	}
	return "every device", "all", nil
}

// storeLabel is what the inventory calls a device: the name typed on the
// Devices screen, and the hostname the device announced.
type storeLabel struct{ Name, Hostname string }

// deviceText is a device scope's name on the Rules screen: the chain every
// other screen uses (the store's name, its hostname, the MAC — the API's
// deviceNames and the web's name || hostname || mac), with the intent's own
// name second. The store's name comes first because a rename on the Devices
// screen writes only the store; the intent's is what a device deleted from
// the inventory still has; and a device promoted with no name has an empty
// one, which read "For " (finding 34).
func deviceText(d intent.Device, s storeLabel) string {
	return firstNonEmpty(s.Name, d.Name, s.Hostname, d.MAC)
}

// RuleView is one rule as the Rules screen reads it (spec §7). It carries the
// rule TWICE on purpose: phrased, for display, and in parts, so the edit form
// can seed itself without parsing prose back into fields — "tiktok.com and
// everything under it" is a sentence, not a round-trippable encoding of a
// Target.
type RuleView struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`

	// Household phrasing, for display only (§7).
	Target   string `json:"target"`
	Scope    string `json:"scope"`
	Schedule string `json:"schedule"` // "" when the rule has none

	// The same three in parts, for the edit form. ScheduleRaw is nil when
	// the rule has no schedule. ScopeKind is all | group | device, so the
	// form opens on the right radio; ScopeID is the STORE id behind the
	// scope, null for "all" and null for a subject whose store row has since
	// been deleted — that rule keeps its key and shows its intent name, else
	// its MAC (spec §4.1, deviceText).
	TargetRaw   intent.Target        `json:"targetRaw"`
	ScheduleRaw *intent.RuleSchedule `json:"scheduleRaw"`
	ScopeKind   string               `json:"scopeKind"`
	ScopeID     *int64               `json:"scopeId"`

	// ReachesNobody is true when the rule's scope would render an EMPTY
	// address list — a group no reserved device is filed under, or a device
	// with no reservation — so the rule is loaded and matches nothing at all
	// (finding 23). "Matched 0 times" and "matches nobody" are different
	// sentences and the screen can only tell them apart if the view does.
	//
	// The document answers this with no router read: a reservation IS a
	// static address-list row now (Task 2), so the router's list is this
	// list. A rule scoped to every device never reaches nobody — "all" is a
	// match on the source, not on a list.
	ReachesNobody bool `json:"reachesNobody"`

	// Countable is false for a rule the renderer gives no filter row
	// (render.RuleHasFilterRow): a rule on a website name that is an allow,
	// or a block for every device with no times. Its lookup row alone does
	// the work and the router counts no lookup, so Hits can only ever read
	// nothing and the screen says the router does not count it (bench
	// 2026-09-27 finding 40i).
	Countable bool `json:"countable"`

	// Hits is the router's own packet count for this rule, and null means
	// NEVER COUNTED, which is a different thing from zero. Zero is a loaded
	// rule that has matched nothing; null is the first minute after a
	// restart, before the counters poller's first pass (M3b), and the screen
	// says "not counted yet" for it.
	Hits        *int64     `json:"hits"`
	Paused      bool       `json:"paused"`
	PausedUntil *time.Time `json:"pausedUntil"` // nil for an open-ended pause
}

// RulesView is GET /rules (spec §9).
type RulesView struct {
	Rules []RuleView `json:"rules"`
	// Pending is true when a draft is the source, so the screen can show the
	// same "Review & apply" link the Protect and Network screens show.
	Pending bool `json:"pending"`
}

// reachesNobody reports whether a rule's scope would render an EMPTY address
// list — so the rule is loaded and matches no packet at all (finding 23).
// "Matched 0 times" and "matches nobody" are different sentences and only this
// answer tells them apart.
//
// The document settles it with no router read: a reservation IS a static
// address-list row now (Task 2), so the list a rule matches on is the list the
// document describes. A group nobody reserved a member of renders an empty
// aw-grp-<group>; a device with no reservation renders no aw-dev-<key> at all.
// "Every device" is never nobody: that scope matches on the source itself, not
// on a list.
func reachesNobody(doc *intent.Document, r intent.Rule) bool {
	switch r.Scope.Type {
	case "group":
		for i := range doc.Devices {
			if doc.Devices[i].Group == r.Scope.Ref && doc.Devices[i].ReservedIP != "" {
				return false
			}
		}
		return true
	case "device":
		d := doc.Device(r.Scope.Ref)
		return d == nil || d.ReservedIP == ""
	default:
		return false
	}
}

// rulesView is the whole view as a pure function of the document, the
// counters and the pause rows, so the shape the screen depends on is testable
// against hand-built documents — including the ones intent.Validate would let
// past but no take-over would produce (spec §13).
//
// counters is keyed by the RENDERED comment with its "aw:" prefix cut, which
// for a rule is "rule:<key>" (internal/collect/counters.go:41). pauses is
// keyed by the intent rule key.
func rulesView(doc *intent.Document, counters map[string]RuleCount, pauses map[string]store.Pause,
	deviceIDs, groupIDs map[string]int64, labels map[string]storeLabel, pending bool) RulesView {
	v := RulesView{Pending: pending, Rules: make([]RuleView, 0, len(doc.Rules))}
	for _, r := range doc.Rules {
		scope, kind, id := scopeParts(r.Scope, doc, deviceIDs, groupIDs, labels)
		row := RuleView{Key: r.Key, Name: r.Name, Enabled: r.Enabled, Action: r.Action,
			Target: targetPhrase(r.Target), Scope: scope, Schedule: schedulePhrase(r.Schedule),
			TargetRaw: r.Target, ScopeKind: kind, ScopeID: id,
			ReachesNobody: reachesNobody(doc, r), Countable: render.RuleHasFilterRow(&r)}
		if r.Schedule != nil {
			// Copied, never aliased: the view outlives this call and a
			// caller editing it must not reach back into the document it was
			// built from. Days is a slice, so it is copied too.
			sched := *r.Schedule
			sched.Days = append([]string(nil), r.Schedule.Days...)
			row.ScheduleRaw = &sched
		}
		// Presence in the map, not the value in it: a rule counted at zero
		// and a rule nobody has ever read are different answers, and only
		// the second is null.
		if c, seen := counters["rule:"+r.Key]; seen {
			packets := c.Packets
			row.Hits = &packets
		}
		if p, paused := pauses[r.Key]; paused {
			row.Paused, row.PausedUntil = true, p.Until
		}
		v.Rules = append(v.Rules, row)
	}
	return v
}

// storeIDsFor resolves each intent key to the STORE row behind it: a device
// by MAC (canonically upper-case with colons, which is what the engine
// normalises to before any device row is written — internal/engine/identity.go),
// a group by name (D11: store groups are MIRRORED into the intent, so the
// name is the only join there is, and it is matched case-insensitively
// because a rename that only changed the case is still the same group).
//
// A key with no store row behind it is simply absent from the returned maps,
// and that absence is what gives RuleView.ScopeID its null. labels is the
// same device join, for the row's name and hostname (finding 34).
func storeIDsFor(doc *intent.Document, devs []store.Device, groups []store.Group) (deviceIDs, groupIDs map[string]int64, labels map[string]storeLabel) {
	byMAC := make(map[string]store.Device, len(devs))
	for _, d := range devs {
		byMAC[strings.ToUpper(d.MAC)] = d
	}
	byName := make(map[string]int64, len(groups))
	for _, g := range groups {
		byName[strings.ToLower(strings.TrimSpace(g.Name))] = g.ID
	}
	deviceIDs, labels = map[string]int64{}, map[string]storeLabel{}
	for _, d := range doc.Devices {
		if dev, ok := byMAC[strings.ToUpper(d.MAC)]; ok {
			deviceIDs[d.Key] = dev.ID
			labels[d.Key] = storeLabel{Name: dev.Name, Hostname: dev.Hostname}
		}
	}
	groupIDs = map[string]int64{}
	for _, g := range doc.Groups {
		if id, ok := byName[strings.ToLower(strings.TrimSpace(g.Name))]; ok {
			groupIDs[g.Key] = id
		}
	}
	return deviceIDs, groupIDs, labels
}

// Rules is the Rules screen's whole view (spec §7). It reads the WORKING
// document — the pending draft if there is one, else the current version —
// so a rule saved a moment ago is on the screen before it is on the router,
// and Pending reports which of the two the screen is looking at.
//
// counters is the engine's snapshot, keyed by the rendered comment with its
// "aw:" prefix cut ("rule:<key>"). It is a parameter rather than a read of
// cfg.RuleCounters because the caller already holds one for the life of its
// request and two reads of a live map inside one view would be two different
// answers. A nil map is fine: every rule's Hits is then null, which is
// exactly what "nobody has read the router yet" looks like.
func (m *Manager) Rules(ctx context.Context, counters map[string]RuleCount) (RulesView, error) {
	doc, _, pending, err := m.workingDoc(ctx)
	if err != nil {
		return RulesView{}, err
	}
	// The plain filter, not IncludeMerged: a merged-away row is not a row
	// the Devices screen will offer, so pre-selecting one in the rule form
	// would point the household at a device they cannot see.
	devs, err := m.cfg.Store.Devices.List(ctx, store.DeviceFilter{})
	if err != nil {
		return RulesView{}, err
	}
	groups, err := m.cfg.Store.Groups.List(ctx)
	if err != nil {
		return RulesView{}, err
	}
	rows, err := m.cfg.Store.Pauses.List(ctx)
	if err != nil {
		return RulesView{}, err
	}
	paused := map[string]store.Pause{}
	for _, p := range rows {
		if p.Kind == "rule" {
			paused[p.Key] = p
		}
	}
	deviceIDs, groupIDs, labels := storeIDsFor(doc, devs, groups)
	return rulesView(doc, counters, paused, deviceIDs, groupIDs, labels, pending), nil
}

// DeviceIntents is the working document's devices keyed by upper-case MAC —
// the API's one door to the intent's device list (spec §9). GET /devices/{id}
// reads managed, reservedIp, paused and schedule out of it; GET /devices
// marks its paused rows from it; and a device resume resolves through it,
// because only the document knows the intent key a pause row is filed under.
//
// WORKING, not current, for the reason Rules and Protect read the same
// document: a bedtime parked in a pending draft has to be what the Bedtime
// card shows, or the card that just saved it would answer with the old one.
//
// Upper case because that is what the engine normalises every observed MAC to
// before a device row is written (internal/engine/identity.go), while a
// document may carry either — intent.Validate compares them upper-cased too.
func (m *Manager) DeviceIntents(ctx context.Context) (map[string]intent.Device, error) {
	doc, _, _, err := m.workingDoc(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]intent.Device, len(doc.Devices))
	for _, d := range doc.Devices {
		out[strings.ToUpper(d.MAC)] = d
	}
	return out, nil
}
