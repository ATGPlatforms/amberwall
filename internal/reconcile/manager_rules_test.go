package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// storeDevice creates a device the way the ARP poller does and gives it the
// name the Devices screen would have typed, then reads the whole row back —
// UpsertSeen's own return carries no name.
func storeDevice(t *testing.T, st *store.Store, mac, name string, groupID *int64) store.Device {
	t.Helper()
	ctx := context.Background()
	d, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: mac,
		At: time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Rename(ctx, d.ID, name); err != nil {
		t.Fatal(err)
	}
	if groupID != nil {
		if err := st.Devices.SetGroup(ctx, d.ID, groupID); err != nil {
			t.Fatal(err)
		}
	}
	out, ok, err := st.Devices.Get(ctx, d.ID)
	if err != nil || !ok {
		t.Fatalf("re-reading the device = %v %v", ok, err)
	}
	return out
}

// TestPatchRulesCarriesExactlyOneSection is PatchProtect's rule, for
// PatchProtect's reason: a patch carrying two sections has no honest error
// message when the second one is the invalid half.
func TestPatchRulesCarriesExactlyOneSection(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("an empty patch = %v, want a refusal", err)
	}
	two := RulesPatch{
		Rule:     &RulePatch{Key: "no-telnet", Enabled: boolptr(false)},
		Schedule: &SchedulePatch{DeviceID: 1, Enabled: boolptr(false)},
	}
	if _, _, err := m.PatchRules(ctx, "ajay", two); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("two sections = %v, want a refusal: one section per patch (spec §4.1)", err)
	}
	// The fixture already has this rule on, so this changes nothing.
	if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(true)}}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("an unchanged patch = %v, want a refusal rather than an empty draft", err)
	}
}

// TestPatchRulesRefusesAListTarget is D15: custom target lists are Phase 2
// and nothing in the product creates those lists, so the form does not offer
// one and the manager will not accept one either.
func TestPatchRulesRefusesAListTarget(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Target: &TargetPatch{Type: "list", Value: "kids"}}})
	if !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("= %v, want a refusal", err)
	}
	if !strings.Contains(err.Error(), "list") {
		t.Errorf("the refusal says %q, which does not tell the caller what was wrong", err)
	}
}

// TestPatchRulesIsFrozenByAnApplyButNotByASync is the P40 exemption, which
// PatchRules copies from PatchProtect deliberately: a sync holds the apply
// lock for minutes on a first run, writes no draft and reads no document, so
// a Save during one has to work — while a Save during a real apply, which
// snapshots and then deletes the draft, must not.
func TestPatchRulesIsFrozenByAnApplyButNotByASync(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)

	// An apply freezes the draft: it snapshots the draft when it starts and
	// deletes it when it commits, so a Save that landed during one would
	// vanish with it.
	release, err := m.HoldApply("applying a change")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(false)}}); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("PatchRules during an apply = %v, want ErrApplyInProgress", err)
	}
	release(Result{OK: true})

	// A sync holds the same lock, under its own phase, and P40 is why it does
	// NOT freeze the draft: a sync writes no draft and reads no document, and
	// a three-minute first sync that refused every Save would be telling a
	// household something untrue.
	m.cfg.Feeds = &stubFeeds{assembly: &feeds.Assembly{}}
	done := make(chan struct{})
	started := make(chan struct{})
	m.listSyncBlock = func() {
		close(started)
		<-done
	}
	synced := make(chan struct{})
	m.cfg.ApplyFinished = func() { close(synced) }
	go func() { _ = m.SyncLists(context.Background()) }()
	<-started
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(false)}})
	if err != nil {
		t.Fatalf("PatchRules during a sync = %v, want it to work (P40)", err)
	}
	if info.Source != "rules" {
		t.Fatalf("draft = %+v, want source rules", info)
	}
	close(done)
	<-synced
}

// TestPatchRulesAddsARuleAndMintsItsKey is spec §4.1's key rule end to end:
// minted from the typed name, uniquified against what the working document
// already holds, and never moved by a rename afterwards.
func TestPatchRulesAddsARuleAndMintsItsKey(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("No YouTube"),
		Action: strptr("block"),
		Target: &TargetPatch{Type: "domain", Value: "youtube.com", IncludeSubdomains: boolptr(true)},
		Scope:  &ScopePatch{Type: "all"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "rules" || info.User != "ajay" {
		t.Fatalf("draft = %+v, want source rules", info)
	}
	if notes.Addressed != 0 {
		t.Errorf("addressed = %d, want 0: an every-device scope needs no fixed address", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-youtube" })
	if idx < 0 {
		t.Fatalf("no rule keyed no-youtube: %+v", doc.Rules)
	}
	r := doc.Rules[idx]
	if r.Name != "No YouTube" || !r.Enabled || r.Action != "block" || r.Direction != "outbound" {
		t.Errorf("rule = %+v", r)
	}
	if r.Target.Type != "domain" || r.Target.Value != "youtube.com" || !r.Target.IncludeSubdomains {
		t.Errorf("target = %+v", r.Target)
	}
	if r.Scope.Type != "all" || r.Scope.Ref != "" {
		t.Errorf("scope = %+v", r.Scope)
	}

	// A second rule with the same name gets a key of its own.
	info, _, err = m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("No YouTube"),
		Target: &TargetPatch{Type: "domain", Value: "youtube-nocookie.com"},
		Scope:  &ScopePatch{Type: "all"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	if !slices.ContainsFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-youtube-2" }) {
		t.Fatalf("the colliding name did not get its own key: %+v", doc.Rules)
	}

	// And a rename leaves the first one's key exactly where it was, because
	// the router identifies it by comment=aw:rule:no-youtube.
	info, _, err = m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-youtube", Name: strptr("No video sites")}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-youtube" })
	if idx < 0 || doc.Rules[idx].Name != "No video sites" {
		t.Fatalf("a rename moved the key: %+v", doc.Rules)
	}

	// What a form sends is trimmed, on an edit as much as on an addition. A
	// name or a domain pasted with a stray space round it is the thing the
	// household meant, and an untrimmed domain would fail validation with a
	// sentence about a name they cannot see.
	info, _, err = m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-youtube", Name: strptr("  Video sites  "),
		Target: &TargetPatch{Type: "domain", Value: "  video.example  "}}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-youtube" })
	if idx < 0 || doc.Rules[idx].Target.Value != "video.example" || doc.Rules[idx].Name != "Video sites" {
		t.Fatalf("rule = %+v, want what the household meant", doc.Rules[idx])
	}

	// A new rule with nothing but spaces in the name box is refused rather
	// than added with a label nothing on the screen can show.
	if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("   "),
		Target: &TargetPatch{Type: "domain", Value: "video.example"},
	}}); !errors.Is(err, ErrInvalidIntent) {
		t.Errorf("a rule with no name = %v, want a refusal", err)
	}
}

// TestPatchRulesRemovesARule covers the third shape a rule patch takes. The
// removal has to name an existing rule and hand out nothing: a line the web
// can only draw from `addressed` must not tell a household that addresses are
// about to be given out for a rule being deleted.
func TestPatchRulesRemovesARule(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Key: "no-telnet", Remove: true}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 0 {
		t.Errorf("addressed = %d removing a rule, want 0", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	if slices.ContainsFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" }) {
		t.Fatalf("the rule is still there: %+v", doc.Rules)
	}
	if !slices.ContainsFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-tiktok-kids" }) {
		t.Fatalf("removing one rule removed another: %+v", doc.Rules)
	}

	// A removal that names nothing, and one that names a rule that is not
	// there, are both refused rather than silently doing nothing.
	if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Remove: true}}); !errors.Is(err, ErrInvalidIntent) {
		t.Errorf("a removal with no key = %v, want a refusal", err)
	} else if !strings.Contains(err.Error(), "which rule") {
		t.Errorf("the refusal says %q, which does not tell the caller what was wrong", err)
	}
	if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Key: "no-telnet", Remove: true}}); !errors.Is(err, ErrInvalidIntent) {
		t.Errorf("a removal of a rule that is not there = %v, want a refusal", err)
	}
}

// TestPatchRulesEmptiesARuleSchedule pins RuleTimePatch's boundary: an
// emptied window is how a household takes a rule's hours off, because a nil
// pointer and an absent JSON field are the same value once decoded. A patch
// that skips the section entirely is not a clear, and a window with days and
// hours in it replaces the emptied one.
func TestPatchRulesEmptiesARuleSchedule(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	// The fixture's no-telnet already runs 09:00-17:00 on weekdays.
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{
		Rule: &RulePatch{Key: "no-telnet", Schedule: &RuleTimePatch{}}})
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 {
		t.Fatalf("the rule is gone: %+v", doc.Rules)
	}
	if doc.Rules[idx].Schedule != nil {
		t.Fatalf("schedule = %+v, want it emptied", doc.Rules[idx].Schedule)
	}

	info, _, err = m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Schedule: &RuleTimePatch{Days: []string{"sat", "sun"}, From: "08:00", To: "21:00"}}})
	if err != nil {
		t.Fatal(err)
	}
	doc = mustLoad(t, info.Intent)
	idx = slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 {
		t.Fatalf("the rule is gone: %+v", doc.Rules)
	}
	if s := doc.Rules[idx].Schedule; s == nil || !slices.Equal(s.Days, []string{"sat", "sun"}) ||
		s.From != "08:00" || s.To != "21:00" {
		t.Fatalf("schedule = %+v, want the weekend window", doc.Rules[idx].Schedule)
	}
}

// TestPatchRulesRefusesAScopeItCannotResolve is the scope's own validation.
// Every one of these arrives from a screen whose row has gone stale or whose
// form was submitted half-filled, and each has to come back as a refusal
// naming what was wrong rather than as a document that fails to render.
func TestPatchRulesRefusesAScopeItCannotResolve(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	for _, tc := range []struct {
		name  string
		scope *ScopePatch
		want  string
	}{
		{"a device scope with no device named", &ScopePatch{Type: "device"}, "which device"},
		{"a device the store has never seen", &ScopePatch{Type: "device", DeviceID: int64ptr(9999)}, "no device 9999"},
		{"a group scope with no group named", &ScopePatch{Type: "group"}, "which group"},
		{"a group the store has never seen", &ScopePatch{Type: "group", GroupID: int64ptr(9999)}, "no group 9999"},
		{"a scope that is none of the three", &ScopePatch{Type: "household"}, "every device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet", Scope: tc.scope}})
			if !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("= %v, want a refusal", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("the refusal says %q, which does not tell the caller what was wrong", err)
			}
		})
	}
}

// TestPatchRulesScopedToADeviceAllocatesAnAddress is D10 and §5:
// intent.Validate requires a reservedIp on any device a rule scopes to, so
// the allocation has to happen inside the patch, before it validates, and the
// count has to come back so the form can say so.
func TestPatchRulesScopedToADeviceAllocatesAnAddress(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:02", "Tim's laptop", nil)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 1 {
		t.Fatalf("addressed = %d, want 1", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 || doc.Rules[idx].Scope.Type != "device" {
		t.Fatalf("scope = %+v", doc.Rules)
	}
	scoped := doc.Device(doc.Rules[idx].Scope.Ref)
	if scoped == nil {
		t.Fatalf("the scope names %q, which is not in the document", doc.Rules[idx].Scope.Ref)
	}
	if scoped.MAC != "AA:BB:CC:DD:EE:02" || scoped.Name != "Tim's laptop" {
		t.Errorf("the promoted device = %+v", scoped)
	}
	if scoped.ReservedIP == "" {
		t.Fatal("the scoped device has no fixed address, so intent.Validate would have refused this")
	}
	if !strings.HasPrefix(scoped.ReservedIP, "192.168.88.") {
		t.Errorf("fixed address %q is not on the main network", scoped.ReservedIP)
	}

	// A second Save that re-sends the same scope allocates nothing more, and
	// moves nothing: the Rules screen sends its whole scope section on every
	// Save, and an address a household has already seen must not move. It is
	// not a no-op either — AllocateAddress counts the device's own
	// reservation as taken, so allocating again would hand out the next
	// address along.
	info2, notes2, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Enabled: boolptr(false),
		Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes2.Addressed != 0 {
		t.Errorf("addressed = %d on a Save that re-sent the scope, want 0", notes2.Addressed)
	}
	if got := mustLoad(t, info2.Intent).Device(scoped.Key); got == nil || got.ReservedIP != scoped.ReservedIP {
		t.Errorf("the fixed address moved: %+v", got)
	}
}

// TestPatchRulesScopedToAGroupAllocatesForEveryMember is the same rule
// through a group: scopedDevices counts every device in it, so every device
// in it needs an address before the document can validate.
func TestPatchRulesScopedToAGroupAllocatesForEveryMember(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
	storeDevice(t, st, "AA:BB:CC:DD:EE:04", "Tim's console", &g.ID)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 2 {
		t.Fatalf("addressed = %d, want 2 — one per member", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 || doc.Rules[idx].Scope.Type != "group" {
		t.Fatalf("scope = %+v", doc.Rules)
	}
	groupKey := doc.Rules[idx].Scope.Ref
	if doc.Group(groupKey) == nil {
		t.Fatalf("the scope names group %q, which is not in the document", groupKey)
	}
	members := 0
	for _, d := range doc.Devices {
		if d.Group != groupKey {
			continue
		}
		members++
		if d.ReservedIP == "" {
			t.Errorf("%s has no fixed address", d.Key)
		}
	}
	if members != 2 {
		t.Fatalf("%d devices were filed under %q, want 2", members, groupKey)
	}
	// Every allocated address is distinct, or two devices would fight over one
	// static lease.
	seen := map[string]bool{}
	for _, d := range doc.Devices {
		if d.ReservedIP == "" {
			continue
		}
		if seen[d.ReservedIP] {
			t.Fatalf("%s was given %s, which is already taken", d.Key, d.ReservedIP)
		}
		seen[d.ReservedIP] = true
	}
}

// TestPatchRulesScopedToAGroupUsesEachMembersOwnNetwork is the group scope's
// own network resolution: one Observed is built for the whole group by merging
// each member's, and a merge that dropped a member's entry would hand that
// member a main-network reservation — this milestone's defect, reopened for
// every device in the group at once. Members genuinely on two networks are the
// only shape that can tell the two apart: with both on the main network a
// dropped entry is invisible.
func TestPatchRulesScopedToAGroupUsesEachMembersOwnNetwork(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	phone := storeDevice(t, st, "AA:BB:CC:DD:EE:06", "Tim's phone", &g.ID)
	console := storeDevice(t, st, "AA:BB:CC:DD:EE:07", "Tim's console", &g.ID)
	if err := st.Devices.RecordIP(ctx, phone.ID, "192.168.88.44", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, console.ID, "192.168.20.44", at); err != nil {
		t.Fatal(err)
	}
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 2 {
		t.Fatalf("addressed = %d, want 2 — one per member", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 || doc.Rules[idx].Scope.Type != "group" {
		t.Fatalf("scope = %+v", doc.Rules)
	}
	groupKey := doc.Rules[idx].Scope.Ref
	members := map[string]*intent.Device{}
	for i := range doc.Devices {
		if doc.Devices[i].Group == groupKey {
			members[doc.Devices[i].MAC] = &doc.Devices[i]
		}
	}
	// The lowest free address in each network's own band: the host's .10 and
	// the fixture's .50/.51 are taken on the main network, and the guest
	// network has nothing fixed on it yet.
	for _, c := range []struct{ mac, want string }{
		{"AA:BB:CC:DD:EE:06", "192.168.88.2"}, // Tim's phone, seen on the main network
		{"AA:BB:CC:DD:EE:07", "192.168.20.2"}, // Tim's console, seen on the guest network
	} {
		d := members[c.mac]
		if d == nil {
			t.Errorf("%s was not filed under %q at all: %+v", c.mac, groupKey, doc.Devices)
			continue
		}
		if d.ReservedIP != c.want {
			t.Errorf("%s (%s) was given %q, want %q — each member's address comes from the network it is on, not the main one", d.Name, c.mac, d.ReservedIP, c.want)
		}
	}
}

// TestPatchRulesScopedToAGroupAddressesTheIntentOnlyMembers is the second
// half of the group scope: scopedDevices counts a device the intent files
// under the group even when the store no longer has a row for it — a device
// deleted from the Devices screen while a rule went on scoping its group — so
// the allocation has to reach those too, or the whole document fails to
// validate on a Save whose scope never named them.
func TestPatchRulesScopedToAGroupAddressesTheIntentOnlyMembers(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:05", "Tim's phone", &g.ID)
	putWorkingDoc(t, m, func(d *intent.Document) {
		// The intent keeps the group and a device the store no longer has a
		// row for, and this one has no fixed address either.
		d.Groups = append(d.Groups, intent.Group{Key: "teens", Name: "Teens"})
		d.Devices = append(d.Devices, intent.Device{Key: "old-tablet", MAC: "AA:BB:CC:DD:EE:06",
			Name: "Old tablet", Group: "teens"})
	})
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 2 {
		t.Fatalf("addressed = %d, want 2 — the store's member and the intent-only one", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	for _, key := range []string{"tim-s-phone", "old-tablet"} {
		d := doc.Device(key)
		if d == nil {
			t.Fatalf("%s is not in the document: %+v", key, doc.Devices)
		}
		if d.ReservedIP == "" {
			t.Errorf("%s has no fixed address: %+v", key, d)
		}
	}
}

// TestPatchRulesGroupScopeKeepsTheAddressesTheRouterAlreadyHolds is D2's
// allocation rule at the manager level (2026-09-19 bench round). The router
// already leases one member .253 — an address inside the DHCP range, which is
// where a lease the pool handed out lives — and a scope that reaches that
// device has to keep it there rather than renumber it into the band. The
// other member has no lease at all, so it is the one device this save gives a
// band address, and NextJoin is what tells the screen it is not on it yet.
func TestPatchRulesGroupScopeKeepsTheAddressesTheRouterAlreadyHolds(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
	storeDevice(t, st, "AA:BB:CC:DD:EE:04", "Tim's console", &g.ID)
	f.Tables["ip/dhcp-server/lease"] = append(f.Tables["ip/dhcp-server/lease"],
		routeros.Object{".id": "*l1", "mac-address": "AA:BB:CC:DD:EE:03",
			"address": "192.168.88.253", "status": "bound", "dynamic": "true"})

	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 2 {
		t.Fatalf("addressed = %d, want 2 — one per member", notes.Addressed)
	}
	if !slices.Equal(notes.NextJoin, []string{"Tim's console"}) {
		t.Fatalf("nextJoin = %v, want just the device the router holds no lease for", notes.NextJoin)
	}
	doc := mustLoad(t, info.Intent)
	byMAC := map[string]intent.Device{}
	for _, d := range doc.Devices {
		byMAC[d.MAC] = d
	}
	if got := byMAC["AA:BB:CC:DD:EE:03"].ReservedIP; got != "192.168.88.253" {
		t.Errorf("the device the router leases .253 to was given %q, want the address it already holds", got)
	}
	if got := byMAC["AA:BB:CC:DD:EE:04"].ReservedIP; got != "192.168.88.2" {
		t.Errorf("the device with no lease was given %q, want the band's lowest free address", got)
	}
}

// TestPatchRulesNamesANamelessDeviceByItsKeyInNextJoin is the one thing the
// screen cannot repair: nextJoin's entries are all it gets, and "" is not a
// name — the sentence would read "This rule reaches  when it next joins the
// network". An inventory row nobody has named is ordinary (a hostname-less
// sighting), so its KEY stands in: the key is minted from the name, else the
// hostname, else the MAC, and is never empty.
func TestPatchRulesNamesANamelessDeviceByItsKeyInNextJoin(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:03", "", &g.ID)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, info.Intent)
	key := ""
	for _, d := range doc.Devices {
		if d.MAC == "AA:BB:CC:DD:EE:03" {
			key = d.Key
		}
	}
	if key == "" {
		t.Fatalf("the device was never promoted: %+v", doc.Devices)
	}
	if !slices.Equal(notes.NextJoin, []string{key}) {
		t.Fatalf("nextJoin = %q, want [%q]: the key is the only name this device has",
			notes.NextJoin, key)
	}
}

// TestPatchRulesDeviceScopeKeepsTheAddressTheRouterAlreadyHolds is the same
// rule for a one-device scope, and it is the shape the household actually
// meets: a device scope names one device, so NextJoin has nothing to say —
// that device is on its address now, and the rule reaches it at once.
func TestPatchRulesDeviceScopeKeepsTheAddressTheRouterAlreadyHolds(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:02", "Tim's laptop", nil)
	f.Tables["ip/dhcp-server/lease"] = append(f.Tables["ip/dhcp-server/lease"],
		routeros.Object{".id": "*l1", "mac-address": "AA:BB:CC:DD:EE:02",
			"address": "192.168.88.253", "status": "bound", "dynamic": "true"})

	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(notes.NextJoin) != 0 {
		t.Errorf("nextJoin = %v, want none: the router already holds this device's address", notes.NextJoin)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 || doc.Rules[idx].Scope.Ref == "" {
		t.Fatalf("scope = %+v", doc.Rules)
	}
	scoped := doc.Device(doc.Rules[idx].Scope.Ref)
	if scoped == nil || scoped.ReservedIP != "192.168.88.253" {
		t.Fatalf("the scoped device = %+v, want the address the router already leases it", scoped)
	}
}

// TestPatchRulesDoesNotReadTheLeaseTableWhenNoAddressIsNeeded is P3's "only
// when needed": a Save that gives nobody an address has nothing to ask the
// router, and asking anyway would put a read nothing uses in front of every
// rule save — including the ones made while the router is unreachable.
func TestPatchRulesDoesNotReadTheLeaseTableWhenNoAddressIsNeeded(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
	putWorkingDoc(t, m, func(d *intent.Document) {
		// The group's one member already carries a reservation, so this save
		// has nothing to allocate for it.
		d.Groups = append(d.Groups, intent.Group{Key: "teens", Name: "Teens"})
		d.Devices = append(d.Devices, intent.Device{Key: "tim-s-phone",
			MAC: "AA:BB:CC:DD:EE:03", Name: "Tim's phone", Group: "teens",
			ReservedIP: "192.168.88.60"})
	})
	before := len(f.Calls)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 0 {
		t.Fatalf("addressed = %d, want 0 — every device this scope reaches has an address", notes.Addressed)
	}
	if len(notes.NextJoin) != 0 {
		t.Errorf("nextJoin = %v, want none", notes.NextJoin)
	}
	for _, call := range f.Calls[before:] {
		if call == "print ip/dhcp-server/lease" {
			t.Fatalf("the router was asked for its leases on a save that needed no address: %q", f.Calls[before:])
		}
	}
	if got := mustLoad(t, info.Intent).Device("tim-s-phone"); got == nil || got.ReservedIP != "192.168.88.60" {
		t.Errorf("the member's own address moved: %+v", got)
	}
}

// TestPatchRulesBedtimeOnAnUnscopedDeviceReadsNoLeases pins the other half of
// the same guard: a device no rule reaches needs no address at all (D10), so a
// bedtime that merely promotes it must not ask the router what it holds.
// Without this the commonest save there is — a bedtime on an ordinary device —
// would put a router read in front of a change that has nothing to do with
// addresses, and would fail on a router that cannot answer.
func TestPatchRulesBedtimeOnAnUnscopedDeviceReadsNoLeases(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:08", "Ella's tablet", nil)
	before := len(f.Calls)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 0 {
		t.Fatalf("addressed = %d, want 0: no rule reaches this device", notes.Addressed)
	}
	for _, call := range f.Calls[before:] {
		if call == "print ip/dhcp-server/lease" {
			t.Fatalf("the router was asked for its leases for a bedtime that needs no address: %q", f.Calls[before:])
		}
	}
	if got := mustLoad(t, info.Intent).Device("ella-s-tablet"); got == nil || got.ReservedIP != "" {
		t.Errorf("the device = %+v, want one with no fixed address", got)
	}
}

// TestPatchRulesBedtimeOnAReservedDeviceReadsNoLeases pins the second term of
// the same guard: a device that already carries a fixed address needs no new
// one, whatever reaches it — so a bedtime on a device a rule DOES reach, one
// that is already reserved, still asks the router nothing. Both terms matter
// at this path's own call site, and this one is the half that keeps a scope
// set long ago from putting a router read in front of every later bedtime.
func TestPatchRulesBedtimeOnAReservedDeviceReadsNoLeases(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	// The fixture's own kids group, which no-tiktok-kids already scopes.
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0E", "Tim's tablet", &grp.ID)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Devices = append(d.Devices, intent.Device{Key: "tim-s-tablet",
			MAC: "AA:BB:CC:00:00:0E", Name: "Tim's tablet", Group: "kids",
			ReservedIP: "192.168.88.60"})
	})
	before := len(f.Calls)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 0 {
		t.Fatalf("addressed = %d, want 0: this device already has an address", notes.Addressed)
	}
	for _, call := range f.Calls[before:] {
		if call == "print ip/dhcp-server/lease" {
			t.Fatalf("the router was asked for its leases for a device that already has an address: %q", f.Calls[before:])
		}
	}
	if got := mustLoad(t, info.Intent).Device("tim-s-tablet"); got == nil || got.ReservedIP != "192.168.88.60" {
		t.Errorf("the device's own address moved: %+v", got)
	}
}

// TestPatchRulesRefusesASaveItCannotAddress is P3's other half: a read that
// failed is the Save's failure. Saving on a guess about which address the
// device already holds is finding 13 again — the rule is applied, reaches
// nothing, and the screen says it is on.
func TestPatchRulesRefusesASaveItCannotAddress(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:02", "Tim's laptop", nil)
	m.cfg.Client = func() (routeros.Client, error) {
		return leaseReadFails{err: errors.New("connection reset")}, nil
	}
	_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
	if !errors.Is(err, ErrLeasesUnreadable) {
		t.Fatalf("err = %v, want ErrLeasesUnreadable", err)
	}
	if _, ok, derr := st.Drafts.Get(ctx); derr != nil || ok {
		t.Fatalf("a draft was parked for a Save that could not be addressed: ok=%v err=%v", ok, derr)
	}
}

// TestPatchRulesReportsANetworkWithNoFreeAddress pins the one failure the
// household cannot fix by editing the rule: a network whose fixed-address
// band is full. ErrNoFreeAddress has to travel unwrapped — the API turns it
// into a sentence naming the network, which is a different screen from "that
// patch is wrong" — and the Save must leave the pending change exactly as it
// found it rather than parking a document that was never valid.
func TestPatchRulesReportsANetworkWithNoFreeAddress(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	// A network whose DHCP range starts at the address directly above its own
	// gateway has no band between them to put a fixed address in at all.
	// intent.Validate allows the shape: the gateway is outside the range.
	putWorkingDoc(t, m, func(d *intent.Document) { d.Networks[0].Gateway = "192.168.88.99" })
	before, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatalf("the working document = %v %v", ok, err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:07", "Tim's laptop", nil)
	_, _, err = m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
	if !errors.Is(err, ErrNoFreeAddress) {
		t.Fatalf("= %v, want ErrNoFreeAddress", err)
	}
	if errors.Is(err, ErrInvalidIntent) {
		t.Errorf("= %v: a full network is not a malformed patch", err)
	}
	after, _, err := m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.Intent != before.Intent {
		t.Error("a Save that could not hand out an address parked a half-applied draft anyway")
	}
}

// TestPatchRulesSetsBothBedtimeWindows is D12: the editor's two rows are the
// intent's mon-fri and sat-sun keys, which is exactly what
// render/firewall.go's kidControlDays expands. The device is one the intent
// has never met, so this also proves a bedtime promotes silently (D9) and
// needs no fixed address (D10) — Kid-Control matches the MAC.
func TestPatchRulesSetsBothBedtimeWindows(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:05", "Tim's tablet", nil)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID,
		Weekdays: strptr("06:30-19:30"),
		Weekends: strptr("09:00-22:00"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "rules" {
		t.Errorf("draft source = %q, want rules: a bedtime parks a draft like a rule does", info.Source)
	}
	if notes.Addressed != 0 {
		t.Fatalf("addressed = %d, want 0: Kid-Control matches the MAC, so a bedtime needs no fixed address", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Devices, func(d intent.Device) bool {
		return strings.EqualFold(d.MAC, "AA:BB:CC:DD:EE:05")
	})
	if idx < 0 {
		t.Fatalf("the device was never promoted: %+v", doc.Devices)
	}
	d := doc.Devices[idx]
	if d.ReservedIP != "" {
		t.Errorf("a bedtime gave the device the fixed address %q, which only a rule scope should do", d.ReservedIP)
	}
	if d.Schedule == nil || !d.Schedule.Enabled {
		t.Fatalf("schedule = %+v, want one that is on", d.Schedule)
	}
	if got := d.Schedule.Allow["mon-fri"]; len(got) != 1 || got[0] != "06:30-19:30" {
		t.Errorf("weekdays = %q, want one 06:30-19:30 window under mon-fri", got)
	}
	if got := d.Schedule.Allow["sat-sun"]; len(got) != 1 || got[0] != "09:00-22:00" {
		t.Errorf("weekends = %q, want one 09:00-22:00 window under sat-sun", got)
	}
}

// TestPatchRulesGivesABedtimesDeviceTheAddressARuleScopeRequires is the same
// defect as TestSetPauseGivesADeviceARuleScopeReachesAnAddress, on the parked
// path: a bedtime files the device under its store group (D11), so a device
// that has just joined a group an existing rule scopes to is reached by that
// rule, and intent.Validate refuses the document without a reservedIp on it.
// Nothing about Kid-Control needs the address — it matches the MAC — but the
// document has to be valid, and only this path can make it so.
func TestPatchRulesGivesABedtimesDeviceTheAddressARuleScopeRequires(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0E", "Tim's tablet", &grp.ID)
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
	if err != nil {
		t.Fatalf("a bedtime on a device an existing rule reaches = %v, want success", err)
	}
	d := mustLoad(t, info.Intent).Device("tim-s-tablet")
	if d == nil || d.Schedule == nil || !d.Schedule.Enabled {
		t.Fatalf("the bedtime was never parked: %+v", d)
	}
	if d.Group != "kids" {
		t.Fatalf("group = %q, want the store group's own intent counterpart", d.Group)
	}
	if d.ReservedIP != "192.168.88.2" {
		t.Errorf("reservedIp = %q, want 192.168.88.2 — the address no-tiktok-kids requires of a device in the kids group", d.ReservedIP)
	}
}

// TestPatchRulesGivesABedtimesDeviceTheAddressTheRouterAlreadyHolds: the
// bedtime path allocates through the same rule as the rules path, so a device
// it files under a scoped group keeps the address the router already leases
// it. The bedtime itself needs no address (Kid-Control matches the MAC) —
// this one is there because validation demands it of a device a rule reaches.
func TestPatchRulesGivesABedtimesDeviceTheAddressTheRouterAlreadyHolds(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0E", "Tim's tablet", &grp.ID)
	f.Tables["ip/dhcp-server/lease"] = append(f.Tables["ip/dhcp-server/lease"],
		routeros.Object{".id": "*l1", "mac-address": "AA:BB:CC:00:00:0E",
			"address": "192.168.88.253", "status": "bound", "dynamic": "true"})

	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
	if err != nil {
		t.Fatalf("a bedtime on a device an existing rule reaches = %v, want success", err)
	}
	d := mustLoad(t, info.Intent).Device("tim-s-tablet")
	if d == nil || d.Schedule == nil || !d.Schedule.Enabled {
		t.Fatalf("the bedtime was never parked: %+v", d)
	}
	if d.ReservedIP != "192.168.88.253" {
		t.Errorf("reservedIp = %q, want 192.168.88.253 — the address the router already holds for this device", d.ReservedIP)
	}
}

// TestPatchRulesTakesABedtimesAddressFromItsOwnNetwork is the same defect
// again, one layer down, and it is the one the test above cannot see. The
// address a bedtime allocates comes from the network the device is really on,
// which is a store fact: applySchedulePatch reads it once through ObservedOf
// and hands it to allocateIfScoped, exactly as the pause path does. A guest
// device whose address came off the main network is a lease the wrong DHCP
// server serves, so nothing binds — the same sentence the pause path's own
// test ends on. Handing allocateIfScoped an empty Observed leaves every
// assertion above green and every address on the main network, which is why
// this test names the network rather than the fact that SOMETHING was
// allocated.
func TestPatchRulesTakesABedtimesAddressFromItsOwnNetwork(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	grp, err := st.Groups.Create(ctx, "Kids", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	dev := storeDevice(t, st, "AA:BB:CC:00:00:0E", "Ella's tablet", &grp.ID)
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.20.150",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
	if err != nil {
		t.Fatalf("a bedtime on a guest device an existing rule reaches = %v, want success", err)
	}
	d := mustLoad(t, info.Intent).Device("ella-s-tablet")
	if d == nil || d.Schedule == nil || !d.Schedule.Enabled {
		t.Fatalf("the bedtime was never parked: %+v", d)
	}
	if d.ReservedIP != "192.168.20.2" {
		t.Errorf("reservedIp = %q, want 192.168.20.2 — a lease on the wrong DHCP server never binds", d.ReservedIP)
	}
}

// TestPatchRulesClearsOneBedtimeWindow: "allow all day" is the key being
// ABSENT from the map, not an empty window — kidControlDays starts every day
// at 0s-1d and narrows only the days the map names, and intent.Validate would
// refuse "" as a window outright.
func TestPatchRulesClearsOneBedtimeWindow(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	// The fixture already knows this MAC as kids-ipad, with both windows set.
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Weekends: strptr("")}})
	if err != nil {
		t.Fatal(err)
	}
	d := mustLoad(t, info.Intent).Device("kids-ipad")
	if d == nil || d.Schedule == nil {
		t.Fatalf("device = %+v", d)
	}
	if _, present := d.Schedule.Allow["sat-sun"]; present {
		t.Errorf(`sat-sun is still in the map as %q; "allow all day" is the key being absent`,
			d.Schedule.Allow["sat-sun"])
	}
	if got := d.Schedule.Allow["mon-fri"]; len(got) != 1 || got[0] != "07:00-20:00" {
		t.Errorf("mon-fri = %q, want the fixture's own window untouched", got)
	}
}

// TestPatchRulesDisablingABedtimeKeepsTheWindows: off stops the Kid-Control
// objects rendering (render/firewall.go skips a schedule that is nil or off)
// and keeps what was typed, so switching it back on does not mean retyping
// it.
func TestPatchRulesDisablingABedtimeKeepsTheWindows(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: dev.ID, Enabled: boolptr(false)}})
	if err != nil {
		t.Fatal(err)
	}
	d := mustLoad(t, info.Intent).Device("kids-ipad")
	if d == nil || d.Schedule == nil {
		t.Fatalf("device = %+v", d)
	}
	if d.Schedule.Enabled {
		t.Error("the bedtime is still on")
	}
	if got := d.Schedule.Allow["mon-fri"]; len(got) != 1 || got[0] != "07:00-20:00" {
		t.Errorf("mon-fri = %q, want it kept", got)
	}
	if got := d.Schedule.Allow["sat-sun"]; len(got) != 1 || got[0] != "08:00-21:00" {
		t.Errorf("sat-sun = %q, want it kept", got)
	}
}

// TestPatchRulesRefusesABackwardsBedtimeWindow: PatchRules validates the
// merged document and hands the validator's own problem back, so the card can
// show the household what is actually wrong with what they typed rather than
// a generic refusal.
func TestPatchRulesRefusesABackwardsBedtimeWindow(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
	for _, window := range []string{"20:00-07:00", "7pm-8pm", "07:00"} {
		t.Run(window, func(t *testing.T) {
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
				DeviceID: dev.ID, Weekdays: strptr(window)}})
			if !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("= %v, want a refusal", err)
			}
			if !strings.Contains(err.Error(), "must be a time like 07:00-20:00, starting before it ends") {
				t.Errorf("the refusal says %q, which is not the validator's own message", err)
			}
			if _, ok, derr := m.Draft(ctx); derr != nil || ok {
				t.Errorf("a refused bedtime parked a draft anyway: %v %v", ok, derr)
			}
		})
	}
}

// TestPatchRulesRetypesAnExistingBedtimeWindow is the bedtime editor's
// commonest flow: a household changes hours it has already typed. The day's
// window is REPLACED rather than added to — intent.Validate allows one window
// per day, so an append would refuse a Save from a form that looked right —
// and, as with a rule's name and its target, what the form sends is trimmed,
// so a value pasted with a stray space round it is the window they meant.
func TestPatchRulesRetypesAnExistingBedtimeWindow(t *testing.T) {
	// The fixture's kids-ipad already runs 07:00-20:00 on weekdays and
	// 08:00-21:00 at the weekend, so both rows below are edits to a day that
	// already has a window.
	for _, tc := range []struct{ name, typed, want string }{
		{"replaces the window the day already had", "06:30-19:30", "06:30-19:30"},
		{"trims what the form sent", "  06:30-19:30  ", "06:30-19:30"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			_ = m.DeleteDraft(ctx)
			dev := storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Kids iPad", nil)
			info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
				DeviceID: dev.ID, Weekdays: strptr(tc.typed)}})
			if err != nil {
				t.Fatal(err)
			}
			d := mustLoad(t, info.Intent).Device("kids-ipad")
			if d == nil || d.Schedule == nil {
				t.Fatalf("device = %+v", d)
			}
			if got := d.Schedule.Allow["mon-fri"]; len(got) != 1 || got[0] != tc.want {
				t.Errorf("mon-fri = %q, want the one window they typed, %q", got, tc.want)
			}
			if got := d.Schedule.Allow["sat-sun"]; len(got) != 1 || got[0] != "08:00-21:00" {
				t.Errorf("sat-sun = %q, want the weekend window left alone", got)
			}
		})
	}
}

func TestTargetPhrase(t *testing.T) {
	for _, c := range []struct {
		name string
		in   intent.Target
		want string
	}{
		{"a domain and everything under it",
			intent.Target{Type: "domain", Value: "tiktok.com", IncludeSubdomains: true},
			"tiktok.com and everything under it"},
		{"a domain on its own",
			intent.Target{Type: "domain", Value: "tiktok.com"}, "tiktok.com"},
		{"a single address", intent.Target{Type: "ip", Value: "198.51.100.7"}, "198.51.100.7"},
		{"a range", intent.Target{Type: "cidr", Value: "192.168.4.0/24"}, "192.168.4.0/24"},
		{"a port over a protocol",
			intent.Target{Type: "port", Value: "23", Protocol: "tcp"}, "ports 23 over TCP"},
		{"a port with no protocol named",
			intent.Target{Type: "port", Value: "5000-5100,6000"}, "ports 5000-5100,6000"},
		{"a list, which the form never offers but a pasted document can carry",
			intent.Target{Type: "list", Value: "gambling"}, "the gambling list"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := targetPhrase(c.in); got != c.want {
				t.Fatalf("targetPhrase = %q, want %q", got, c.want)
			}
		})
	}
}

func TestSchedulePhrase(t *testing.T) {
	for _, c := range []struct {
		name string
		in   *intent.RuleSchedule
		want string
	}{
		{"no schedule at all", nil, ""},
		{"the working week",
			&intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"},
				From: "09:00", To: "17:00"}, "09:00 to 17:00, weekdays"},
		{"the weekend",
			&intent.RuleSchedule{Days: []string{"sat", "sun"}, From: "00:00", To: "06:30"},
			"00:00 to 06:30, weekends"},
		{"all seven days",
			&intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
				From: "22:00", To: "07:00"}, "22:00 to 07:00, every day"},
		{"three days, listed",
			&intent.RuleSchedule{Days: []string{"fri", "mon", "wed"}, From: "16:00", To: "18:00"},
			"16:00 to 18:00, Mon, Wed and Fri"},
		{"one day",
			&intent.RuleSchedule{Days: []string{"sun"}, From: "10:00", To: "11:00"},
			"10:00 to 11:00, Sun"},
		{"a window with no days named",
			&intent.RuleSchedule{From: "10:00", To: "11:00"}, "10:00 to 11:00"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := schedulePhrase(c.in); got != c.want {
				t.Fatalf("schedulePhrase = %q, want %q", got, c.want)
			}
		})
	}
}

func TestScopeParts(t *testing.T) {
	doc := &intent.Document{
		Devices: []intent.Device{{Key: "tims-laptop", MAC: "AA:BB:CC:DD:EE:10", Name: "Tim's laptop"}},
		Groups:  []intent.Group{{Key: "kids", Name: "Kids"}},
	}
	deviceIDs := map[string]int64{"tims-laptop": 4}
	groupIDs := map[string]int64{"kids": 7}
	for _, c := range []struct {
		name     string
		in       intent.Scope
		devIDs   map[string]int64
		wantText string
		wantKind string
		wantID   *int64
	}{
		{"every device", intent.Scope{Type: "all"}, deviceIDs, "every device", "all", nil},
		{"a group", intent.Scope{Type: "group", Ref: "kids"}, deviceIDs, "the Kids group", "group", int64ptr(7)},
		{"a device", intent.Scope{Type: "device", Ref: "tims-laptop"}, deviceIDs, "Tim's laptop", "device", int64ptr(4)},
		{"a device whose store row has since been deleted",
			intent.Scope{Type: "device", Ref: "tims-laptop"}, map[string]int64{},
			"Tim's laptop", "device", nil},
		{"a device the document no longer lists at all",
			intent.Scope{Type: "device", Ref: "gone"}, deviceIDs,
			"a device that is no longer listed", "device", nil},
		{"a group the document no longer lists at all",
			intent.Scope{Type: "group", Ref: "gone"}, deviceIDs,
			"a group that is no longer listed", "group", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			text, kind, id := scopeParts(c.in, doc, c.devIDs, groupIDs, nil)
			if text != c.wantText || kind != c.wantKind {
				t.Fatalf("scopeParts = %q %q, want %q %q", text, kind, c.wantText, c.wantKind)
			}
			switch {
			case c.wantID == nil && id != nil:
				t.Fatalf("scopeId = %d, want null", *id)
			case c.wantID != nil && (id == nil || *id != *c.wantID):
				t.Fatalf("scopeId = %v, want %d", id, *c.wantID)
			}
		})
	}
}

// TestScopePartsNamesADeviceByTheChainEveryScreenUses: a device scope reads
// as the name the other screens show (finding 34: a rule for a device nobody
// named read "For "). First the name typed on the Devices screen, which only
// the store has; then the intent's own; then the hostname the device
// announced; then its hardware address. One row per step, and in each row
// that step is the one that decides.
func TestScopePartsNamesADeviceByTheChainEveryScreenUses(t *testing.T) {
	for _, c := range []struct {
		name       string
		intentName string
		label      storeLabel
		want       string
	}{
		{"a rename on the Devices screen beats the intent's older name", "Tim's laptop",
			storeLabel{Name: "Tim's school laptop", Hostname: "tims-mbp"}, "Tim's school laptop"},
		{"the intent's name beats the hostname", "Tim's laptop",
			storeLabel{Hostname: "tims-mbp"}, "Tim's laptop"},
		{"a device nobody named reads as its hostname", "",
			storeLabel{Hostname: "iPhone"}, "iPhone"},
		{"no name and no hostname reads as the hardware address", "",
			storeLabel{}, "AA:BB:CC:DD:EE:10"},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := &intent.Document{Devices: []intent.Device{
				{Key: "tims-laptop", MAC: "AA:BB:CC:DD:EE:10", Name: c.intentName}}}
			text, _, _ := scopeParts(intent.Scope{Type: "device", Ref: "tims-laptop"}, doc,
				map[string]int64{"tims-laptop": 4}, nil, map[string]storeLabel{"tims-laptop": c.label})
			if text != c.want {
				t.Fatalf("scopeParts = %q, want %q", text, c.want)
			}
		})
	}
}

// TestScopePartsOfAGroupWhoseStoreRowIsGone is the group half of the
// deleted-row case the table above carries for a device: groupIDs arrives
// empty because the group has been deleted from the Groups screen, and the
// scope keeps its intent name and reports a null id rather than falling back
// to some other row. It stands alone because the table's group map is fixed
// for every case and cannot be emptied for one of them — and without it the
// mutation that hands a missing group a zero id passes the table.
func TestScopePartsOfAGroupWhoseStoreRowIsGone(t *testing.T) {
	doc := &intent.Document{Groups: []intent.Group{{Key: "kids", Name: "Kids"}}}
	text, kind, id := scopeParts(intent.Scope{Type: "group", Ref: "kids"}, doc, nil, map[string]int64{}, nil)
	if text != "the Kids group" || kind != "group" {
		t.Fatalf("scopeParts = %q %q, want %q %q", text, kind, "the Kids group", "group")
	}
	if id != nil {
		t.Fatalf("scopeId = %d, want null: the group's store row is gone", *id)
	}
}

// rulesTestDoc is a hand-built document, not a fixture: the view has to hold
// for shapes no take-over would produce (spec §13's "table-testable against
// hand-built documents"), and a fixture pins only the one shape it carries.
func rulesTestDoc() *intent.Document {
	return &intent.Document{
		Devices: []intent.Device{{Key: "tims-laptop", MAC: "AA:BB:CC:DD:EE:10", Name: "Tim's laptop"}},
		Groups:  []intent.Group{{Key: "kids", Name: "Kids"}},
		Rules: []intent.Rule{
			{Key: "no-tiktok", Name: "No TikTok for kids", Enabled: true, Action: "block",
				Target: intent.Target{Type: "domain", Value: "tiktok.com", IncludeSubdomains: true},
				Scope:  intent.Scope{Type: "group", Ref: "kids"}},
			{Key: "no-telnet", Name: "No telnet anywhere", Enabled: true, Action: "block",
				Target: intent.Target{Type: "port", Value: "23", Protocol: "tcp"},
				Scope:  intent.Scope{Type: "all"},
				Schedule: &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri"},
					From: "09:00", To: "17:00"}},
			{Key: "lab-net", Name: "Let Tim reach the lab", Action: "allow",
				Target: intent.Target{Type: "cidr", Value: "192.168.4.0/24"},
				Scope:  intent.Scope{Type: "device", Ref: "tims-laptop"}},
		},
	}
}

func TestRulesViewJoinsPhrasingHitsAndPauses(t *testing.T) {
	until := time.Date(2026, 9, 16, 15, 30, 0, 0, time.UTC)
	counters := map[string]RuleCount{
		// Genuinely zero: the rule is loaded and has matched nothing.
		"no-tiktok-but-with-the-wrong-key": {Packets: 99},
		"rule:no-tiktok":                   {Packets: 0},
		"rule:no-telnet":                   {Packets: 412, Bytes: 40000},
		// lab-net is absent entirely: never seen, which is null, not zero.
	}
	pauses := map[string]store.Pause{"no-telnet": {Kind: "rule", Key: "no-telnet", Until: &until}}
	v := rulesView(rulesTestDoc(), counters, pauses,
		map[string]int64{"tims-laptop": 4}, map[string]int64{"kids": 7}, nil, true)

	if !v.Pending {
		t.Fatal("pending must say that a draft is the source (spec §7)")
	}
	if len(v.Rules) != 3 {
		t.Fatalf("%d rules, want three", len(v.Rules))
	}
	byKey := map[string]RuleView{}
	for _, r := range v.Rules {
		byKey[r.Key] = r
	}

	tiktok := byKey["no-tiktok"]
	if tiktok.Target != "tiktok.com and everything under it" ||
		tiktok.Scope != "the Kids group" || tiktok.ScopeKind != "group" ||
		tiktok.ScopeID == nil || *tiktok.ScopeID != 7 || tiktok.Schedule != "" {
		t.Fatalf("no-tiktok = %+v", tiktok)
	}
	if tiktok.Hits == nil || *tiktok.Hits != 0 {
		t.Fatalf("no-tiktok hits = %v, want a non-nil zero: a counter seen at zero is "+
			"not the same thing as a counter never seen", tiktok.Hits)
	}
	if tiktok.Paused || tiktok.PausedUntil != nil {
		t.Fatalf("no-tiktok is not paused: %+v", tiktok)
	}
	// The parts, beside the prose: the edit form seeds from these, because
	// "tiktok.com and everything under it" is a sentence and not a
	// round-trippable encoding of a Target.
	if tiktok.TargetRaw.Type != "domain" || tiktok.TargetRaw.Value != "tiktok.com" ||
		!tiktok.TargetRaw.IncludeSubdomains {
		t.Fatalf("no-tiktok targetRaw = %+v", tiktok.TargetRaw)
	}
	if tiktok.ScheduleRaw != nil {
		t.Fatalf("no-tiktok scheduleRaw = %+v, want nil", tiktok.ScheduleRaw)
	}

	telnet := byKey["no-telnet"]
	if telnet.Target != "ports 23 over TCP" || telnet.Scope != "every device" ||
		telnet.ScopeKind != "all" || telnet.ScopeID != nil ||
		telnet.Schedule != "09:00 to 17:00, weekdays" {
		t.Fatalf("no-telnet = %+v", telnet)
	}
	if telnet.Hits == nil || *telnet.Hits != 412 {
		t.Fatalf("no-telnet hits = %v, want 412", telnet.Hits)
	}
	if !telnet.Paused || telnet.PausedUntil == nil || !telnet.PausedUntil.Equal(until) {
		t.Fatalf("no-telnet pause = %v %v", telnet.Paused, telnet.PausedUntil)
	}
	if telnet.ScheduleRaw == nil || telnet.ScheduleRaw.From != "09:00" ||
		telnet.ScheduleRaw.To != "17:00" || len(telnet.ScheduleRaw.Days) != 5 {
		t.Fatalf("no-telnet scheduleRaw = %+v", telnet.ScheduleRaw)
	}
	if telnet.TargetRaw.Protocol != "tcp" || telnet.TargetRaw.Value != "23" {
		t.Fatalf("no-telnet targetRaw = %+v", telnet.TargetRaw)
	}

	lab := byKey["lab-net"]
	if lab.Action != "allow" || lab.Enabled || lab.Target != "192.168.4.0/24" ||
		lab.Scope != "Tim's laptop" || lab.ScopeKind != "device" ||
		lab.ScopeID == nil || *lab.ScopeID != 4 {
		t.Fatalf("lab-net = %+v", lab)
	}
	if lab.Hits != nil {
		t.Fatalf("lab-net hits = %d, want null: nobody has ever seen this counter, "+
			"which is what the first minute after a restart looks like", *lab.Hits)
	}
}

// TestRulesViewCopiesTheScheduleRatherThanAliasingIt: the view outlives the
// call, and a screen editing scheduleRaw must not be editing the document the
// next save will be built from.
func TestRulesViewCopiesTheScheduleRatherThanAliasingIt(t *testing.T) {
	doc := rulesTestDoc()
	v := rulesView(doc, nil, nil, nil, nil, nil, false)
	for i := range v.Rules {
		if v.Rules[i].ScheduleRaw != nil {
			v.Rules[i].ScheduleRaw.From = "00:00"
			v.Rules[i].ScheduleRaw.Days[0] = "sun"
		}
	}
	if doc.Rules[1].Schedule.From != "09:00" || doc.Rules[1].Schedule.Days[0] != "mon" {
		t.Fatalf("the view handed back a pointer into the document: %+v", doc.Rules[1].Schedule)
	}
}

func TestRulesViewOfADocumentWithNoRules(t *testing.T) {
	v := rulesView(&intent.Document{}, nil, nil, nil, nil, nil, false)
	if v.Pending {
		t.Fatal("pending must be false when the current version is the source")
	}
	if v.Rules == nil || len(v.Rules) != 0 {
		t.Fatalf("rules = %#v, want an empty slice rather than null: the screen's "+
			"empty state is a list of none, not a missing list", v.Rules)
	}
}

// TestReachesNobody is finding 23's own fact: "Matched 0 times" and "this rule
// matches no device at all" are different sentences, and with a reservation
// rendered as a static address-list row (Task 2) the document already knows
// which of the two the household is looking at. Each row pins one term of the
// rule.
func TestReachesNobody(t *testing.T) {
	reserved := intent.Device{Key: "ipad", MAC: "AA:BB:CC:DD:EE:50",
		Name: "Kids iPad", Group: "kids", ReservedIP: "192.168.88.50"}
	unreserved := intent.Device{Key: "ipad", MAC: "AA:BB:CC:DD:EE:50",
		Name: "Kids iPad", Group: "kids"}
	cases := []struct {
		name    string
		devices []intent.Device
		scope   intent.Scope
		want    bool
	}{
		{
			name:    "a group with a reserved member reaches it",
			devices: []intent.Device{reserved},
			scope:   intent.Scope{Type: "group", Ref: "kids"},
		},
		{
			name:    "a group whose only member has no reservation reaches nobody",
			devices: []intent.Device{unreserved},
			scope:   intent.Scope{Type: "group", Ref: "kids"},
			want:    true,
		},
		{
			name:  "a group with no members at all reaches nobody",
			scope: intent.Scope{Type: "group", Ref: "kids"},
			want:  true,
		},
		{
			name: "a reserved device is reached",
			devices: []intent.Device{{Key: "ipad", MAC: "AA:BB:CC:DD:EE:50",
				ReservedIP: "192.168.88.51"}},
			scope: intent.Scope{Type: "device", Ref: "ipad"},
		},
		{
			name:    "a device with no reservation reaches nobody",
			devices: []intent.Device{{Key: "ipad", MAC: "AA:BB:CC:DD:EE:50"}},
			scope:   intent.Scope{Type: "device", Ref: "ipad"},
			want:    true,
		},
		{
			name:  "a device the document does not carry reaches nobody",
			scope: intent.Scope{Type: "device", Ref: "ipad"},
			want:  true,
		},
		{
			name:    "every device is never nobody",
			devices: []intent.Device{{Key: "ipad", MAC: "AA:BB:CC:DD:EE:50"}},
			scope:   intent.Scope{Type: "all"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := &intent.Document{Groups: []intent.Group{{Key: "kids", Name: "Kids"}},
				Devices: c.devices}
			if got := reachesNobody(doc, intent.Rule{Key: "r", Scope: c.scope}); got != c.want {
				t.Errorf("reachesNobody = %v, want %v", got, c.want)
			}
		})
	}
}

// TestRulesViewSaysWhichRulesReachNobody carries the answer the pure test
// above pins into the view the screen reads: a rule whose scope renders an
// empty list says so, and one that matches on the source itself never does.
func TestRulesViewSaysWhichRulesReachNobody(t *testing.T) {
	doc := &intent.Document{
		Groups: []intent.Group{{Key: "kids", Name: "Kids"}},
		Rules: []intent.Rule{
			{Key: "no-tiktok", Name: "No TikTok", Enabled: true, Action: "block",
				Target: intent.Target{Type: "domain", Value: "tiktok.com"},
				Scope:  intent.Scope{Type: "group", Ref: "kids"}},
			{Key: "no-telnet", Name: "No telnet", Enabled: true, Action: "block",
				Target: intent.Target{Type: "port", Value: "23", Protocol: "tcp"},
				Scope:  intent.Scope{Type: "all"}},
		},
	}
	v := rulesView(doc, nil, nil, nil, nil, nil, false)
	if len(v.Rules) != 2 {
		t.Fatalf("rules = %+v, want both", v.Rules)
	}
	if !v.Rules[0].ReachesNobody {
		t.Errorf("the group-scoped rule = %+v, want reachesNobody: the group has no reserved member", v.Rules[0])
	}
	if v.Rules[1].ReachesNobody {
		t.Errorf("the rule scoped to every device = %+v, want it to reach somebody", v.Rules[1])
	}
}

// TestRulesViewSaysWhichRulesTheRouterCounts: hits is the router's count on a
// rule's filter row, and a rule on a website name that is an allow, or a block
// for every device with no times, has no filter row — its lookup row alone
// does the work, and the router counts no lookup. The view says which, under
// the name the screen reads, so the screen never shows a count that can only
// stay at nothing (bench 2026-09-27 finding 40i). One rule for each side of
// each term: the action, the scope and the schedule, and a target that is not
// a name. The allow for the kids is one saved before O5 of the launch-safety
// spec refused a scope on a website allow, so the document is planted, not
// written.
func TestRulesViewSaysWhichRulesTheRouterCounts(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	name := intent.Target{Type: "domain", Value: "example.com"}
	evenings := &intent.RuleSchedule{Days: []string{"mon"}, From: "18:00", To: "21:00"}
	plantDraft(t, m, st, func(d *intent.Document) {
		d.Rules = []intent.Rule{
			{Key: "block-everyone", Name: "Block for everyone", Enabled: true, Action: "block",
				Target: name, Scope: intent.Scope{Type: "all"}, Direction: "outbound"},
			{Key: "block-everyone-evenings", Name: "Block for everyone in the evening", Enabled: true,
				Action: "block", Target: name, Scope: intent.Scope{Type: "all"}, Direction: "outbound",
				Schedule: evenings},
			{Key: "block-kids", Name: "Block for the kids", Enabled: true, Action: "block",
				Target: name, Scope: intent.Scope{Type: "group", Ref: "kids"}, Direction: "outbound"},
			{Key: "allow-kids", Name: "Allow for the kids", Enabled: true, Action: "allow",
				Target: name, Scope: intent.Scope{Type: "group", Ref: "kids"}, Direction: "outbound"},
			{Key: "no-telnet", Name: "No telnet anywhere", Enabled: true, Action: "block",
				Target: intent.Target{Type: "port", Value: "23", Protocol: "tcp"},
				Scope:  intent.Scope{Type: "all"}, Direction: "outbound"},
		}
	})
	v, err := m.Rules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"block-everyone": false, "block-everyone-evenings": true,
		"block-kids": true, "allow-kids": false, "no-telnet": true}
	if len(got.Rules) != len(want) {
		t.Fatalf("the view has %d rules, want %d: %s", len(got.Rules), len(want), wire)
	}
	for _, r := range got.Rules {
		key, _ := r["key"].(string)
		if c, ok := r["countable"].(bool); !ok || c != want[key] {
			t.Errorf("rule %q: countable = %v, want %v", key, r["countable"], want[key])
		}
	}
}

// TestManagerRulesReadsTheWorkingDocumentAndJoinsTheStore pins the three
// facts only the impure half can carry: the WORKING document is the source
// (so a pending draft is what the screen shows, and Pending says so), the
// intent scope resolves back to a STORE row — a device by MAC, a group by
// name — and the pauses table fills Paused/PausedUntil.
func TestManagerRulesReadsTheWorkingDocumentAndJoinsTheStore(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// hap-ax3-home.yaml: group "kids"/"Kids", device kids-ipad on
	// AA:BB:CC:DD:EE:FF in that group, and rules no-tiktok-kids (scope
	// group kids) and no-telnet (scope all).
	putWorkingDoc(t, m, func(*intent.Document) {})

	group, err := st.Groups.Create(ctx, "Kids", "child")
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:DD:EE:FF",
		Hostname: "kids-ipad", At: time.Unix(1_757_000_000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.SetGroup(ctx, dev.ID, &group.ID); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 9, 16, 15, 30, 0, 0, time.UTC)
	if err := st.Pauses.Set(ctx, store.Pause{Kind: "rule", Key: "no-telnet",
		Until: &until, At: time.Unix(1_757_000_000, 0)}); err != nil {
		t.Fatal(err)
	}

	v, err := m.Rules(ctx, map[string]RuleCount{"rule:no-tiktok-kids": {Packets: 9}})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Pending {
		t.Fatal("a pending draft is the working document, and the view must say so")
	}
	byKey := map[string]RuleView{}
	for _, r := range v.Rules {
		byKey[r.Key] = r
	}
	tiktok, ok := byKey["no-tiktok-kids"]
	if !ok {
		t.Fatalf("rules = %+v", v.Rules)
	}
	if tiktok.Scope != "the Kids group" || tiktok.ScopeKind != "group" ||
		tiktok.ScopeID == nil || *tiktok.ScopeID != group.ID {
		t.Fatalf("no-tiktok-kids scope = %+v, want the store group %d", tiktok, group.ID)
	}
	if tiktok.Hits == nil || *tiktok.Hits != 9 {
		t.Fatalf("no-tiktok-kids hits = %v, want 9", tiktok.Hits)
	}
	if tiktok.TargetRaw.Value != "tiktok.com" || !tiktok.TargetRaw.IncludeSubdomains {
		t.Fatalf("no-tiktok-kids targetRaw = %+v", tiktok.TargetRaw)
	}
	telnet := byKey["no-telnet"]
	if !telnet.Paused || telnet.PausedUntil == nil || !telnet.PausedUntil.Equal(until) {
		t.Fatalf("no-telnet pause = %+v", telnet)
	}
	if telnet.Hits != nil {
		t.Fatalf("no-telnet hits = %d, want null", *telnet.Hits)
	}
}

// TestManagerRulesResolvesADeviceScopeByMAC is the other half of the join,
// which the fixture's own rules do not exercise: a device-scoped rule finds
// its store row by MAC, case-folded, and loses only the id — never the name —
// when that row is gone.
func TestManagerRulesResolvesADeviceScopeByMAC(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Rules = append(d.Rules, intent.Rule{Key: "tim-lab", Name: "Let the iPad reach the lab",
			Enabled: true, Action: "allow", Direction: "outbound",
			Target: intent.Target{Type: "cidr", Value: "203.0.113.0/24"},
			Scope:  intent.Scope{Type: "device", Ref: "kids-ipad"}})
	})
	v, err := m.Rules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var lab RuleView
	for _, r := range v.Rules {
		if r.Key == "tim-lab" {
			lab = r
		}
	}
	if lab.Scope != "Kids iPad" || lab.ScopeKind != "device" {
		t.Fatalf("tim-lab = %+v", lab)
	}
	if lab.ScopeID != nil {
		t.Fatalf("scopeId = %d, want null while no store device carries that MAC", *lab.ScopeID)
	}
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:DD:EE:FF",
		At: time.Unix(1_757_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	if v, err = m.Rules(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Rules {
		if r.Key == "tim-lab" && r.ScopeID == nil {
			t.Fatal("the store device exists now and the scope must carry its id")
		}
	}
}

// TestManagerRulesIgnoresADevicePauseOnARuleKey: device keys and rule keys are
// separate namespaces of the same shape, so a household can hold a device
// keyed kids-ipad and a rule keyed kids-ipad at the same time. Pausing the
// DEVICE must then leave the RULE alone: a rule shown paused, with a deadline
// it never had, tells a household its rule is off when it is not.
//
// The device pause carries the LATER deadline on purpose. Pauses.List returns
// soonest deadline first, and Manager.Rules writes each row it accepts into a
// map keyed by the pause's key, so the last row for a key wins — without the
// Kind filter it is the device's deadline that reaches the rule.
func TestManagerRulesIgnoresADevicePauseOnARuleKey(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// The fixture's device kids-ipad, beside a rule that happens to carry the
	// same key — the collision the two namespaces allow.
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Rules = append(d.Rules, intent.Rule{Key: "kids-ipad", Name: "No TikTok on the iPad",
			Enabled: true, Action: "block", Direction: "outbound",
			Target: intent.Target{Type: "domain", Value: "tiktok.com", IncludeSubdomains: true},
			Scope:  intent.Scope{Type: "all"}})
	})
	deviceUntil := time.Date(2026, 9, 16, 18, 0, 0, 0, time.UTC)
	ruleUntil := time.Date(2026, 9, 16, 15, 30, 0, 0, time.UTC)
	for _, p := range []store.Pause{
		{Kind: "device", Key: "kids-ipad", Until: &deviceUntil, At: time.Unix(1_757_000_000, 0)},
		{Kind: "rule", Key: "kids-ipad", Until: &ruleUntil, At: time.Unix(1_757_000_000, 0)},
		// no-tiktok-kids is a rule the household has not paused at all; a
		// device pause may not hand it one.
		{Kind: "device", Key: "no-tiktok-kids", Until: &deviceUntil, At: time.Unix(1_757_000_000, 0)},
	} {
		if err := st.Pauses.Set(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	v, err := m.Rules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]RuleView{}
	for _, r := range v.Rules {
		byKey[r.Key] = r
	}
	ipad := byKey["kids-ipad"]
	if !ipad.Paused || ipad.PausedUntil == nil || !ipad.PausedUntil.Equal(ruleUntil) {
		t.Fatalf("kids-ipad pause = %v %v, want the rule's own deadline %v rather "+
			"than the device's %v", ipad.Paused, ipad.PausedUntil, ruleUntil, deviceUntil)
	}
	if other := byKey["no-tiktok-kids"]; other.Paused || other.PausedUntil != nil {
		t.Fatalf("no-tiktok-kids = %+v: a DEVICE pause carrying that key is not a rule pause", other)
	}
}

// TestManagerRulesMatchesADeviceScopeByMACCaseInsensitively: the two sides of
// this join are written by different hands — the document by whatever the
// household pasted, the store row by the router, through the engine's
// canonical upper case — so the same iPad can be spelled two ways and the
// scope still has to find its row. A miss hands the rule a null scopeId and
// opens the edit form with nothing pre-selected, for a device the Devices
// screen is showing.
//
// Both spellings are exercised, and each one is the only case that exercises
// its side of the fold: with the document lower and the store upper, dropping
// the ToUpper from the LOOKUP loses the row; with the store lower and the
// document upper, dropping it from the MAP loses it. A single spelling leaves
// one of the two folds untested — the first draft of this test did exactly
// that and the mutation removing the map's ToUpper survived it.
func TestManagerRulesMatchesADeviceScopeByMACCaseInsensitively(t *testing.T) {
	for _, c := range []struct{ name, documentMAC, storeMAC string }{
		{"the document spells the MAC in lower case", "aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF"},
		{"the store row spells the MAC in lower case", "AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			putWorkingDoc(t, m, func(d *intent.Document) {
				for i := range d.Devices {
					if d.Devices[i].Key == "kids-ipad" {
						d.Devices[i].MAC = c.documentMAC
					}
				}
				d.Rules = append(d.Rules, intent.Rule{Key: "tim-lab", Name: "Let the iPad reach the lab",
					Enabled: true, Action: "allow", Direction: "outbound",
					Target: intent.Target{Type: "cidr", Value: "203.0.113.0/24"},
					Scope:  intent.Scope{Type: "device", Ref: "kids-ipad"}})
			})
			dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: c.storeMAC,
				At: time.Unix(1_757_000_000, 0)})
			if err != nil {
				t.Fatal(err)
			}
			v, err := m.Rules(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range v.Rules {
				if r.Key != "tim-lab" {
					continue
				}
				if r.ScopeID == nil || *r.ScopeID != dev.ID {
					t.Fatalf("tim-lab scopeId = %v, want the store device %d: the document "+
						"says %s and the store row says %s", r.ScopeID, dev.ID, c.documentMAC, c.storeMAC)
				}
				return
			}
			t.Fatalf("tim-lab missing from %+v", v.Rules)
		})
	}
}

// TestManagerRulesNamesAnUnnamedDeviceByItsHostname is finding 34 through
// the manager: a device promoted with no name of its own has an empty intent
// name, and the Rules card read "For ". The store row the view already joins
// by MAC has the hostname the device announced.
func TestManagerRulesNamesAnUnnamedDeviceByItsHostname(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		for i := range d.Devices {
			if d.Devices[i].Key == "kids-ipad" {
				d.Devices[i].Name = ""
			}
		}
		d.Rules = append(d.Rules, intent.Rule{Key: "ipad-lab", Name: "Let the iPad reach the lab",
			Enabled: true, Action: "allow", Direction: "outbound",
			Target: intent.Target{Type: "cidr", Value: "203.0.113.0/24"},
			Scope:  intent.Scope{Type: "device", Ref: "kids-ipad"}})
	})
	if _, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:DD:EE:FF", Hostname: "iPad",
		At: time.Unix(1_757_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	v, err := m.Rules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Rules {
		if r.Key == "ipad-lab" {
			if r.Scope != "iPad" {
				t.Fatalf("ipad-lab scope = %q, want the hostname %q", r.Scope, "iPad")
			}
			return
		}
	}
	t.Fatalf("ipad-lab missing from %+v", v.Rules)
}

// TestManagerRulesNamesADeviceByTheNameTheDevicesScreenGaveIt is R-34's first
// step through the manager: a rename on the Devices screen writes only the
// store row, so the card reads the store's name ahead of the name the
// document still carries (finding 34).
func TestManagerRulesNamesADeviceByTheNameTheDevicesScreenGaveIt(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	// hap-ax3-home.yaml names kids-ipad "Kids iPad", on AA:BB:CC:DD:EE:FF.
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Rules = append(d.Rules, intent.Rule{Key: "ipad-lab", Name: "Let the iPad reach the lab",
			Enabled: true, Action: "allow", Direction: "outbound",
			Target: intent.Target{Type: "cidr", Value: "203.0.113.0/24"},
			Scope:  intent.Scope{Type: "device", Ref: "kids-ipad"}})
	})
	storeDevice(t, st, "AA:BB:CC:DD:EE:FF", "Tim's iPad", nil)
	v, err := m.Rules(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Rules {
		if r.Key == "ipad-lab" {
			if r.Scope != "Tim's iPad" {
				t.Fatalf("ipad-lab scope = %q, want the store's name %q", r.Scope, "Tim's iPad")
			}
			return
		}
	}
	t.Fatalf("ipad-lab missing from %+v", v.Rules)
}

// TestManagerDeviceIntentsKeysByUpperCaseMACAndReadsTheWorkingDocument pins
// the two properties the API depends on: the key is the canonical MAC the
// engine writes into the devices table (upper case, colons), whatever case
// the document happens to carry; and the source is the WORKING document, so a
// bedtime parked in a draft is what the card that parked it shows.
func TestManagerDeviceIntentsKeysByUpperCaseMACAndReadsTheWorkingDocument(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Devices[0].MAC = "aa:bb:cc:dd:ee:ff" // a document may carry either case
		d.Devices[0].Paused = true             // the applied version says false
	})
	devs, err := m.DeviceIntents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := devs["AA:BB:CC:DD:EE:FF"]
	if !ok {
		t.Fatalf("devices = %+v, want one keyed by the canonical MAC", devs)
	}
	if got.Key != "kids-ipad" || got.ReservedIP != "192.168.88.50" ||
		got.Schedule == nil || !got.Schedule.Enabled {
		t.Fatalf("device = %+v", got)
	}
	if !got.Paused {
		t.Fatal("DeviceIntents read the applied version; it must read the working one")
	}
	if _, ok := devs["AA:BB:CC:DD:EE:01"]; !ok {
		t.Fatalf("every device in the document belongs in the map: %+v", devs)
	}
}

// TestPatchRulesAddressesAGuestDeviceOnItsOwnNetwork is the defect on the path
// that produces it. Validation demands a reservedIp for every device a rule
// scope reaches, so the scope patch allocates one — and a device with no
// address has no network of its own to infer it from, so before this it got a
// main-network address whatever network it was on. The lease is then served by
// the wrong DHCP server, it never binds, and the rule that was scoped to the
// device never matches anything.
func TestPatchRulesAddressesAGuestDeviceOnItsOwnNetwork(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	dev := storeDevice(t, st, "AA:BB:CC:DD:EE:05", "Guest laptop", nil)
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.20.144",
		time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 1 {
		t.Fatalf("addressed = %d, want 1", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 {
		t.Fatalf("the rule went missing: %+v", doc.Rules)
	}
	scoped := doc.Device(doc.Rules[idx].Scope.Ref)
	if scoped == nil {
		t.Fatalf("the scope names %q, which is not in the document", doc.Rules[idx].Scope.Ref)
	}
	if scoped.ReservedIP != "192.168.20.2" {
		t.Errorf("reservedIp = %q, want 192.168.20.2 — the guest network's own band, not the main one", scoped.ReservedIP)
	}
}

// TestPatchScheduleCoversEveryMergedAddress is Step 4's defect on the bedtime.
// /ip/kid-control/device matches one mac-address, so a bedtime written to one
// of a merged device's entries covers the SSID that MAC joined and no other:
// the tablet is off at nine on the house network and online on the guest one.
//
// The card still reads the subject's own schedule (DeviceIntents is keyed by
// MAC and the alias row is hidden from the Devices screen), so the household
// sees one bedtime and gets one bedtime — on every network.
func TestPatchScheduleCoversEveryMergedAddress(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	tablet := storeDevice(t, st, "AA:BB:CC:DD:EE:08", "Ella's iPad", nil)
	onGuest := storeDevice(t, st, "AA:BB:CC:DD:EE:09", "", nil)
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.130", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, tablet.ID); err != nil {
		t.Fatal(err)
	}
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: tablet.ID, Weekdays: strptr("07:00-20:00"), Weekends: strptr("08:00-21:00")}})
	if err != nil {
		t.Fatal(err)
	}
	doc := mustLoad(t, info.Intent)
	for _, mac := range []string{"AA:BB:CC:DD:EE:08", "AA:BB:CC:DD:EE:09"} {
		var got *intent.Device
		for i := range doc.Devices {
			if doc.Devices[i].MAC == mac {
				got = &doc.Devices[i]
			}
		}
		if got == nil {
			t.Fatalf("%s is not in the document: %+v", mac, doc.Devices)
		}
		if got.Schedule == nil || !got.Schedule.Enabled {
			t.Fatalf("%s has no bedtime: %+v", mac, got.Schedule)
		}
		if len(got.Schedule.Allow["mon-fri"]) != 1 || got.Schedule.Allow["mon-fri"][0] != "07:00-20:00" {
			t.Errorf("%s weekdays = %v, want 07:00-20:00 — kid-control matches one MAC, so both need it", mac, got.Schedule.Allow["mon-fri"])
		}
		if len(got.Schedule.Allow["sat-sun"]) != 1 || got.Schedule.Allow["sat-sun"][0] != "08:00-21:00" {
			t.Errorf("%s weekends = %v, want 08:00-21:00", mac, got.Schedule.Allow["sat-sun"])
		}
	}
}

// TestPatchScheduleOnAMergedRowWritesTheDevicesBedtime is the bedtime's
// third door onto decision 7, and the only one a caller can walk through
// unresolved. The Rules screen's device picker hands over a store id and
// TestPatchScheduleCoversEveryMergedAddress hands over the target's own row,
// so both arrive already resolved — applySchedulePatch reading the store row
// and handing it straight to storeGroupOf and devicePromoter is safe today
// only because of that. A row merged into another is one of the addresses the
// same physical device holds, so a bedtime aimed at it is the DEVICE's
// bedtime: the alias is promoted under the target's group with the target's
// keys[0], or the household has set a bedtime on a device and watches it
// apply to one of its networks.
//
// The assertion is over the whole document rather than over the subject,
// because the subject is the one thing the defect gets right: without the hop
// the alias is promoted as a device of its own, under no group and with no
// aliases of its own, and the target's address is left untouched.
func TestPatchScheduleOnAMergedRowWritesTheDevicesBedtime(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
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
	info, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
		DeviceID: onGuest.ID, Weekdays: strptr("07:00-20:00"), Weekends: strptr("08:00-21:00")}})
	if err != nil {
		t.Fatalf("a bedtime set from a merged row = %v, want success", err)
	}
	doc := mustLoad(t, info.Intent)
	byMAC := map[string]*intent.Device{}
	for i := range doc.Devices {
		byMAC[doc.Devices[i].MAC] = &doc.Devices[i]
	}
	// The device the form was opened from is the row that must be promoted as
	// the subject: the card reads the subject's own schedule back, and every
	// later write to this device resolves to the same key.
	subject := byMAC["AA:BB:CC:00:00:41"]
	if subject == nil || subject.Key != "ella-s-ipad" {
		t.Fatalf("the row the form was opened from was promoted as the subject: %+v", doc.Devices)
	}
	for _, mac := range []string{"AA:BB:CC:00:00:41", "AA:BB:CC:00:00:42"} {
		d := byMAC[mac]
		if d == nil {
			t.Fatalf("%s is not in the draft: %+v", mac, doc.Devices)
		}
		if d.Group != "kids" {
			t.Errorf("%s is under group %q, want kids — the alias's own store row has no group, "+
				"so only the device's group can reach both networks", mac, d.Group)
		}
		if d.Schedule == nil || !d.Schedule.Enabled {
			t.Fatalf("%s has no bedtime: %+v", mac, d.Schedule)
		}
		if got := d.Schedule.Allow["mon-fri"]; len(got) != 1 || got[0] != "07:00-20:00" {
			t.Errorf("%s weekdays = %v, want 07:00-20:00 — kid-control matches one MAC, so both need it", mac, got)
		}
		if got := d.Schedule.Allow["sat-sun"]; len(got) != 1 || got[0] != "08:00-21:00" {
			t.Errorf("%s weekends = %v, want 08:00-21:00", mac, got)
		}
	}
	// The alias's reservation comes out of its OWN network, which is the
	// address the rule that reaches the group needs it to have.
	if got := byMAC["AA:BB:CC:00:00:42"].ReservedIP; got != "192.168.20.2" {
		t.Errorf("the merged address's reservedIp = %q, want 192.168.20.2 — the SSID that MAC is seen on", got)
	}
}

// TestPatchRulesGroupScopeAddressesEveryMergedAlias is decision 7 as it was
// first written, on the path the household takes to a rule. The store lists
// merged rows nowhere, so before this the laptop reached the group under one
// MAC and the rule applied on that network and silently not on the other. Both
// addresses are now configured devices under the same group, each with a
// reservation out of its OWN network, and the count the rule form says out
// loud has to reflect that a single scope now consumes two addresses.
func TestPatchRulesGroupScopeAddressesEveryMergedAlias(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
	laptop := storeDevice(t, st, "AA:BB:CC:DD:EE:06", "Tim's laptop", &g.ID)
	onGuest := storeDevice(t, st, "AA:BB:CC:DD:EE:07", "", nil)
	if err := st.Devices.RecordIP(ctx, laptop.ID, "192.168.88.120", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, onGuest.ID, "192.168.20.120", at); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Merge(ctx, onGuest.ID, laptop.ID); err != nil {
		t.Fatal(err)
	}
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Addressed != 2 {
		t.Fatalf("addressed = %d, want 2 — the laptop's own MAC and the one merged into it", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 {
		t.Fatalf("the rule went missing: %+v", doc.Rules)
	}
	groupKey := doc.Rules[idx].Scope.Ref
	byMAC := map[string]intent.Device{}
	for _, d := range doc.Devices {
		if d.Group == groupKey {
			byMAC[d.MAC] = d
		}
	}
	if len(byMAC) != 2 {
		t.Fatalf("%d devices under %q, want both of the laptop's addresses: %+v", len(byMAC), groupKey, byMAC)
	}
	if got := byMAC["AA:BB:CC:DD:EE:06"].ReservedIP; got != "192.168.88.2" {
		t.Errorf("the subject's reservedIp = %q, want 192.168.88.2", got)
	}
	if got := byMAC["AA:BB:CC:DD:EE:07"].ReservedIP; got != "192.168.20.2" {
		t.Errorf("the alias's reservedIp = %q, want 192.168.20.2 — its own SSID's network", got)
	}
}

// TestPatchRulesScopeOnAMergedRowNamesTheDeviceItIsMergedInto is the third
// door onto decision 7's hop. The Rules screen's device picker hands over a
// store id, and a row merged into another is one of the addresses the same
// physical device holds: the rule has to name the DEVICE, not the way the
// household got to it, or it applies on the SSID that MAC joined and nowhere
// else while reading as a rule about the device.
//
// The consequence is visible in two places at once, which is why both are
// asserted: the scope's ref, and the count the rule form says out loud — a
// scope that names the alias consumes ONE address, and one that names the
// device consumes the device's and its merged entries'.
func TestPatchRulesScopeOnAMergedRowNamesTheDeviceItIsMergedInto(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	device := storeDevice(t, st, "AA:BB:CC:00:00:41", "Ella's iPad", nil)
	alias := storeDevice(t, st, "AA:BB:CC:00:00:42", "", nil)
	if err := st.Devices.Merge(ctx, alias.ID, device.ID); err != nil {
		t.Fatal(err)
	}
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &alias.ID}}})
	if err != nil {
		t.Fatalf("a scope set from a merged row = %v, want success", err)
	}
	if notes.Addressed != 2 {
		t.Fatalf("addressed = %d, want 2 — the device's own address and the one merged into it", notes.Addressed)
	}
	doc := mustLoad(t, info.Intent)
	idx := slices.IndexFunc(doc.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
	if idx < 0 {
		t.Fatalf("the rule went missing: %+v", doc.Rules)
	}
	if ref := doc.Rules[idx].Scope.Ref; ref != "ella-s-ipad" {
		t.Errorf("the scope names %q, want ella-s-ipad — the scope is the device, not the address the form was opened from", ref)
	}
	if got := doc.Device("dev-000042"); got == nil || got.ReservedIP != "192.168.88.3" {
		t.Errorf("the merged address = %+v, want the device's own entry beside it with a reservation of its own", got)
	}
}

// blockedTikTok is a matcher holding one name on one curated list — what the
// service holds after a fetch cycle. feeds.NewMatcher is the real constructor,
// so the exact-match rule under test is the router's own (internal/feeds/matcher.go).
func blockedTikTok() *feeds.Matcher {
	return feeds.NewMatcher([]feeds.ListFile{{Key: "hagezi-light", Names: []string{"tiktok.com"}}})
}

// TestPatchRulesWarnsWhenABlocklistAlreadyCoversTheTarget is decision 6
// (2026-09-17), found on the CHR rig. A domain rule scoped to one group
// renders an /ip/dns/static FWD row for the name so the firewall can match the
// address, and that row wins over the adlist that had the name blocked for
// everyone — so every device OUTSIDE the scope can reach it again. It warns
// and does not refuse: blocking a name for one group is a real thing to want.
// The rule is a block: since O5 of the launch-safety spec a website allow
// can't be limited to a group (TestPatchRulesRefusesTimesAndAScopeOnAWebsiteAllow).
func TestPatchRulesWarnsWhenABlocklistAlreadyCoversTheTarget(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("No TikTok for the teens"),
		Action: strptr("block"),
		Target: &TargetPatch{Type: "domain", Value: "tiktok.com"},
		Scope:  &ScopePatch{Type: "group", GroupID: &g.ID}}})
	// Warned, NOT refused: the draft is parked exactly as any other save's is.
	if err != nil {
		t.Fatalf("PatchRules = %v, want the save to succeed with a warning", err)
	}
	if info.Source != "rules" {
		t.Fatalf("draft = %+v, want the ordinary parked draft", info)
	}
	want := "tiktok.com is already blocked for every device by HaGeZi Light. " +
		"This rule makes it reachable again for every device it does not cover."
	if notes.Warning != want {
		t.Errorf("warning = %q, want %q", notes.Warning, want)
	}
	// addressed keeps its own meaning beside it: the group's one member still
	// needed a fixed address.
	if notes.Addressed != 1 {
		t.Errorf("addressed = %d, want 1 — the warning does not replace the count", notes.Addressed)
	}
}

// TestPatchRulesWithNoMatcherYetWarnsNothingAndNeverPanics pins both nils this
// path can meet. The manager wired with NO feeds at all is what almost every
// test in this package holds, and feeds.Service's own Matcher() is nil until
// its first fetch cycle completes — a Save in either state must park its draft
// in silence, not crash the request.
func TestPatchRulesWithNoMatcherYetWarnsNothingAndNeverPanics(t *testing.T) {
	for _, tc := range []struct {
		name  string
		feeds FeedsSource
	}{
		{"no feeds wired at all", nil},
		{"feeds wired, no cycle yet", &stubFeeds{matcher: nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			_ = m.DeleteDraft(ctx)
			m.cfg.Feeds = tc.feeds
			g, err := st.Groups.Create(ctx, "Teens", "person")
			if err != nil {
				t.Fatal(err)
			}
			storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
			_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
				Name:   strptr("No TikTok for the teens"),
				Action: strptr("block"),
				Target: &TargetPatch{Type: "domain", Value: "tiktok.com"},
				Scope:  &ScopePatch{Type: "group", GroupID: &g.ID}}})
			if err != nil {
				t.Fatalf("PatchRules = %v, want an ordinary save", err)
			}
			if notes.Warning != "" {
				t.Errorf("warning = %q, want none: nothing has been fetched to compare against",
					notes.Warning)
			}
		})
	}
}

// TestPatchRulesDoesNotWarnForABlockEveryoneDomainRule is the other half of
// decision 6's rule. A domain block scoped to every device with no times
// renders NXDOMAIN (internal/render/firewall.go), which un-blocks nothing —
// warning about it would tell a household their rule does the opposite of
// what it does. One with times renders the FWD row and warns
// (TestPatchRulesWarnsForABlockWithTimes).
func TestPatchRulesDoesNotWarnForABlockEveryoneDomainRule(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
	_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("No TikTok"),
		Target: &TargetPatch{Type: "domain", Value: "tiktok.com"},
		Scope:  &ScopePatch{Type: "all"}}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Warning != "" {
		t.Errorf("warning = %q, want none: a block for every device with no times "+
			"renders NXDOMAIN and un-blocks nothing", notes.Warning)
	}
}

// TestPatchRulesWarnsForAnAllowScopedToEveryone is the half of the condition
// the milestone note's first wording — "a rule scoped to one group" — would
// have been blind to. The renderer returns at internal/render/firewall.go:217-219
// BEFORE it reads the scope: an allow emits the FWD row at every scope, so an
// allow for every device un-blocks the name exactly as one scoped to a group
// does. Its own test and not a third case of the two above, because a
// condition written against the narrow wording still satisfies both of those
// (allow-in-a-group warns, block-for-everyone stays silent) and would only be
// caught here. It pins the FIRST disjunct of the condition's OR
// (r.Action == "allow"); its sibling below pins the second.
func TestPatchRulesWarnsForAnAllowScopedToEveryone(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
	_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("TikTok everywhere"),
		Action: strptr("allow"),
		Target: &TargetPatch{Type: "domain", Value: "tiktok.com"},
		Scope:  &ScopePatch{Type: "all"}}})
	if err != nil {
		t.Fatal(err)
	}
	// Every device is covered, so this one takes the scope-all sentence.
	want := "tiktok.com is already blocked for every device by HaGeZi Light. " +
		"This rule makes it reachable again for every device."
	if notes.Warning != want {
		t.Errorf("warning = %q, want %q — an allow renders the FWD row at every scope",
			notes.Warning, want)
	}
}

// TestPatchRulesWarnsForABlockScopedToAGroup pins the SECOND disjunct of the
// condition's OR (r.Scope.Type != "all"), and it is the shape decision 6 was
// taken for: the one the virtual router found during M4a. A block that reaches
// one group renders the FWD row (internal/render/firewall.go:225-227) with the
// address-list the firewall matches on, so every device OUTSIDE the group
// reaches the name the adlist had blocked for everyone. A condition written as
// an allow-only test — `if r.Action != "allow" { return "" }` — satisfies every
// test above this one and would be silent here, which is why this exists.
func TestPatchRulesWarnsForABlockScopedToAGroup(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
	g, err := st.Groups.Create(ctx, "Teens", "person")
	if err != nil {
		t.Fatal(err)
	}
	storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
	// Action is sent, not left to the create-time default, because that is
	// what the Rules screen sends on every new rule (rulePatchFrom) and this
	// is the household's ordinary shape: "not for the little ones".
	_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Name:   strptr("No TikTok for the teens"),
		Action: strptr("block"),
		Target: &TargetPatch{Type: "domain", Value: "tiktok.com"},
		Scope:  &ScopePatch{Type: "group", GroupID: &g.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	want := "tiktok.com is already blocked for every device by HaGeZi Light. " +
		"This rule makes it reachable again for every device it does not cover."
	if notes.Warning != want {
		t.Errorf("warning = %q, want %q — a block for one group still renders the FWD row",
			notes.Warning, want)
	}
}

// TestPatchRulesWarnsForABlockWithTimes pins the THIRD term of the renderer's
// condition (intent.Rule.LookupRow): a block with times renders the FWD row at
// every scope, because a lookup row has no time and only the filter row
// carries the times (internal/render/firewall.go's rule), so the name resolves
// past the adlist at every other hour. A block for every device with times
// used to save in silence — the check asked "a block for every device?", not
// the renderer's question — and one for a group named only the devices it
// does not cover, when the ones it covers reach the name outside its times too
// (the 2026-09-30 fix round's final review). An allow with times blocks at no
// hour, so it keeps the allow's sentence; since O5 of the launch-safety spec
// only a rule saved before can have times, and
// TestPatchRulesSavesBesideAWebsiteAllowSavedWithTimes is that row.
func TestPatchRulesWarnsForABlockWithTimes(t *testing.T) {
	for _, c := range []struct {
		name, action string
		scope        func(t *testing.T, st *store.Store) *ScopePatch
		want         string
	}{
		{"a block for every device", "block", func(*testing.T, *store.Store) *ScopePatch { return &ScopePatch{Type: "all"} },
			"tiktok.com is already blocked for every device by HaGeZi Light. " +
				"This rule makes it reachable again for every device outside the times it blocks."},
		{"a block for a group", "block", func(t *testing.T, st *store.Store) *ScopePatch {
			g, err := st.Groups.Create(context.Background(), "Teens", "person")
			if err != nil {
				t.Fatal(err)
			}
			storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
			return &ScopePatch{Type: "group", GroupID: &g.ID}
		}, "tiktok.com is already blocked for every device by HaGeZi Light. " +
			"This rule makes it reachable again for every device it does not cover, " +
			"and for the ones it covers outside the times it blocks."},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			_ = m.DeleteDraft(ctx)
			m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
			_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
				Name:   strptr("TikTok at night"),
				Action: strptr(c.action),
				Target: &TargetPatch{Type: "domain", Value: "tiktok.com"},
				Scope:  c.scope(t, st),
				Schedule: &RuleTimePatch{Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
					From: "21:00", To: "23:59"}}})
			if err != nil {
				t.Fatal(err)
			}
			if notes.Warning != c.want {
				t.Errorf("warning = %q, want %q — a rule with times renders the FWD row, "+
					"which has no time", notes.Warning, c.want)
			}
		})
	}
}

// TestPatchRulesRefusesTimesAndAScopeOnAWebsiteAllow is O5 of the
// launch-safety spec at the Rules screen's write. A website allow is a lookup
// row alone, with no time and no scope (render/firewall.go's rule), so a patch
// that gives one times is refused in the strict tier's sentence, a new rule as
// much as an edited one, and so is a patch that makes the block for the Kids
// group an allow. The pending change is left as it was.
func TestPatchRulesRefusesTimesAndAScopeOnAWebsiteAllow(t *testing.T) {
	ctx := context.Background()
	evenings := &RuleTimePatch{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "18:00", To: "21:00"}
	timesOf := func(key string) intent.Problem {
		return intent.Problem{Path: "rules[" + key + "].schedule", Rule: "rule-website-allow-times",
			Message: "A website allow applies at all times, so it can't have times."}
	}
	for _, c := range []struct {
		name  string
		start func(d *intent.Document) // planted as the pending change; nil: the write starts from the current version
		patch RulePatch
		want  intent.Problem
	}{
		{"times given to a website allow", func(d *intent.Document) {
			d.Rules[0].Action, d.Rules[0].Scope = "allow", intent.Scope{Type: "all"}
		}, RulePatch{Key: "no-tiktok-kids", Schedule: evenings}, timesOf("no-tiktok-kids")},
		{"a new website allow with times", nil, RulePatch{Name: strptr("Homework site"), Action: strptr("allow"),
			Target: &TargetPatch{Type: "domain", Value: "homework.example"}, Scope: &ScopePatch{Type: "all"},
			Schedule: evenings}, timesOf("homework-site")},
		{"the block for the Kids group made an allow", nil, RulePatch{Key: "no-tiktok-kids", Action: strptr("allow")},
			intent.Problem{Path: "rules[no-tiktok-kids].scope", Rule: "rule-website-allow-scope",
				Message: "A website allow applies to every device, so it can't be limited to some."}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			if c.start != nil {
				plantDraft(t, m, st, c.start)
			}
			was := untouchedNow(t, st, f)
			patch := c.patch
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &patch})
			if problems := refusalOf(t, err); !hasProblem(problems, c.want) {
				t.Errorf("problems = %#v, want %#v among them", problems, c.want)
			}
			if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
				t.Error("the refused write changed the pending change")
			}
		})
	}
}

// TestPatchRulesSavesBesideAWebsiteAllowSavedWithTimes: a website allow saved
// with times and a scope before O5 of the launch-safety spec is
// grandfathered. A patch that renames it is saved, and its times and its
// scope stay as they were. Its blocklist warning keeps the allow's sentence,
// because an allow with times blocks at no hour (blocklistWarning's withTimes
// leaves allows out).
func TestPatchRulesSavesBesideAWebsiteAllowSavedWithTimes(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
	plantDraft(t, m, st, func(d *intent.Document) {
		// "No TikTok for kids": tiktok.com, for the Kids group.
		d.Rules[0].Action = "allow"
		d.Rules[0].Schedule = &intent.RuleSchedule{Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
			From: "21:00", To: "23:59"}
	})
	info, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-tiktok-kids", Name: strptr("TikTok at night")}})
	if err != nil {
		t.Fatalf("PatchRules = %v, want the new name saved beside the times and the scope", err)
	}
	r := mustLoad(t, info.Intent).Rules[0]
	if r.Name != "TikTok at night" || r.Schedule == nil || len(r.Schedule.Days) != 7 || r.Schedule.From != "21:00" ||
		r.Schedule.To != "23:59" || r.Scope != (intent.Scope{Type: "group", Ref: "kids"}) {
		t.Errorf("the rule = %+v, want the new name with the times and the scope it had", r)
	}
	want := "tiktok.com is already blocked for every device by HaGeZi Light. " +
		"This rule makes it reachable again for every device it does not cover."
	if notes.Warning != want {
		t.Errorf("warning = %q, want %q: an allow with times blocks at no hour", notes.Warning, want)
	}
}

// TestPatchRulesDoesNotWarnForADisabledRule is the other half of the
// correspondence blocklistWarning's own comment claims: a disabled rule now
// renders no /ip/dns/static row at all, so it un-blocks nothing and there is
// nothing to warn about. It is reachable through the ordinary screen —
// web/src/screens/Rules.tsx never sends `enabled` on an edit, so renaming a
// paused rule arrives here with Enabled still false — and the rule below is
// the exact shape that DOES warn while it is on
// (TestPatchRulesWarnsForABlockScopedToAGroup, one group's worth of devices).
func TestPatchRulesDoesNotWarnForADisabledRule(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
	putWorkingDoc(t, m, func(doc *intent.Document) {
		for i := range doc.Rules {
			if doc.Rules[i].Key == "no-tiktok-kids" {
				// Paused (D8): a paused rule IS a disabled rule.
				doc.Rules[i].Enabled = false
			}
		}
	})
	_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
		Key: "no-tiktok-kids", Name: strptr("No TikTok for the kids")}})
	if err != nil {
		t.Fatal(err)
	}
	if notes.Warning != "" {
		t.Errorf("warning = %q, want none: a disabled rule renders no lookup row at all",
			notes.Warning)
	}
}
