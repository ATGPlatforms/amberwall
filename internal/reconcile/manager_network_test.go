package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func strptr(s string) *string { return &s }
func boolptr(b bool) *bool    { return &b }

func TestNetworkViewComesFromTheCurrentVersion(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	v, err := m.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Pending {
		t.Error("no draft exists")
	}
	if v.WAN.Interface != "ether1" || v.WAN.Type != "dhcp" {
		t.Errorf("wan = %+v", v.WAN)
	}
	if len(v.Networks) != 2 || v.Networks[0].Kind != "main" {
		t.Errorf("networks = %+v", v.Networks)
	}
	var guest, home *SSIDSummary
	for i := range v.SSIDs {
		if v.SSIDs[i].NetworkKind == "guest" {
			guest = &v.SSIDs[i]
		} else {
			home = &v.SSIDs[i]
		}
	}
	if guest == nil || !guest.Guest || home == nil || home.Guest {
		t.Fatalf("ssids = %+v", v.SSIDs)
	}
	if !home.Enabled {
		t.Error("an SSID with no explicit enabled flag is on")
	}
	// no passphrase, ever, in a read
	for _, s := range v.SSIDs {
		if strings.Contains(s.Name, "passphrase") {
			t.Fatal("passphrases must never appear in the network view")
		}
	}
}

func TestPatchNetworkBuildsADraftFromTheCurrentVersion(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home 2")}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "network" || info.BaseVersion == 0 {
		t.Fatalf("draft = %+v", info)
	}
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatal(err)
	}
	doc, err := loadYAML(string(d.Intent))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Wifi.SSIDs[0].Name != "Home 2" {
		t.Errorf("name = %q", doc.Wifi.SSIDs[0].Name)
	}
	// the passphrase from the current version survives an unrelated edit
	if doc.Wifi.SSIDs[0].Passphrase == "" {
		t.Error("editing the name must not wipe the password")
	}
	// a second patch merges into the same draft rather than starting over
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Passphrase: strptr("a-new-passphrase")}}); err != nil {
		t.Fatal(err)
	}
	d, _, _ = st.Drafts.Get(ctx)
	doc, _ = loadYAML(string(d.Intent))
	if doc.Wifi.SSIDs[0].Name != "Home 2" || doc.Wifi.SSIDs[0].Passphrase != "a-new-passphrase" {
		t.Errorf("merged draft = %+v", doc.Wifi.SSIDs[0])
	}
	// and the returned view never echoes it back
	info, _, err = m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(info.Intent, "a-new-passphrase") {
		t.Fatal("the API must never echo a passphrase after save")
	}
}

func TestPatchNetworkValidates(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	cases := []struct {
		name  string
		patch NetworkPatch
		want  string
	}{
		{"unknown ssid", NetworkPatch{SSID: &SSIDPatch{Key: "nope", Name: strptr("x")}}, "no Wi-Fi network"},
		{"empty name", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("")}}, "needs a name"},
		{"long name", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr(strings.Repeat("x", 33))}}, "1 to 32"},
		{"short passphrase", NetworkPatch{SSID: &SSIDPatch{Key: "home", Passphrase: strptr("short")}}, "8 to 63"},
		{"toggle on a main network", NetworkPatch{SSID: &SSIDPatch{Key: "home", Enabled: boolptr(false)}}, "guest"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := m.PatchNetwork(ctx, "ajay", c.patch)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
	// the guest SSID may be switched off
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "guest", Enabled: boolptr(false)}}); err != nil {
		t.Fatalf("switching a guest network off must be allowed: %v", err)
	}
}

// TestSSIDShareReadsTheCurrentVersion is what the take-over wizard's done
// step falls back to once it no longer holds the passphrase in memory
// (Task 17): the sharing details, including the passphrase in clear — masking
// it is the handler's job (handleSSIDShare), not this one's.
func TestSSIDShareReadsTheCurrentVersion(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	share, err := m.SSIDShare(ctx, "home")
	if err != nil {
		t.Fatal(err)
	}
	if share.Key != "home" || share.Name != "MyHome" || share.Security != "wpa2-wpa3" ||
		share.Passphrase != "correct horse battery" || share.Hidden {
		t.Errorf("share = %+v", share)
	}
}

// TestSSIDShareIgnoresAPendingRename is SSIDShare's own doc comment, proved:
// sharing what the router is actually broadcasting is the point, so a rename
// still sitting in the draft must not change what this reports.
func TestSSIDShareIgnoresAPendingRename(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home 2")}}); err != nil {
		t.Fatal(err)
	}
	share, err := m.SSIDShare(ctx, "home")
	if err != nil {
		t.Fatal(err)
	}
	if share.Name != "MyHome" {
		t.Errorf("name = %q, want the current version's name, not the pending draft's", share.Name)
	}
}

func TestSSIDShareWithAnUnknownKeyIsInvalidIntent(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if _, err := m.SSIDShare(ctx, "nope"); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("err = %v, want ErrInvalidIntent", err)
	}
}

// TestPatchNetworkIsBlockedWhileAnApplyIsRunning is I3 (whole-branch
// review): the Network screen's Save button has no apply-awareness of its
// own (only its local "busy" flag), so nothing before this fix stopped a
// household member's Wi-Fi rename from landing in the draft — and then
// being silently discarded by finishApply's success branch — while an
// unrelated apply was already in flight.
func TestPatchNetworkIsBlockedWhileAnApplyIsRunning(t *testing.T) {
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

	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home 2")}}); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("PatchNetwork during an apply = %v, want ErrApplyInProgress", err)
	}

	close(release)
	waitForApply(t, m)
}

// TestPatchNetworkGuestOffIsAPlainDisabledFlip is fix round 1, item 3: proves
// end-to-end (PatchNetwork through render/diff/describe) that switching off a
// guest SSID that is not a band's master (render.MasterSSIDs — Task 16) costs
// exactly a "disabled" flip on that SSID's own /interface/wifi row(s), one
// per band the guest SSID carries here (2g and 5g in the fixture) — never a
// rename, and never a "set" against the master/physical radio interface that
// some other, still-enabled SSID depends on.
func TestPatchNetworkGuestOffIsAPlainDisabledFlip(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "guest", Enabled: boolptr(false)}}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var wifiOps []string
	for _, o := range p.Ops {
		if strings.HasPrefix(o, "/interface/wifi ") {
			wifiOps = append(wifiOps, o)
		}
	}
	slices.Sort(wifiOps)
	want := []string{
		"/interface/wifi set aw:wifi:if:guest:2g disabled=yes",
		"/interface/wifi set aw:wifi:if:guest:5g disabled=yes",
	}
	if !slices.Equal(wifiOps, want) {
		t.Fatalf("/interface/wifi ops = %v, want exactly %v (a plain disabled flip on the guest network's own interfaces — no rename, no master-interface change)", wifiOps, want)
	}
	wantLine := "Switch off the Wi-Fi network 'MyHome-Guest'"
	found := false
	for _, l := range p.Lines {
		if l.Text == wantLine {
			found = true
		}
	}
	if !found {
		t.Errorf("lines = %+v, want a %q line", p.Lines, wantLine)
	}
}

// TestPatchNetworkRenameCarriesTheReconnectWarning is fix round 1, item 3: a
// rename made through PatchNetwork must reach the preview with the same
// reconnect warning describe.go's renameText already phrases for any other
// source of a Wi-Fi rename — the Network screen relies on the preview
// carrying this warning itself rather than repeating it (ruling 5).
func TestPatchNetworkRenameCarriesTheReconnectWarning(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home 2")}}); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// One line for each band the network is on, each naming its band (bench
	// 2026-09-27 finding 40c: two identical lines read as one change twice).
	for _, wantLine := range []string{
		"Rename Wi-Fi network 'MyHome' to 'Home 2' on 2.4 GHz — devices on 'MyHome' will need to reconnect",
		"Rename Wi-Fi network 'MyHome' to 'Home 2' on 5 GHz — devices on 'MyHome' will need to reconnect",
	} {
		found := false
		for _, l := range p.Lines {
			if l.Text == wantLine {
				found = true
			}
		}
		if !found {
			t.Errorf("lines = %+v, want a %q line", p.Lines, wantLine)
		}
	}
}

// TestPatchNetworkRefusesAnEmptyPatch: on the M2a bench run a Save on an
// unchanged SSID card sent {ssid: guest} and the server parked a draft with
// nothing in it — a pending change whose preview had no operations, which
// the Maintain screen then crashed on. A patch that changes nothing is a
// client error, and it must never write a draft.
func TestPatchNetworkRefusesAnEmptyPatch(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	before, hadDraft, err := m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "guest"}})
	if !errors.Is(err, ErrInvalidIntent) || !strings.Contains(err.Error(), "nothing to change") {
		t.Fatalf("err = %v, want ErrInvalidIntent mentioning \"nothing to change\"", err)
	}
	after, hasDraft, err := m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if hasDraft != hadDraft || after != before {
		t.Fatalf("an empty patch must leave the draft exactly as it was: before %+v (%v), after %+v (%v)", before, hadDraft, after, hasDraft)
	}
}

// TestPatchNetworkThatOnlyRespellsTheLeaseTimeIsNothingNew: 720m is the 12h
// the draft already says, spelt another way. Saving it is nothing new, and
// the draft is left as it was.
func TestPatchNetworkThatOnlyRespellsTheLeaseTimeIsNothingNew(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	before, _, err := m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{Key: "main", LeaseTime: strptr("720m")}})
	if !errors.Is(err, ErrNothingToChange) {
		t.Errorf("err = %v, want ErrNothingToChange", err)
	}
	after, _, err := m.Draft(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("a respelling must leave the draft as it was: before %+v, after %+v", before, after)
	}
}

// TestALeaseTimeRouterOSRespellsSettlesAfterOneApply: 48h is saved as the 2d
// RouterOS keeps it as, and the Fake keeps a lease time the way RouterOS
// does. The review writes 2d, the router holds what was applied, and the
// next change says nothing about main's lease time.
func TestALeaseTimeRouterOSRespellsSettlesAfterOneApply(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{Key: "main", LeaseTime: strptr("48h")}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(info.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Network("main").DHCP.LeaseTime; got != "2d" {
		t.Errorf("48h is saved as %q, want 2d", got)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/ip/dhcp-server set aw:net:main:dhcp lease-time=2d"}; !slices.Equal(p.Ops, want) {
		t.Errorf("the review's operations are %q, want %q", p.Ops, want)
	}
	if len(p.Lines) != 1 || !strings.Contains(p.Lines[0].Text, "addresses now last 2d") {
		t.Errorf("the review says %+v, want one line saying addresses now last 2d", p.Lines)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if res := waitForApply(t, m).Result; !res.OK {
		t.Fatalf("the apply failed: %s", res.Error)
	}
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range rep.Items {
		t.Errorf("drift straight after the apply: %s %s: %s", d.Kind, d.Ident(), d.Summary)
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{Key: "guest", LeaseTime: strptr("5h")}}); err != nil {
		t.Fatal(err)
	}
	next, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(next.Ops, "/ip/dhcp-server set aw:net:guest:dhcp lease-time=5h") {
		t.Errorf("the next change's operations are %q, want the guest network's lease time among them", next.Ops)
	}
	for _, op := range next.Ops {
		if strings.Contains(op, "aw:net:main:dhcp") {
			t.Errorf("the next change touches main's DHCP server again: %s", op)
		}
	}
}

func TestPatchNetworkCarriesExactlyOneSection(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("an empty patch = %v, want a refusal", err)
	}
	two := NetworkPatch{
		WAN:  &WANPatch{Type: strptr("dhcp")},
		SSID: &SSIDPatch{Key: "home", Name: strptr("x")},
	}
	// The message matters, not just the refusal: the WAN half alone changes
	// nothing in this fixture, so a dispatcher that quietly applied the first
	// section would still fail this as "nothing to change" and never be
	// caught.
	if _, err := m.PatchNetwork(ctx, "ajay", two); err == nil || !strings.Contains(err.Error(), "one section at a time") {
		t.Fatalf("two sections in one request = %v, want a refusal naming the rule: one section per patch (spec §7)", err)
	}
	// A section whose fields all match what is already there is nothing to change.
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("MyHome")}}); err == nil {
		t.Fatal("a patch that changes nothing must be refused, not parked as an empty draft")
	}
}

func TestPatchWan(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{WAN: &WANPatch{
		Type: strptr("static"), Address: strptr("203.0.113.7/24"), Gateway: strptr("203.0.113.1"),
		DNS: &[]string{"9.9.9.9"}}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(info.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if doc.WAN.Type != "static" || doc.WAN.Static == nil || doc.WAN.Static.Address != "203.0.113.7/24" {
		t.Fatalf("wan = %+v", doc.WAN)
	}
	// Switching away from static must not leave the static block behind, or
	// the next render emits an address the intent no longer means.
	info, err = m.PatchNetwork(ctx, "ajay", NetworkPatch{WAN: &WANPatch{Type: strptr("dhcp")}})
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := loadYAML(info.Intent); err != nil {
		t.Fatal(err)
	} else if doc.WAN.Static != nil {
		t.Errorf("static block survived a switch to dhcp: %+v", doc.WAN.Static)
	}
}

// TestPatchWanPppoePasswordIsWriteOnly: the stored draft holds the real value
// — it is what gets rendered — while neither GET /network nor the DraftInfo a
// save hands back ever carries it (redact, manager.go).
func TestPatchWanPppoePasswordIsWriteOnly(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{WAN: &WANPatch{
		Type: strptr("pppoe"), PPPoEUser: strptr("ajay"), PPPoEPassword: strptr("hunter2")}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(storedDraft(t, st), "hunter2") {
		t.Fatal("the draft itself holds the real value — it is what gets rendered")
	}
	if strings.Contains(info.Intent, "hunter2") {
		t.Error("the DraftInfo a save hands back must not echo the PPPoE password")
	}
	view, err := m.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mustJSONString(t, view), "hunter2") {
		t.Fatal("GET /network must never echo the PPPoE password back")
	}
	// An omitted password keeps the stored one, rather than blanking it.
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{WAN: &WANPatch{PPPoEUser: strptr("ajay2")}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(storedDraft(t, st), "hunter2") {
		t.Error("leaving the password blank must keep the current one")
	}
	// And an empty one keeps it too, which is the case that actually happens:
	// the view has nothing to prefill the field with, so a card saved after a
	// username edit posts "". Blanking on that would fail intent.Validate and
	// turn every username edit into a 400.
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{WAN: &WANPatch{
		PPPoEUser: strptr("ajay3"), PPPoEPassword: strptr("")}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(storedDraft(t, st), "hunter2") {
		t.Error("an empty password field must keep the current password, not blank it")
	}
}

func TestPatchNetworkSection(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{
		Key: "guest", Ports: &[]string{"ether5"}, LeaseTime: strptr("2h")}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(info.Intent)
	if err != nil {
		t.Fatal(err)
	}
	guest := doc.Network("guest")
	if len(guest.Ports) != 1 || guest.Ports[0] != "ether5" || guest.DHCP.LeaseTime != "2h" {
		t.Fatalf("guest = %+v", guest)
	}
	// A port may belong to exactly one network, and the WAN port is never
	// offered — both are intent.Validate's rules, surfaced here as a 400 with
	// the field named rather than a render failure later.
	if main := doc.Network("main"); slices.Contains(main.Ports, "ether5") {
		t.Error("moving a port to another network must take it off the first")
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{
		Key: "guest", Ports: &[]string{"ether1"}}}); err == nil {
		t.Error("the internet port must never be assignable to a network")
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{
		Key: "guest", Subnet: strptr("192.168.88.0/24")}}); err == nil {
		t.Error("two networks must not overlap")
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{Key: "nope"}}); err == nil {
		t.Error("an unknown network key must be refused by name")
	}
}

func TestPatchRadio(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Radio: &RadioPatch{
		Band: "5g", Channel: strptr("5180"), TxPower: strptr("20"), Country: strptr("Ireland")}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(info.Intent)
	if err != nil {
		t.Fatal(err)
	}
	r := doc.Wifi.Radios["5g"]
	if r.Channel != "5180" || r.TxPower != "20" || r.Country != "Ireland" {
		t.Fatalf("radio = %+v", r)
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Radio: &RadioPatch{Band: "6g", Enabled: boolptr(true)}}); err == nil {
		t.Error("a band this device does not have must be refused")
	}
}

func TestPatchSSIDCoversEveryFieldTheIntentModels(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{
		Key: "guest", Name: strptr("Visitors"), Security: strptr("wpa2-wpa3"),
		Bands: &[]string{"5g"}, Hidden: boolptr(true), ClientIsolation: boolptr(false), Enabled: boolptr(false)}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(info.Intent)
	if err != nil {
		t.Fatal(err)
	}
	s := ssidOf(doc, "guest")
	if s.Name != "Visitors" || s.Security != "wpa2-wpa3" || !s.Hidden || s.ClientIsolation || s.IsEnabled() {
		t.Fatalf("ssid = %+v", s)
	}
	// M2a's rule survives: only a guest SSID can be switched off.
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Enabled: boolptr(false)}}); err == nil {
		t.Error("switching the main Wi-Fi off from here must still be refused")
	}
}

func TestPatchAccumulatesIntoOneDraft(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("A")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Radio: &RadioPatch{Band: "2g", Enabled: boolptr(false)}}); err != nil {
		t.Fatal(err)
	}
	d, ok, _ := st.Drafts.Get(ctx)
	if !ok {
		t.Fatal("no draft")
	}
	doc, err := loadYAML(string(d.Intent))
	if err != nil {
		t.Fatal(err)
	}
	if ssidOf(doc, "home").Name != "A" || doc.Wifi.Radios["2g"].Enabled {
		t.Fatal("saves must accumulate into the one pending change, not overwrite each other")
	}
}

func TestNetworkViewShowsEveryEditableField(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	v, err := m.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.WAN.Interface != "ether1" || v.WAN.Type != "dhcp" {
		t.Fatalf("wan = %+v", v.WAN)
	}
	if len(v.Networks) != 2 || v.Networks[0].RangeStart == "" || v.Networks[0].LeaseTime == "" {
		t.Fatalf("networks = %+v", v.Networks)
	}
	if len(v.Radios) != 2 || v.Radios[0].Band == "" || v.Radios[0].Country == "" {
		t.Fatalf("radios = %+v", v.Radios)
	}
	// Ports carry who has them, so the form can grey out the taken ones and
	// say which network has each — and the WAN port is not in the list at all.
	// The port list comes from the document's part, which the schema-3
	// fixture carries; read through m.Network, the door the screen uses,
	// rather than through networkView over a freshly loaded document.
	names := portNames(v.Ports)
	if slices.Contains(names, "ether1") {
		t.Error("the internet port must not be offered as a LAN port")
	}
	if len(v.Ports) != 4 {
		t.Fatalf("ports = %+v", v.Ports)
	}
	if v.Ports[0].TakenBy != "Home" {
		t.Errorf("ports = %+v, want takenBy to name the network that has the port", v.Ports)
	}
}

// TestNetworkViewPortList: the offered ports are the ports the document's
// part lists, minus whichever one the internet is actually on. The part's own
// WAN port is the usual answer, but intent.Validate only requires
// wan.interface to be non-empty (validate.go's wan check), so an imported
// document can put the internet on a LAN port — and a form that offered it
// would be offering a port applyNetworkPatch then refuses.
func TestNetworkViewPortList(t *testing.T) {
	cases := []struct {
		name string
		edit func(*intent.Document)
		want []PortChoice
	}{
		{"the internet port is never one of them", func(*intent.Document) {}, []PortChoice{
			{Name: "ether2", TakenBy: "Home"}, {Name: "ether3", TakenBy: "Home"},
			{Name: "ether4", TakenBy: "Home"}, {Name: "ether5", TakenBy: "Home"}}},
		{"a free port has no owner", func(d *intent.Document) {
			d.Networks[0].Ports = []string{"ether2", "ether3"}
		}, []PortChoice{
			{Name: "ether2", TakenBy: "Home"}, {Name: "ether3", TakenBy: "Home"},
			{Name: "ether4"}, {Name: "ether5"}}},
		{"a port the guest network has says so by name", func(d *intent.Document) {
			d.Networks[0].Ports = []string{"ether2", "ether3", "ether4"}
			d.Networks[1].Ports = []string{"ether5"}
		}, []PortChoice{
			{Name: "ether2", TakenBy: "Home"}, {Name: "ether3", TakenBy: "Home"},
			{Name: "ether4", TakenBy: "Home"}, {Name: "ether5", TakenBy: "Guests"}}},
		{"the internet on a LAN port takes that port off the list, and the part's WAN port comes back", func(d *intent.Document) {
			d.WAN.Interface = "ether3"
		}, []PortChoice{
			{Name: "ether1"}, {Name: "ether2", TakenBy: "Home"},
			{Name: "ether4", TakenBy: "Home"}, {Name: "ether5", TakenBy: "Home"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			c.edit(doc)
			if got := networkView(doc, false).Ports; !slices.Equal(got, c.want) {
				t.Errorf("ports = %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestNetworkViewListsAreNeverNull: every list in this view is one the four
// forms map over, and a null is a crash on the other side rather than an
// empty card. An SSID with no bands cannot come from the take-over — but it
// can come from an import, which is exactly when a screen must not break.
func TestNetworkViewListsAreNeverNull(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Bands = nil
	if got := mustJSONString(t, networkView(doc, false).SSIDs[0]); !strings.Contains(got, `"bands":[]`) {
		t.Errorf("ssid = %s, want an empty bands list rather than null", got)
	}
}

// mustJSONString is the wire form of an API view, for the assertions that a
// secret never reaches it. (mustJSON, in manager_apply_test.go, is a
// *document's* canonical JSON — a different thing.)
func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// storedDraft is the pending change as it was actually written, secrets and
// all — which is exactly what DraftInfo deliberately is not.
func storedDraft(t *testing.T, st *store.Store) string {
	t.Helper()
	d, ok, err := st.Drafts.Get(context.Background())
	if err != nil || !ok {
		t.Fatalf("no draft: %v", err)
	}
	return string(d.Intent)
}

func ssidOf(doc *intent.Document, key string) intent.SSID {
	for _, s := range doc.Wifi.SSIDs {
		if s.Key == key {
			return s
		}
	}
	return intent.SSID{}
}

func portNames(ports []PortChoice) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = p.Name
	}
	return out
}

// TestARadiosCountryIsTheRouters: a router is in one country (spec §2.3,
// §2.8, D17), so the country sent for one radio is written to every radio,
// and nothing else about the other radio moves. Written to one radio alone,
// it would leave the radios in two countries, which the strict tier refuses.
func TestARadiosCountryIsTheRouters(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	was := loadDoc(t, "hap-ax3-home.yaml").Wifi.Radios
	if len(was) != 2 {
		t.Fatalf("the fixture has %d radios, want 2", len(was))
	}
	info, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Radio: &RadioPatch{Band: "5g", Country: strptr("Ireland")}})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(info.Intent)
	if err != nil {
		t.Fatal(err)
	}
	for band, r := range was {
		r.Country = "Ireland"
		if got := doc.Wifi.Radios[band]; got != r {
			t.Errorf("the %s radio is %+v, want %+v", band, got, r)
		}
	}
}

// TestTheNetworkScreenOffersTheSFPPort is this task's failing-first test:
// the choices come from the document's part now, not the model table, so a
// router whose part lists sfp-sfpplus1 offers it (Any MikroTik spec D1).
func TestTheNetworkScreenOffersTheSFPPort(t *testing.T) {
	doc := loadDoc(t, "rb5009-home.yaml")
	doc.Router.Hardware.Ports = append(doc.Router.Hardware.Ports, "sfp-sfpplus1")
	view := networkView(doc, false)
	var names []string
	for _, p := range view.Ports {
		names = append(names, p.Name)
	}
	if !slices.Contains(names, "sfp-sfpplus1") {
		t.Errorf("ports = %v, want sfp-sfpplus1 among them", names)
	}
	if names[0] != "ether2" || !slices.Contains(names, "ether8") {
		t.Errorf("ports = %v, want the router's own order", names)
	}
	for _, name := range names {
		if name == doc.WAN.Interface {
			t.Errorf("the internet port %s must not be offered", name)
		}
	}
}

// TestAPatchToAPortOutsideThePartIsRefused: the patch's port check reads the
// part, with today's sentence.
func TestAPatchToAPortOutsideThePartIsRefused(t *testing.T) {
	doc := loadDoc(t, "rb5009-home.yaml")
	doc.Router.Hardware.Ports = append(doc.Router.Hardware.Ports, "sfp-sfpplus1")
	sfp := []string{"sfp-sfpplus1"}
	if err := applyNetworkPatch(doc, &NetworkEdit{Key: "main", Ports: &sfp}); err != nil {
		t.Fatalf("a port the part lists must be accepted: %v", err)
	}
	gone := []string{"ether9"}
	err := applyNetworkPatch(doc, &NetworkEdit{Key: "main", Ports: &gone})
	if err == nil || !strings.Contains(err.Error(), "this router has no port called") {
		t.Fatalf("err = %v, want the port refusal", err)
	}
}

// TestTakeoverJoinPortParksTheOldPortInMain is the take-over's offer of the
// port the internet cable was in during the set-up. The port joins the main
// network in a parked change built on the version the take-over recorded,
// and nothing reaches the router: the household reviews and applies it like
// any other change. A second ask finds the port listed. A port already on a
// network, the internet port, a port the router lacks, or settings with no
// main network park nothing. The take-over holds the apply lock while it
// asks, so a held lock refuses nothing.
func TestTakeoverJoinPortParksTheOldPortInMain(t *testing.T) {
	ctx := context.Background()
	// recorded is a manager holding the settings a take-over records once the
	// household moved the internet from ether1 to ether2: ether2 left 'Home',
	// and ether1 joined no network. edit changes them after the render, so it
	// can record settings the rules would refuse.
	recorded := func(t *testing.T, edit func(*intent.Document)) (*Manager, *store.Store, *routeros.Fake) {
		t.Helper()
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.WAN.Interface = "ether2"
		doc.Networks[0].Ports = []string{"ether3", "ether4", "ether5"}
		set := mustRender(t, doc)
		if edit != nil {
			edit(doc)
		}
		f := routeros.NewFake()
		m, st := testManager(t, f)
		if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: set}); err != nil {
			t.Fatal(err)
		}
		return m, st, f
	}
	t.Run("the cable's port joins the main network", func(t *testing.T) {
		m, st, f := recorded(t, nil)
		calls := len(f.Calls)
		if joined, err := m.TakeoverJoinPort(ctx, "ajay", "ether1"); err != nil || !joined {
			t.Fatalf("TakeoverJoinPort = %v, %v; want a change parked", joined, err)
		}
		v, _, err := st.Versions.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		info, ok, err := m.Draft(ctx)
		if err != nil || !ok || info.Source != "network" || info.BaseVersion != v.ID {
			t.Fatalf("draft = %+v (%v, %v), want a network change on version %d", info, ok, err, v.ID)
		}
		want, err := intent.Load(v.Intent)
		if err != nil {
			t.Fatal(err)
		}
		want.Networks[0].Ports = append(want.Networks[0].Ports, "ether1")
		raw, err := want.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if got := storedDraft(t, st); got != string(raw) {
			t.Errorf("the parked change =\n%s\nwant the recorded settings with ether1 on 'Home' and nothing else:\n%s", got, raw)
		}
		if len(f.Calls) != calls {
			t.Errorf("the offer reached the router: %q", f.Calls[calls:])
		}
		if joined, err := m.TakeoverJoinPort(ctx, "ajay", "ether1"); err != nil || joined {
			t.Errorf("a second TakeoverJoinPort = %v, %v; want false, the port already listed", joined, err)
		}
		if got := storedDraft(t, st); got != string(raw) {
			t.Errorf("a second ask changed the parked change to\n%s", got)
		}
	})
	for _, c := range []struct {
		name string
		port string
		edit func(*intent.Document)
	}{
		{"a port already on a network", "ether3", nil},
		{"the internet port", "ether2", nil},
		{"a port the router lacks", "ether9", nil},
		{"settings with no main network", "ether1", func(d *intent.Document) { d.Networks[0].Kind = "guest" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, _ := recorded(t, c.edit)
			if joined, err := m.TakeoverJoinPort(ctx, "ajay", c.port); err != nil || joined {
				t.Errorf("TakeoverJoinPort(%s) = %v, %v; want false, nothing to do", c.port, joined, err)
			}
			if _, ok, _ := st.Drafts.Get(ctx); ok {
				t.Errorf("TakeoverJoinPort(%s) parked a change", c.port)
			}
		})
	}
	t.Run("a held apply lock refuses nothing", func(t *testing.T) {
		m, _, _ := recorded(t, nil)
		release, err := m.HoldApply("setting the router up from scratch")
		if err != nil {
			t.Fatal(err)
		}
		defer release(Result{OK: true})
		if joined, err := m.TakeoverJoinPort(ctx, "ajay", "ether1"); err != nil || !joined {
			t.Errorf("TakeoverJoinPort under the take-over's lock = %v, %v; want a change parked", joined, err)
		}
	})
}

// TestTakeoverRelearnHostFollowsTheComputer is the take-over's offer once it
// has read Amberwall's own computer again over the settings it set up. The
// device "amberwall" follows the computer's MAC address and address in a
// change parked on the version the take-over recorded, and nothing reaches
// the router: the household reviews and applies it like any other change. An
// address that moved parks a change even when the device needs none, so the
// review can say the address moved. A computer where the take-over recorded
// it parks nothing, and so does a change the rules refuse. The take-over
// holds the apply lock while it asks, so a held lock refuses nothing.
func TestTakeoverRelearnHostFollowsTheComputer(t *testing.T) {
	ctx := context.Background()
	// recorded is a manager holding what a take-over records with Amberwall at
	// 192.168.88.20, by AA:BB:CC:DD:EE:20, and the device "amberwall" that
	// reserves that address for that MAC address, once edit has changed the
	// settings.
	recorded := func(t *testing.T, edit func(*intent.Document)) (*Manager, *store.Store, *routeros.Fake) {
		t.Helper()
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.Devices = append(doc.Devices, intent.Device{Key: intent.AmberwallDevice, Name: "Amberwall",
			MAC: "AA:BB:CC:DD:EE:20", ReservedIP: "192.168.88.20"})
		if edit != nil {
			edit(doc)
		}
		f := routeros.NewFake()
		m, st := testManager(t, f)
		if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc), HostIP: "192.168.88.20"}); err != nil {
			t.Fatal(err)
		}
		return m, st, f
	}
	// parked fails the test unless the pending change is a network change on
	// the version the take-over recorded, holding those settings as want
	// changes them and nothing else.
	parked := func(t *testing.T, m *Manager, st *store.Store, want func(*intent.Document)) {
		t.Helper()
		v, _, err := st.Versions.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		info, ok, err := m.Draft(ctx)
		if err != nil || !ok || info.Source != "network" || info.BaseVersion != v.ID {
			t.Fatalf("draft = %+v (%v, %v), want a network change on version %d", info, ok, err, v.ID)
		}
		doc, err := intent.Load(v.Intent)
		if err != nil {
			t.Fatal(err)
		}
		want(doc)
		raw, err := doc.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if got := storedDraft(t, st); got != string(raw) {
			t.Errorf("the parked change =\n%s\nwant\n%s", got, raw)
		}
	}
	moveTo := func(mac, ip string) func(*intent.Document) {
		return func(d *intent.Document) {
			d.Device(intent.AmberwallDevice).MAC, d.Device(intent.AmberwallDevice).ReservedIP = mac, ip
		}
	}
	noDevice := func(d *intent.Document) { d.Devices = d.Devices[:len(d.Devices)-1] }
	for _, c := range []struct {
		name    string
		edit    func(*intent.Document)
		mac, ip string
		want    func(*intent.Document)
	}{
		{"a new address", nil, "AA:BB:CC:DD:EE:20", "192.168.88.21", moveTo("AA:BB:CC:DD:EE:20", "192.168.88.21")},
		{"a new MAC address", nil, "AA:BB:CC:DD:EE:21", "192.168.88.20", moveTo("AA:BB:CC:DD:EE:21", "192.168.88.20")},
		{"both", nil, "AA:BB:CC:DD:EE:21", "192.168.88.21", moveTo("AA:BB:CC:DD:EE:21", "192.168.88.21")},
		{"no device yet", noDevice, "AA:BB:CC:DD:EE:21", "192.168.88.21", func(d *intent.Document) {
			d.Devices = append(d.Devices, intent.Device{Key: intent.AmberwallDevice, Name: "Amberwall",
				MAC: "AA:BB:CC:DD:EE:21", ReservedIP: "192.168.88.21"})
		}},
		{"an address the main network can't reserve", nil, "AA:BB:CC:DD:EE:20", "192.168.20.21",
			moveTo("AA:BB:CC:DD:EE:20", "")},
		{"an address that moved where no device can follow", noDevice, "AA:BB:CC:DD:EE:21", "192.168.20.21",
			func(*intent.Document) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, f := recorded(t, c.edit)
			calls := len(f.Calls)
			if ok, err := m.TakeoverRelearnHost(ctx, "ajay", c.mac, c.ip); err != nil || !ok {
				t.Fatalf("TakeoverRelearnHost(%s, %s) = %v, %v; want a change parked", c.mac, c.ip, ok, err)
			}
			parked(t, m, st, c.want)
			if len(f.Calls) != calls {
				t.Errorf("the offer reached the router: %q", f.Calls[calls:])
			}
		})
	}
	t.Run("a computer where the take-over recorded it", func(t *testing.T) {
		m, st, _ := recorded(t, nil)
		if ok, err := m.TakeoverRelearnHost(ctx, "ajay", "AA:BB:CC:DD:EE:20", "192.168.88.20"); err != nil || ok {
			t.Errorf("TakeoverRelearnHost = %v, %v; want false, nothing to do", ok, err)
		}
		if _, ok, _ := st.Drafts.Get(ctx); ok {
			t.Error("TakeoverRelearnHost parked a change")
		}
	})
	t.Run("a change the rules refuse", func(t *testing.T) {
		m, st, _ := recorded(t, nil)
		// The Kids iPad has this MAC address already.
		_, err := m.TakeoverRelearnHost(ctx, "ajay", "AA:BB:CC:DD:EE:FF", "192.168.88.21")
		if err == nil || !strings.Contains(err.Error(), "Another device already has the hardware address AA:BB:CC:DD:EE:FF.") {
			t.Errorf("TakeoverRelearnHost = %v, want the rules' refusal", err)
		}
		if _, ok, _ := st.Drafts.Get(ctx); ok {
			t.Error("a refused change was parked")
		}
	})
	t.Run("the old port's change and this one land in one", func(t *testing.T) {
		m, st, _ := recorded(t, func(d *intent.Document) {
			d.WAN.Interface = "ether2"
			d.Networks[0].Ports = []string{"ether3", "ether4", "ether5"}
		})
		if joined, err := m.TakeoverJoinPort(ctx, "ajay", "ether1"); err != nil || !joined {
			t.Fatalf("TakeoverJoinPort = %v, %v; want a change parked", joined, err)
		}
		if ok, err := m.TakeoverRelearnHost(ctx, "ajay", "AA:BB:CC:DD:EE:21", "192.168.88.21"); err != nil || !ok {
			t.Fatalf("TakeoverRelearnHost = %v, %v; want a change parked", ok, err)
		}
		parked(t, m, st, func(d *intent.Document) {
			d.Networks[0].Ports = append(d.Networks[0].Ports, "ether1")
			moveTo("AA:BB:CC:DD:EE:21", "192.168.88.21")(d)
		})
	})
	t.Run("a held apply lock refuses nothing", func(t *testing.T) {
		m, _, _ := recorded(t, nil)
		release, err := m.HoldApply("setting the router up from scratch")
		if err != nil {
			t.Fatal(err)
		}
		defer release(Result{OK: true})
		if ok, err := m.TakeoverRelearnHost(ctx, "ajay", "AA:BB:CC:DD:EE:20", "192.168.88.21"); err != nil || !ok {
			t.Errorf("TakeoverRelearnHost under the take-over's lock = %v, %v; want a change parked", ok, err)
		}
	})
}

// TestTheOfferedChangesReviewSaysWhatMoved is the review of the change the
// take-over offers when Amberwall's computer came back at another address:
// the line for the computer's fixed address sits beside the warning that
// Amberwall's own address changed. Applying it gives the router both, and
// Amberwall records the new address.
func TestTheOfferedChangesReviewSaysWhatMoved(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t) // adopted with Amberwall at 192.168.88.10
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	answerOwnSession(t, m, "192.168.88.61")
	if ok, err := m.TakeoverRelearnHost(ctx, "ajay", "AA:BB:CC:DD:EE:61", "192.168.88.61"); err != nil || !ok {
		t.Fatalf("TakeoverRelearnHost = %v, %v; want a change parked", ok, err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, l := range p.Lines {
		texts = append(texts, l.Text)
	}
	if want := "Give the computer running Amberwall the fixed address 192.168.88.61 (hardware address AA:BB:CC:DD:EE:61)"; !slices.Contains(texts, want) {
		t.Errorf("lines = %q, want %q", texts, want)
	}
	want := "risky: Amberwall's own address changed from 192.168.88.10 to 192.168.88.61. This change updates the router's records of it."
	if got := ruleFindings(p.Findings, "host-address-changed"); len(got) != 1 || got[0] != want {
		t.Errorf("host-address-changed = %q, want %q", got, want)
	}
	applyDraft(t, m)
	recordedHostIP(t, st, "192.168.88.61")
	leases := 0
	for _, row := range f.Tables["ip/dhcp-server/lease"] {
		if row["comment"] == "aw:dev:amberwall:lease" {
			leases++
			if row["address"] != "192.168.88.61" || row["mac-address"] != "AA:BB:CC:DD:EE:61" {
				t.Errorf("the router's fixed address for Amberwall's computer = %v, want 192.168.88.61 for AA:BB:CC:DD:EE:61", row)
			}
		}
	}
	if leases != 1 {
		t.Errorf("the router holds %d fixed addresses for Amberwall's computer, want 1", leases)
	}
}
