package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// tabbedNote breaks the strict tier and nothing in Validate: a tab inside
// old-tv's note, as a paste from somewhere else leaves one. A note is never
// rendered, so a version that carries it asks nothing new of the router.
func tabbedNote(d *intent.Document) {
	d.Device("old-tv").Notes = "paused\tuntil replaced"
}

// hiddenCharacter is the strict tier's refusal of a control character in the
// string at path, which the household calls noun.
func hiddenCharacter(path, noun string) intent.Problem {
	return intent.Problem{Path: path, Rule: "text-control",
		Message: noun + " has a hidden character in it, such as a tab or a line break: type it again without one."}
}

// theTabbedNote is tabbedNote's problem, as the strict tier words it.
var theTabbedNote = hiddenCharacter("devices[old-tv].notes", "The note on 'Old TV'")

// hasProblem reports whether want is among problems: its path, its rule and
// its sentence. Later tasks' rules may find more in the same value, so a
// write is asked for its problem, not for its problems' exact list.
func hasProblem(problems []intent.Problem, want intent.Problem) bool {
	return slices.ContainsFunc(problems, func(p intent.Problem) bool {
		return p.Path == want.Path && p.Rule == want.Rule && p.Message == want.Message
	})
}

// putDoc is PUT draft with doc as its YAML.
func putDoc(t *testing.T, m *Manager, doc *intent.Document) error {
	t.Helper()
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.PutDraft(context.Background(), "ajay", string(y))
	return err
}

// grandfather gives the current version a problem only a version saved
// before M5c can have: straight into the store, since no writer adds one now.
// edit must not change what is rendered, so the version keeps the rendered
// set of the one it replaces and the router already holds all of it.
func grandfather(t *testing.T, m *Manager, st *store.Store, edit func(*intent.Document)) {
	t.Helper()
	ctx := context.Background()
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	doc := mustLoad(t, string(cur.Intent))
	edit(doc)
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay",
		Source: "network", State: "applied", Intent: raw, Rendered: cur.Rendered})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
}

// unmanaged is a manager with nothing adopted: no version and no draft.
func unmanaged(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
	t.Helper()
	f := routeros.NewFake()
	m, st := testManager(t, f)
	return m, st, f
}

// untouched is what a refused write must leave as it found it: the pending
// change, the current version, the pause rows and the router.
type untouched struct {
	draft   []byte
	version int64
	pauses  int
	calls   int
}

func untouchedNow(t *testing.T, st *store.Store, f *routeros.Fake) untouched {
	t.Helper()
	ctx := context.Background()
	var u untouched
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		u.draft = d.Intent
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		u.version = v.ID
	}
	rows, err := st.Pauses.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u.pauses = len(rows)
	u.calls = len(f.Calls)
	return u
}

// setRadio edits one radio of the document's map, which holds values.
func setRadio(d *intent.Document, band string, edit func(*intent.Radio)) {
	r := d.Wifi.Radios[band]
	edit(&r)
	d.Wifi.Radios[band] = r
}

// storedRadios is the draft's radios as the store holds them: decoded from
// its JSON directly, never through intent.Load, which would normalise them
// again and hide a draft stored exactly as it was sent.
func storedRadios(t *testing.T, st *store.Store) map[string]intent.Radio {
	t.Helper()
	d, ok, err := st.Drafts.Get(context.Background())
	if err != nil || !ok {
		t.Fatalf("draft = %v %v", ok, err)
	}
	var doc intent.Document
	if err := json.Unmarshal(d.Intent, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Wifi.Radios
}

// TestAWriterRefusesAProblemItIntroduces is spec §2.1's strict on change:
// every writer runs the strict tier on what it would save, and a problem it
// introduced refuses it with Task 2's refusal, the problem's sentence and
// path in it, and nothing written. One row per writer that can write a
// string, each reaching its own call site. DisableVPN, the audit fix,
// ClearPause, ResumeDue and RemovePeer write no string, so they cannot
// introduce this problem: TestAProblemAlreadyThereDoesNotBlockAnUnrelatedChange
// has their rows.
func TestAWriterRefusesAProblemItIntroduces(t *testing.T) {
	ctx := context.Background()
	recording := func(m *Manager) {
		m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	}
	for _, tc := range []struct {
		name    string
		manager func(t *testing.T) (*Manager, *store.Store, *routeros.Fake) // nil: managedManager
		// plant arranges the document the write starts from, before the
		// test notes what a refusal must leave alone. nil: as built.
		plant func(t *testing.T, m *Manager, st *store.Store)
		write func(t *testing.T, m *Manager, st *store.Store) error
		want  intent.Problem
	}{
		{"PUT draft", nil, nil, func(t *testing.T, m *Manager, _ *store.Store) error {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tabbedNote(doc)
			return putDoc(t, m, doc)
		}, theTabbedNote},
		// With nothing adopted there is no document to start from, so every
		// problem an import carries is its own.
		{"PUT draft, with nothing adopted yet", unmanaged, nil, func(t *testing.T, m *Manager, _ *store.Store) error {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tabbedNote(doc)
			return putDoc(t, m, doc)
		}, theTabbedNote},
		{"the Network screen", nil, nil, func(_ *testing.T, m *Manager, _ *store.Store) error {
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home\tWiFi")}})
			return err
		}, hiddenCharacter("wifi.ssids[home].name", "The name of the Wi-Fi network 'HomeWiFi'")},
		// ⚑7: the same path and rule with another value is another problem.
		{"the Network screen, one refused value for another", nil, func(t *testing.T, m *Manager, st *store.Store) {
			plantDraft(t, m, st, func(d *intent.Document) { d.Wifi.SSIDs[0].Name = "Home\tWiFi" })
		}, func(_ *testing.T, m *Manager, _ *store.Store) error {
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("Home\tWiFi 2")}})
			return err
		}, hiddenCharacter("wifi.ssids[home].name", "The name of the Wi-Fi network 'HomeWiFi 2'")},
		{"the Rules screen", nil, nil, func(_ *testing.T, m *Manager, _ *store.Store) error {
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet", Name: strptr("No\ttelnet")}})
			return err
		}, hiddenCharacter("rules[no-telnet].name", "The name of the rule 'Notelnet'")},
		// The Bedtime card promotes the store's device, and its name with it.
		// The Devices screen refuses a hidden character where it is typed, so
		// only a name saved before it did can still bring one here. That is
		// rare, and accepted: the save is refused, in the words Check gives
		// the name.
		{"the Bedtime card", nil, nil, func(t *testing.T, m *Manager, st *store.Store) error {
			dev := storeDevice(t, st, "AA:BB:CC:DD:EE:08", "Ella's\ttablet", nil)
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
				DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
			return err
		}, hiddenCharacter("devices[ella-s-tablet].name", "The name of the device 'Ella'stablet'")},
		{"the Protect screen", nil, nil, func(_ *testing.T, m *Manager, _ *store.Store) error {
			_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Adlist: &AdlistPatch{
				Name: strptr("Family list"), URL: strptr("https://lists.example.net/family\t.txt")}})
			return err
		}, hiddenCharacter("dns.adlists[family-list].url", "The address of the blocklist 'family-list'")},
		{"remote access on", nil, nil, func(_ *testing.T, m *Manager, _ *store.Store) error {
			_, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointMode: "manual", EndpointHost: "home.example\tnet"})
			return err
		}, hiddenCharacter("vpn.wireguard.endpoint.host", "The name remote access is reached through")},
		// A pause promotes the store's device too, so its name reaches the
		// version the apply would record.
		{"a pause", nil, nil, func(_ *testing.T, m *Manager, _ *store.Store) error {
			recording(m)
			until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
			return m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
				Device: store.Device{ID: 5, MAC: "AA:BB:CC:00:00:0C", Name: "Ella's\tiPad"}, Until: &until})
		}, hiddenCharacter("devices[ella-s-ipad].name", "The name of the device 'Ella'siPad'")},
		{"adding a remote-access device", func(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
			return vpnManager(t, nil, nil)
		}, nil, func(t *testing.T, m *Manager, _ *store.Store) error {
			instantApply(t, m)
			_, err := m.AddPeer(ctx, "ajay", "Ajay's\tlaptop", true)
			return err
		}, hiddenCharacter("vpn.wireguard.peers[ajay-s-laptop].name", "The name of the remote-access device 'Ajay'slaptop'")},
		// ⚑7: an instant change starts from the current version, so a problem
		// only the pending change has is not one it may keep.
		{"an instant change, when only the pending change has the problem", nil, func(t *testing.T, m *Manager, st *store.Store) {
			plantDraft(t, m, st, tabbedNote)
		}, func(_ *testing.T, m *Manager, _ *store.Store) error {
			recording(m)
			return m.StartInstant(ctx, "ajay", func(d *intent.Document) error {
				tabbedNote(d)
				return nil
			}, "pause", "noted the TV")
		}, theTabbedNote},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := tc.manager
			if build == nil {
				build = managedManager
			}
			m, st, f := build(t)
			if tc.plant != nil {
				tc.plant(t, m, st)
			}
			was := untouchedNow(t, st, f)
			problems := refusalOf(t, tc.write(t, m, st))
			if !hasProblem(problems, tc.want) {
				t.Errorf("problems = %#v, want %#v among them", problems, tc.want)
			}
			now := untouchedNow(t, st, f)
			if !bytes.Equal(now.draft, was.draft) {
				t.Error("the refused write changed the pending change")
			}
			if now.version != was.version {
				t.Errorf("the current version = %d, want %d: the refused write recorded one", now.version, was.version)
			}
			if now.pauses != was.pauses {
				t.Errorf("pause rows = %d, want %d", now.pauses, was.pauses)
			}
			if wroteTo(f, was.calls) {
				t.Errorf("the refused write reached the router: %v", f.Calls[was.calls:])
			}
		})
	}
}

// TestAProblemAlreadyThereDoesNotBlockAnUnrelatedChange is spec §2.1's ⚑7: a
// problem the write started with is not the write's. For a draft writer that
// is the working document's, the pending change if there is one and else the
// current version; for an instant change it is the current version's. Every
// writer has its row, since a helper they share does not prove that each one
// calls it, and the grandfathered value is still there afterwards.
func TestAProblemAlreadyThereDoesNotBlockAnUnrelatedChange(t *testing.T) {
	ctx := context.Background()
	recording := func(m *Manager) {
		m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	}
	applied := func(t *testing.T, m *Manager, err error) error {
		if err == nil {
			if state := waitForApply(t, m); !state.Result.OK {
				t.Fatalf("apply = %+v", state.Result)
			}
		}
		return err
	}
	for _, tc := range []struct {
		name    string
		manager func(t *testing.T) (*Manager, *store.Store, *routeros.Fake) // nil: managedManager
		write   func(t *testing.T, m *Manager, st *store.Store) error
		// saved reads back what the write saved: the pending change for a
		// draft writer, the current version for an instant change.
		saved   func(t *testing.T, st *store.Store) intent.Document
		changed func(d intent.Document) bool
	}{
		{"PUT draft, beside the pending change's problem", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tabbedNote(doc)
			doc.Networks[0].DHCP.LeaseTime = "12h"
			return putDoc(t, m, doc)
		}, parkedDoc, func(d intent.Document) bool { return d.Networks[0].DHCP.LeaseTime == "12h" }},
		{"PUT draft, beside the current version's problem", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			grandfather(t, m, st, tabbedNote)
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tabbedNote(doc)
			doc.Networks[0].DHCP.LeaseTime = "12h"
			return putDoc(t, m, doc)
		}, parkedDoc, func(d intent.Document) bool { return d.Networks[0].DHCP.LeaseTime == "12h" }},
		{"the Network screen", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("MyHome 2")}})
			return err
		}, parkedDoc, func(d intent.Document) bool { return d.Wifi.SSIDs[0].Name == "MyHome 2" }},
		{"the Network screen, beside the current version's problem", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			grandfather(t, m, st, tabbedNote)
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("MyHome 2")}})
			return err
		}, parkedDoc, func(d intent.Document) bool { return d.Wifi.SSIDs[0].Name == "MyHome 2" }},
		{"the Rules screen", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(false)}})
			return err
		}, parkedDoc, func(d intent.Document) bool {
			i := slices.IndexFunc(d.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
			return i >= 0 && !d.Rules[i].Enabled
		}},
		{"the Bedtime card", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			dev := storeDevice(t, st, "AA:BB:CC:DD:EE:08", "Ella's tablet", nil)
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
				DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
			return err
		}, parkedDoc, func(d intent.Document) bool {
			dev := d.Device("ella-s-tablet")
			return dev != nil && dev.Schedule != nil
		}},
		{"the Protect screen", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Threats: &ThreatsPatch{LogHits: boolptr(false)}})
			return err
		}, parkedDoc, func(d intent.Document) bool { return !d.Protect.LogHits }},
		{"remote access on", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			_, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointMode: "manual", EndpointHost: "vpn.example.net"})
			return err
		}, parkedDoc, func(d intent.Document) bool { return d.VPN.WireGuard.Endpoint.Host == "vpn.example.net" }},
		{"remote access off", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, tabbedNote)
			_, err := m.DisableVPN(ctx, "ajay")
			return err
		}, parkedDoc, func(d intent.Document) bool { return !d.VPN.WireGuard.Enabled }},
		{"an audit fix", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, func(d *intent.Document) {
				tabbedNote(d)
				d.Security.NeighborDiscovery = "off"
			})
			seedFailingAudit(t, m, "neighbour-discovery-lan")
			_, err := m.AuditFix(ctx, "ajay", "neighbour-discovery-lan")
			return err
		}, parkedDoc, func(d intent.Document) bool { return d.Security.NeighborDiscovery == "lan" }},
		{"a pause", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			recording(m)
			grandfather(t, m, st, tabbedNote)
			until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
			return applied(t, m, m.SetPause(ctx, "ajay", PauseRequest{Kind: "device",
				Device: store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"}, Until: &until}))
		}, currentDocOf, func(d intent.Document) bool { return d.Device("kids-ipad").Paused }},
		// old-tv is paused in the fixture.
		{"a resume", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			recording(m)
			grandfather(t, m, st, tabbedNote)
			return applied(t, m, m.ClearPause(ctx, "ajay", "device", "old-tv"))
		}, currentDocOf, func(d intent.Document) bool { return !d.Device("old-tv").Paused }},
		{"a resume when its time comes", nil, func(t *testing.T, m *Manager, st *store.Store) error {
			recording(m)
			grandfather(t, m, st, tabbedNote)
			past := time.Date(2026, 9, 3, 11, 0, 0, 0, time.UTC)
			if err := st.Pauses.Set(ctx, store.Pause{Kind: "device", Key: "old-tv",
				Until: &past, At: past.Add(-time.Hour)}); err != nil {
				t.Fatal(err)
			}
			return applied(t, m, m.ResumeDue(ctx, m.cfg.Now()))
		}, currentDocOf, func(d intent.Document) bool { return !d.Device("old-tv").Paused }},
		{"adding a remote-access device", func(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
			return vpnManager(t, nil, nil)
		}, func(t *testing.T, m *Manager, st *store.Store) error {
			instantApply(t, m)
			grandfather(t, m, st, tabbedNote)
			_, err := m.AddPeer(ctx, "ajay", "Phone", true)
			return err
		}, currentDocOf, func(d intent.Document) bool { return len(d.VPN.WireGuard.Peers) == 2 }},
		{"removing a remote-access device", func(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
			return vpnManager(t, nil, nil)
		}, func(t *testing.T, m *Manager, st *store.Store) error {
			instantApply(t, m)
			grandfather(t, m, st, tabbedNote)
			return m.RemovePeer(ctx, "ajay", "ajay-phone")
		}, currentDocOf, func(d intent.Document) bool { return len(d.VPN.WireGuard.Peers) == 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := tc.manager
			if build == nil {
				build = managedManager
			}
			m, st, _ := build(t)
			if err := tc.write(t, m, st); err != nil {
				t.Fatalf("err = %v, want the change saved beside the problem it started with", err)
			}
			got := tc.saved(t, st)
			if !tc.changed(got) {
				t.Error("the write reported success, but its change is not there")
			}
			if d := got.Device("old-tv"); d == nil || d.Notes != "paused\tuntil replaced" {
				t.Errorf("old-tv = %+v, want the note it started with, tab and all", d)
			}
		})
	}
}

// TestAWriteIsNormalisedBeforeItIsComparedOrStored is spec §2.2's last rule:
// every document a write receives is normalised before it is compared or
// stored. A channel sent as "" is the "auto" the working document already
// says, and a fractional power keeps its whole part. The rows are the
// writers whose input can hold such a value: PUT draft, the Network screen's
// radio card, and an instant change.
func TestAWriteIsNormalisedBeforeItIsComparedOrStored(t *testing.T) {
	ctx := context.Background()
	t.Run("PUT draft stores it normalised", func(t *testing.T) {
		m, st, _ := managedManager(t)
		doc := loadDoc(t, "hap-ax3-home.yaml")
		setRadio(doc, "2g", func(r *intent.Radio) { r.Channel = "" })
		setRadio(doc, "5g", func(r *intent.Radio) { r.TxPower = "17.5" })
		if err := putDoc(t, m, doc); err != nil {
			t.Fatal(err)
		}
		radios := storedRadios(t, st)
		if got := radios["2g"].Channel; got != "auto" {
			t.Errorf("the stored 2g channel = %q, want auto", got)
		}
		if got := radios["5g"].TxPower; got != "17" {
			t.Errorf("the stored 5g power = %q, want 17", got)
		}
	})
	t.Run("the Network screen compares it normalised", func(t *testing.T) {
		m, _, _ := managedManager(t)
		_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Radio: &RadioPatch{Band: "2g", Channel: strptr("")}})
		if !errors.Is(err, ErrNothingToChange) {
			t.Fatalf("err = %v, want ErrNothingToChange: automatic is what the channel already says", err)
		}
	})
	t.Run("the Network screen stores it normalised", func(t *testing.T) {
		m, st, _ := managedManager(t)
		if _, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Radio: &RadioPatch{Band: "5g", TxPower: strptr("17.5")}}); err != nil {
			t.Fatal(err)
		}
		if got := storedRadios(t, st)["5g"].TxPower; got != "17" {
			t.Errorf("the stored 5g power = %q, want 17", got)
		}
	})
	t.Run("an instant change compares it normalised", func(t *testing.T) {
		m, _, _ := managedManager(t)
		m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
		err := m.StartInstant(ctx, "ajay", func(d *intent.Document) error {
			setRadio(d, "2g", func(r *intent.Radio) { r.Channel = "" })
			return nil
		}, "pause", "left the channel automatic")
		if !errors.Is(err, ErrNothingToApply) {
			t.Fatalf("err = %v, want ErrNothingToApply: automatic is what the channel already says", err)
		}
	})
}

// TestAnImportReplacesADocumentThatWillNotLoad: an import is how a household
// replaces a document Amberwall can no longer read, so that document does
// not stand in its way, as it never has. With nothing to compare against,
// every problem the import carries is its own.
func TestAnImportReplacesADocumentThatWillNotLoad(t *testing.T) {
	ctx := context.Background()
	m, st, f := unmanaged(t)
	broken, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay",
		Source: "network", State: "applied", Intent: []byte("key: [unterminated"), Rendered: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, broken.ID); err != nil {
		t.Fatal(err)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	tabbedNote(doc)
	was := untouchedNow(t, st, f)
	if problems := refusalOf(t, putDoc(t, m, doc)); !hasProblem(problems, theTabbedNote) {
		t.Errorf("problems = %#v, want %#v among them", problems, theTabbedNote)
	}
	if now := untouchedNow(t, st, f); now.draft != nil || was.draft != nil {
		t.Errorf("the refused import parked a draft: %s", now.draft)
	}
	if err := putDoc(t, m, loadDoc(t, "hap-ax3-home.yaml")); err != nil {
		t.Fatalf("an import over a version that will not load = %v, want it saved", err)
	}
}

// TestParkingAStoredDocumentAgainAsksNothingNew is spec §2.1's last row:
// Rollback, Put back (Reassert), Finish and flipDraft get "Nothing new". Each
// parks a document the store already holds, which Validate accepted when it
// was saved, so none of them asks the strict tier. In every row that document
// has a problem only one saved before M5c can have, the tab in old-tv's note,
// and a strict check would find it new. Each row checks that the writer parks
// it anyway, and the draft it parks: its source, author, version and time,
// and the document byte for byte.
func TestParkingAStoredDocumentAgainAsksNothingNew(t *testing.T) {
	ctx := context.Background()
	pause := func(d *intent.Document) { d.Device("kids-ipad").Paused = true }
	for _, tc := range []struct {
		name string
		// write runs the writer on managedManager's adopted version and the
		// change it left waiting, and returns the draft the writer must have
		// parked.
		write func(t *testing.T, m *Manager, st *store.Store) (store.Draft, error)
	}{
		// The tab is in an older version. The current version has none, and
		// neither has the change waiting, so a check against either would
		// find it new.
		{"Rollback", func(t *testing.T, m *Manager, st *store.Store) (store.Draft, error) {
			adopted := currentVersion(t, st, "adopt")
			grandfather(t, m, st, tabbedNote)
			old := currentVersion(t, st, "network") // version 2, so the source is rollback:2
			now := storeVersionLike(t, st, adopted, func(*store.NewVersion) {})
			_, _, err := m.Rollback(ctx, "ajay", old.ID)
			return store.Draft{At: m.cfg.Now(), User: "ajay", Source: "rollback:2", BaseVersion: now.ID,
				Intent: old.Intent}, err
		}},
		// The tab is in the current version, and the change waiting has none,
		// so a check against the working document would find it new.
		{"Put back", func(t *testing.T, m *Manager, st *store.Store) (store.Draft, error) {
			grandfather(t, m, st, tabbedNote)
			cur := currentVersion(t, st, "network")
			_, err := m.Reassert(ctx, "ajay", false)
			return store.Draft{At: m.cfg.Now(), User: "ajay", Source: "reassert", BaseVersion: cur.ID,
				Intent: cur.Intent}, err
		}},
		// Finish refuses while a change is waiting, so the document it would
		// start from is the one it parks: only a check that starts from
		// nothing finds the tab new.
		{"Finish", func(t *testing.T, m *Manager, st *store.Store) (store.Draft, error) {
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			grandfather(t, m, st, tabbedNote)
			cur := currentVersion(t, st, "network")
			_, err := m.Finish(ctx, "ajay")
			return store.Draft{At: m.cfg.Now(), User: "ajay", Source: "finish", BaseVersion: cur.ID,
				Intent: cur.Intent}, err
		}},
		// flipDraft writes an instant change into the change that is waiting,
		// and leaves the rest of that change as it was. The tab is in the
		// change waiting, and the current version has none, so a check
		// against the current version, where an instant change starts, would
		// find it new.
		{"flipDraft", func(t *testing.T, m *Manager, st *store.Store) (store.Draft, error) {
			plantDraft(t, m, st, tabbedNote)
			waiting, _, err := st.Drafts.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tabbedNote(doc)
			pause(doc)
			if waiting.Intent, err = doc.CanonicalJSON(); err != nil {
				t.Fatal(err)
			}
			if w := m.flipDraft(ctx, func(d *intent.Document) error { pause(d); return nil }); w.Words != "" {
				return store.Draft{}, errors.New(w.Words + " " + w.Detail)
			}
			return waiting, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			want, err := tc.write(t, m, st)
			if err != nil {
				t.Fatalf("err = %v, want the stored document parked again", err)
			}
			if !hasProblem(intent.Check(mustLoad(t, string(want.Intent))), theTabbedNote) {
				t.Fatal("the document parked breaks no strict rule, so the row proves nothing")
			}
			got, ok, err := st.Drafts.Get(ctx)
			if err != nil || !ok {
				t.Fatalf("draft = %v %v", ok, err)
			}
			if got.Source != want.Source || got.User != want.User || got.BaseVersion != want.BaseVersion ||
				!got.At.Equal(want.At) {
				t.Errorf("draft = %s by %s on version %d at %v, want %s by %s on version %d at %v",
					got.Source, got.User, got.BaseVersion, got.At, want.Source, want.User, want.BaseVersion, want.At)
			}
			if !bytes.Equal(got.Intent, want.Intent) {
				t.Errorf("the draft holds:\n%s\nwant:\n%s", got.Intent, want.Intent)
			}
		})
	}
}
