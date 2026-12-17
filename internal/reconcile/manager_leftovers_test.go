package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// storeVersionLike stores a copy of v as the current version, with change
// applied to the copy first: a version as some other Amberwall saved it.
func storeVersionLike(t *testing.T, st *store.Store, v store.Version, change func(*store.NewVersion)) store.Version {
	t.Helper()
	ctx := context.Background()
	nv := store.NewVersion{At: time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC), User: "ajay", Source: "import",
		State: "applied", LiveHash: v.LiveHash, Intent: v.Intent, Rendered: v.Rendered, Inputs: v.Inputs, Ops: []byte("[]")}
	change(&nv)
	out, err := st.Versions.Create(ctx, nv)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, out.ID); err != nil {
		t.Fatal(err)
	}
	return out
}

func mustReRender(t *testing.T, m *Manager, v store.Version) reRender {
	t.Helper()
	rr, err := m.reRenderOf(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestAVersionThisAmberwallRecordedIsNotOlder(t *testing.T) {
	m, st, _ := managedManager(t)
	rr := mustReRender(t, m, currentVersion(t, st, "adopt"))
	if rr.older || !rr.recorded {
		t.Errorf("the adoption: older %v, recorded %v; want not older, recorded", rr.older, rr.recorded)
	}
	applyDraft(t, m)
	rr = mustReRender(t, m, currentVersion(t, st, "import"))
	if rr.older || !rr.recorded {
		t.Errorf("the apply: older %v, recorded %v; want not older, recorded", rr.older, rr.recorded)
	}
}

// A version saved before M5b recorded no inputs. It is older, and its choices
// are rendered from today's.
func TestAVersionWithoutInputsIsOlder(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	v := storeVersionLike(t, st, currentVersion(t, st, "adopt"), func(nv *store.NewVersion) { nv.Inputs = nil })
	rr := mustReRender(t, m, v)
	if !rr.older || rr.recorded {
		t.Errorf("older %v, recorded %v; want older, not recorded", rr.older, rr.recorded)
	}
	p, err := m.paramsFor(ctx, rr.doc)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(rr.fresh)
	want, _ := json.Marshal(mustRenderWith(t, rr.doc, p))
	if string(got) != string(want) {
		t.Error("the fresh render is not today's render of the version's choices")
	}
}

// A version whose stored set lacks something this Amberwall states for the
// same choices, from the same inputs, was saved by an older Amberwall.
func TestAVersionThisAmberwallWouldWriteDifferentlyIsOlder(t *testing.T) {
	m, st, _ := managedManager(t)
	cur := currentVersion(t, st, "adopt")
	set, err := renderedOf(cur)
	if err != nil {
		t.Fatal(err)
	}
	delete(objectIn(t, set, "/ip/firewall/filter", "fw:in:drop").Props, "disabled")
	older, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	v := storeVersionLike(t, st, cur, func(nv *store.NewVersion) { nv.Rendered = older })
	if rr := mustReRender(t, m, v); !rr.older || !rr.recorded {
		t.Errorf("older %v, recorded %v; want older, recorded", rr.older, rr.recorded)
	}
}

// A new service password is not a change in what Amberwall writes: every
// password is write-only, and fresh carries today's.
func TestANewPasswordDoesNotMakeAVersionOlder(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	if err := st.Settings.SetSecret(ctx, SettingRouterPassword, "a-new-service-password"); err != nil {
		t.Fatal(err)
	}
	if rr := mustReRender(t, m, currentVersion(t, st, "adopt")); rr.older {
		t.Error("older: a password changed since the version was recorded")
	}
}

// A list refresh changes the DNS cache size today's inputs would render, and
// not what this Amberwall writes: the version's own inputs render its set.
func TestAListRefreshDoesNotMakeAVersionOlder(t *testing.T) {
	ctx := context.Background()
	m, st, _, ff := protectManager(t)
	// The fixture's own block list, fetched once: its count sizes the cache.
	ff.rows = append(ff.rows, store.Feed{Key: "hagezi-pro", Kind: "adlist", Entries: 150000})
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Networks[0].DHCP.LeaseTime = "12h"
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	v := currentVersion(t, st, "import")
	ff.rows[len(ff.rows)-1].Entries = 400000 // refreshed: the list grew
	p, err := m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	if in := recordedInputs(t, v); p.DNSCacheKiB == in.DNSCacheKiB {
		t.Fatalf("today's cache size is the recorded %d KiB: the refresh changed nothing", in.DNSCacheKiB)
	}
	rr := mustReRender(t, m, v)
	if rr.older {
		t.Error("older: only the lists' entry counts changed")
	}
	if got, want := objectIn(t, rr.fresh, "/ip/dns", "").Props["cache-size"],
		objectIn(t, rr.stored, "/ip/dns", "").Props["cache-size"]; got != want {
		t.Errorf("fresh cache-size = %s, want the stored %s", got, want)
	}
}

// A version whose choices no longer render is an error, never a verdict.
func TestAVersionThatNoLongerRendersIsAnError(t *testing.T) {
	m, st, _ := managedManager(t)
	cur := currentVersion(t, st, "adopt")
	doc, err := intent.Load(cur.Intent)
	if err != nil {
		t.Fatal(err)
	}
	doc.Router.Hardware.Ports = nil
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	v := storeVersionLike(t, st, cur, func(nv *store.NewVersion) { nv.Intent = raw })
	if rr, err := m.reRenderOf(context.Background(), v); err == nil {
		t.Errorf("reRenderOf = older %v, recorded %v, nil error; want the render's error", rr.older, rr.recorded)
	}
}

// The pass itself (M5b spec §6.1, §6.3): the drift check runs it over the
// router read it has just made, and stores what it finds beside the drift
// report.

// handEdit sets prop on the router's row tagged comment, the way a person
// does in WinBox.
func handEdit(t *testing.T, f *routeros.Fake, path, comment, prop, value string) {
	t.Helper()
	row := routerRow(f, path, comment)
	if row == nil {
		t.Fatalf("the router has no %s row %s", path, comment)
	}
	row[prop] = value
}

// storeOlderVersion stores the adopted version as an older Amberwall would
// have saved it, and leaves the router as that Amberwall left it:
//   - fw:in:drop without disabled, and rule:no-tiktok-kids without time.
//     The older Amberwall stated neither, and each was edited by hand
//     before the upgrade;
//   - fw:in:established with the connection states the older Amberwall
//     wrote, which the router still holds.
//
// recorded keeps the adopted version's inputs. Without them, the version was
// saved before M5b.
func storeOlderVersion(t *testing.T, st *store.Store, f *routeros.Fake, recorded bool) store.Version {
	t.Helper()
	cur := currentVersion(t, st, "adopt")
	set, err := renderedOf(cur)
	if err != nil {
		t.Fatal(err)
	}
	delete(objectIn(t, set, "/ip/firewall/filter", "fw:in:drop").Props, "disabled")
	delete(objectIn(t, set, "/ip/firewall/filter", "rule:no-tiktok-kids").Props, "time")
	objectIn(t, set, "/ip/firewall/filter", "fw:in:established").Props["connection-state"] = "established,related"
	older, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "true")
	handEdit(t, f, "ip/firewall/filter", "aw:rule:no-tiktok-kids", "time", "20h-23h,sat,sun")
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:established", "connection-state", "established,related")
	return storeVersionLike(t, st, cur, func(nv *store.NewVersion) {
		nv.Rendered = older
		if !recorded {
			nv.Inputs = nil
		}
	})
}

// firstEvent is the first event named name on m.Events().
func firstEvent(t *testing.T, m *Manager, name string) Event {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-m.Events():
			if ev.Name == name {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %q event within 3s", name)
		}
	}
}

// A drift check on a router an older Amberwall left lists, in words, what
// that Amberwall never wrote, and finds no drift: the router holds what the
// version stated. The rows are stored with their properties.
func TestADriftCheckListsTheLeftovers(t *testing.T) {
	established := Leftover{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:established", Op: "set",
		Sentence: "Change allow replies to the router rule: connection-state → established,related,untracked"}
	drop := Leftover{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:drop", Op: "set",
		Sentence: "Change block unwanted Internet traffic rule: turn on"}
	tiktok := Leftover{Menu: "/ip/firewall/filter", Ref: "aw:rule:no-tiktok-kids", Op: "set",
		Sentence: "Change protection rule 'No TikTok for kids': time → at any time"}
	props := map[string]string{
		"aw:fw:in:established":   `{"connection-state":"established,related,untracked"}`,
		"aw:fw:in:drop":          `{"disabled":"no"}`,
		"aw:rule:no-tiktok-kids": `{"time":"\u001faw:not-set"}`,
	}
	for _, c := range []struct {
		name     string
		recorded bool
		want     []Leftover
	}{
		// A value the version stated differently counts only when the
		// version recorded the inputs it was rendered with.
		{"with recorded inputs", true, []Leftover{established, drop, tiktok}},
		{"saved before M5b", false, []Leftover{drop, tiktok}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := adoptedManager(t)
			storeOlderVersion(t, st, f, c.recorded)
			rep, err := m.CheckDrift(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Items) != 0 {
				t.Fatalf("drift = %+v, want none: the router holds what the version stated", rep.Items)
			}
			// Leftovers alone are never drift (M5b spec §6.3): they move no
			// drift hash and open no config_drift.
			if rep.Hash != DriftHash(nil) {
				t.Errorf("drift hash = %s, want %s, the hash of no drift", rep.Hash, DriftHash(nil))
			}
			drifted, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "config_drift", State: "new"})
			if err != nil {
				t.Fatal(err)
			}
			if len(drifted) != 0 {
				t.Errorf("config_drift is open: %+v", drifted)
			}
			if diff := cmp.Diff(c.want, rep.Leftovers); diff != "" {
				t.Errorf("leftovers (-want +got):\n%s", diff)
			}
			rows, err := st.Leftovers.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != len(c.want) {
				t.Fatalf("stored %d leftovers, want %d", len(rows), len(c.want))
			}
			for _, r := range rows {
				if string(r.Props) != props[r.Ref] {
					t.Errorf("%s stored props %s, want %s", r.Ref, r.Props, props[r.Ref])
				}
			}
		})
	}
}

// GET /drift and the "drift" event carry the leftovers as a list, empty when
// there are none and never null, under the names the web reads.
func TestTheDriftReportCarriesLeftoversAsAList(t *testing.T) {
	m, _, _ := adoptedManager(t)
	rep, err := m.CheckDrift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"leftovers":[]`) {
		t.Errorf("a report with no leftovers = %s, want \"leftovers\":[]", body)
	}
	body, err = json.Marshal(Leftover{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:drop", Op: "set", Sentence: "Turn it on"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"menu":"/ip/firewall/filter","ref":"aw:fw:in:drop","op":"set","sentence":"Turn it on"}`; string(body) != want {
		t.Errorf("a leftover = %s, want %s", body, want)
	}
}

// Review Focus 5: a leftover that clears something reaches the household in
// words. The drift report, which GET /drift returns and the "drift" event
// carries, holds no marker and no RouterOS clear, though the stored
// operation does.
func TestTheLeftoversCarryNoMarker(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, true)
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := st.Leftovers.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bad := []string{`\u001f`, "aw:not-set"}
	for _, r := range rows {
		var props map[string]string
		if err := json.Unmarshal(r.Props, &props); err != nil {
			t.Fatal(err)
		}
		for k, v := range props {
			if v == render.NotSet {
				bad = append(bad, "!"+k)
			}
		}
	}
	if len(bad) == 2 {
		t.Fatal("no stored leftover clears a property, so nothing below can fail")
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bad {
		if strings.Contains(string(body), b) {
			t.Errorf("the drift report carries %q: %s", b, body)
		}
	}
}

// An add carries the whole row, secrets and all, and the leftovers are not
// sealed: a write-only property is never stored.
func TestALeftoverNeverStoresASecret(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	cur := currentVersion(t, st, "adopt")
	set, err := renderedOf(cur)
	if err != nil {
		t.Fatal(err)
	}
	key := objectIn(t, set, "/interface/wireguard", "vpn:wg").Props["private-key"]
	if key == "" {
		t.Fatal("the fixture's VPN has no private key, so nothing below can fail")
	}
	older, err := json.Marshal(withoutObjects(set, "/interface/wireguard", "vpn:wg", ""))
	if err != nil {
		t.Fatal(err)
	}
	dropRow(t, f, "interface/wireguard", "aw:vpn:wg")
	storeVersionLike(t, st, cur, func(nv *store.NewVersion) { nv.Rendered = older })
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, l := range rep.Leftovers {
		listed = listed || l.Ref == "aw:vpn:wg" && l.Op == "add"
	}
	if !listed {
		t.Fatalf("leftovers = %+v, want the VPN the version never wrote", rep.Leftovers)
	}
	dump, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, key) {
		t.Error("the VPN's private key is in the database in the clear")
	}
}

// Every apply renders the whole document, so it carries every leftover, and
// the check after it finds the version it recorded not older: the list
// empties (M5b spec §6.4, §6.6).
func TestTheCheckAfterAnApplyFindsNoLeftovers(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, true)
	if rep, err := m.CheckDrift(ctx); err != nil || len(rep.Leftovers) != 3 {
		t.Fatalf("before the apply: %d leftovers, %v; want 3", len(rep.Leftovers), err)
	}
	if _, err := m.Reassert(ctx, "ajay", false); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	rep, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Leftovers) != 0 || len(rep.Items) != 0 {
		t.Errorf("after the apply: leftovers %+v, drift %+v; want neither", rep.Leftovers, rep.Items)
	}
	if got := routerRow(f, "ip/firewall/filter", "aw:fw:in:drop")["disabled"]; got != "no" {
		t.Errorf("fw:in:drop disabled = %q after the apply, want no", got)
	}
	if got, ok := routerRow(f, "ip/firewall/filter", "aw:rule:no-tiktok-kids")["time"]; ok {
		t.Errorf("rule:no-tiktok-kids time = %q after the apply, want none", got)
	}
}

// A version this Amberwall saved is not older, so it has no leftovers,
// whatever the router holds (M5b spec §6.4). A tagged row the version does
// not have is one the pass would list; the next apply removes it.
func TestAVersionThisAmberwallSavedHasNoLeftovers(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	f.Tables["ip/firewall/filter"] = append(f.Tables["ip/firewall/filter"], routeros.Object{
		".id": "*zz", "chain": "input", "action": "accept", "comment": "aw:fw:in:retired"})
	set, err := renderedOf(currentVersion(t, st, "adopt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(Leftovers(readLive(t, f), set, set, true)) == 0 {
		t.Fatal("the pass would list nothing here, so nothing below can fail")
	}
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Leftovers) != 0 {
		t.Errorf("leftovers = %+v, want none: the version is this Amberwall's", rep.Leftovers)
	}
}

// A version whose choices no longer render cannot be looked at. The check
// goes on, logs that it skipped the pass, and leaves the leftovers it last
// stored as they were, as a failed check does: a skipped pass is never read
// as "no leftovers" (M5b spec §6.1).
func TestAVersionThatNoLongerRendersKeepsTheLeftovers(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	v := storeOlderVersion(t, st, f, true)
	before, err := m.CheckDrift(ctx)
	if err != nil || len(before.Leftovers) != 3 {
		t.Fatalf("before: %d leftovers, %v; want 3", len(before.Leftovers), err)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	doc.Router.Hardware.Ports = nil
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Intent = raw })
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	winboxEdit(f) // the drift check itself still runs
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatalf("the check failed: %v; a pass that cannot run must not fail it", err)
	}
	if len(rep.Items) != 1 {
		t.Errorf("drift = %+v, want the rule added by hand", rep.Items)
	}
	if diff := cmp.Diff(before.Leftovers, rep.Leftovers); diff != "" {
		t.Errorf("the leftovers changed (-before +after):\n%s", diff)
	}
	if !strings.Contains(logs.String(), "earlier changes were not looked for") || !strings.Contains(logs.String(), "don't say which ports") {
		t.Errorf("log = %q, want the skipped pass and its reason", logs.String())
	}
}

// Run checks at startup when the current version is older, and only then
// (M5b spec §6.1): nobody should wait a day for the leftovers, and a version
// this Amberwall saved waits for a login, an apply or the daily tick, as it
// always has.
func TestRunChecksAtStartupOnlyWhenTheVersionIsOlder(t *testing.T) {
	for _, c := range []struct {
		name  string
		older bool
	}{
		{"an older Amberwall's version", true},
		{"this Amberwall's version", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			m, st, f := adoptedManager(t)
			if c.older {
				storeOlderVersion(t, st, f, true)
			}
			// A logout is already waiting when Run starts, so Run's loop
			// checks as soon as it begins. A check that reads the router
			// while the logout still waits is Run's own, at startup.
			var atStartup atomic.Bool
			m.cfg.Client = func() (routeros.Client, error) {
				m.driftMu.Lock()
				waiting := !m.driftDueAt.IsZero()
				m.driftMu.Unlock()
				if waiting {
					atStartup.Store(true)
				}
				return f, nil
			}
			m.NoteAccountEvent(ctx, "router_logout", m.cfg.Now())
			go m.Run(ctx)
			rep, ok := firstEvent(t, m, "drift").Data.(DriftReport)
			if !ok {
				t.Fatal("the drift event carries no DriftReport")
			}
			if atStartup.Load() != c.older {
				t.Errorf("checked at startup = %v, want %v", atStartup.Load(), c.older)
			}
			if c.older && len(rep.Leftovers) != 3 {
				t.Errorf("the startup check listed %d leftovers, want 3", len(rep.Leftovers))
			}
		})
	}
}

// Nothing to look at is not older: a router Amberwall does not manage yet,
// or a version whose choices no longer render.
func TestCurrentIsOlder(t *testing.T) {
	ctx := context.Background()
	t.Run("not managed", func(t *testing.T) {
		m, _ := testManager(t, routeros.NewFake())
		if m.currentIsOlder(ctx) {
			t.Error("older, with no version at all")
		}
	})
	t.Run("this Amberwall's version", func(t *testing.T) {
		m, _, _ := adoptedManager(t)
		if m.currentIsOlder(ctx) {
			t.Error("older: the adoption")
		}
	})
	t.Run("saved before M5b", func(t *testing.T) {
		m, st, f := adoptedManager(t)
		storeOlderVersion(t, st, f, false)
		if !m.currentIsOlder(ctx) {
			t.Error("not older: a version without inputs")
		}
	})
	t.Run("no longer renders", func(t *testing.T) {
		m, st, f := adoptedManager(t)
		v := storeOlderVersion(t, st, f, false)
		doc, err := intent.Load(v.Intent)
		if err != nil {
			t.Fatal(err)
		}
		doc.Router.Hardware.Ports = nil
		raw, err := doc.CanonicalJSON()
		if err != nil {
			t.Fatal(err)
		}
		storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Intent = raw })
		if m.currentIsOlder(ctx) {
			t.Error("older: a version whose choices no longer render")
		}
	})
}

// The alert (M5b spec §6.4): unfinished_changes has config_drift's
// lifecycle. A set of leftovers raises it once, a changed set closes it and
// raises it again, and an empty set closes it with an
// unfinished_changes_cleared event.

// leftoverAlarms is every unfinished_changes alarm, newest first.
func leftoverAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	alarms, err := st.Alarms.List(context.Background(), store.AlarmFilter{Type: "unfinished_changes"})
	if err != nil {
		t.Fatal(err)
	}
	return alarms
}

// clearedEvents is the payload of every unfinished_changes_cleared event on
// the timeline, newest first.
func clearedEvents(t *testing.T, st *store.Store) []string {
	t.Helper()
	events, err := st.Events.List(context.Background(), 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range events {
		if e.Type == "unfinished_changes_cleared" {
			out = append(out, string(e.Payload))
		}
	}
	return out
}

// The dedupe key is the set of the leftovers' identities: the operation, the
// menu and the row. Their order, properties and sentences are not part of it.
func TestLeftoversHashIsTheSetOfTheirIdentities(t *testing.T) {
	drop := store.LeftoverRow{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:drop", Op: "set",
		Props: []byte(`{"disabled":"no"}`), Sentence: "Change block unwanted Internet traffic rule: turn on"}
	dns := store.LeftoverRow{Menu: "/ip/dns", Ref: "singleton", Op: "set",
		Props: []byte(`{"cache-max-ttl":"1d"}`), Sentence: "Change the router's DNS settings"}
	base := leftoversHash([]store.LeftoverRow{drop, dns})
	same := func(r store.LeftoverRow, change func(*store.LeftoverRow)) store.LeftoverRow {
		change(&r)
		return r
	}
	for _, c := range []struct {
		name  string
		rows  []store.LeftoverRow
		equal bool
	}{
		{"the same rows in another order", []store.LeftoverRow{dns, drop}, true},
		{"other properties and sentences", []store.LeftoverRow{
			same(drop, func(r *store.LeftoverRow) { r.Props, r.Sentence = []byte(`{}`), "Turn it on" }), dns}, true},
		{"another operation on the same row", []store.LeftoverRow{
			same(drop, func(r *store.LeftoverRow) { r.Op = "add" }), dns}, false},
		// Every settings menu's one row is the singleton.
		{"the same row on another menu", []store.LeftoverRow{
			drop, same(dns, func(r *store.LeftoverRow) { r.Menu = "/system/ntp/client" })}, false},
		{"another row", []store.LeftoverRow{
			same(drop, func(r *store.LeftoverRow) { r.Ref = "aw:fw:in:established" }), dns}, false},
		{"one row fewer", []store.LeftoverRow{drop}, false},
	} {
		if got := leftoversHash(c.rows) == base; got != c.equal {
			t.Errorf("%s: same key = %v, want %v", c.name, got, c.equal)
		}
	}
}

// The alarm counts every earlier change that is unfinished and names the
// first three in the review's words (M5b spec §6.4), at the time of the check
// that found them.
func TestTheLeftoversAlarmCountsThemAllAndNamesTheFirstThree(t *testing.T) {
	ctx := context.Background()
	m, st, _ := adoptedManager(t)
	rows := []store.LeftoverRow{
		{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:established", Op: "set",
			Sentence: "Change allow replies to the router rule: connection-state → established,related,untracked"},
		{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:drop", Op: "set",
			Sentence: "Change block unwanted Internet traffic rule: turn on"},
		{Menu: "/ip/firewall/filter", Ref: "aw:rule:no-tiktok-kids", Op: "set",
			Sentence: "Change protection rule 'No TikTok for kids': time → at any time"},
		{Menu: "/interface/wifi/configuration", Ref: "aw:wifi:cfg:home:2g", Op: "set",
			Sentence: "Change Wi-Fi network 'MyHome': tx-power → automatic power"},
	}
	at := time.Date(2026, 9, 24, 8, 0, 0, 0, time.UTC)
	if err := m.updateLeftoversAlarm(ctx, at, nil, rows); err != nil {
		t.Fatal(err)
	}
	alarms := leftoverAlarms(t, st)
	if len(alarms) != 1 {
		t.Fatalf("%d alarms, want 1", len(alarms))
	}
	var payload map[string]string
	if err := json.Unmarshal(alarms[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"count": "4", "summary": "Change allow replies to the router rule: " +
		"connection-state → established,related,untracked; Change block unwanted Internet traffic rule: " +
		"turn on; Change protection rule 'No TikTok for kids': time → at any time"}
	if diff := cmp.Diff(want, payload); diff != "" {
		t.Errorf("payload (-want +got):\n%s", diff)
	}
	if !alarms[0].At.Equal(at) {
		t.Errorf("raised at %v, want the check's time %v", alarms[0].At, at)
	}
}

// A check that lists leftovers raises one unfinished_changes alarm, through
// the "alarms" event that takes every Manager alarm to a phone, and a check
// that lists the same leftovers again raises nothing more. The check after an
// apply finds the version not older any more, which counts as no leftovers
// (M5b spec §6.4): it closes the alarm and says so on the timeline, once.
func TestTheLeftoversAlarmIsRaisedOnceAndClosedByTheApply(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, true)
	at := time.Date(2026, 9, 24, 8, 0, 0, 0, time.UTC)
	m.cfg.Now = func() time.Time { return at }
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Leftovers.List(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatalf("%d leftovers, %v; want 3", len(rows), err)
	}
	alarms := leftoverAlarms(t, st)
	if len(alarms) != 1 || alarms[0].State != "new" {
		t.Fatalf("alarms = %+v, want one, open", alarms)
	}
	raised := alarms[0]
	if raised.DedupeKey != leftoversHash(rows) {
		t.Errorf("dedupe key %q, want the leftovers' hash %q", raised.DedupeKey, leftoversHash(rows))
	}
	if !raised.At.Equal(at) {
		t.Errorf("raised at %v, want the check's time %v", raised.At, at)
	}
	if ev, ok := firstEvent(t, m, "alarms").Data.(store.Alarm); !ok || ev.ID != raised.ID {
		t.Errorf("the alarms event carries %+v, want the unfinished_changes alarm %d", ev, raised.ID)
	}
	for _, b := range []string{`\u001f`, "aw:not-set", "!time"} {
		if strings.Contains(string(raised.Payload), b) {
			t.Errorf("the alarm carries %q: %s", b, raised.Payload)
		}
	}
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if alarms := leftoverAlarms(t, st); len(alarms) != 1 || alarms[0].State != "new" {
		t.Fatalf("after the same leftovers again: %+v, want the one alarm, still open", alarms)
	}
	if _, err := m.Reassert(ctx, "ajay", false); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	if m.currentIsOlder(ctx) {
		t.Fatal("the applied version is older, so nothing below is the not-older path")
	}
	if alarms := leftoverAlarms(t, st); len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Errorf("after the apply: %+v, want the alarm closed", alarms)
	}
	want := []string{`{"hash":"` + raised.DedupeKey + `"}`}
	if diff := cmp.Diff(want, clearedEvents(t, st)); diff != "" {
		t.Errorf("unfinished_changes_cleared events (-want +got):\n%s", diff)
	}
	// Nothing before and nothing now: nothing closes, and nothing is said.
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, clearedEvents(t, st)); diff != "" {
		t.Errorf("after a check with nothing to finish (-want +got):\n%s", diff)
	}
}

// A changed set of leftovers closes the alarm for the old set and raises one
// for the new (M5b spec §6.4). The household finishing the last of them by
// hand empties the set while the version is still older, and that closes the
// alarm too.
func TestAChangedSetOfLeftoversRaisesTheAlarmAgain(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, false)
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	first := leftoverAlarms(t, st)
	if len(first) != 1 {
		t.Fatalf("%d alarms, want 1", len(first))
	}
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:drop", "disabled", "no")
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	alarms := leftoverAlarms(t, st)
	if len(alarms) != 2 {
		t.Fatalf("%d alarms after the set changed, want 2", len(alarms))
	}
	if alarms[1].ID != first[0].ID || alarms[1].State != "acknowledged" {
		t.Errorf("the first alarm is %+v, want it closed", alarms[1])
	}
	if alarms[0].State != "new" || !strings.Contains(string(alarms[0].Payload), `"count":"1"`) {
		t.Errorf("the second alarm is %+v, want it open, for one change", alarms[0])
	}
	if got := clearedEvents(t, st); len(got) != 0 {
		t.Errorf("unfinished_changes_cleared events %v, want none: the set changed, it did not empty", got)
	}
	delete(routerRow(f, "ip/firewall/filter", "aw:rule:no-tiktok-kids"), "time")
	if rep, err := m.CheckDrift(ctx); err != nil || len(rep.Leftovers) != 0 {
		t.Fatalf("after the last one by hand: %+v, %v; want no leftovers", rep.Leftovers, err)
	}
	if !m.currentIsOlder(ctx) {
		t.Fatal("the version is not older, so nothing below is the hand-finished path")
	}
	if alarms := leftoverAlarms(t, st); len(alarms) != 2 || alarms[0].State != "acknowledged" {
		t.Errorf("after the last one by hand: %+v, want both alarms closed", alarms)
	}
	want := []string{`{"hash":"` + alarms[0].DedupeKey + `"}`}
	if diff := cmp.Diff(want, clearedEvents(t, st)); diff != "" {
		t.Errorf("unfinished_changes_cleared events (-want +got):\n%s", diff)
	}
}

// brokenReads is a router that stops answering after its first left reads,
// part of the way through a check. With left at 0 it never answers at all.
type brokenReads struct {
	routeros.Client
	left int
}

func (b *brokenReads) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if b.left == 0 {
		return nil, errors.New("dial tcp 192.168.88.1:443: connect: no route to host")
	}
	b.left--
	return b.Client.Print(ctx, path, opts)
}

// Review Focus 4: a check that fails while leftovers are listed leaves the
// list and its alarm exactly as they were, and so does a check whose pass
// could not run. Neither is read as "no leftovers": the alarm stays open,
// and no unfinished_changes_cleared event is appended.
func TestACheckThatFailsLeavesTheLeftoversAndTheirAlarm(t *testing.T) {
	for _, c := range []struct {
		name    string
		reads   int // how many reads answer; -1 is all of them
		broken  bool
		wantErr bool
	}{
		{"the router does not answer", 0, false, true},
		{"a read fails part of the way", 5, false, true},
		{"the version no longer renders", -1, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := adoptedManager(t)
			v := storeOlderVersion(t, st, f, true)
			if _, err := m.CheckDrift(ctx); err != nil {
				t.Fatal(err)
			}
			before, err := st.Leftovers.List(ctx)
			if err != nil || len(before) != 3 {
				t.Fatalf("before: %d leftovers, %v; want 3", len(before), err)
			}
			if alarms := leftoverAlarms(t, st); len(alarms) != 1 || alarms[0].State != "new" {
				t.Fatalf("before: alarms %+v, want one, open", alarms)
			}
			reads := &brokenReads{Client: f, left: c.reads}
			if c.reads >= 0 {
				m.cfg.Client = func() (routeros.Client, error) { return reads, nil }
			}
			if c.broken {
				doc, err := intent.Load(v.Intent)
				if err != nil {
					t.Fatal(err)
				}
				doc.Router.Hardware.Ports = nil
				raw, err := doc.CanonicalJSON()
				if err != nil {
					t.Fatal(err)
				}
				storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Intent = raw })
			}
			if _, err := m.CheckDrift(ctx); (err != nil) != c.wantErr {
				t.Errorf("the check's error = %v, want an error %v", err, c.wantErr)
			}
			if c.reads > 0 && reads.left != 0 {
				t.Errorf("%d reads left unmade: the check never got that far", reads.left)
			}
			after, err := st.Leftovers.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("the leftovers changed (-before +after):\n%s", diff)
			}
			if alarms := leftoverAlarms(t, st); len(alarms) != 1 || alarms[0].State != "new" {
				t.Errorf("after: alarms %+v, want the one alarm, still open", alarms)
			}
			if got := clearedEvents(t, st); len(got) != 0 {
				t.Errorf("unfinished_changes_cleared events %v, want none", got)
			}
		})
	}
}

// Finish these changes (M5b spec §6.5): Finish drafts the current version's
// own choices, as Put back does, for the household to review and apply.

// Finish drafts the current version's own choices under the source
// "finish". The review lists every earlier change that is unfinished, and
// puts back the drift found at the same time, as Put back's does. Applying
// it finishes them: the next check finds none, the alarm closes, and an
// addition someone made by hand is kept. Review Focus 3 ends here: the rule
// switched off by hand before the upgrade is in the review, and the apply
// switches it back on.
func TestFinishDraftsTheCurrentVersionForReview(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	cur := storeOlderVersion(t, st, f, true)
	winboxEdit(f)
	handEdit(t, f, "ip/firewall/filter", "aw:fw:in:icmp", "action", "drop")
	at := time.Date(2026, 9, 24, 8, 0, 0, 0, time.UTC)
	m.cfg.Now = func() time.Time { return at }
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Leftovers) != 3 || len(rep.Items) != 2 {
		t.Fatalf("%d leftovers and %d drift items, want 3 and 2", len(rep.Leftovers), len(rep.Items))
	}
	info, err := m.Finish(ctx, "ajay")
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "finish" || info.User != "ajay" || info.BaseVersion != cur.ID || !info.At.Equal(at) {
		t.Errorf("draft = %+v, want source finish, by ajay, on version %d, at %v", info, cur.ID, at)
	}
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("no draft stored: %v", err)
	}
	if !bytes.Equal(d.Intent, cur.Intent) {
		t.Errorf("the draft holds another document:\n%s\nwant the current version's own:\n%s", d.Intent, cur.Intent)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range p.Lines {
		lines = append(lines, l.Text)
	}
	want := []string{
		"Change allow replies to the router rule: connection-state → established,related,untracked",
		"Change allow network diagnostics rule: action → accept",
		"Change block unwanted Internet traffic rule: turn on",
		"Change protection rule 'No TikTok for kids': time → at any time",
	}
	if diff := cmp.Diff(want, lines); diff != "" {
		t.Errorf("the review (-want +got):\n%s", diff)
	}
	applyDraft(t, m)
	if v, _, _ := st.Versions.Current(ctx); v.Source != "finish" {
		t.Errorf("current version source = %q, want finish", v.Source)
	}
	rep, err = m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Leftovers) != 0 {
		t.Errorf("after the apply: leftovers %+v, want none", rep.Leftovers)
	}
	// Every row holds what the version states, so the diagnostics rule and
	// the rule switched off by hand are back. The addition is still there.
	if len(rep.Items) != 1 || rep.Items[0].Kind != DriftUntagged {
		t.Errorf("after the apply: drift %+v, want only the addition, kept", rep.Items)
	}
	if alarms := leftoverAlarms(t, st); len(alarms) != 1 || alarms[0].State != "acknowledged" {
		t.Errorf("after the apply: alarms %+v, want the one alarm, closed", alarms)
	}
}

// Finish refuses while a change is waiting for review (M5b spec §6.5): it
// would overwrite it. The waiting change is left exactly as it was, and so is
// Put back's choice to remove additions.
func TestFinishRefusesWhileAChangeIsWaiting(t *testing.T) {
	for _, c := range []struct {
		name string
		wait func(context.Context, *Manager) error
		flag string // draft.remove_additions while it waits
	}{
		{"Put back, removing additions", func(ctx context.Context, m *Manager) error {
			_, err := m.Reassert(ctx, "bea", true)
			return err
		}, "1"},
		{"a rule change", func(ctx context.Context, m *Manager) error {
			_, _, err := m.PatchRules(ctx, "bea", RulesPatch{
				Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(false)}})
			return err
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := adoptedManager(t)
			storeOlderVersion(t, st, f, true)
			if _, err := m.CheckDrift(ctx); err != nil {
				t.Fatal(err)
			}
			if err := c.wait(ctx, m); err != nil {
				t.Fatal(err)
			}
			before, _, err := st.Drafts.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got, _, _ := st.Settings.Get(ctx, SettingRemoveAdditions); got != c.flag {
				t.Fatalf("remove additions = %q before Finish, want %q", got, c.flag)
			}
			if _, err := m.Finish(ctx, "ajay"); !errors.Is(err, ErrDraftPending) {
				t.Fatalf("Finish with a change waiting = %v, want ErrDraftPending", err)
			}
			after, ok, err := st.Drafts.Get(ctx)
			if err != nil || !ok {
				t.Fatalf("the waiting change is gone: %v", err)
			}
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("the waiting change changed (-before +after):\n%s", diff)
			}
			if got, _, _ := st.Settings.Get(ctx, SettingRemoveAdditions); got != c.flag {
				t.Errorf("remove additions = %q after Finish, want %q as before", got, c.flag)
			}
		})
	}
}

// Finish has Put back's gate (M5b spec §6.5): an apply freezes the draft,
// and a list sync does not (P40). The gate comes before the check for a
// waiting change. During an apply the applied draft is still stored, and the
// household must hear that a change is being applied, not that one is
// waiting for review.
func TestFinishIsRefusedDuringAnApplyButNotDuringASync(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	storeOlderVersion(t, st, f, true)
	for _, waiting := range []bool{false, true} {
		if waiting {
			if _, err := m.Reassert(ctx, "ajay", false); err != nil {
				t.Fatal(err)
			}
		}
		release, err := m.HoldApply("applying a change")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Finish(ctx, "ajay"); !errors.Is(err, ErrApplyInProgress) {
			t.Errorf("Finish during an apply, a change waiting %v = %v, want ErrApplyInProgress", waiting, err)
		}
		release(Result{OK: true})
	}
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}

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
	info, err := m.Finish(ctx, "ajay")
	if err != nil {
		t.Fatalf("Finish during a sync = %v, want it to work (P40)", err)
	}
	if info.Source != "finish" {
		t.Fatalf("draft = %+v, want source finish", info)
	}
	close(done)
	<-synced
}

// The pass only looks (M5c spec §5.4, B2). With recorded inputs it reads the
// two passwords and nothing else, so it writes no setting. paramsFor would
// generate a missing admin password and store it; after the pass and the
// startup check the password is still missing, and both still ran.
func TestTheLeftoversPassWritesNoSetting(t *testing.T) {
	ctx := context.Background()
	m, st, f := adoptedManager(t)
	v := storeOlderVersion(t, st, f, true)
	if err := st.Settings.Delete(ctx, SettingAdminPassword); err != nil {
		t.Fatal(err)
	}
	rows, ok := m.leftoversOf(ctx, v, readLive(t, f))
	if !ok || len(rows) != 3 {
		t.Fatalf("the pass: %d leftovers, ok %v; want 3, ok", len(rows), ok)
	}
	if !m.currentIsOlder(ctx) {
		t.Fatal("the startup check: not older; want older")
	}
	if _, found, err := st.Settings.Get(ctx, SettingAdminPassword); err != nil || found {
		t.Fatalf("after the pass an admin password is stored (found %v, %v); the pass must write nothing", found, err)
	}
}

// unreadableFeeds is a lists service whose store read fails, as a transient
// store error does during the daily check (M5b final review, M4).
type unreadableFeeds struct{ stubFeeds }

func (*unreadableFeeds) Rows(context.Context) ([]store.Feed, error) {
	return nil, errors.New("database is locked")
}

// With recorded inputs, nothing but the two passwords can stop the pass (M5c
// spec §5.4, B2): not a host address that is missing, and not lists that
// cannot be read. paramsFor needs both, and the pass never calls it.
func TestTheLeftoversPassNeedsOnlyThePasswords(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(t *testing.T, m *Manager, st *store.Store)
	}{
		{"no host address recorded", func(t *testing.T, _ *Manager, st *store.Store) {
			if err := st.Settings.Delete(context.Background(), SettingHostIP); err != nil {
				t.Fatal(err)
			}
		}},
		{"the lists cannot be read", func(_ *testing.T, m *Manager, _ *store.Store) {
			m.cfg.Feeds = &unreadableFeeds{}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := adoptedManager(t)
			v := storeOlderVersion(t, st, f, true)
			c.spoil(t, m, st)
			logs := captureSlog(t)
			rows, ok := m.leftoversOf(ctx, v, readLive(t, f))
			if !ok || len(rows) != 3 {
				t.Fatalf("the pass: %d leftovers, ok %v; want 3, ok (log %q)", len(rows), ok, logs.String())
			}
			if !m.currentIsOlder(ctx) {
				t.Fatal("the startup check: not older; want older")
			}
		})
	}
}

// unsealed stores key's value as plain text, which GetSecret cannot open.
func unsealed(t *testing.T, st *store.Store, key string) {
	t.Helper()
	if err := st.Settings.Set(context.Background(), key, "not sealed"); err != nil {
		t.Fatal(err)
	}
}

// When the pass cannot run, its log names the step that failed (M5c spec
// §5.4, B2), and no other: it used to say the current version no longer
// renders, whatever had failed. One row per step: the version's own three
// records, the two passwords with recorded inputs, today's inputs without
// them, and the render itself. Each is skipped, as a pass that cannot run
// always was.
func TestTheLeftoversPassLogsTheStepThatFailed(t *testing.T) {
	unreadable := []byte("key: [unterminated")
	for _, c := range []struct {
		step  string
		spoil func(t *testing.T, st *store.Store, v store.Version) store.Version
	}{
		{"the version's choices could not be read", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			return storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Intent = unreadable })
		}},
		{"the configuration the version stored could not be read", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			return storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Rendered = unreadable })
		}},
		{"the version's recorded inputs could not be read", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			return storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Inputs = unreadable })
		}},
		{"the router password could not be read", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			unsealed(t, st, SettingRouterPassword)
			return v
		}},
		{"the admin password could not be read", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			unsealed(t, st, SettingAdminPassword)
			return v
		}},
		{"today's inputs could not be read", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			if err := st.Settings.Delete(context.Background(), SettingHostIP); err != nil {
				t.Fatal(err)
			}
			return storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Inputs = nil })
		}},
		{"the version no longer renders", func(t *testing.T, st *store.Store, v store.Version) store.Version {
			doc, err := intent.Load(v.Intent)
			if err != nil {
				t.Fatal(err)
			}
			doc.Router.Hardware.Ports = nil
			raw, err := doc.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			return storeVersionLike(t, st, v, func(nv *store.NewVersion) { nv.Intent = raw })
		}},
	} {
		t.Run(c.step, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := adoptedManager(t)
			v := c.spoil(t, st, currentVersion(t, st, "adopt"))
			logs := captureSlog(t)
			if _, ok := m.leftoversOf(ctx, v, readLive(t, f)); ok {
				t.Fatal("the pass ran; want it skipped")
			}
			if !strings.Contains(logs.String(), "earlier changes were not looked for") ||
				!strings.Contains(logs.String(), c.step) {
				t.Errorf("log = %q, want the skipped pass and the step %q", logs.String(), c.step)
			}
			if c.step != "the version no longer renders" && strings.Contains(logs.String(), "no longer renders") {
				t.Errorf("log = %q, which blames the render for a failure at the step %q", logs.String(), c.step)
			}
		})
	}
}
