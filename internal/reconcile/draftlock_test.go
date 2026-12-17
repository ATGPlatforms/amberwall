package reconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// raceSave lands second inside first's window: between first's read of the
// pending change and its write (M5c spec §5.5 and §6.2). first stops at the
// top of putDraft, where draftWriteBlock holds it. If first holds the draft
// lock there, second runs until it is about to wait for that lock
// (draftLockHook). If not, second runs to its end. Then first is let go and
// both finish. Nothing sleeps, so every run takes the same path.
func raceSave(t *testing.T, m *Manager, first, second func() error) (error, error) {
	t.Helper()
	reached, release := make(chan struct{}), make(chan struct{})
	opened := 0
	m.draftWriteBlock = func() {
		opened++
		close(reached)
		<-release
	}
	firstErr := make(chan error, 1)
	go func() { firstErr <- first() }()
	select {
	case <-reached:
	case err := <-firstErr:
		t.Fatalf("the first save ended before it wrote anything: %v", err)
	}
	held := !m.draftMu.TryLock()
	if !held {
		m.draftMu.Unlock()
	}
	waiting := make(chan struct{}, 1)
	if held {
		m.draftLockHook = func() {
			select {
			case waiting <- struct{}{}:
			default:
			}
		}
	}
	secondErr := make(chan error, 1)
	go func() { secondErr <- second() }()
	var err2 error
	secondDone := false
	select {
	case <-waiting:
	case err2 = <-secondErr:
		secondDone = true
	}
	close(release)
	err1 := <-firstErr
	if !secondDone {
		err2 = <-secondErr
	}
	m.draftLockHook = nil
	if opened != 1 {
		t.Fatalf("the first save's window opened %d times, want once", opened)
	}
	return err1, err2
}

// raceDomain is what the second save in every race adds: a blocked domain
// on the Protect screen, a save that builds on whatever the pending change
// holds.
const raceDomain = "race.example.com"

func saveRaceDomain(m *Manager) func() error {
	return func() error {
		_, err := m.PatchProtect(context.Background(), "bea", ProtectPatch{
			BlockedDomain: &DomainPatch{Domain: raceDomain}})
		return err
	}
}

func blocks(doc intent.Document, domain string) bool {
	return slices.ContainsFunc(doc.DNS.BlockedDomains, func(d intent.DomainRef) bool { return d.Domain == domain })
}

// draftWriter is one of spec §5.5's draft writers, set up and ready to save.
type draftWriter struct {
	name string
	// start builds a manager with the writer's starting point in place, and
	// returns it with the save itself.
	start func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error)
	// saved reports whether a pending change carries this writer's save.
	saved func(doc intent.Document) bool
	// reads is the router call the save must be seen making, for a writer
	// that reads the router on its way; "" for one that reads nothing.
	reads string
}

// draftWriters is every draft writer spec §5.5 names, each starting from a
// managed router with a pending change unless its row says otherwise.
func draftWriters() []draftWriter {
	ctx := context.Background()
	return []draftWriter{
		{name: "PUT draft",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				doc := loadDoc(t, "hap-ax3-home.yaml")
				doc.Networks[0].DHCP.LeaseTime = "8h"
				yaml, err := doc.YAML()
				if err != nil {
					t.Fatal(err)
				}
				return m, st, f, func() error {
					_, err := m.PutDraft(ctx, "ajay", string(yaml))
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.Networks[0].DHCP.LeaseTime == "8h" }},
		{name: "the Network screen",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				return m, st, f, func() error {
					_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{Network: &NetworkEdit{
						Key: "main", Name: strptr("Home race")}})
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.Networks[0].Name == "Home race" }},
		{name: "the Rules screen",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				return m, st, f, func() error {
					_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
						Name:   strptr("Race rule"),
						Target: &TargetPatch{Type: "domain", Value: "games.example.com"}}})
					return err
				}
			},
			saved: func(d intent.Document) bool {
				return slices.ContainsFunc(d.Rules, func(r intent.Rule) bool { return r.Name == "Race rule" })
			}},
		{name: "the Rules screen, with a device to address", reads: "print ip/dhcp-server/lease",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				dev := storeDevice(t, st, "AA:BB:CC:DD:EE:02", "Tim's laptop", nil)
				return m, st, f, func() error {
					_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
						Key: "no-telnet", Scope: &ScopePatch{Type: "device", DeviceID: &dev.ID}}})
					return err
				}
			},
			saved: func(d intent.Document) bool {
				i := slices.IndexFunc(d.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })
				dev := d.Device("tim-s-laptop")
				return i >= 0 && d.Rules[i].Scope.Type == "device" && dev != nil && dev.ReservedIP != ""
			}},
		{name: "the Bedtime card, with a device to address", reads: "print ip/dhcp-server/lease",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				// The fixture's kids group, which no-tiktok-kids scopes: the
				// bedtime files the device under it, and so has to address it.
				grp, err := st.Groups.Create(ctx, "Kids", "wifi")
				if err != nil {
					t.Fatal(err)
				}
				dev := storeDevice(t, st, "AA:BB:CC:00:00:0E", "Tim's tablet", &grp.ID)
				return m, st, f, func() error {
					_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Schedule: &SchedulePatch{
						DeviceID: dev.ID, Weekdays: strptr("06:30-19:30")}})
					return err
				}
			},
			saved: func(d intent.Document) bool {
				dev := d.Device("tim-s-tablet")
				return dev != nil && dev.Schedule != nil && dev.ReservedIP != ""
			}},
		{name: "the Protect screen",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				return m, st, f, func() error {
					_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{
						AllowedDomain: &DomainPatch{Domain: "school.example.org"}})
					return err
				}
			},
			saved: func(d intent.Document) bool {
				return slices.ContainsFunc(d.DNS.AllowedDomains, func(r intent.DomainRef) bool { return r.Domain == "school.example.org" })
			}},
		{name: "remote access on",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				if err := m.DeleteDraft(ctx); err != nil {
					t.Fatal(err)
				}
				parkDoc(t, m, vpnOffDoc(t))
				return m, st, f, func() error {
					_, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{
						EndpointMode: "manual", EndpointHost: "home.example.net"})
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.VPN.WireGuard.Enabled }},
		{name: "remote access off",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				return m, st, f, func() error {
					_, err := m.DisableVPN(ctx, "ajay")
					return err
				}
			},
			saved: func(d intent.Document) bool { return !d.VPN.WireGuard.Enabled }},
		{name: "the audit fix",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				putWorkingDoc(t, m, func(d *intent.Document) { d.Wifi.SSIDs[0].Security = "wpa2" })
				return m, st, f, func() error {
					_, err := m.applyFix(ctx, "ajay", "wifi-security")
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.Wifi.SSIDs[0].Security == "wpa2-wpa3" }},
		{name: "Rollback",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				doc := loadDoc(t, "hap-ax3-home.yaml")
				doc.Networks[1].DHCP.LeaseTime = "2h"
				id := storeVersionFromDoc(ctx, t, m, st, "network", doc)
				return m, st, f, func() error {
					_, _, err := m.Rollback(ctx, "ajay", id)
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.Networks[1].DHCP.LeaseTime == "2h" }},
		{name: "Put back",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				return m, st, f, func() error {
					_, err := m.Reassert(ctx, "ajay", false)
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.Networks[0].DHCP.LeaseTime == "1d" }},
		{name: "Finish",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				m, st, f := managedManager(t)
				// Finish refuses while a change is pending, so it starts
				// from none: its check passes, then the race parks one.
				if err := m.DeleteDraft(ctx); err != nil {
					t.Fatal(err)
				}
				return m, st, f, func() error {
					_, err := m.Finish(ctx, "ajay")
					return err
				}
			},
			saved: func(d intent.Document) bool { return d.Networks[0].DHCP.LeaseTime == "1d" }},
		{name: "Adopt's converge draft", reads: "print ",
			start: func(t *testing.T) (*Manager, *store.Store, *routeros.Fake, func() error) {
				f := fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml"))
				m, st := testManager(t, f)
				adopt := func(lease string) func() error {
					doc := loadDoc(t, "hap-ax3-home.yaml")
					doc.Networks[0].DHCP.LeaseTime = lease
					yaml, err := doc.YAML()
					if err != nil {
						t.Fatal(err)
					}
					req := adoptRequest(t, "hap-ax3-home.yaml")
					req.Intent = string(yaml)
					return func() error {
						res, err := m.Adopt(ctx, "ajay", req)
						if err == nil && res.Preview == nil {
							return errors.New("the adoption parked no converge draft")
						}
						return err
					}
				}
				// A first adoption parks a converge draft for the race's
				// second save to build on.
				if err := adopt("12h")(); err != nil {
					t.Fatal(err)
				}
				return m, st, f, adopt("6h")
			},
			saved: func(d intent.Document) bool { return d.Networks[0].DHCP.LeaseTime == "6h" }},
	}
}

// TestTwoSavesAtOnceBuildOnEachOther is the save race (M5c spec §5.5, §6.2):
// every draft writer, caught between its read and its write while a second
// save lands. Without the draft lock the second save lands in that window and
// the first writes over it, so a household's save silently disappears. With
// it the second waits and builds on the first. Finish's row is FR-8(1): its
// pending-change check passes, a change is parked, and Finish used to
// overwrite it.
func TestTwoSavesAtOnceBuildOnEachOther(t *testing.T) {
	visited := 0
	for _, w := range draftWriters() {
		t.Run(w.name, func(t *testing.T) {
			m, st, _, save := w.start(t)
			err1, err2 := raceSave(t, m, save, saveRaceDomain(m))
			if err1 != nil || err2 != nil {
				t.Fatalf("the saves = %v, %v", err1, err2)
			}
			doc := parkedDoc(t, st)
			if !w.saved(doc) {
				t.Errorf("the pending change does not carry this save")
			}
			if !blocks(doc, raceDomain) {
				t.Errorf("the save that landed while this one was writing was lost: blocked domains = %+v",
					doc.DNS.BlockedDomains)
			}
			visited++
		})
	}
	if visited < 13 {
		t.Fatalf("visited %d draft writers, want all 13 that spec §5.5 names", visited)
	}
}

// TestADiscardWaitsForASaveInFlight is ⚑5's discard against a writer: a
// discard pressed while a save is between its read and its write waits for
// the save, then discards it. Without the lock the discard lands first and
// the save writes the discarded change straight back, with its own on top.
func TestADiscardWaitsForASaveInFlight(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	err1, err2 := raceSave(t, m, saveRaceDomain(m), func() error { return m.DeleteDraft(ctx) })
	if err1 != nil || err2 != nil {
		t.Fatalf("the save and the discard = %v, %v", err1, err2)
	}
	if _, ok, err := st.Drafts.Get(ctx); err != nil {
		t.Fatal(err)
	} else if ok {
		doc := parkedDoc(t, st)
		t.Errorf("the discarded change came back, from the save in flight: lease time %q, blocked domains %+v",
			doc.Networks[0].DHCP.LeaseTime, doc.DNS.BlockedDomains)
	}
}

// lockWatch is a router client that notes, for every call, whether the draft
// lock was held at that moment (M5c R6). It asks with TryLock, so it never
// waits: a call made while the lock is free takes it for an instant and gives
// it straight back.
type lockWatch struct {
	routeros.Client
	m     *Manager
	mu    sync.Mutex
	calls []string
	held  []string
}

func (w *lockWatch) note(call string) {
	held := !w.m.draftMu.TryLock()
	if !held {
		w.m.draftMu.Unlock()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, call)
	if held {
		w.held = append(w.held, call)
	}
}

func (w *lockWatch) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	w.note("print " + path)
	return w.Client.Print(ctx, path, opts)
}

func (w *lockWatch) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	w.note("add " + path)
	return w.Client.Add(ctx, path, props)
}

func (w *lockWatch) Set(ctx context.Context, path, id string, props map[string]string) error {
	w.note("set " + path)
	return w.Client.Set(ctx, path, id, props)
}

func (w *lockWatch) Remove(ctx context.Context, path, id string) error {
	w.note("remove " + path)
	return w.Client.Remove(ctx, path, id)
}

func (w *lockWatch) Move(ctx context.Context, path, id, before string) error {
	w.note("move " + path)
	return w.Client.Move(ctx, path, id, before)
}

func (w *lockWatch) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	w.note("command " + path)
	return w.Client.Command(ctx, path, args)
}

// watchRouter puts a lockWatch between m and its router.
func watchRouter(m *Manager, c routeros.Client) *lockWatch {
	w := &lockWatch{Client: c, m: m}
	m.cfg.Client = func() (routeros.Client, error) { return w, nil }
	return w
}

// TestNoDraftWriterReadsTheRouterUnderTheDraftLock is R6's first half: the
// draft lock is held across store reads and writes only. Every writer saves,
// and then discards, through a router client that notes whether the lock was
// held at each call. The writers that read the router on their way must be
// seen reading it, or the row proves nothing.
func TestNoDraftWriterReadsTheRouterUnderTheDraftLock(t *testing.T) {
	ctx := context.Background()
	visited := 0
	for _, dw := range draftWriters() {
		t.Run(dw.name, func(t *testing.T) {
			m, _, f, save := dw.start(t)
			w := watchRouter(m, f)
			taken := 0
			m.draftLockHook = func() { taken++ }
			if err := save(); err != nil {
				t.Fatal(err)
			}
			if taken == 0 {
				t.Fatal("the save never took the draft lock")
			}
			saved := taken
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			if taken == saved {
				t.Fatal("the discard never took the draft lock")
			}
			if len(w.held) > 0 {
				t.Errorf("the router was read under the draft lock: %q", w.held)
			}
			if dw.reads != "" && !slices.ContainsFunc(w.calls, func(c string) bool { return strings.HasPrefix(c, dw.reads) }) {
				t.Errorf("the save never made the router call %q it reads on its way: %q", dw.reads, w.calls)
			}
			visited++
		})
	}
	if visited < 13 {
		t.Fatalf("visited %d draft writers, want all 13 that spec §5.5 names", visited)
	}
}

// TestTheDraftLockIsTakenBeforeTheApplyLock is R6's second half: one order,
// the draft lock and then m.mu, never the other way round, or a writer and
// an apply could each hold one lock and wait for the other for ever. Each
// time the draft lock is about to be taken, the hook asks whether m.mu is
// already held. Nothing else runs in these tests, so a TryLock that fails
// means the goroutine taking the draft lock holds m.mu itself.
func TestTheDraftLockIsTakenBeforeTheApplyLock(t *testing.T) {
	ctx := context.Background()
	visited := 0
	for _, dw := range draftWriters() {
		t.Run(dw.name, func(t *testing.T) {
			m, _, _, save := dw.start(t)
			taken, inverted := 0, 0
			m.draftLockHook = func() {
				taken++
				if !m.mu.TryLock() {
					inverted++
					return
				}
				m.mu.Unlock()
			}
			if err := save(); err != nil {
				t.Fatal(err)
			}
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			if taken < 2 {
				t.Fatalf("the draft lock was taken %d times, want the save's and the discard's", taken)
			}
			if inverted > 0 {
				t.Errorf("the draft lock was taken %d times with m.mu already held", inverted)
			}
			visited++
		})
	}
	if visited < 13 {
		t.Fatalf("visited %d draft writers, want all 13 that spec §5.5 names", visited)
	}
}
