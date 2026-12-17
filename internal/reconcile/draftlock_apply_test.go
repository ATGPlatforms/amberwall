package reconcile

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// applyEnds returns a channel that closes when the next apply has finished:
// runApply defers ApplyFinished, which runs once finishApply has recorded and
// published the outcome. Call it only while no apply is running.
func applyEnds(m *Manager) <-chan struct{} {
	ends := make(chan struct{})
	var once sync.Once
	m.cfg.ApplyFinished = func() { once.Do(func() { close(ends) }) }
	return ends
}

// kidsIPad is the fixture's device, as the device page sends it.
var kidsIPad = store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"}

func pauseKidsIPad(m *Manager) func() error {
	until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
	return func() error {
		return m.SetPause(context.Background(), "ajay", PauseRequest{Kind: "device", Device: kidsIPad, Until: &until})
	}
}

func kidsIPadPaused(doc intent.Document) bool {
	d := doc.Device("kids-ipad")
	return d != nil && d.Paused
}

func hasPeer(doc intent.Document, match func(intent.Peer) bool) bool {
	return slices.ContainsFunc(doc.VPN.WireGuard.Peers, match)
}

// instantChange is one of spec §5.5's instant changes, set up and ready to
// start.
type instantChange struct {
	name string
	// start builds a manager with the change's starting point in place, and
	// returns it with the change. A pause or a resume returns once its apply
	// is under way; a peer's returns once its apply has finished.
	start func(t *testing.T) (*Manager, *store.Store, func() error)
	// flipped reports whether a pending change carries the change.
	flipped func(doc intent.Document) bool
}

// instantChanges is every instant change spec §5.5 names. Each starts from a
// managed router with a pending change for its flip to land in, unless its
// row says otherwise.
func instantChanges() []instantChange {
	ctx := context.Background()
	// paused is a managed router with Kids iPad paused until 12:30, in the
	// current version and in the pending change. Like the rest of this file,
	// it waits for the pause's apply through ApplyFinished, with no deadline,
	// rather than through waitForApply's polling, which gives up after thirty
	// seconds. After it, waitForApply waits only for Running to clear, which
	// runApply does just after ApplyFinished.
	paused := func(t *testing.T) (*Manager, *store.Store) {
		m, st, _ := managedManager(t)
		instantApply(t, m)
		ends := applyEnds(m)
		if err := pauseKidsIPad(m)(); err != nil {
			t.Fatal(err)
		}
		<-ends
		if state := waitForApply(t, m); !state.Result.OK {
			t.Fatalf("the pause = %+v", state.Result)
		}
		return m, st
	}
	// withVPN is a managed router with remote access on and a pending change.
	withVPN := func(t *testing.T) (*Manager, *store.Store) {
		m, st, _ := vpnManager(t, nil, nil)
		instantApply(t, m)
		doc := currentDocOf(t, st)
		doc.Networks[0].DHCP.LeaseTime = "12h"
		parkDoc(t, m, &doc)
		return m, st
	}
	resumed := func(doc intent.Document) bool { return !kidsIPadPaused(doc) }
	return []instantChange{
		{name: "a pause",
			start: func(t *testing.T) (*Manager, *store.Store, func() error) {
				m, st, _ := managedManager(t)
				instantApply(t, m)
				return m, st, pauseKidsIPad(m)
			},
			flipped: kidsIPadPaused},
		{name: "a pause, with no pending change",
			start: func(t *testing.T) (*Manager, *store.Store, func() error) {
				m, st, _ := managedManager(t)
				instantApply(t, m)
				if err := m.DeleteDraft(ctx); err != nil {
					t.Fatal(err)
				}
				return m, st, pauseKidsIPad(m)
			},
			flipped: kidsIPadPaused},
		{name: "a resume",
			start: func(t *testing.T) (*Manager, *store.Store, func() error) {
				m, st := paused(t)
				return m, st, func() error { return m.ClearPause(ctx, "ajay", "device", "kids-ipad") }
			},
			flipped: resumed},
		{name: "a pause whose time is up",
			start: func(t *testing.T) (*Manager, *store.Store, func() error) {
				m, st := paused(t)
				return m, st, func() error { return m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 31, 0, 0, time.UTC)) }
			},
			flipped: resumed},
		{name: "a remote-access peer added",
			start: func(t *testing.T) (*Manager, *store.Store, func() error) {
				m, st := withVPN(t)
				return m, st, func() error {
					_, err := m.AddPeer(ctx, "ajay", "Race phone", false)
					return err
				}
			},
			flipped: func(doc intent.Document) bool {
				return hasPeer(doc, func(p intent.Peer) bool { return p.Name == "Race phone" })
			}},
		{name: "a remote-access peer removed",
			start: func(t *testing.T) (*Manager, *store.Store, func() error) {
				m, st := withVPN(t)
				return m, st, func() error { return m.RemovePeer(ctx, "ajay", "ajay-phone") }
			},
			flipped: func(doc intent.Document) bool {
				return !hasPeer(doc, func(p intent.Peer) bool { return p.Key == "ajay-phone" })
			}},
	}
}

// TestAnInstantChangeAndASaveBuildOnEachOther is the save race against an
// instant change (M5c spec §5.5, §6.2: a writer and a flip). A save passed
// its busy check before the change began, and it is between its read and its
// write when the change's flip comes. Without the draft lock the flip lands
// in that window and the save writes over it, so the pending change no longer
// carries the change, and applying it later would undo it. With the lock the
// flip waits for the save and builds on it.
func TestAnInstantChangeAndASaveBuildOnEachOther(t *testing.T) {
	visited := 0
	for _, ic := range instantChanges() {
		t.Run(ic.name, func(t *testing.T) {
			m, st, change := ic.start(t)
			ends := applyEnds(m)
			err1, err2 := raceSave(t, m, saveRaceDomain(m), func() error {
				if err := change(); err != nil {
					return err
				}
				<-ends
				return nil
			})
			if err1 != nil || err2 != nil {
				t.Fatalf("the save and the change = %v, %v", err1, err2)
			}
			if state := m.ApplyState(); state.Result == nil || !state.Result.OK {
				t.Fatalf("the change's apply = %+v", state.Result)
			}
			doc := parkedDoc(t, st)
			if !ic.flipped(doc) {
				t.Errorf("the pending change lost the change's flip, so applying it later would undo it")
			}
			if !blocks(doc, raceDomain) {
				t.Errorf("the save that was writing when the change landed was lost: blocked domains = %+v",
					doc.DNS.BlockedDomains)
			}
			visited++
		})
	}
	if visited < 6 {
		t.Fatalf("visited %d instant changes, want all 6", visited)
	}
}

// TestADiscardDuringAFlipStaysDiscarded is ⚑5's discard against a flip. The
// discard passed its busy check before a pause began and is just before its
// delete when the pause's flip comes. Without the draft lock on both, the
// flip reads the pending change, the discard deletes it, and the flip writes
// it back with the pause in it. With the lock one waits for the other: the
// discard lands first and the flip finds nothing to flip.
func TestADiscardDuringAFlipStaysDiscarded(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	instantApply(t, m)
	ends := applyEnds(m)
	discardAt, discardGo := make(chan struct{}), make(chan struct{})
	m.draftWriteBlock = func() {
		close(discardAt)
		<-discardGo
	}
	discarded := make(chan error, 1)
	go func() { discarded <- m.DeleteDraft(ctx) }()
	select {
	case <-discardAt:
	case err := <-discarded:
		t.Fatalf("the discard ended before it deleted anything: %v", err)
	}
	// The next window is the flip's, between its read of the pending change
	// and its write.
	flipAt, flipGo := make(chan struct{}), make(chan struct{})
	m.draftWriteBlock = func() {
		close(flipAt)
		<-flipGo
	}
	waiting := make(chan struct{}, 1)
	if m.draftMu.TryLock() {
		m.draftMu.Unlock()
	} else {
		m.draftLockHook = func() {
			select {
			case waiting <- struct{}{}:
			default:
			}
		}
	}
	if err := pauseKidsIPad(m)(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-waiting:
	case <-flipAt:
	case <-ends:
	}
	close(discardGo)
	if err := <-discarded; err != nil {
		t.Fatalf("the discard = %v", err)
	}
	close(flipGo)
	<-ends
	m.draftLockHook = nil
	if state := m.ApplyState(); state.Result == nil || !state.Result.OK {
		t.Fatalf("the pause = %+v", state.Result)
	}
	if _, ok, err := st.Drafts.Get(ctx); err != nil {
		t.Fatal(err)
	} else if ok {
		doc := parkedDoc(t, st)
		t.Errorf("the discarded change came back, written by the pause's flip: lease time %q, Kids iPad paused %v",
			doc.Networks[0].DHCP.LeaseTime, kidsIPadPaused(doc))
	}
}

// raceRead lands save inside a plan's reads: between buildDraftPlan's read of
// the pending change and its read of Put back's "also remove additions"
// choice beside it (M5c spec §5.5). The plan stops there, where
// draftReadBlock holds it. If the plan holds the draft lock there, save runs
// until it is about to wait for that lock (draftLockHook). If not, save runs
// to its end. Then the plan is let go and both finish. Nothing sleeps, so
// every run takes the same path.
func raceRead(t *testing.T, m *Manager, save func() error) (draftPlan, error, error) {
	t.Helper()
	reached, release := make(chan struct{}), make(chan struct{})
	opened := 0
	m.draftReadBlock = func() {
		opened++
		if opened == 1 {
			close(reached)
			<-release
		}
	}
	type built struct {
		dp  draftPlan
		err error
	}
	plan := make(chan built, 1)
	go func() {
		dp, err := m.buildDraftPlan(context.Background(), false)
		plan <- built{dp, err}
	}()
	select {
	case <-reached:
	case b := <-plan:
		t.Fatalf("the plan was built without stopping between its reads: %v", b.err)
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
	saved := make(chan error, 1)
	go func() { saved <- save() }()
	var saveErr error
	saveDone := false
	select {
	case <-waiting:
	case saveErr = <-saved:
		saveDone = true
	}
	close(release)
	b := <-plan
	if !saveDone {
		saveErr = <-saved
	}
	m.draftLockHook = nil
	m.draftReadBlock = nil
	if opened != 1 {
		t.Fatalf("the plan's window opened %d times, want once", opened)
	}
	return b.dp, b.err, saveErr
}

// TestAPlanPairsTheChangeWithItsOwnChoice is the plan's read (M5c spec §5.5).
// Put back's "also remove additions" choice rides in settings, beside the
// pending change, and the plan reads the change and then the choice. A save
// that lands between the two reads pairs the change with the save's choice:
// a Put back that left the additions alone removes them, and one that asked
// to remove them keeps them. Under the draft lock the save waits for the
// plan's second read, and the plan pairs the change with its own choice.
func TestAPlanPairsTheChangeWithItsOwnChoice(t *testing.T) {
	ctx := context.Background()
	visited := 0
	for _, tc := range []struct {
		name string
		// remove is the pending Put back's own choice.
		remove bool
		save   func(m *Manager) error
	}{
		{name: "a Put back that also removes additions", remove: false,
			save: func(m *Manager) error {
				_, err := m.Reassert(ctx, "bea", true)
				return err
			}},
		{name: "an ordinary save", remove: true,
			save: func(m *Manager) error { return saveRaceDomain(m)() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, f := adoptedManager(t)
			winboxEdit(f)
			if _, err := m.Reassert(ctx, "ajay", tc.remove); err != nil {
				t.Fatal(err)
			}
			dp, err, saveErr := raceRead(t, m, func() error { return tc.save(m) })
			if err != nil || saveErr != nil {
				t.Fatalf("the plan and the save = %v, %v", err, saveErr)
			}
			if d, ok, err := st.Drafts.Get(ctx); err != nil || !ok || d.User != "bea" {
				t.Fatalf("the save never landed: %+v, %v, %v", d, ok, err)
			}
			removes := slices.ContainsFunc(dp.plan.Ops, func(o Op) bool { return o.Kind == OpRemove && o.ID == "*zz" })
			switch {
			case removes && !tc.remove:
				t.Errorf("the plan removes the addition, which the Put back it was built from left alone")
			case !removes && tc.remove:
				t.Errorf("the plan keeps the addition, which the Put back it was built from asked to remove")
			}
			visited++
		})
	}
	if visited < 2 {
		t.Fatalf("visited %d saves, want both", visited)
	}
}

// saveDuringThePlan lands save between the plan an apply is built from and
// the apply itself. The plan has read the pending change and its choice and
// let the draft lock go. At its first router read after that, save starts:
// it passes its busy check before the apply begins, and stops at its write,
// holding the draft lock, until release is called. onReached, when set, runs
// once save is there. saved receives save's error once it has returned.
func saveDuringThePlan(t *testing.T, m *Manager, f routeros.Client, save func() error, onReached func()) (release func(), saved <-chan error) {
	t.Helper()
	reached, let := make(chan struct{}), make(chan struct{})
	m.draftWriteBlock = func() {
		close(reached)
		<-let
	}
	var read, started atomic.Bool
	m.draftReadBlock = func() { read.Store(true) }
	errs := make(chan error, 1)
	calls := &routerCalls{Client: f, on: func(call string) {
		if !read.Load() || !started.CompareAndSwap(false, true) {
			return
		}
		if !m.draftMu.TryLock() {
			t.Errorf("the draft lock was held at the plan's router call %q", call)
			errs <- errors.New("the save never started")
			return
		}
		m.draftMu.Unlock()
		go func() { errs <- save() }()
		select {
		case <-reached:
		case err := <-errs:
			t.Errorf("the save ended before it wrote anything: %v", err)
			errs <- err
			return
		}
		if onReached != nil {
			onReached()
		}
	}}
	m.cfg.Client = func() (routeros.Client, error) { return calls, nil }
	var once sync.Once
	return func() { once.Do(func() { close(let) }) }, errs
}

// pressPutBack is Put back pressed by user, with or without its choice to
// remove additions.
func pressPutBack(user string, removeAdditions bool) func(m *Manager) error {
	return func(m *Manager) error {
		_, err := m.Reassert(context.Background(), user, removeAdditions)
		return err
	}
}

// TestAnApplyLeavesAChangeSavedWhileItRan is ⚑5's first step: an apply
// clears the pending change only if it is still the change it applied. A
// save that passed its busy check before the apply began lands once the
// apply is under way. That save is the household's newer change: it stays,
// and so does a Put back's choice to remove additions, which rides beside it.
func TestAnApplyLeavesAChangeSavedWhileItRan(t *testing.T) {
	ctx := context.Background()
	appliedTheLease := func(t *testing.T, st *store.Store) {
		if got := currentDocOf(t, st).Networks[0].DHCP.LeaseTime; got != "12h" {
			t.Fatalf("the applied lease time = %q, want the 12h the apply read", got)
		}
	}
	keptTheChoice := func(t *testing.T, st *store.Store, d store.Draft) {
		if d.Source != "reassert" {
			t.Errorf("the pending change is %q, want the Put back", d.Source)
		}
		if v, _, err := st.Settings.Get(ctx, SettingRemoveAdditions); err != nil || v != "1" {
			t.Errorf("the Put back's choice to remove additions was cleared with the change that applied: %q, %v", v, err)
		}
	}
	visited := 0
	for _, tc := range []struct {
		name string
		// pending, when set, parks the change the apply applies, in place of
		// managedManager's.
		pending func(t *testing.T, m *Manager, f *routeros.Fake)
		save    func(m *Manager) error
		applied func(t *testing.T, st *store.Store)
		check   func(t *testing.T, st *store.Store, d store.Draft)
	}{
		{name: "a blocked domain",
			save:    func(m *Manager) error { return saveRaceDomain(m)() },
			applied: appliedTheLease,
			check: func(t *testing.T, st *store.Store, _ store.Draft) {
				if doc := parkedDoc(t, st); !blocks(doc, raceDomain) {
					t.Errorf("the pending change is not the save's: blocked domains = %+v", doc.DNS.BlockedDomains)
				}
			}},
		{name: "Put back, also removing additions",
			save: pressPutBack("bea", true), applied: appliedTheLease, check: keptTheChoice},
		// The two Put backs agree in every field of the draft's row: the same
		// person, the same second (the test's clock stands still), the same
		// version and the same document. Only the choice tells them apart.
		{name: "Put back again in the same second, now also removing additions",
			pending: func(t *testing.T, m *Manager, f *routeros.Fake) {
				// A rule edited in WinBox gives the Put back something to
				// put back.
				for i, row := range f.Tables["ip/firewall/filter"] {
					if row["comment"] == "aw:fw:in:established" {
						f.Tables["ip/firewall/filter"][i]["action"] = "drop"
					}
				}
				if err := pressPutBack("bea", false)(m); err != nil {
					t.Fatal(err)
				}
			},
			save: pressPutBack("bea", true),
			applied: func(t *testing.T, st *store.Store) {
				if v, _, err := st.Versions.Current(ctx); err != nil || v.Source != "reassert" {
					t.Fatalf("the current version = %q, %v; want the Put back", v.Source, err)
				}
			},
			check: keptTheChoice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			instantApply(t, m)
			if tc.pending != nil {
				tc.pending(t, m, f)
			}
			release, saved := saveDuringThePlan(t, m, f, func() error { return tc.save(m) }, nil)
			// The save lands the moment the apply is under way.
			m.cfg.ApplyStarted = func() {
				release()
				if err := <-saved; err != nil {
					t.Errorf("the save = %v", err)
				}
			}
			ends := applyEnds(m)
			if err := m.StartApply(ctx, "ajay", "", false); err != nil {
				release()
				t.Fatal(err)
			}
			<-ends
			if state := m.ApplyState(); state.Result == nil || !state.Result.OK {
				t.Fatalf("the apply = %+v", state.Result)
			}
			tc.applied(t, st)
			d, ok, err := st.Drafts.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				t.Fatal("the change saved while the apply ran was cleared with the change that applied")
			}
			tc.check(t, st, d)
			visited++
		})
	}
	if visited < 3 {
		t.Fatalf("visited %d saves, want all 3", visited)
	}
}

// TestAnApplyChecksForANewerChangeUnderTheDraftLock is ⚑5's check, made
// under the lock. A save that passed its busy check before the apply began
// is still between its read and its write when the apply comes to clear the
// pending change, and goes on only as the apply takes the draft lock. A check
// made before the lock finds the change that applied, and the save lands
// between that check and the delete, which takes it. Under the lock the check
// waits for the save, finds the newer change and leaves it.
func TestAnApplyChecksForANewerChangeUnderTheDraftLock(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	instantApply(t, m)
	var release func()
	var saved <-chan error
	release, saved = saveDuringThePlan(t, m, f, saveRaceDomain(m), func() {
		// The draft lock is next taken by the apply, in finishApply.
		m.draftLockHook = func() { release() }
	})
	ends := applyEnds(m)
	if err := m.StartApply(ctx, "ajay", "", false); err != nil {
		release()
		t.Fatal(err)
	}
	<-ends
	m.draftLockHook = nil
	release()
	if err := <-saved; err != nil {
		t.Fatalf("the save = %v", err)
	}
	if state := m.ApplyState(); state.Result == nil || !state.Result.OK {
		t.Fatalf("the apply = %+v", state.Result)
	}
	if got := currentDocOf(t, st).Networks[0].DHCP.LeaseTime; got != "12h" {
		t.Fatalf("the applied lease time = %q, want the 12h the apply read", got)
	}
	if _, ok, err := st.Drafts.Get(ctx); err != nil {
		t.Fatal(err)
	} else if !ok {
		t.Fatal("the change saved while the apply was clearing the pending change was cleared with it")
	}
	if doc := parkedDoc(t, st); !blocks(doc, raceDomain) {
		t.Errorf("the pending change is not the save's: blocked domains = %+v", doc.DNS.BlockedDomains)
	}
}

// TestSameDraftComparesEveryField pins each term of ⚑5's comparison. Every
// row but the first differs from the change that applied in one field alone,
// and must read as a different change. The floor counts store.Draft's
// fields, so a field added to the draft's row needs a row here, and a term
// in sameDraft.
func TestSameDraftComparesEveryField(t *testing.T) {
	applied := draftRead{Draft: store.Draft{At: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC), User: "ajay",
		Source: "reassert", BaseVersion: 3, Intent: []byte(`{"version":1}`)}, removeAdditions: true}
	visited := 0
	for _, tc := range []struct {
		name   string
		change func(d *draftRead)
		same   bool
	}{
		{"the same save", func(*draftRead) {}, true},
		{"a second later", func(d *draftRead) { d.At = d.At.Add(time.Second) }, false},
		{"by someone else", func(d *draftRead) { d.User = "bea" }, false},
		{"from another screen", func(d *draftRead) { d.Source = "protect" }, false},
		{"on another version", func(d *draftRead) { d.BaseVersion++ }, false},
		{"another document", func(d *draftRead) { d.Intent = []byte(`{"version":2}`) }, false},
		{"the other choice", func(d *draftRead) { d.removeAdditions = !d.removeAdditions }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur := applied
			cur.Intent = slices.Clone(applied.Intent)
			tc.change(&cur)
			if got := sameDraft(cur, applied); got != tc.same {
				t.Errorf("sameDraft = %v, want %v", got, tc.same)
			}
			visited++
		})
	}
	if want := reflect.TypeOf(store.Draft{}).NumField() + 2; visited < want {
		t.Fatalf("visited %d rows, want %d: the same save, and one for each of store.Draft's fields and the choice", visited, want)
	}
}

// routerCalls is a router client that runs on before every call.
type routerCalls struct {
	routeros.Client
	on func(call string)
}

func (c *routerCalls) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	c.on("print " + path)
	return c.Client.Print(ctx, path, opts)
}

func (c *routerCalls) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	c.on("add " + path)
	return c.Client.Add(ctx, path, props)
}

func (c *routerCalls) Set(ctx context.Context, path, id string, props map[string]string) error {
	c.on("set " + path)
	return c.Client.Set(ctx, path, id, props)
}

func (c *routerCalls) Remove(ctx context.Context, path, id string) error {
	c.on("remove " + path)
	return c.Client.Remove(ctx, path, id)
}

func (c *routerCalls) Move(ctx context.Context, path, id, before string) error {
	c.on("move " + path)
	return c.Client.Move(ctx, path, id, before)
}

func (c *routerCalls) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	c.on("command " + path)
	return c.Client.Command(ctx, path, args)
}

// TestTheFlipComesBeforeTheDriftCheck is the flip's move (M5c spec §5.5):
// once a pause's version is recorded, the pending change carries the pause
// before the router is read again. The drift check reads the router after
// the flip, so the draft lock, held from recording the version through the
// flip, never spans that read.
func TestTheFlipComesBeforeTheDriftCheck(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	instantApply(t, m)
	var mu sync.Mutex
	after, early := 0, []string{}
	calls := &routerCalls{Client: f, on: func(call string) {
		v, ok, err := st.Versions.Current(ctx)
		if err != nil || !ok || v.Source != "pause" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		after++
		d, ok, err := st.Drafts.Get(ctx)
		if err != nil || !ok {
			early = append(early, call+" (no pending change)")
			return
		}
		if doc, err := intent.Load(d.Intent); err != nil || !kidsIPadPaused(*doc) {
			early = append(early, call)
		}
	}}
	m.cfg.Client = func() (routeros.Client, error) { return calls, nil }
	ends := applyEnds(m)
	if err := pauseKidsIPad(m)(); err != nil {
		t.Fatal(err)
	}
	<-ends
	if state := m.ApplyState(); state.Result == nil || !state.Result.OK {
		t.Fatalf("the pause = %+v", state.Result)
	}
	if after == 0 {
		t.Fatal("the router was never read after the pause's version was recorded, so the drift check was never watched")
	}
	if len(early) > 0 {
		t.Errorf("the router was read %d times before the pending change carried the pause, first by %q",
			len(early), early[0])
	}
}

// lockHolder is one plan or apply that takes the draft lock.
type lockHolder struct {
	name string
	// apply is set for an apply, which ends with ApplyFinished. A plan on
	// its own is done when start returns.
	apply bool
	start func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) error
	// reads is the router call the apply's own finish must be seen making,
	// after the lock; "" for an apply whose finish reads nothing, and for a
	// plan.
	reads string
}

// lockHolders are the plans and applies that take the draft lock: the
// review, whose plan reads the pending change and its choice under it; the
// apply's plan, refused here as stale so that no apply follows; a pause,
// whose flip lands in the pending change; a pause whose finish then ends the
// device's open connections, which reads the router; and the pending change
// itself, which is cleared once it has applied.
func lockHolders() []lockHolder {
	return []lockHolder{
		{name: "the review",
			start: func(_ *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) error {
				_, err := m.Preview(context.Background())
				return err
			}},
		{name: "the apply's plan, refused as stale",
			start: func(_ *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) error {
				if err := m.StartApply(context.Background(), "ajay", "stale", false); !errors.Is(err, ErrStaleHash) {
					return fmt.Errorf("the apply = %v, want ErrStaleHash", err)
				}
				return nil
			}},
		{name: "a pause", apply: true,
			start: func(_ *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) error {
				return pauseKidsIPad(m)()
			}},
		{name: "a pause that ends the device's open connections", apply: true, reads: "print ip/firewall/connection",
			start: func(t *testing.T, m *Manager, st *store.Store, f *routeros.Fake) error {
				ctx := context.Background()
				dev := storeDevice(t, st, "AA:BB:CC:00:00:0D", "Ella's iPad", nil)
				if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.99", m.cfg.Now().Add(-time.Hour)); err != nil {
					t.Fatal(err)
				}
				f.Tables["ip/firewall/connection"] = connRows()
				until := time.Date(2026, 9, 3, 12, 30, 0, 0, time.UTC)
				return m.SetPause(ctx, "ajay", PauseRequest{Kind: "device", Device: dev, Until: &until})
			}},
		{name: "the pending change", apply: true,
			start: func(_ *testing.T, m *Manager, _ *store.Store, _ *routeros.Fake) error {
				return m.StartApply(context.Background(), "ajay", "", false)
			}},
	}
}

// runLockHolder starts lh and waits for it to finish. applying reports, from
// inside draftLockHook, whether the apply has begun: an apply of the pending
// change takes the lock for its plan first, before it begins.
func runLockHolder(t *testing.T, lh lockHolder, m *Manager, st *store.Store, f *routeros.Fake, applying *atomic.Bool) {
	t.Helper()
	m.cfg.ApplyStarted = func() { applying.Store(true) }
	var ends <-chan struct{}
	if lh.apply {
		ends = applyEnds(m)
	}
	if err := lh.start(t, m, st, f); err != nil {
		t.Fatal(err)
	}
	if lh.apply {
		<-ends
		if state := m.ApplyState(); state.Result == nil || !state.Result.OK {
			t.Fatalf("the apply = %+v", state.Result)
		}
	}
}

// TestNoPlanOrApplyReadsTheRouterUnderTheDraftLock is R6's first half for a
// plan and an apply. A plan holds the draft lock across its reads of the
// pending change and its choice, and reads the router after it. finishApply
// holds it from recording the version through the flip or the clear: the
// configuration snapshot is read before the lock, and the drift check and a
// pause's own finish after it. The test must see reads after the lock, and
// all of the apply's, or it proves nothing.
func TestNoPlanOrApplyReadsTheRouterUnderTheDraftLock(t *testing.T) {
	visited := 0
	for _, lh := range lockHolders() {
		t.Run(lh.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			instantApply(t, m)
			w := watchRouter(m, f)
			m.cfg.SSH = func(context.Context) (*routeros.SSH, error) {
				w.note("ssh /export")
				return nil, errors.New("this test has no SSH")
			}
			var applying atomic.Bool
			taken, inApply, lockedAt := 0, 0, -1
			m.draftLockHook = func() {
				taken++
				if applying.Load() {
					inApply++
				}
				if lockedAt < 0 {
					w.mu.Lock()
					lockedAt = len(w.calls)
					w.mu.Unlock()
				}
			}
			runLockHolder(t, lh, m, st, f, &applying)
			if taken == 0 {
				t.Fatal("the draft lock was never taken")
			}
			if lh.apply && inApply == 0 {
				t.Fatal("the apply never took the draft lock")
			}
			if len(w.held) > 0 {
				t.Errorf("the router was read under the draft lock: %q", w.held)
			}
			if lockedAt == len(w.calls) {
				t.Fatalf("the router was never read once the draft lock had been taken, so nothing it could span was watched: %q", w.calls)
			}
			if !lh.apply {
				visited++
				return
			}
			at := slices.Index(w.calls, "ssh /export")
			if at < 0 {
				t.Fatalf("the apply never read the configuration snapshot: %q", w.calls)
			}
			if at == len(w.calls)-1 {
				t.Fatalf("the router was never read after the configuration snapshot, so the drift check was never watched: %q", w.calls)
			}
			if lh.reads != "" && !slices.Contains(w.calls, lh.reads) {
				t.Fatalf("the apply's own finish never made the router call %q, so it was never watched: %q", lh.reads, w.calls)
			}
			visited++
		})
	}
	if visited < 5 {
		t.Fatalf("visited %d plans and applies, want all 5", visited)
	}
}

// TestPlansAndAppliesTakeTheDraftLockBeforeTheApplyLock is R6's second half
// for a plan and an apply: each takes the draft lock with m.mu free, the one
// order every writer keeps. Nothing else runs meanwhile, so a TryLock that
// fails means the goroutine taking the draft lock holds m.mu itself.
func TestPlansAndAppliesTakeTheDraftLockBeforeTheApplyLock(t *testing.T) {
	visited := 0
	for _, lh := range lockHolders() {
		t.Run(lh.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			instantApply(t, m)
			var applying atomic.Bool
			taken, inApply, inverted := 0, 0, 0
			m.draftLockHook = func() {
				taken++
				if applying.Load() {
					inApply++
				}
				if !m.mu.TryLock() {
					inverted++
					return
				}
				m.mu.Unlock()
			}
			runLockHolder(t, lh, m, st, f, &applying)
			if taken == 0 {
				t.Fatal("the draft lock was never taken")
			}
			if lh.apply && inApply == 0 {
				t.Fatal("the apply never took the draft lock")
			}
			if inverted > 0 {
				t.Errorf("the draft lock was taken %d times with m.mu already held", inverted)
			}
			visited++
		})
	}
	if visited < 5 {
		t.Fatalf("visited %d plans and applies, want all 5", visited)
	}
}
