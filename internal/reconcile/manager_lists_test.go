package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// stubFeeds is a FeedsSource that hands back a fixed assembly and records the
// keys refreshNewLists asked for.
type stubFeeds struct {
	rows     []store.Feed
	assembly *feeds.Assembly
	asked    []string
	doc      *intent.Document
	matcher  *feeds.Matcher
}

func (f *stubFeeds) Rows(context.Context) ([]store.Feed, error) { return f.rows, nil }
func (f *stubFeeds) Addresses(string) ([]string, error)         { return nil, nil }
func (f *stubFeeds) RefreshKeys(_ context.Context, keys []string) error {
	f.asked = append(f.asked, keys...)
	return nil
}
func (f *stubFeeds) SetIntent(d *intent.Document) { f.doc = d }
func (f *stubFeeds) Assembled() *feeds.Assembly   { return f.assembly }
func (f *stubFeeds) Matcher() *feeds.Matcher      { return f.matcher }

func TestSyncListsHoldsTheApplyLockAndRefusesAnApply(t *testing.T) {
	m, _, _ := managedManager(t) // manager_apply_test.go:18 returns (manager, store, fake)
	release, err := m.HoldApply("updating the router's lists")
	if err != nil {
		t.Fatal(err)
	}
	// The take-over's own sentence still reaches ApplyState, which is what
	// GET /apply/current answers with.
	if st := m.ApplyState(); st.Progress.Message != "updating the router's lists" {
		t.Fatalf("progress = %+v", st.Progress)
	}
	release(Result{OK: true})
}

func TestAnApplyDuringASyncIsRefusedWithItsOwnSentence(t *testing.T) {
	m, _, _ := managedManager(t)
	m.cfg.Feeds = &stubFeeds{assembly: &feeds.Assembly{}}
	done := make(chan struct{})
	started := make(chan struct{})
	// A sync that blocks, so an apply can be pressed while it holds the lock.
	m.listSyncBlock = func() {
		close(started)
		<-done
	}
	go func() { _ = m.SyncLists(context.Background()) }()
	<-started

	if err := m.StartApply(context.Background(), "ajay", "", false); !errors.Is(err, ErrListsSyncing) {
		t.Fatalf("StartApply = %v, want ErrListsSyncing", err)
	}
	if err := m.StartMaintenance(context.Background(), "ajay", []Op{{Kind: OpSet, Menu: "/ip/ssh"}}, nil); !errors.Is(err, ErrListsSyncing) {
		t.Fatalf("StartMaintenance = %v, want ErrListsSyncing", err)
	}
	// P40: a sync does not freeze the pending change. The Protect screen's
	// Save writes a draft and reads no document, and a three-minute first
	// sync that refused every Save would be saying something untrue.
	putWorkingDoc(t, m, func(*intent.Document) {})
	if _, err := m.PatchProtect(context.Background(), "ajay",
		ProtectPatch{Switches: &SwitchesPatch{SafeSearch: boolptr(true)}}); errors.Is(err, ErrApplyInProgress) || errors.Is(err, ErrListsSyncing) {
		t.Fatalf("PatchProtect during a sync = %v, want it to work", err)
	}
	close(done)
}

// TestApplyBusyErrorNamesWhatHoldsTheLock is the one rule every refusal of a
// busy router reads: nothing while nothing holds the lock, the lists' own
// sentinel while a sync holds it, and ErrApplyInProgress for anything else.
// A lists phase still on record once its sync has let go is not a sync.
func TestApplyBusyErrorNamesWhatHoldsTheLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   ApplyState
		want error
	}{
		{"nothing running", ApplyState{Progress: Progress{Phase: "done", Index: 3, Total: 3}}, nil},
		{"a lists phase that is over", ApplyState{Progress: Progress{Phase: "lists", Index: 7, Total: 7}}, nil},
		{"a list sync", ApplyState{Running: true, Progress: Progress{Phase: "lists", Index: 2, Total: 7}}, ErrListsSyncing},
		{"a change", ApplyState{Running: true, Progress: Progress{Phase: "op", Index: 1, Total: 3}}, ErrApplyInProgress},
		{"a set-up from scratch", ApplyState{Running: true, Progress: Progress{Phase: "started"}}, ErrApplyInProgress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ApplyBusyError(tc.st); !errors.Is(got, tc.want) {
				t.Errorf("ApplyBusyError(%+v) = %v, want %v", tc.st, got, tc.want)
			}
		})
	}
}

func TestAPokeDuringAnApplyIsRunAfterIt(t *testing.T) {
	m, _, _ := managedManager(t)
	m.cfg.Feeds = &stubFeeds{assembly: &feeds.Assembly{}}
	release, err := m.HoldApply("applying a change")
	if err != nil {
		t.Fatal(err)
	}
	// The poke cannot take the hold, so it defers itself.
	if err := m.SyncLists(context.Background()); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("SyncLists during an apply = %v, want ErrApplyInProgress", err)
	}
	// The apply's own finish re-queues it — and the sync's own finish must
	// not, or every sync would poke the next one for the life of the process.
	m.PokeIfDeferred()
	select {
	case <-m.listPoke:
	default:
		t.Fatal("the deferred poke was not re-queued")
	}
	m.PokeIfDeferred()
	select {
	case <-m.listPoke:
		t.Fatal("PokeIfDeferred re-queued a poke nobody deferred")
	default:
	}
	release(Result{OK: true})
}

func TestTwoPokesCollapseIntoOneRun(t *testing.T) {
	m, _, _ := managedManager(t)
	m.Poke()
	m.Poke()
	m.Poke()
	got := 0
	for {
		select {
		case <-m.listPoke:
			got++
			continue
		default:
		}
		break
	}
	if got != 1 {
		t.Fatalf("%d runs queued, want one: a buffered channel of one is what collapses them", got)
	}
}

func TestASyncLeavesApplyCurrentAsItFoundIt(t *testing.T) {
	// Fix round 1, F5. GET /apply/current is how every client answers "what
	// did the last change to my router do". A sync is not a change to the
	// router's configuration — no plan, no guard, no ops, no version — and it
	// runs four times a day, so recording its own Result there would erase a
	// failed apply's outcome within six hours of it happening.
	m, _, _ := managedManager(t)
	m.cfg.Feeds = &stubFeeds{assembly: &feeds.Assembly{Lists: []feeds.RouterList{
		{Menu: feeds.ListMenuV4, Name: "aw-threat-feodo", Feed: "feodo"}}}}
	// A real apply that failed, in the only sense ApplyState can hold one.
	release, err := m.HoldApply("applying a change")
	if err != nil {
		t.Fatal(err)
	}
	release(Result{OK: false, Guard: GuardSafeMode, Error: "the router refused an operation"})
	beforeState := m.ApplyState()
	if beforeState.Running || beforeState.Result == nil || beforeState.Result.OK {
		t.Fatalf("the apply's own state = %+v", beforeState)
	}

	if err := m.SyncLists(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := m.ApplyState()
	if after.Running {
		t.Fatal("the sync left an apply running")
	}
	if after.Result == nil || after.Result.OK || after.Result.Error != beforeState.Result.Error {
		t.Fatalf("the sync overwrote the last apply's result: %+v", after.Result)
	}
	if !reflect.DeepEqual(after.Progress, beforeState.Progress) || !after.StartedAt.Equal(beforeState.StartedAt) ||
		after.Version != beforeState.Version {
		t.Fatalf("apply state after a sync = %+v, want %+v", after, beforeState)
	}
	// GET /apply/current answers as it did before the sync: the mark that says
	// a state was put back goes on the event alone.
	if after.Progress.Restored {
		t.Fatalf("GET /apply/current's progress = %+v, want no restored", after.Progress)
	}
	// And clients are told the span is over, on the same kind they were told
	// it had begun: the restored progress goes out as an "apply" event, which
	// is what stops the Protect card saying "Updating the router's lists…"
	// for ever. That event alone is marked restored, on the wire too: it puts
	// back the last apply's progress, and a screen that read it as a change
	// ending would show that apply's outcome again under nothing new.
	var lists []Progress
	var ended *Progress
	for {
		select {
		case ev := <-m.Events():
			if ev.Name != "apply" {
				continue
			}
			p, _ := ev.Data.(Progress)
			if p.Phase == "lists" {
				lists = append(lists, p)
			} else if len(lists) > 0 && ended == nil {
				ended = &p
			}
			continue
		default:
		}
		break
	}
	if len(lists) == 0 || ended == nil {
		t.Fatalf("progress events: saw the lists phase = %v, saw it end = %v", len(lists) > 0, ended != nil)
	}
	for _, p := range lists {
		if p.Restored {
			t.Errorf("a lists event = %+v, want it unmarked: the sync is still running", p)
		}
	}
	want := beforeState.Progress
	want.Restored = true
	if !reflect.DeepEqual(*ended, want) {
		t.Errorf("the event that ends the sync = %+v, want %+v", *ended, want)
	}
	if b, _ := json.Marshal(*ended); !strings.Contains(string(b), `"restored":true`) {
		t.Errorf("the event that ends the sync goes out as %s, want \"restored\":true", b)
	}
}

// TestANormalApplysEventsNeverCarryRestored: only the event that ends a list
// sync is marked restored. An apply's own events, from "started" to "done",
// go out without the key at all, as they always have.
func TestANormalApplysEventsNeverCarryRestored(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if st := waitForApply(t, m); !st.Result.OK {
		t.Fatalf("apply = %+v", st.Result)
	}
	var phases []string
	for drained := false; !drained; {
		select {
		case ev := <-m.Events():
			pr, ok := ev.Data.(Progress)
			if ev.Name != "apply" || !ok {
				continue
			}
			if b, _ := json.Marshal(pr); strings.Contains(string(b), `"restored":`) {
				t.Errorf("an apply's own event goes out as %s, want no restored key", b)
			}
			phases = append(phases, pr.Phase)
		default:
			drained = true
		}
	}
	if len(phases) < 3 || phases[0] != "started" || phases[len(phases)-1] != "done" {
		t.Fatalf("apply events = %v, want started, the ops, and done", phases)
	}
}

func TestSyncListsEmitsTheProtectKindAndStoresTheStates(t *testing.T) {
	m, _, _ := managedManager(t)
	a := &feeds.Assembly{Lists: []feeds.RouterList{{Menu: feeds.ListMenuV4,
		Name: "aw-threat-feodo", Feed: "feodo", Rows: []string{"203.0.113.9/32"}}}}
	m.cfg.Feeds = &stubFeeds{assembly: a}
	if err := m.SyncLists(context.Background()); err != nil {
		t.Fatal(err)
	}
	states, err := m.ListStates(context.Background())
	if err != nil || len(states) != 1 || states[0].List != "aw-threat-feodo" {
		t.Fatalf("states = %+v %v", states, err)
	}
	// P13: the change goes out on the "protect" kind, through the manager's
	// own channel — the path the "versions" kind takes.
	for {
		select {
		case ev := <-m.Events():
			if ev.Name != "protect" {
				continue
			}
			le, ok := ev.Data.(ListEvent)
			if !ok || len(le.Lists) != 1 || le.Lists[0].List != "aw-threat-feodo" {
				t.Fatalf("event = %+v", ev)
			}
			return
		default:
			t.Fatal("the sync published no protect event")
		}
	}
}

func TestRefreshNewListsQueuesNewlyEnabledThreatFeeds(t *testing.T) {
	m, _, _ := managedManager(t)
	f := &stubFeeds{rows: []store.Feed{
		{Key: "hagezi-light", Kind: "adlist", LastOK: time.Unix(1, 0)},
		{Key: "feodo", Kind: "threat", LastOK: time.Unix(1, 0)},
	}}
	m.cfg.Feeds = f
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.DNS.Adlists = []intent.Adlist{{Key: "hagezi-light", Enabled: true,
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/light.txt"}}
	doc.Protect.ThreatFeeds = []intent.ThreatFeed{
		{Key: "feodo", Enabled: true},         // already fetched: not asked for
		{Key: "spamhaus-drop", Enabled: true}, // never fetched: asked for
		{Key: "cins-army", Enabled: false},    // off: not asked for
	}
	m.refreshNewLists(context.Background(), doc)
	if len(f.asked) != 1 || f.asked[0] != "spamhaus-drop" {
		t.Fatalf("asked for %v, want only the newly enabled feed that has never fetched", f.asked)
	}
	if f.doc != doc {
		t.Fatal("the applied document did not reach the feeds service")
	}
}
