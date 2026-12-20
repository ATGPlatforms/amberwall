package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// managedManager returns a Manager whose router already runs the fixture and
// which has adopted it as version 1, plus a draft that changes the lease time.
func managedManager(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
	t.Helper()
	return managedManagerIn(t, t.TempDir())
}

// managedManagerIn is managedManager with its store in dir (testManagerIn).
func managedManagerIn(t *testing.T, dir string) (*Manager, *store.Store, *routeros.Fake) {
	t.Helper()
	ctx := context.Background()
	set := renderFixture(t, "hap-ax3-home.yaml")
	f := fakeFromSet(t, set)
	seedFacts(t, f, loadDoc(t, "hap-ax3-home.yaml"))
	// what the probe reads; board-name because Adopt's facts read (Any
	// MikroTik spec D1) names the board from this row too
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "uptime": "1d", "version": "7.24.1 (stable)", "board-name": "hAP ax^3"}}
	f.Tables["ip/route"] = append(f.Tables["ip/route"], routeros.Object{".id": "*r0", "dst-address": "0.0.0.0/0", "gateway": "10.0.0.1", "active": "true", "disabled": "false", "dynamic": "true"})
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "advanced"}}
	// fakeFromSet mirrors only rendered (desired) properties. A physical
	// radio's /interface/wifi row is configured with a "set" op that targets
	// it by name (render.Object.Target) without restating that name as a
	// property, so the mirrored live row for it never carries "name" — only
	// the "add" ops for a virtual (extra-SSID) interface do, since those
	// create a new row. The probe's Wi-Fi check (Task 11) reads
	// interface/wifi by name, so the name is patched in from the rendered
	// set itself, the same way system/resource and ip/route above stand in
	// for status the renderer never writes. "running" is set as RouterOS
	// reports it while a device is connected; the probe does not read it.
	byComment := map[string]string{} // aw:<key> → interface name, for a "set" (master) row
	for _, o := range set.Objects {
		if o.Menu == "/interface/wifi" && o.Key != "" && o.Target != "" {
			byComment["aw:"+o.Key] = o.Target
		}
	}
	for i, row := range f.Tables["interface/wifi"] {
		if row["name"] == "" {
			if name, ok := byComment[row["comment"]]; ok {
				f.Tables["interface/wifi"][i]["name"] = name
			}
		}
		f.Tables["interface/wifi"][i]["running"] = "true"
	}
	m, st := testManagerIn(t, f, dir)
	if _, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml")); err != nil {
		t.Fatal(err)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Networks[0].DHCP.LeaseTime = "12h"
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
	return m, st, f
}

func waitForApply(t *testing.T, m *Manager) ApplyState {
	t.Helper()
	// Thirty seconds, not five: at five, one run in 260 of the draft-lock
	// tests under -race failed here, on an apply that was slow, not stuck,
	// while the disk's wait per request rose from 0.53 ms to 6.68 ms (the
	// store's SQLite syncs every commit). A longer deadline only slows the
	// report of a stuck apply; it never makes a passing test fail.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if st := m.ApplyState(); !st.Running && st.Result != nil {
			return st
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the apply never finished")
	return ApplyState{}
}

func TestPreviewCarriesEverythingTheUserConfirms(t *testing.T) {
	m, _, _ := managedManager(t)
	p, err := m.Preview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.OpCount == 0 || p.LiveHash == "" {
		t.Fatalf("preview = %+v", p)
	}
	if p.Guard != GuardSafeMode || !strings.Contains(p.GuardText, "safe mode") {
		t.Errorf("guard = %q / %q", p.Guard, p.GuardText)
	}
	if len(p.Lines) != len(p.Ops) {
		t.Errorf("%d lines for %d ops", len(p.Lines), len(p.Ops))
	}
	if p.Findings == nil {
		t.Error("Findings must be present (possibly empty), not nil, so the UI can render it")
	}
}

func TestApplySucceedsAndRecordsVersionTwo(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	paused, resumed := 0, 0
	m.cfg.Pause = func() { paused++ }
	m.cfg.Resume = func() { resumed++ }
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if paused != 1 || resumed != 1 {
		t.Errorf("pollers paused %d / resumed %d — must be exactly once each", paused, resumed)
	}
	// the router really changed
	found := false
	for _, row := range f.Tables["ip/dhcp-server"] {
		if row["comment"] == "aw:net:main:dhcp" && row["lease-time"] == "12h" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the lease time never reached the router: %+v", f.Tables["ip/dhcp-server"])
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || cur.ID != state.Version {
		t.Fatalf("current version = %+v %v %v", cur, ok, err)
	}
	if cur.Source != "import" || cur.State != "applied" || cur.Guard != "safe-mode" {
		t.Errorf("version = %+v", cur)
	}
	if len(cur.Summary) == 0 {
		t.Error("a version must carry its plain-language summary")
	}
	// finishApply's success path refreshes the ARP poller's WAN-side fallback
	// (M1 carry-forward, spec §12) so a renamed WAN interface never leaves a
	// stale value behind.
	if wan, _, _ := st.Settings.Get(ctx, "router.wan_interface"); wan != "ether1" {
		t.Errorf("router.wan_interface = %q, want ether1 (from the applied intent's wan.interface)", wan)
	}
	// the draft is promoted, not left behind
	if _, ok, _ := st.Drafts.Get(ctx); ok {
		t.Error("a successful apply must consume the draft")
	}
}

// A pending change the router already has, after a restart that kept the
// whole change or a change without protection that went through, reviews as
// nothing to do. Applying it records it: version 2 holds the change, and the
// pending change goes.
func TestApplyingAChangeTheRouterAlreadyHasRecordsIt(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	for _, row := range f.Tables["ip/dhcp-server"] {
		if row["comment"] == "aw:net:main:dhcp" {
			row["lease-time"] = "12h"
		}
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.OpCount != 0 {
		t.Fatalf("the review has %d changes, want none: %v", p.OpCount, p.Ops)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || cur.ID != 2 || state.Version != 2 {
		t.Fatalf("current version = %d (found %v, err %v), the apply recorded %d: want version 2", cur.ID, ok, err, state.Version)
	}
	doc, err := intent.Load(cur.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Networks[0].DHCP.LeaseTime; got != "12h" {
		t.Errorf("version 2's lease time = %q, want 12h", got)
	}
	if _, ok, _ := st.Drafts.Get(ctx); ok {
		t.Error("recording the change must consume the pending change")
	}
}

// nothingToSendWords is the review's line for a change with nothing to send.
const nothingToSendWords = "Amberwall checks that your router is healthy, then adds the change to the change history."

// askedGuards has m's guard factory remember each kind it is asked for, and
// still build the real guard for it.
func askedGuards(m *Manager) *[]GuardKind {
	var asked []GuardKind
	build := m.newGuard
	m.newGuard = func(kind GuardKind, stamp int64) Guard {
		asked = append(asked, kind)
		return build(kind, stamp)
	}
	return &asked
}

// failingCheck is a probe the router fails at its first check.
func failingCheck(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
	return func(context.Context) ProbeResult {
		return ProbeResult{Failed: "router answers",
			Checks: []ProbeCheck{{Name: "router answers", Detail: "the router did not answer"}}}
	}, nil
}

// TestAChangeWithNothingToSendOpensNoGuard: a change the router already has
// sends nothing, so nothing protects it. The review says recording it sends
// nothing, no safe mode opens (this Manager has no secure shell, so safe mode
// could not), the change is recorded and becomes current, and its version
// records no guard, as an adoption's does.
func TestAChangeWithNothingToSendOpensNoGuard(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putUnchangedDraft(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.OpCount != 0 || p.Guard != GuardNothingToSend || p.GuardText != nothingToSendWords {
		t.Fatalf("review = %d changes, guard %q, %q; want none, %q, %q",
			p.OpCount, p.Guard, p.GuardText, GuardNothingToSend, nothingToSendWords)
	}
	asked := askedGuards(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK || state.Result.Guard != GuardNothingToSend {
		t.Fatalf("apply = %+v, want a change that worked with nothing to send", state.Result)
	}
	if !slices.Equal(*asked, []GuardKind{GuardNothingToSend}) {
		t.Errorf("guards asked for = %q, want only %q", *asked, GuardNothingToSend)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || cur.ID != state.Version || cur.State != "applied" || cur.Guard != "" {
		t.Errorf("current version = %d, %q, guard %q (found %v, err %v); want the apply's version %d, applied, with no guard",
			cur.ID, cur.State, cur.Guard, ok, err, state.Version)
	}
	if _, ok, _ := st.Drafts.Get(ctx); ok {
		t.Error("recording the change must consume the pending change")
	}
}

// TestAChangeWithNothingToSendThatFailsItsCheckSaysNothingWasSent: the router
// fails the check that comes before a change with nothing to send is
// recorded. Nothing was sent, so nothing is put back: the outcome says so, the
// error does not say "after the change", the version records the attempt with
// no guard, the pending change stays for another try, and the push says what
// happened (owner's decision, 2026-11-12).
func TestAChangeWithNothingToSendThatFailsItsCheckSaysNothingWasSent(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	putUnchangedDraft(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.probeFor = failingCheck
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	res := state.Result
	const wantErr = "the router was not healthy: router answers (the router did not answer)"
	if res.OK || res.Outcome != OutcomeNothingSent || res.Error != wantErr {
		t.Fatalf("result = ok %v, outcome %q, error %q; want not ok, %q, %q",
			res.OK, res.Outcome, res.Error, OutcomeNothingSent, wantErr)
	}
	v, ok, err := st.Versions.Get(ctx, state.Version)
	if err != nil || !ok || v.State != "aborted" || v.Guard != "" {
		t.Errorf("version %d = %q, guard %q (found %v, err %v); want aborted, with no guard", state.Version, v.State, v.Guard, ok, err)
	}
	if _, ok, _ := st.Drafts.Get(ctx); !ok {
		t.Error("the pending change must stay for another try")
	}
	_, raised := endingEvents(m)
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	fields, push := pushOf(t, raised[0])
	const wantTitle = "A change to your router did not work"
	const wantBody = "Nothing was sent; your router failed its health check. The router was not healthy: router answers (the router did not answer)"
	if fields["outcome"] != string(OutcomeNothingSent) || push.Title != wantTitle || push.Body != wantBody {
		t.Errorf("push = outcome %q, %q / %q; want %q, %q / %q", fields["outcome"], push.Title, push.Body,
			OutcomeNothingSent, wantTitle, wantBody)
	}
}

// TestAChangeWithNothingToSendWhoseCheckPanicsSaysItNeverStarted: a panic in
// the check of a change with nothing to send reads as a change that never
// started, as a panic before any guard opens does: nothing was written, and
// the check did not finish.
func TestAChangeWithNothingToSendWhoseCheckPanicsSaysItNeverStarted(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	putUnchangedDraft(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult { panic("simulated panic in the check") }, nil
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if res := waitForApply(t, m).Result; res.OK || res.Outcome != OutcomeNotStarted {
		t.Errorf("result = ok %v, outcome %q (error %q), want not ok, %q", res.OK, res.Outcome, res.Error, OutcomeNotStarted)
	}
}

func TestApplyRefusesAStalePreview(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// someone edits the router between the preview and the confirm
	f.Tables["ip/firewall/filter"] = append(f.Tables["ip/firewall/filter"],
		routeros.Object{".id": "*zz", "chain": "forward", "action": "drop", "comment": "typed in winbox"})
	err = m.StartApply(ctx, "ajay", p.LiveHash, false)
	if !errors.Is(err, ErrStaleHash) {
		t.Fatalf("stale apply = %v, want ErrStaleHash", err)
	}
	if m.ApplyState().Running {
		t.Error("a refused apply must not leave the lock held")
	}
	// a fresh preview carries the new hash and is accepted
	p2, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p2.LiveHash == p.LiveHash {
		t.Fatal("the live hash must have changed")
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p2.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
}

// TestApplyRefusesAPreviewWhenARadioGetsItsOwnChannel: someone sets a width
// on a radio by hand while the review is open. The apply refuses as out of
// date, writes nothing and leaves no lock held (the review of #17, C3).
func TestApplyRefusesAPreviewWhenARadioGetsItsOwnChannel(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range f.Tables["interface/wifi"] {
		if row["comment"] == "aw:wifi:radio:5g" {
			row["channel.width"] = "20mhz"
			found = true
			break
		}
	}
	if !found {
		t.Fatal("/interface/wifi row aw:wifi:radio:5g is missing from the fake")
	}
	calls := len(f.Calls)
	err = m.StartApply(ctx, "ajay", p.LiveHash, false)
	if !errors.Is(err, ErrStaleHash) {
		t.Fatalf("stale apply = %v, want ErrStaleHash", err)
	}
	for _, c := range f.Calls[calls:] {
		if !strings.HasPrefix(c, "print ") {
			t.Errorf("call %q after the review, want only prints: a refused apply must write nothing", c)
		}
	}
	if m.ApplyState().Running {
		t.Error("a refused apply must not leave the lock held")
	}
}

// TestApplyRefusesAPreviewWhenAnUntaggedOrOldKeyedRadioGetsItsOwnChannel: a
// physical radio still keyed wifi:if: from before M5b, or not tagged yet and
// read by its name, is compared by the differ like any other. A width set on
// it by hand while the review is open must refuse the apply as out of date
// too, as for the tagged radio above (the review of #17, C3).
func TestApplyRefusesAPreviewWhenAnUntaggedOrOldKeyedRadioGetsItsOwnChannel(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		comment string
	}{
		{"a radio keyed before M5b", "aw:wifi:if:home:5g"},
		{"a radio not tagged yet", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, f := managedManager(t)
			rekeyed := false
			for _, row := range f.Tables["interface/wifi"] {
				if row["comment"] == "aw:wifi:radio:5g" {
					if tc.comment == "" {
						delete(row, "comment")
					} else {
						row["comment"] = tc.comment
					}
					rekeyed = true
					break
				}
			}
			if !rekeyed {
				t.Fatal("/interface/wifi row aw:wifi:radio:5g is missing from the fake")
			}
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, row := range f.Tables["interface/wifi"] {
				if row["name"] == "wifi1" {
					row["channel.width"] = "20mhz"
					found = true
					break
				}
			}
			if !found {
				t.Fatal("/interface/wifi row wifi1 is missing from the fake")
			}
			calls := len(f.Calls)
			err = m.StartApply(ctx, "ajay", p.LiveHash, false)
			if !errors.Is(err, ErrStaleHash) {
				t.Fatalf("stale apply = %v, want ErrStaleHash", err)
			}
			for _, c := range f.Calls[calls:] {
				if !strings.HasPrefix(c, "print ") {
					t.Errorf("call %q after the review, want only prints: a refused apply must write nothing", c)
				}
			}
			if m.ApplyState().Running {
				t.Error("a refused apply must not leave the lock held")
			}
		})
	}
}

// TestAReviewOfCleanRadiosIsNotOutOfDate: a radio with no settings of its own
// prints its profile's values. Those are not drift, so a review taken then
// still applies (the review of #17, C3).
func TestAReviewOfCleanRadiosIsNotOutOfDate(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	for _, row := range f.Tables["interface/wifi"] {
		switch row["comment"] {
		case "aw:wifi:radio:5g":
			row["channel.band"] = bench5GHzBand
			row["channel.frequency"] = bench5GHzFrequency
			row["channel.width"] = bench5GHzWidth
		case "aw:wifi:radio:2g":
			row["channel.band"] = bench2GHzBand
			row["channel.width"] = bench2GHzWidth
		}
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatalf("apply of a reviewed clean router = %v, want nil", err)
	}
	waitForApply(t, m)
}

// TestApplyThatWaitedForSafeModeChecksTheRouterAgain: someone holds safe mode
// when the household applies a reviewed change (WinBox, or a restart in the
// middle of an apply), so Apply waits, and once safe mode opens it reads the
// router again. An unchanged router is changed as reviewed. One that changed
// while Apply waited is left as it is: safe mode is released, nothing is
// written, the apply says why, and the change stays for a fresh review.
func TestApplyThatWaitedForSafeModeChecksTheRouterAgain(t *testing.T) {
	for _, c := range []struct {
		name    string
		changed bool // someone edits the router while Apply waits
	}{
		{name: "an unchanged router is changed as reviewed"},
		{name: "a router that changed while Apply waited is left alone", changed: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := managedManager(t)
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			noHeldWaits(t)
			h := &heldOnce{}
			if c.changed {
				h.during = func() { typedInWinbox(f) }
			}
			m.newGuard = h.guard
			offset := len(f.Calls)
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if h.takes != 2 || strings.Join(h.conn.calls, ",") != "commit" {
				t.Fatalf("%d takes, safe-mode calls %v; want held, then open, then one release", h.takes, h.conn.calls)
			}
			if !c.changed {
				if !state.Result.OK {
					t.Errorf("apply = %+v, want the reviewed change made", state.Result)
				}
				return
			}
			if state.Result.OK || state.Result.Error != changedWhileWaitingWords {
				t.Errorf("apply = OK %v, error %q; want %q", state.Result.OK, state.Result.Error, changedWhileWaitingWords)
			}
			if w := writesOf(f.Calls[offset:]); len(w) != 0 {
				t.Errorf("wrote %v to a router that changed while Apply waited, want nothing", w)
			}
			if _, ok, err := st.Drafts.Get(ctx); err != nil || !ok {
				t.Errorf("the change = %v %v, want it kept for a fresh review", ok, err)
			}
		})
	}
}

// TestApplyStartedAndApplyFinishedBoundTheGoroutineOnceEach is M6
// (whole-branch review): cmd/amberwalld wires these two hooks to a
// shutdown WaitGroup's Add(1)/Done, the same way spawn() bounds every other
// long-lived goroutine — so ApplyStarted must fire synchronously, before
// StartApply returns (never from inside the spawned goroutine itself, or a
// caller's Wait could return before the Add it was counting on), and
// ApplyFinished must fire exactly once, after the apply genuinely finished.
func TestApplyStartedAndApplyFinishedBoundTheGoroutineOnceEach(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	started, finished := 0, 0
	m.cfg.ApplyStarted = func() { started++ }
	m.cfg.ApplyFinished = func() { finished++ }

	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	// synchronous: true the instant StartApply returns, not merely
	// "eventually" once the background goroutine gets scheduled.
	if started != 1 {
		t.Fatalf("ApplyStarted calls = %d immediately after StartApply returned, want 1", started)
	}
	if finished != 0 {
		t.Fatalf("ApplyFinished calls = %d before the apply has even run, want 0", finished)
	}
	waitForApply(t, m)
	if started != 1 || finished != 1 {
		t.Fatalf("started=%d finished=%d after the apply completed, want 1 and 1", started, finished)
	}
}

func TestOnlyOneApplyRunsAtATime(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, _ := m.Preview(ctx)
	release := make(chan struct{})
	m.newGuard = func(GuardKind, int64) Guard { return &blockingGuard{release: release} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !m.ApplyState().Running && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("second apply = %v, want ErrApplyInProgress", err)
	}
	close(release)
	waitForApply(t, m)
}

type blockingGuard struct {
	recordingGuard
	release chan struct{}
}

func (g *blockingGuard) Open(ctx context.Context) error {
	g.calls = append(g.calls, "open")
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	return nil
}

// panicGuard opens and then panics, the way a bug elsewhere in a Guard
// implementation would — the seam M6's test exercises to prove Apply's own
// panic can be recovered into a failed Result rather than crashing the
// daemon.
type panicGuard struct{ recordingGuard }

func (g *panicGuard) Open(ctx context.Context) error {
	_ = g.recordingGuard.Open(ctx)
	panic("simulated guard panic")
}

// TestRunApplyRecoversFromAPanicIntoAFailedResult is M6 (whole-branch
// review): runApply used to have no recover() anywhere in its call chain, so
// a panic inside Apply — an operation, a guard, the probe — took the whole
// daemon down with it, even though the deferred cleanup (Running cleared,
// pollers resumed) happened to run first as part of the panicking unwind.
// The guard must still get a chance to Abort, pollers must still resume, and
// the outcome must land in ApplyState as an ordinary failed Result — and
// ApplyFinished (the shutdown-WaitGroup hook M6 also adds) must still fire
// exactly once, so a caller using it to join a WaitGroup is never left
// waiting forever on a goroutine that panicked.
func TestRunApplyRecoversFromAPanicIntoAFailedResult(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Safe mode's Abort joins the drop's error with the confirmation's.
	g := &panicGuard{recordingGuard{kind: GuardSafeMode,
		abortErr: errors.Join(errors.New("closing the connection: broken pipe"), errPutBackUnconfirmed)}}
	m.newGuard = func(GuardKind, int64) Guard { return g }
	resumed := false
	m.cfg.Resume = func() { resumed = true }
	finished := make(chan struct{}, 1)
	m.cfg.ApplyFinished = func() { finished <- struct{}{} }

	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m) // must return at all: the panic must not crash the test binary

	if state.Result == nil || state.Result.OK {
		t.Fatalf("result = %+v, want a recovered failure", state.Result)
	}
	if !strings.Contains(state.Result.Error, "panic") {
		t.Errorf("error = %q, want it to mention the panic", state.Result.Error)
	}
	// Abort still asked the router to put the change back, but nothing read
	// what it did, so the put-back is not confirmed. The warning that Abort
	// failed reads on one line.
	if state.Result.Outcome != OutcomeUnconfirmed {
		t.Errorf("outcome = %q, want %q", state.Result.Outcome, OutcomeUnconfirmed)
	}
	wantWarnings := []Warning{{Words: "Amberwall could not release the change's protection cleanly.",
		Detail: "closing the connection: broken pipe; the router had not finished putting the change back after a minute"}}
	if !slices.Equal(state.Result.Warnings, wantWarnings) {
		t.Errorf("warnings = %+v, want %+v", state.Result.Warnings, wantWarnings)
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("guard calls = %v, want Abort to still run after the panic", g.calls)
	}
	if !resumed {
		t.Error("pollers must still be resumed after a recovered panic")
	}
	select {
	case <-finished:
	default:
		t.Error("ApplyFinished must still fire after a recovered panic")
	}
}

func TestApplyFailureRecordsAFailedVersionAndRaisesAnAlarm(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	p, _ := m.Preview(ctx)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			return ProbeResult{OK: false, Failed: "addresses are being handed out"}
		}, nil
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK {
		t.Fatal("a failed probe must fail the apply")
	}
	// the failed attempt is recorded, but never becomes current
	list, err := st.Versions.List(ctx, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("versions = %d %v", len(list), err)
	}
	if list[0].State != "aborted" || list[0].Current {
		t.Fatalf("failed version = %+v", list[0])
	}
	if list[1].ID == state.Version || !list[1].Current {
		t.Errorf("version 1 must stay current: %+v", list[1])
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "apply_failed"})
	if err != nil || len(alarms) != 1 {
		t.Fatalf("alarms = %+v %v", alarms, err)
	}
	if !strings.Contains(string(alarms[0].Payload), "addresses are being handed out") {
		t.Errorf("alarm payload = %s", alarms[0].Payload)
	}
	// the draft survives a failure so the user can fix and retry (spec §5)
	if _, ok, _ := st.Drafts.Get(ctx); !ok {
		t.Error("a failed apply must keep the draft")
	}
}

func TestApplyRefusesAPlanTooLargeForAnyGuard(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "home"}} // no scheduler
	m.ResetDeviceMode()
	m.planSizeOverride = MaxSafeModeOps + 1
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Guard != "" || p.Refused == "" || !strings.Contains(p.Refused, "81") {
		t.Fatalf("preview = %+v, want a refusal naming the size", p)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("apply = %v, want ErrTooLarge", err)
	}
	// force runs it unguarded, and says so
	m.newGuard = func(k GuardKind, _ int64) Guard { return &recordingGuard{kind: k} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, true); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.Guard != GuardNone {
		t.Errorf("forced apply guard = %q", state.Result.Guard)
	}
	if !slices.Contains(state.Result.Warnings, unprotectedWarning) {
		t.Errorf("warnings = %+v, want %+v among them", state.Result.Warnings, unprotectedWarning)
	}
}

// unprotectedWarning is what a change forced through without protection says.
var unprotectedWarning = Warning{Words: "This change was made without protection, because it was too large for safe " +
	"mode and Amberwall could not confirm that your router allows a scheduled restore."}

// TestAnUnreadableDeviceModeRefusesALargeApply is decision 13 end to end. A
// router that does not answer for /system/device-mode at all — the CHR, whose
// menu does not exist, or a read that failed — has not told Amberwall it has
// a scheduler, so a plan past MaxSafeModeOps refuses instead of running
// behind a guard nobody confirmed. The refusal names the reason, and force
// still runs it unguarded exactly as it does for a router known to be in
// "home" mode.
func TestAnUnreadableDeviceModeRefusesALargeApply(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	delete(f.Tables, "system/device-mode") // the Fake answers 404 for a table it has never seen
	m.ResetDeviceMode()
	m.planSizeOverride = MaxSafeModeOps + 1
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Guard != "" {
		t.Fatalf("guard = %q, want no guard at all: the scheduler was never confirmed", p.Guard)
	}
	if !strings.Contains(p.Refused, "could not be confirmed") || !strings.Contains(p.Refused, "81") {
		t.Fatalf("refused = %q, want the size and the reason", p.Refused)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("apply = %v, want ErrTooLarge", err)
	}
	// force is unchanged: it runs unguarded and says so.
	m.newGuard = func(k GuardKind, _ int64) Guard { return &recordingGuard{kind: k} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, true); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.Guard != GuardNone {
		t.Errorf("forced apply guard = %q, want none", state.Result.Guard)
	}
	if !slices.Contains(state.Result.Warnings, unprotectedWarning) {
		t.Errorf("warnings = %+v, want %+v among them", state.Result.Warnings, unprotectedWarning)
	}
}

// transientDeviceMode wraps a Fake so its /system/device-mode read can fail
// the way a live router fails — a transport error, not the 404 an absent menu
// answers — and counts every attempt.
type transientDeviceMode struct {
	*routeros.Fake
	err   error
	reads int
}

func (f *transientDeviceMode) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "system/device-mode" {
		f.reads++
		if f.err != nil {
			return nil, f.err
		}
	}
	return f.Fake.Print(ctx, path, opts)
}

// TestATransientDeviceModeReadRefusesAndIsNotCached is the OTHER route to
// deviceModeOf's nil, and the one decision 13 changed the meaning of. An
// absent menu — the CHR, covered by
// TestAnUnreadableDeviceModeRefusesALargeApply — is cached, because asking
// again answers the same way for ever. A read that failed for any other reason
// is deliberately not, because the next apply may well get an answer; both
// fail closed, so what the difference buys is a retry rather than a router.
func TestATransientDeviceModeReadRefusesAndIsNotCached(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.planSizeOverride = MaxSafeModeOps + 1
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "advanced"}}
	flaky := &transientDeviceMode{Fake: f, err: errors.New("connection reset by peer")}
	m.cfg.Client = func() (routeros.Client, error) { return flaky, nil }

	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Guard != "" || !strings.Contains(p.Refused, "could not be confirmed") {
		t.Fatalf("preview = %+v, want the refusal a device mode nobody could read earns", p)
	}
	attempts := flaky.reads
	if attempts == 0 {
		t.Fatal("device-mode was never read")
	}

	// Not cached: the next preview asks the router again, and once it answers,
	// the mode it reports is what picks the guard.
	flaky.err = nil
	p2, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if flaky.reads <= attempts {
		t.Fatalf("device-mode reads = %d after a failed one, want a fresh attempt: a transient failure is not cached", flaky.reads)
	}
	if p2.Guard != GuardScheduler {
		t.Fatalf("guard = %q, want the scheduler: the retried read says advanced mode allows it", p2.Guard)
	}
}

// TestStartApplyRefusesWhileARestoreIsPending is fix round 1, item 1: a
// scheduler-guard restore armed by an earlier, aborted apply must block every
// new apply, not just one that would itself pick the scheduler guard — a
// retry that now fits under the safe-mode gate would otherwise commit right
// on top of a router that is about to reboot itself back to the old backup,
// silently discarding the commit.
func TestStartApplyRefusesWhileARestoreIsPending(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Guard != GuardSafeMode {
		t.Fatalf("guard = %q, want safe mode so the pending-restore check is the only thing refusing this", p.Guard)
	}
	// an earlier, aborted apply's scheduler guard left a restore armed
	f.Tables["system/scheduler"] = []routeros.Object{{".id": "*s1", "comment": guardComment}}
	paused, resumed := 0, 0
	m.cfg.Pause = func() { paused++ }
	m.cfg.Resume = func() { resumed++ }
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); !errors.Is(err, ErrRestorePending) {
		t.Fatalf("apply = %v, want ErrRestorePending", err)
	}
	if m.ApplyState().Running {
		t.Error("a refused apply must not leave the lock held")
	}
	if paused != 0 || resumed != 0 {
		t.Errorf("pollers must never be touched for a refused apply: paused=%d resumed=%d", paused, resumed)
	}
	// once the restore clears, the exact same preview still applies cleanly
	f.Tables["system/scheduler"] = []routeros.Object{}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
}

// TestDeviceModeIsCachedUntilReset is fix round 1, item 2: deviceModeOf
// caches its read, so a size that depends on the scheduler being available
// keeps seeing the old mode until something tells the Manager to forget it.
func TestDeviceModeIsCachedUntilReset(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	m.planSizeOverride = MaxSafeModeOps + 1 // force the guard decision to depend on device-mode
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "advanced"}}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Guard != GuardScheduler {
		t.Fatalf("guard = %q, want the scheduler while advanced mode allows it", p.Guard)
	}
	// the router's mode changes for real, but nothing has told the cache yet
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "home"}}
	p2, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p2.Guard != GuardScheduler {
		t.Fatalf("guard = %q, want the cached mode to still say the scheduler is available", p2.Guard)
	}
	m.ResetDeviceMode()
	p3, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p3.Guard != "" || p3.Refused == "" || !strings.Contains(p3.Refused, "81") {
		t.Fatalf("preview = %+v, want a fresh read to see home mode and refuse", p3)
	}
}

// TestDeviceModeReadCarriesTheSchedulerFlagThroughToTheGuard pins the whole
// path of M3d Task 6's one-rule change: the apply's restricted print of
// /system/device-mode asks for mode AND scheduler, deviceModeOf caches what
// came back, SchedulerAvailable reads the flag, and SelectGuard refuses a
// plan past MaxSafeModeOps when the flag says no. The Fake trims rows to the
// PropList, so a typo there drops the flag and this test goes red.
func TestDeviceModeReadCarriesTheSchedulerFlagThroughToTheGuard(t *testing.T) {
	ctx := context.Background()
	fake := routeros.NewFake()
	fake.Tables["system/device-mode"] = []routeros.Object{{".id": "*1", "mode": "advanced", "scheduler": "no"}}
	m, _ := testManager(t, fake)
	mode := m.deviceModeOf(ctx, fake)
	if SchedulerAvailable(mode) {
		t.Fatalf("device-mode %v read as scheduler-available; the read must carry scheduler=no", mode)
	}
	if _, err := SelectGuard(MaxSafeModeOps+1, SchedulerAvailable(mode), false); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a %d-op plan with the scheduler off = %v, want ErrTooLarge", MaxSafeModeOps+1, err)
	}
	m.ResetDeviceMode()
	fake.Tables["system/device-mode"] = []routeros.Object{{".id": "*1", "mode": "advanced", "scheduler": "yes"}}
	mode = m.deviceModeOf(ctx, fake)
	if !SchedulerAvailable(mode) {
		t.Fatalf("device-mode %v read as unavailable; the read must carry scheduler=yes", mode)
	}
	if kind, err := SelectGuard(MaxSafeModeOps+1, SchedulerAvailable(mode), false); err != nil || kind != GuardScheduler {
		t.Fatalf("a %d-op plan with the scheduler on = %v, %v, want GuardScheduler", MaxSafeModeOps+1, kind, err)
	}
}

// TestPreviewAndStartApplyRefuseWithNoDraft is fix round 1, item 3: the
// no-pending-change exit, on both entry points, before any router work.
func TestPreviewAndStartApplyRefuseWithNoDraft(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, routeros.NewFake())
	if _, err := m.Preview(ctx); !errors.Is(err, ErrNoDraft) {
		t.Fatalf("Preview with no draft = %v, want ErrNoDraft", err)
	}
	if err := m.StartApply(ctx, "ajay", "", false); !errors.Is(err, ErrNoDraft) {
		t.Fatalf("StartApply with no draft = %v, want ErrNoDraft", err)
	}
	if m.ApplyState().Running {
		t.Error("a refused apply must not leave the lock held")
	}
}

// TestStartApplyRefusesAFatalFinding is fix round 1, item 3: a fatal
// predictor finding must refuse the apply outright, before the lock is taken
// or the pollers are touched — renumbering the main network out from under
// the Amberwall host address is predict.go's host-network fatal rule.
func TestStartApplyRefusesAFatalFinding(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Networks[0].Subnet = "10.50.0.0/24"
	doc.Networks[0].Gateway = "10.50.0.1"
	doc.Networks[0].DHCP.RangeStart = "10.50.0.100"
	doc.Networks[0].DHCP.RangeEnd = "10.50.0.254"
	// the fixture's two reserved-IP devices must move with the main network,
	// or schema validation refuses the draft before Predict ever sees it.
	reservedIPs := []string{"10.50.0.50", "10.50.0.51"}
	for i := range doc.Devices {
		if doc.Devices[i].ReservedIP != "" {
			doc.Devices[i].ReservedIP, reservedIPs = reservedIPs[0], reservedIPs[1:]
		}
	}
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !HasFatal(p.Findings) {
		t.Fatalf("findings = %+v, want a fatal host-network finding", p.Findings)
	}
	paused, resumed := 0, 0
	m.cfg.Pause = func() { paused++ }
	m.cfg.Resume = func() { resumed++ }
	err = m.StartApply(ctx, "ajay", p.LiveHash, false)
	if err == nil || !strings.Contains(err.Error(), "lock Amberwall out") {
		t.Fatalf("apply = %v, want the fatal-finding refusal", err)
	}
	if m.ApplyState().Running {
		t.Error("a refused apply must not leave the lock held")
	}
	if paused != 0 || resumed != 0 {
		t.Errorf("pollers must never be touched for a refused apply: paused=%d resumed=%d", paused, resumed)
	}
}

func TestHoldApplyBlocksAnApplyAndReleasesIt(t *testing.T) {
	m, _, _ := managedManager(t)
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	if !m.ApplyState().Running {
		t.Error("a held lock must report as running, so the UI shows something is happening")
	}
	if err := m.StartApply(context.Background(), "ajay", "", false); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("StartApply during a take-over = %v, want ErrApplyInProgress", err)
	}
	if _, err := m.HoldApply("setting the router up from scratch"); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("a second hold = %v, want ErrApplyInProgress", err)
	}
	release(Result{OK: true})
	if m.ApplyState().Running {
		t.Error("release must clear the lock")
	}
	release(Result{OK: true}) // safe twice: the job's defer and its error path both call it
}

func TestHoldApplyRecordsHowTheHolderFinished(t *testing.T) {
	// GET /apply/current answers for a take-over too, because a take-over
	// holds this lock. Released without an outcome, it would tell every client
	// that an apply started and never finished, for the rest of the process's
	// life.
	m, _, _ := managedManager(t)
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	if st := m.ApplyState(); st.Progress.Phase != "started" || st.Result != nil {
		t.Fatalf("a held lock = %+v, want a started apply with no result yet", st)
	}
	release(Result{Error: "the router did not come back"})
	st := m.ApplyState()
	switch {
	case st.Running:
		t.Error("release must clear the lock")
	case st.Progress.Phase != "aborted":
		t.Errorf("phase = %q, want aborted", st.Progress.Phase)
	case st.Result == nil || st.Result.OK:
		t.Errorf("result = %+v, want the failure the holder reported", st.Result)
	case st.Progress.Message != "the router did not come back":
		t.Errorf("message = %q, want the holder's own words", st.Progress.Message)
	}
	// A second release must not rewrite what happened.
	release(Result{OK: true})
	if got := m.ApplyState(); got.Result.OK {
		t.Error("a second release overwrote the outcome the first one recorded")
	}
}

// TestApplyStateResultIsPublishedAsACopy pins the contract m.state.Result
// must hold (m2b.md carry-forward): once HoldApply's returned func has
// published a Result, nothing the caller does to its own copy afterward may
// change what ApplyState().Result reports.
func TestApplyStateResultIsPublishedAsACopy(t *testing.T) {
	m, _ := testManager(t, routeros.NewFake())
	finish, err := m.HoldApply("doing something")
	if err != nil {
		t.Fatal(err)
	}
	res := Result{OK: true, Warnings: []Warning{{Words: "first"}}}
	finish(res)

	res.OK = false
	res.Warnings = append(res.Warnings, Warning{Words: "second"})

	got := m.ApplyState().Result
	if got == nil || !got.OK || len(got.Warnings) != 1 || got.Warnings[0].Words != "first" {
		t.Fatalf("published Result = %+v, want what finish(res) captured, unaffected by the caller's own res afterward", got)
	}
}

func TestHoldApplyJoinsTheShutdownWaitGroup(t *testing.T) {
	// ApplyStarted/ApplyFinished are what serve.go uses to make shutdown wait
	// for a running apply; a take-over must be waited for the same way, or a
	// SIGTERM mid-reset closes the store while the job is still writing.
	started, finished := 0, 0
	m, _, _ := managedManager(t)
	m.cfg.ApplyStarted = func() { started++ }
	m.cfg.ApplyFinished = func() { finished++ }
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	if started != 1 || finished != 0 {
		t.Fatalf("started=%d finished=%d", started, finished)
	}
	// ApplyFinished runs before Running clears, exactly as runApply's own
	// defers order them: a caller polling Running as its completion signal
	// must never see it clear before the shutdown hook has run.
	m.cfg.ApplyFinished = func() {
		finished++
		if !m.ApplyState().Running {
			t.Error("the lock was released before the shutdown hook ran")
		}
	}
	release(Result{OK: true})
	if finished != 1 {
		t.Fatalf("finished = %d", finished)
	}
}

// mustJSON is a document's canonical JSON, for a test that only needs to know
// the intent still loads and marshals (the assertion that a maintenance fix
// left the current document alone).
func mustJSON(t *testing.T, doc *intent.Document) []byte {
	t.Helper()
	if doc == nil {
		t.Fatal("the current intent must still load")
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestStartMaintenanceRunsTheOrdinaryPipelineWithNoDraft(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	// /system/logging/action is a menu the differ never manages, so the fake
	// router has no table for it until something writes one. Seeding it is
	// what a real router already carries: the row the take-over wrote, now
	// pointing somewhere else.
	f.Tables["system/logging/action"] = []routeros.Object{
		{".id": "*99", "name": "awremote", "remote": "10.0.0.1"}}
	guard := &recordingGuard{}
	m.newGuard = func(GuardKind, int64) Guard { return guard }
	ops := []Op{{Kind: OpSet, Menu: "/system/logging/action", Path: "system/logging/action",
		Ref: "name:awremote", ID: "*99", Props: map[string]string{"remote": "192.168.88.10"}}}
	if err := m.StartMaintenance(ctx, "ajay", ops, []string{"Told the router where to send its log again"}); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
	// Same guard, same probe, same version machinery as any other apply.
	if !slices.Contains(guard.calls, "open") || !slices.Contains(guard.calls, "commit") {
		t.Fatalf("guard calls = %v — a maintenance fix must be guarded like everything else", guard.calls)
	}
	// The op really ran: the router carries the change, not merely the version row.
	if got := f.Tables["system/logging/action"][0]["remote"]; got != "192.168.88.10" {
		t.Errorf("remote = %q, want the op to have reached the router", got)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if v.Source != "audit-fix" || v.State != "applied" {
		t.Fatalf("version = %+v", v)
	}
	if len(v.Summary) != 1 || v.Summary[0] != "Told the router where to send its log again" {
		t.Errorf("summary = %v, want the caller's own words", v.Summary)
	}
	// The intent is unchanged: a maintenance fix touches a menu the intent
	// does not model, so there is nothing for it to say.
	prev, _, _ := m.currentDoc(ctx)
	if string(mustJSON(t, prev)) == "" {
		t.Fatal("the current intent must still load")
	}
}

func TestStartMaintenanceLeavesAnUnrelatedDraftAlone(t *testing.T) {
	// finishApply deletes the draft on success. A maintenance fix has no draft
	// of its own, so it must not delete somebody else's pending change.
	ctx := context.Background()
	m, _, _ := managedManager(t) // managedManager leaves a pending change behind
	before, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatal("expected a pending change to exist")
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	if err := m.StartMaintenance(ctx, "ajay", []Op{{Kind: OpSet, Menu: "/ip/ssh", Path: "ip/ssh",
		Ref: "singleton", Props: map[string]string{"strong-crypto": "yes"}}}, []string{"x"}); err != nil {
		t.Fatal(err)
	}
	waitForApply(t, m)
	after, ok, err := m.Draft(ctx)
	if err != nil || !ok {
		t.Fatal("the unrelated pending change was discarded")
	}
	if after.At != before.At {
		t.Error("the pending change must be untouched")
	}
}

func TestStartMaintenanceRefusesDuringAnApply(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	defer release(Result{OK: true})
	if err := m.StartMaintenance(ctx, "ajay", []Op{{Kind: OpSet}}, nil); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("= %v", err)
	}
}

func TestStartMaintenanceRefusesAnEmptyOpList(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if err := m.StartMaintenance(ctx, "ajay", nil, nil); !errors.Is(err, ErrNothingToFix) {
		t.Fatalf("= %v", err)
	}
}

func TestStartMaintenanceRefusesAPendingRestore(t *testing.T) {
	// A restore armed by an earlier, aborted apply blocks every new write,
	// this one included: committing right before that restore reboots the
	// router back would silently discard the fix.
	ctx := context.Background()
	m, _, f := managedManager(t)
	f.Tables["system/scheduler"] = []routeros.Object{
		{".id": "*1", "comment": guardComment, "on-event": "/system/reboot"}}
	err := m.StartMaintenance(ctx, "ajay", []Op{{Kind: OpSet, Menu: "/ip/ssh", Path: "ip/ssh",
		Ref: "singleton", Props: map[string]string{"strong-crypto": "yes"}}}, []string{"x"})
	if !errors.Is(err, ErrRestorePending) {
		t.Fatalf("= %v", err)
	}
}

// logLines returns the captured log's lines whose message is msg. D3 (bench
// finding 14) is the daemon keeping a record of what it did to the router, so
// these three helpers read that record as text: the line's own key=value
// pairs, never a fixed rendering of the whole line.
func logLines(buf *bytes.Buffer, msg string) []string {
	want := "msg=" + strconv.Quote(msg)
	var out []string
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, want) {
			out = append(out, line)
		}
	}
	return out
}

// logAttr is one key=value pair of a captured log line, unquoted.
func logAttr(t *testing.T, line, key string) string {
	t.Helper()
	for _, field := range strings.Fields(line) {
		if k, v, ok := strings.Cut(field, "="); ok && k == key {
			return strings.Trim(v, `"`)
		}
	}
	t.Fatalf("no %s= in %q", key, line)
	return ""
}

// logDuration reads a line's duration attribute and requires it to be an
// elapsed time rather than a number that merely looks like one.
func logDuration(t *testing.T, line string) time.Duration {
	t.Helper()
	got := logAttr(t, line, "duration")
	d, err := time.ParseDuration(got)
	if err != nil || d < 0 {
		t.Fatalf("duration = %q in %q, want an elapsed time", got, line)
	}
	return d
}

// TestAnApplyLogsOneLineWithWhatItDid pins D3's apply line. On the bench the
// daemon made sixteen changes to the router in one evening — three pauses,
// four rule and bedtime applies, six protection applies — and the log said
// nothing about any of them (finding 14). The line carries what a reader needs
// to find the change in the history: which source, which version, which
// guard, how many operations, how long it took and how it ended. The
// household sentence stays out of it; the version number is what the history
// is keyed by.
func TestAnApplyLogsOneLineWithWhatItDid(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	lines := logLines(buf, "a change to the router finished")
	if len(lines) != 1 {
		t.Fatalf("%d apply lines, want exactly one: %q", len(lines), buf.String())
	}
	for _, want := range []struct{ key, value string }{
		{"source", "import"},
		{"version", strconv.FormatInt(state.Version, 10)},
		{"guard", "safe-mode"},
		{"operations", strconv.Itoa(p.OpCount)},
		{"outcome", "applied"},
	} {
		if got := logAttr(t, lines[0], want.key); got != want.value {
			t.Errorf("%s = %q, want %q in %q", want.key, got, want.value, lines[0])
		}
	}
	logDuration(t, lines[0])
}

// TestAFailedApplyLogsItsOutcome is the other half of the apply line: an apply
// that ended badly says so, in the same line, so a reader can tell a change
// that landed from one the guard rolled back.
func TestAFailedApplyLogsItsOutcome(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			return ProbeResult{OK: false, Failed: "addresses are being handed out"}
		}, nil
	}
	buf := captureSlog(t)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK {
		t.Fatal("a failed probe must fail the apply")
	}
	lines := logLines(buf, "a change to the router finished")
	if len(lines) != 1 {
		t.Fatalf("%d apply lines, want exactly one: %q", len(lines), buf.String())
	}
	if got := logAttr(t, lines[0], "outcome"); got != "aborted" {
		t.Errorf("outcome = %q, want aborted in %q", got, lines[0])
	}
}

// TestTheReviewJudgesAsTheForcedApplyWill is M5c spec §4.1: for every guard a
// plan can get, the level the review shows for a promoted rule is the level
// the forced apply decides on. A plan too large for safe mode, on a router
// whose scheduler is not confirmed, previews with no guard and a refusal; the
// only way on is "Apply it anyway", and forced it runs unguarded, where
// p.risky's findings are fatal. Judged as a guarded apply, the review showed
// "Check this" and offered to force it, and the forced apply then refused with
// "this change would lock Amberwall out of the router".
func TestTheReviewJudgesAsTheForcedApplyWill(t *testing.T) {
	tooLarge := func(mode []routeros.Object) func(*Manager, *routeros.Fake) {
		return func(m *Manager, f *routeros.Fake) {
			if mode == nil {
				delete(f.Tables, "system/device-mode") // the CHR: no such menu
			} else {
				f.Tables["system/device-mode"] = mode
			}
			m.ResetDeviceMode()
			m.planSizeOverride = MaxSafeModeOps + 1
		}
	}
	cases := []struct {
		name  string
		setup func(*Manager, *routeros.Fake)
		guard GuardKind // what the review shows; "" is a refusal
		level string    // winbox-off's level, in the review and for the forced apply
	}{
		{"safe mode", func(*Manager, *routeros.Fake) {}, GuardSafeMode, "risky"},
		{"too large, with the scheduler", tooLarge([]routeros.Object{{"mode": "advanced"}}), GuardScheduler, "risky"},
		{"too large, in home mode: unprotected when forced", tooLarge([]routeros.Object{{"mode": "home"}}), "", "fatal"},
		{"too large, no device mode: unprotected when forced", tooLarge(nil), "", "fatal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, _, f := managedManager(t)
			// The router reports the address Amberwall knew, so the review
			// says nothing about it (launch-safety spec T4).
			answerOwnSession(t, m, "192.168.88.10")
			doc := loadDoc(t, "hap-ax3-home.yaml")
			doc.Security.Services["winbox"] = "off" // winbox-off: raised by p.risky, so promoted
			yaml, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
				t.Fatal(err)
			}
			c.setup(m, f)

			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if p.Guard != c.guard || (c.guard == "") != (p.Refused != "") {
				t.Fatalf("review guard = %q, refused = %q; want guard %q", p.Guard, p.Refused, c.guard)
			}
			shown := findRule(p.Findings, "winbox-off")
			if shown == nil || len(p.Findings) != 1 {
				t.Fatalf("review findings = %+v, want winbox-off alone", p.Findings)
			}

			// "Apply it anyway": the forced apply refuses on a fatal finding,
			// and otherwise runs.
			m.newGuard = func(k GuardKind, _ int64) Guard { return &recordingGuard{kind: k} }
			decided := "risky"
			switch err := m.StartApply(ctx, "ajay", p.LiveHash, true); {
			case errors.Is(err, ErrFatalFinding):
				decided = "fatal"
				if !strings.Contains(err.Error(), shown.Message) {
					t.Errorf("forced apply = %v, want winbox-off's own sentence", err)
				}
			case err != nil:
				t.Fatalf("forced apply = %v", err)
			default:
				waitForApply(t, m)
			}
			if shown.Level != decided {
				t.Errorf("the review shows winbox-off as %q, but the forced apply decided %q", shown.Level, decided)
			}
			if shown.Level != c.level {
				t.Errorf("the review shows winbox-off as %q, want %q", shown.Level, c.level)
			}
		})
	}
}

// TestTheReviewRefusesToMoveTheRouterAddressAmberwallDials: the review reads
// router.host, where Amberwall dials the router, and gives it to the predictor
// (M5c spec §4.3). A change that takes that address off the router shows as
// Blocked, and the apply refuses it, forced or not. With no router.host
// stored, the same change is not refused for it.
func TestTheReviewRefusesToMoveTheRouterAddressAmberwallDials(t *testing.T) {
	cases := []struct {
		name, routerHost string
		blocked          bool
	}{
		{"the address Amberwall dials, with its port", "192.168.88.1:443", true},
		{"nothing stored", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			if c.routerHost != "" {
				if err := st.Settings.Set(ctx, "router.host", c.routerHost); err != nil {
					t.Fatal(err)
				}
			}
			doc := loadDoc(t, "hap-ax3-home.yaml")
			doc.Networks[0].Gateway = "192.168.88.2"
			yaml, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
				t.Fatal(err)
			}
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got := findRule(p.Findings, "router-address")
			if !c.blocked {
				if got != nil {
					t.Fatalf("review: router-address = %+v, want none", *got)
				}
				return
			}
			if got == nil || got.Level != "fatal" {
				t.Fatalf("review: router-address = %+v, want it Blocked (all: %+v)", got, p.Findings)
			}
			for _, force := range []bool{false, true} {
				err := m.StartApply(ctx, "ajay", p.LiveHash, force)
				if !errors.Is(err, ErrFatalFinding) || !strings.Contains(err.Error(), got.Message) {
					t.Errorf("apply (force=%v) = %v, want ErrFatalFinding with router-address's sentence", force, err)
				}
			}
		})
	}
}

// TestADeviceModeReadAcrossAResetIsNotCached is M5c spec §5.4's B4.
// deviceModeOf unlocks while the router answers, and a reconnect can reset
// the cache in that window: Connect and Repin call ResetDeviceMode from their
// own goroutine. The answer still goes to the caller that read it, but it
// came over the connection the reset replaced, so it is not cached, and the
// next read asks the router again. Cached, it would hide the new mode until
// the next reset.
func TestADeviceModeReadAcrossAResetIsNotCached(t *testing.T) {
	ctx := context.Background()
	fake := routeros.NewFake()
	fake.Tables["system/device-mode"] = []routeros.Object{{".id": "*1", "mode": "advanced", "scheduler": "no"}}
	m, _ := testManager(t, fake)
	reset := false
	m.deviceModeReadBlock = func() {
		m.deviceModeReadBlock = nil
		// Between the router's answer and the cache write, the mode changes
		// and the connection is rebuilt.
		fake.Tables["system/device-mode"] = []routeros.Object{{".id": "*1", "mode": "advanced", "scheduler": "yes"}}
		done := make(chan struct{})
		go func() {
			m.ResetDeviceMode()
			close(done)
		}()
		<-done
		reset = true
	}
	if mode := m.deviceModeOf(ctx, fake); SchedulerAvailable(mode) {
		t.Fatalf("the read the reset overtook = %v, want what it read (scheduler=no)", mode)
	}
	if !reset {
		t.Fatal("the reset never landed between the read and the cache write")
	}
	if mode := m.deviceModeOf(ctx, fake); !SchedulerAvailable(mode) {
		t.Fatalf("the read after the reset = %v, want the router's new answer (scheduler=yes): the answer from before the reset was cached", mode)
	}
}

// TestAFailedExportPutsNoRouterOutputInTheResult is S5 of the launch-safety
// spec. ExecRaw puts everything the router printed into its error, and the
// configuration snapshot's warning was that error's text: half an export,
// passphrase and all, in Result.Warnings, which GET /api/v1/apply/current
// serves to every signed-in browser. A session that drops mid-export leaves
// exactly this: a quoted value with no closing quote, and a non-zero status.
func TestAFailedExportPutsNoRouterOutputInTheResult(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	srv := wireSSH(t, m)
	srv.Exec = func(cmd string) (string, int) {
		if cmd == "/export terse show-sensitive" {
			return "/interface wifi security\nadd name=aw-home passphrase=\"two words", 1
		}
		return "", 0
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	logs := captureSlog(t)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	// What the router printed: the secret, and the line it sat on.
	printed := []string{"two words", `"two`, "passphrase", "aw-home", "/interface"}
	for _, w := range state.Result.Warnings {
		for _, part := range printed {
			if strings.Contains(w.Words+" "+w.Detail, part) {
				t.Errorf("warning %+v holds %q, from what the router printed", w, part)
			}
		}
	}
	want := Warning{Words: "Amberwall could not keep a copy of your router's own configuration with this change.",
		Detail: "the router ended the export with status 1"}
	if !slices.Contains(state.Result.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v among them", state.Result.Warnings, want)
	}
	lines := logLines(logs, "could not read the router's configuration snapshot")
	if len(lines) != 1 {
		t.Fatalf("%d snapshot lines in the log, want one: %q", len(lines), logs.String())
	}
	if !strings.Contains(lines[0], "level=WARN") ||
		!strings.Contains(lines[0], `reason="the router ended the export with status 1"`) {
		t.Errorf("the log line is %q, want a warning with the reason", lines[0])
	}
	for _, part := range printed {
		if strings.Contains(logs.String(), part) {
			t.Errorf("the log holds %q, from what the router printed: %q", part, logs.String())
		}
	}
}

// TestASnapshotWithNoConnectionSaysSoInPlainWords is the other read
// liveExport makes: the connection itself. Its error is not the router's
// output, but the warning is built the same way, from the error's kind.
func TestASnapshotWithNoConnectionSaysSoInPlainWords(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.cfg.SSH = func(context.Context) (*routeros.SSH, error) {
		return nil, errors.New("ssh: handshake failed: aw-home said no")
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	want := Warning{Words: "Amberwall could not keep a copy of your router's own configuration with this change.",
		Detail: "the connection to the router failed"}
	if !slices.Contains(state.Result.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v among them", state.Result.Warnings, want)
	}
}

// TestAFailedApplyPublishesItsErrorMasked is S5's mask on publish. The
// Result's error is served by GET /api/v1/apply/current, and so is the
// progress message beside it; both terminal events carry it too. A commit
// that fails with router text holding a cut-off passphrase is published
// masked in all four places.
func TestAFailedApplyPublishesItsErrorMasked(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard {
		return &recordingGuard{kind: GuardSafeMode,
			commitErr: errors.New(`the router said: add name=aw-home passphrase="two words`)}
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK {
		t.Fatalf("result = %+v, want the failed commit to fail the apply", state.Result)
	}
	const want = "the router said: add name=aw-home passphrase=••••••••"
	if state.Result.Error != want {
		t.Errorf("the result's error = %q, want %q", state.Result.Error, want)
	}
	if state.Progress.Message != want {
		t.Errorf("the progress GET /apply/current answers with = %q, want %q", state.Progress.Message, want)
	}
	var messages []string
	for drained := false; !drained; {
		select {
		case ev := <-m.Events():
			if d, ok := ev.Data.(Progress); ok && ev.Name == "apply" && (d.Phase == "aborted" || d.Phase == "failed") {
				messages = append(messages, d.Message)
			}
		default:
			drained = true
		}
	}
	if len(messages) < 2 {
		t.Fatalf("%d terminal apply events, want Apply's own and finishApply's", len(messages))
	}
	for i, msg := range messages {
		if msg != want {
			t.Errorf("terminal event %d = %q, want %q", i, msg, want)
		}
	}
}

// TestAFailedApplyRaisesItsAlarmWithTheErrorMasked is S5's mask on publish
// for the apply_failed alarm (ruling PA-1). Its payload carries the
// Result's error, notify.Format makes that the push's body, and a push goes
// to a third-party service: ntfy, Telegram, a webhook. A failed commit has
// no operation, so maskedFailure, which masks an operation's own values,
// has nothing to match here: router text holding a cut-off passphrase
// reaches the alarm masked all the same, in the words GET /apply/current
// serves.
func TestAFailedApplyRaisesItsAlarmWithTheErrorMasked(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.newGuard = func(GuardKind, int64) Guard {
		return &recordingGuard{kind: GuardSafeMode,
			commitErr: errors.New(`the router said: add name=aw-home passphrase="two words`)}
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); state.Result.OK {
		t.Fatalf("result = %+v, want the failed commit to fail the apply", state.Result)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "apply_failed"})
	if err != nil || len(alarms) != 1 {
		t.Fatalf("alarms = %+v %v", alarms, err)
	}
	payload := map[string]string{}
	if err := json.Unmarshal(alarms[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"two words", `"two`, "words"} {
		if strings.Contains(payload["error"], part) {
			t.Errorf("the alarm's error %q holds %q", payload["error"], part)
		}
	}
	const want = "the router said: add name=aw-home passphrase=••••••••"
	if payload["error"] != want {
		t.Errorf("the alarm's error = %q, want %q", payload["error"], want)
	}
}

// TestARadioTheChangeSwitchesOnAndThatFailsIsPutBack: a radio that was
// switched off before the change reads "disabled", not failed, so a change
// that switches it on and leaves it failed is put back.
func TestARadioTheChangeSwitchesOnAndThatFailsIsPutBack(t *testing.T) {
	noProbeWaits(t)
	ctx := context.Background()
	m, _, f := managedManager(t)
	r := &radioRouter{Fake: f,
		states:     map[string]routeros.Object{"wifi2": radioRunning, "wifi1": {"state": "disabled"}},
		afterWrite: map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioFailed}}
	m.cfg.Client = func() (routeros.Client, error) { return r, nil }
	g := &recordingGuard{kind: GuardSafeMode}
	m.newGuard = func(GuardKind, int64) Guard { return g }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK || state.Result.Probe.Failed != "Wi-Fi is on the air" {
		t.Fatalf("result = %+v, want the radio the change switched on to fail the check", state.Result)
	}
	c := checkNamed(state.Result.Probe, "Wi-Fi is on the air")
	if want := "wifi2 (running), wifi1 (failed: no available channels)"; c == nil || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("guard calls = %v, want the change put back", g.calls)
	}
}

// endingEvents drains the manager's events and returns the events that end an
// apply, Apply's own and finishApply's, and the apply_failed alarms raised.
func endingEvents(m *Manager) (ends []Progress, raised []store.Alarm) {
	for {
		select {
		case ev := <-m.Events():
			switch d := ev.Data.(type) {
			case Progress:
				if ev.Name == "apply" && (d.Phase == "aborted" || d.Phase == "failed" || d.Phase == "done") {
					ends = append(ends, d)
				}
			case store.Alarm:
				if ev.Name == "alarms" && d.Type == "apply_failed" && d.State == "new" {
					raised = append(raised, d)
				}
			}
		default:
			return ends, raised
		}
	}
}

// pushOf is the push the server's dispatch makes of an apply_failed alarm.
func pushOf(t *testing.T, a store.Alarm) (fields map[string]string, push notify.Message) {
	t.Helper()
	if err := json.Unmarshal(a.Payload, &fields); err != nil {
		t.Fatal(err)
	}
	return fields, notify.Format("apply_failed", fields, "")
}

// TestTheEventsThatEndAnApplySayHowItEnded: Apply's own last event and
// finishApply's end every apply. A change that was kept ends done twice. One
// whose protection never opened, or that could not be kept after its check
// passed, ends failed, then aborted. One that was put back ends aborted
// twice.
func TestTheEventsThatEndAnApplySayHowItEnded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		guard   *recordingGuard
		healthy bool // whether the after-change check passes
		want    []string
	}{
		{"kept", &recordingGuard{kind: GuardSafeMode}, true, []string{"done", "done"}},
		{"the protection never opened", &recordingGuard{kind: GuardSafeMode,
			openErr: errors.New("safe mode is not available")}, true, []string{"failed", "aborted"}},
		{"not kept after its check passed", &recordingGuard{kind: GuardSafeMode,
			commitErr: errors.New("closing the connection: broken pipe")}, true, []string{"failed", "aborted"}},
		{"put back", &recordingGuard{kind: GuardSafeMode}, false, []string{"aborted", "aborted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, _, _ := managedManager(t)
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			m.newGuard = func(GuardKind, int64) Guard { return tc.guard }
			m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
				return func(context.Context) ProbeResult {
					if tc.healthy {
						return ProbeResult{OK: true}
					}
					return ProbeResult{Failed: "router answers",
						Checks: []ProbeCheck{{Name: "router answers", Detail: "the router did not answer"}}}
				}, nil
			}
			drainEvents(m)
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			waitForApply(t, m)
			ends, _ := endingEvents(m)
			var phases []string
			for _, end := range ends {
				phases = append(phases, end.Phase)
			}
			if !slices.Equal(phases, tc.want) {
				t.Errorf("the events that end the apply = %v, want %v", phases, tc.want)
			}
		})
	}
}

// TestAChangeCutShortByARestartSaysTheRouterRestarted: the router took the
// change's writes and then restarted. The restart dropped the safe-mode
// session, the router's secure shell refused while it started up, and then a
// new session took safe mode at once, as it does on a router with nothing to
// undo. The router has now been up for less time than the change has run, so
// it may have kept part of the change. The result, both events that end the
// apply, GET /apply/current and the push say it restarted, and the push
// claims no undo. The change stays waiting, so the review shows what is
// still to do.
func TestAChangeCutShortByARestartSaysTheRouterRestarted(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	waits := fakeApplyClock(t)
	refused := errors.New("dial +ct: connection refused")
	r := &safeModeRouter{takes: []error{nil, refused, refused, refused, nil},
		dropErr: errors.New("closing the connection: broken pipe")}
	m.newGuard = func(GuardKind, int64) Guard { return newSafeModeGuardWith(r.open) }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			// The router restarts once it has taken the writes.
			f.Tables["system/resource"][0]["uptime"] = "9s"
			return ProbeResult{Failed: "router answers",
				Checks: []ProbeCheck{{Name: "router answers", Detail: "the router did not answer"}}}
		}, nil
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if got := strings.Join(r.log, ","); got != "take,drop,refused,refused,refused,take,release" {
		t.Errorf("the router saw %s, want the writes' session dropped, then safe mode taken again once it answered", got)
	}
	if want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}; !slices.Equal(*waits, want) {
		t.Errorf("waits = %v, want %v: the change has run 14s, longer than the router's 9s", *waits, want)
	}
	if state.Result.OK || state.Result.Outcome != OutcomeRestarted {
		t.Fatalf("result = %+v, want a failed change whose router restarted", state.Result)
	}
	if state.Progress.Outcome != OutcomeRestarted {
		t.Errorf("the progress GET /apply/current answers with = %+v, want outcome restarted", state.Progress)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"outcome":"restarted"`); n != 2 {
		t.Errorf("GET /apply/current = %s, want the outcome on its progress and on its result", raw)
	}
	ends, raised := endingEvents(m)
	if len(ends) != 2 {
		t.Fatalf("%d events end the apply, want Apply's own and finishApply's", len(ends))
	}
	for i, end := range ends {
		if end.Phase != "aborted" || end.Outcome != OutcomeRestarted {
			t.Errorf("event %d that ends the apply = %+v, want aborted with outcome restarted", i+1, end)
		}
	}
	// The drop that failed is one of the apply's warnings, and the last event
	// carries them all for the screens.
	wantWarnings := []Warning{{Words: "Amberwall could not release the change's protection cleanly.",
		Detail: "closing the connection: broken pipe"}}
	if !slices.Equal(state.Result.Warnings, wantWarnings) || !slices.Equal(ends[1].Warnings, wantWarnings) {
		t.Errorf("warnings = %+v on the result and %+v on the last event, want %+v",
			state.Result.Warnings, ends[1].Warnings, wantWarnings)
	}
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	fields, push := pushOf(t, raised[0])
	if fields["outcome"] != "restarted" {
		t.Errorf("the alarm's outcome = %q, want restarted", fields["outcome"])
	}
	const wantBody = "It may have kept part of the change. Try the change again in Amberwall to finish it. " +
		"The router was not healthy after the change: router answers (the router did not answer)"
	if push.Title != "Your router restarted during a change" || push.Body != wantBody {
		t.Errorf("push = %q / %q, want %q / %q", push.Title, push.Body, "Your router restarted during a change", wantBody)
	}
	if strings.Contains(push.Body, "undid") {
		t.Errorf("the push %q claims an undo", push.Body)
	}
	if _, ok, _ := st.Drafts.Get(ctx); !ok {
		t.Error("the change must stay waiting after the router restarted")
	}
}

// TestAChangeUnderTheScheduledRestoreSaysWhenTheRouterPutsItBack: the
// scheduler guard leaves its restore armed when a change fails, so the router
// puts the change back later, by restarting with the settings it saved. The
// push says when, at the time the guard armed it for, and the events that end
// the apply carry that time for the screens.
func TestAChangeUnderTheScheduledRestoreSaysWhenTheRouterPutsItBack(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restoreAt := time.Date(2026, 11, 8, 21, 30, 0, 0, time.FixedZone("", 5*3600+30*60))
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardScheduler, restoreAt: restoreAt} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			return ProbeResult{Failed: "internet route",
				Checks: []ProbeCheck{{Name: "internet route", Detail: "the router has no route to the internet"}}}
		}, nil
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.Outcome != OutcomeScheduled || state.Result.RestoreAt == nil || !state.Result.RestoreAt.Equal(restoreAt) {
		t.Fatalf("result = %+v, want outcome scheduled at %v", state.Result, restoreAt)
	}
	ends, raised := endingEvents(m)
	if len(ends) != 2 {
		t.Fatalf("%d events end the apply, want Apply's own and finishApply's", len(ends))
	}
	for i, end := range ends {
		if end.Outcome != OutcomeScheduled || end.RestoreAt == nil || !end.RestoreAt.Equal(restoreAt) {
			t.Errorf("event %d that ends the apply = %+v, want outcome scheduled at %v", i+1, end, restoreAt)
		}
	}
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	fields, push := pushOf(t, raised[0])
	if fields["outcome"] != "scheduled" || fields["restoreAt"] != "2026-11-08T21:30:00+05:30" {
		t.Errorf("the alarm's outcome and restore time = %q, %q", fields["outcome"], fields["restoreAt"])
	}
	const wantBody = "Your router will put it back at 21:30 by restarting with the settings it had before. " +
		"The router was not healthy after the change: internet route (the router has no route to the internet)"
	if push.Title != "A change to your router did not work" || push.Body != wantBody {
		t.Errorf("push = %q / %q, want the default title / %q", push.Title, push.Body, wantBody)
	}
}

// TestAnApplyThatCannotReachTheRouterSaysNothingWasChanged: the apply could
// not get a connection to the router once it began, so nothing was written.
func TestAnApplyThatCannotReachTheRouterSaysNothingWasChanged(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	started := false
	m.cfg.ApplyStarted = func() { started = true }
	m.cfg.Client = func() (routeros.Client, error) {
		if started {
			return nil, errors.New("the router's address could not be read")
		}
		return f, nil
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK || state.Result.Outcome != OutcomeNotStarted {
		t.Fatalf("result = %+v, want a change that never started", state.Result)
	}
	_, raised := endingEvents(m)
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	if _, push := pushOf(t, raised[0]); push.Title != "A change to your router could not start" ||
		push.Body != "Nothing was changed. The router's address could not be read" {
		t.Errorf("push = %q / %q", push.Title, push.Body)
	}
}

// TestAPanicUnderTheScheduledRestoreStillSaysWhen: the check after a change
// panics under the scheduler guard, whose restore stays armed, as after any
// failure under it. The result and the push still say when the router puts
// the change back.
func TestAPanicUnderTheScheduledRestoreStillSaysWhen(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restoreAt := time.Date(2026, 11, 8, 21, 30, 0, 0, time.UTC)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardScheduler, restoreAt: restoreAt} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult { panic("simulated probe panic") }, nil
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.Outcome != OutcomeScheduled || state.Result.RestoreAt == nil || !state.Result.RestoreAt.Equal(restoreAt) {
		t.Fatalf("result = %+v, want the restore scheduled at %v", state.Result, restoreAt)
	}
	_, raised := endingEvents(m)
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	if _, push := pushOf(t, raised[0]); !strings.Contains(push.Body, " at 21:30 ") {
		t.Errorf("push = %q, want it to say when the router puts the change back", push.Body)
	}
}

// TestOnlyTheWaitingChangesApplySaysItIsTheDraft: the card of the change
// waiting for review speaks only of that change's own apply. A fix from the
// security check runs while the change waits, so the events that end an
// apply, and the progress GET /apply/current answers with, say whether the
// apply was the waiting change's.
func TestOnlyTheWaitingChangesApplySaysItIsTheDraft(t *testing.T) {
	fix := []Op{{Kind: OpSet, Menu: "/ip/ssh", Path: "ip/ssh", Ref: "singleton",
		Props: map[string]string{"strong-crypto": "yes"}}}
	for _, tc := range []struct {
		name  string
		draft bool
	}{
		{"the waiting change", true},
		{"a fix from the security check", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, _, _ := managedManager(t) // leaves a change waiting
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
			m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
				return func(context.Context) ProbeResult {
					return ProbeResult{Failed: "router answers",
						Checks: []ProbeCheck{{Name: "router answers", Detail: "the router did not answer"}}}
				}, nil
			}
			drainEvents(m)
			start := func() error { return m.StartApply(ctx, "ajay", p.LiveHash, false) }
			if !tc.draft {
				start = func() error {
					return m.StartMaintenance(ctx, "ajay", fix, []string{"Made the router's secure shell use strong encryption"})
				}
			}
			if err := start(); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if state.Result.OK {
				t.Fatalf("result = %+v, want the change to fail its check", state.Result)
			}
			ends, _ := endingEvents(m)
			if len(ends) != 2 {
				t.Fatalf("%d events end the apply, want Apply's own and finishApply's", len(ends))
			}
			for i, end := range ends {
				if end.Draft != tc.draft {
					t.Errorf("event %d that ends the apply = %+v, want draft %v", i+1, end, tc.draft)
				}
			}
			if state.Progress.Draft != tc.draft {
				t.Errorf("the progress GET /apply/current answers with = %+v, want draft %v", state.Progress, tc.draft)
			}
		})
	}
}
