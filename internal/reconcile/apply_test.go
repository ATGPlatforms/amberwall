package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// recordingGuard records the guard lifecycle so a test can assert an apply
// committed or reverted, not merely that it returned. Open moves it to
// StageOpened, whatever Open answers: no test reads the stage of a guard
// that did not open, or of one whose Commit has run.
type recordingGuard struct {
	kind      GuardKind
	calls     []string
	openErr   error
	commitErr error
	abortErr  error
	restoreAt time.Time
	stage     GuardStage
}

func (g *recordingGuard) Open(context.Context) error {
	g.calls = append(g.calls, "open")
	g.stage = StageOpened
	return g.openErr
}
func (g *recordingGuard) Commit(context.Context) error {
	g.calls = append(g.calls, "commit")
	return g.commitErr
}
func (g *recordingGuard) Abort(context.Context) error {
	g.calls = append(g.calls, "abort")
	return g.abortErr
}
func (g *recordingGuard) Kind() GuardKind      { return g.kind }
func (g *recordingGuard) Describe() string     { return "test guard" }
func (g *recordingGuard) RestoreAt() time.Time { return g.restoreAt }
func (g *recordingGuard) Stage() GuardStage    { return g.stage }

// failingClient fails the nth write (1-based) with a RouterOS-shaped error.
type failingClient struct {
	routeros.Client
	failOn int
	writes int
}

func (c *failingClient) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	c.writes++
	if c.writes == c.failOn {
		return "", &routeros.Error{Status: 400, Message: "Bad Request", Detail: "failure: already have such address"}
	}
	return c.Client.Add(ctx, path, props)
}

func (c *failingClient) Set(ctx context.Context, path, id string, props map[string]string) error {
	c.writes++
	if c.writes == c.failOn {
		return &routeros.Error{Status: 400, Message: "Bad Request", Detail: "failure: already have such address"}
	}
	return c.Client.Set(ctx, path, id, props)
}

func (c *failingClient) Remove(ctx context.Context, path, id string) error {
	c.writes++
	if c.writes == c.failOn {
		return &routeros.Error{Status: 400, Message: "Bad Request", Detail: "failure: already have such address"}
	}
	return c.Client.Remove(ctx, path, id)
}

func okProbe(context.Context) ProbeResult { return ProbeResult{OK: true} }

func samplePlan() Plan {
	return Plan{Ops: []Op{
		{Kind: OpAdd, Menu: "/ip/address", Path: "ip/address", Ref: "aw:net:main:address",
			Props: map[string]string{"address": "192.168.88.1/24", "interface": "bridge", "comment": "aw:net:main:address"}},
		{Kind: OpSet, Menu: "/ip/dhcp-server", Path: "ip/dhcp-server", Ref: "aw:net:main:dhcp", ID: "*7",
			Props: map[string]string{"lease-time": "12h"}},
		{Kind: OpRemove, Menu: "/ip/firewall/filter", Path: "ip/firewall/filter", Ref: "aw:rule:old", ID: "*9"},
	}}
}

func applyFake() *routeros.Fake {
	f := routeros.NewFake()
	f.Tables["ip/address"] = []routeros.Object{}
	f.Tables["ip/dhcp-server"] = []routeros.Object{{".id": "*7", "name": "aw-dhcp-main", "lease-time": "1d"}}
	f.Tables["ip/firewall/filter"] = []routeros.Object{{".id": "*9", "chain": "forward", "comment": "aw:rule:old"}}
	return f
}

func TestApplyRunsEveryOpInOrderThenProbesThenCommits(t *testing.T) {
	f := applyFake()
	g := &recordingGuard{kind: GuardSafeMode}
	var seen []Progress
	res := Apply(context.Background(), f, samplePlan(), g, okProbe, func(p Progress) { seen = append(seen, p) })
	if !res.OK || res.Error != "" {
		t.Fatalf("result = %+v", res)
	}
	if strings.Join(g.calls, ",") != "open,commit" {
		t.Fatalf("guard calls = %v", g.calls)
	}
	// the router really changed
	if len(f.Tables["ip/address"]) != 1 || f.Tables["ip/address"][0]["comment"] != "aw:net:main:address" {
		t.Errorf("add did not land: %+v", f.Tables["ip/address"])
	}
	if f.Tables["ip/dhcp-server"][0]["lease-time"] != "12h" {
		t.Errorf("set did not land: %+v", f.Tables["ip/dhcp-server"])
	}
	if len(f.Tables["ip/firewall/filter"]) != 0 {
		t.Errorf("remove did not land: %+v", f.Tables["ip/firewall/filter"])
	}
	// progress phases, in order, with a stable total
	var phases []string
	for _, p := range seen {
		phases = append(phases, p.Phase)
		if p.Total != 3 {
			t.Errorf("progress total = %d", p.Total)
		}
	}
	if strings.Join(phases, ",") != "started,op,op,op,probe,committing,done" {
		t.Errorf("phases = %v", phases)
	}
	if seen[1].Index != 1 || !strings.Contains(seen[1].Op, "/ip/address add") {
		t.Errorf("first op progress = %+v", seen[1])
	}
	if res.Guard != GuardSafeMode || len(res.Ops) != 3 {
		t.Errorf("result summary = %+v", res)
	}
}

// TestApplyReadsTheRouterBeforeItsFirstWrite: what the after-change check
// compares with is read once the guard is open and before the first write,
// within one operation's time. A guard that does not open reads nothing.
func TestApplyReadsTheRouterBeforeItsFirstWrite(t *testing.T) {
	f := applyFake()
	g := &recordingGuard{kind: GuardSafeMode}
	var seen []string
	before := func(ctx context.Context) {
		seen = append(seen, strings.Join(g.calls, ","), strings.Join(f.Calls, ","))
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > OpTimeout {
			t.Errorf("the reading's deadline = %v (set %v), want one operation's time at most", dl, ok)
		}
	}
	if res := Apply(context.Background(), f, samplePlan(), g, okProbe, nil, before); !res.OK {
		t.Fatalf("result = %+v", res)
	}
	if want := []string{"open", ""}; !slices.Equal(seen, want) {
		t.Errorf("the reading saw guard calls and router calls %q, want %q: after the guard opened, before any write", seen, want)
	}

	seen = nil
	g = &recordingGuard{kind: GuardSafeMode, openErr: errors.New("safe mode is not available")}
	if res := Apply(context.Background(), f, samplePlan(), g, okProbe, nil, before); res.OK {
		t.Fatalf("result = %+v, want the guard's refusal", res)
	}
	if len(seen) != 0 {
		t.Errorf("the reading ran with no guard open: %q", seen)
	}
}

// TestApplyCarriesProbeWarningsIntoTheResult is C1's other half: a passing
// probe can still have something worth telling the owner. No check writes a
// warning today, but one that does must surface as Result.Warnings on a
// successful apply, not be silently dropped just because the probe itself
// still passed.
func TestApplyCarriesProbeWarningsIntoTheResult(t *testing.T) {
	f := applyFake()
	g := &recordingGuard{kind: GuardSafeMode}
	probe := func(context.Context) ProbeResult {
		return ProbeResult{OK: true, Warnings: []string{"a check found something worth a look"}}
	}
	res := Apply(context.Background(), f, samplePlan(), g, probe, func(Progress) {})
	if !res.OK {
		t.Fatalf("result = %+v", res)
	}
	if want := []Warning{{Words: "a check found something worth a look"}}; !slices.Equal(res.Warnings, want) {
		t.Errorf("warnings = %v, want the probe's own warning carried through to the apply result", res.Warnings)
	}
}

// TestApplySetsASingletonMenuThroughItsCommandNotAnEmptyID covers a real
// router finding from Task 22's CHR rig: RouterOS's REST API returns no .id
// at all for a genuine "settings"-style singleton menu (confirmed against a
// real CHR 7.24.1 for /system/identity, /system/clock, /ip/dns,
// /ipv6/settings and more) — Client.Set's ordinary path+"/"+id PATCH has
// nothing to append there, and PATCHing path+"/" with an empty id fails
// outright with a 500 Internal Server Error rather than being treated as
// "the router's one row". The REST-documented way to change one of these is
// POST path+"/set" with the properties as the body, mechanically identical
// to any other menu command — confirmed empirically against the same CHR.
// Every OpSet the differ ever builds for a Singleton menu carries an empty
// ID for exactly this reason, so execOp must route it through Command, never
// Set.
func TestApplySetsASingletonMenuThroughItsCommandNotAnEmptyID(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["system/identity"] = []routeros.Object{{"name": "old-name"}} // no ".id", as on a real router
	plan := Plan{Ops: []Op{
		{Kind: OpSet, Menu: "/system/identity", Path: "system/identity", Ref: "singleton",
			Props: map[string]string{"name": "aw-chr"}},
	}}
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), f, plan, g, okProbe, func(Progress) {})
	if !res.OK || res.Error != "" {
		t.Fatalf("result = %+v", res)
	}
	if f.Tables["system/identity"][0]["name"] != "aw-chr" {
		t.Errorf("the singleton set did not land: %+v", f.Tables["system/identity"])
	}
	for _, c := range f.Calls {
		if strings.HasPrefix(c, "set system/identity") {
			t.Errorf("a singleton menu must never be PATCHed with an empty id: %v", f.Calls)
		}
	}
	found := false
	for _, c := range f.Calls {
		if c == "command system/identity/set" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a %q call, got %v", "command system/identity/set", f.Calls)
	}
}

// TestApplyTranslatesRESTAliasesOnWrite covers a real router finding (Task
// 22 fix round 1, review item 2): Menu.RESTAlias only ever helped ReadLive
// translate what comes back from REST; execOp still sent the canonical
// console name ("address") on every write. Both directions must agree, or a
// value written under the canonical name and read back translated from the
// REST-only name never compares equal, regardless of whether RouterOS itself
// happens to accept the canonical name as a lenient write alias. Covers both
// OpAdd and OpSet, since the reviewer named both.
func TestApplyTranslatesRESTAliasesOnWrite(t *testing.T) {
	menu, ok := render.MenuFor("/ip/service")
	if !ok || len(menu.RESTAlias) == 0 {
		t.Fatal("/ip/service must declare a RESTAlias for this test to mean anything")
	}

	t.Run("set", func(t *testing.T) {
		f := routeros.NewFake()
		f.Tables["ip/service"] = []routeros.Object{{".id": "*6", "name": "www-ssl"}}
		op := Op{Kind: OpSet, Menu: menu.Script, Path: menu.Path, Ref: "name:www-ssl", ID: "*6",
			Props: map[string]string{"address": "192.168.88.0/24,10.0.2.0/24"}}
		if err := execOp(context.Background(), f, op, map[string]string{}, nil); err != nil {
			t.Fatal(err)
		}
		row := f.Tables["ip/service"][0]
		if row["available-from"] != "192.168.88.0/24,10.0.2.0/24" {
			t.Errorf("available-from = %q, want the written address list", row["available-from"])
		}
		if _, present := row["address"]; present {
			t.Error("the canonical console name must never be sent as a literal REST property key")
		}
	})

	t.Run("add", func(t *testing.T) {
		f := routeros.NewFake()
		f.Tables["ip/service"] = []routeros.Object{}
		op := Op{Kind: OpAdd, Menu: menu.Script, Path: menu.Path, Ref: "name:custom",
			Props: map[string]string{"name": "custom", "address": "10.0.0.0/8"}}
		if err := execOp(context.Background(), f, op, map[string]string{}, nil); err != nil {
			t.Fatal(err)
		}
		row := f.Tables["ip/service"][0]
		if row["available-from"] != "10.0.0.0/8" {
			t.Errorf("available-from = %q, want the written address list", row["available-from"])
		}
		if _, present := row["address"]; present {
			t.Error("the canonical console name must never be sent as a literal REST property key")
		}
	})
}

// dhcpClientCollisionFake wraps a Fake and reproduces RouterOS's real "at
// most one dhcp-client per interface" constraint on Add, which the plain
// Fake does not otherwise enforce. removeCalls records every Remove it sees,
// so a test can assert the recovery never removes the interface's own lease.
type dhcpClientCollisionFake struct {
	*routeros.Fake
	removeCalls []string
}

func (f *dhcpClientCollisionFake) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	if path == "ip/dhcp-client" {
		for _, row := range f.Tables[path] {
			if row["interface"] == props["interface"] {
				return "", &routeros.Error{Status: 400, Message: "Bad Request", Detail: "failure: dhcp-client on that interface already exists"}
			}
		}
	}
	return f.Fake.Add(ctx, path, props)
}

func (f *dhcpClientCollisionFake) Remove(ctx context.Context, path, id string) error {
	f.removeCalls = append(f.removeCalls, path+"/"+id)
	return f.Fake.Remove(ctx, path, id)
}

// Print strips ".id" from the result whenever the caller's own PropList
// does not name it explicitly — a real router finding (Task 22 fix round
// 1): unlike the plain Fake, RouterOS's REST API never includes .id in a
// .proplist-filtered response unless it is asked for by name. Confirmed
// directly: recoverDHCPClientCollision's first version omitted ".id" from
// its own PropList and got back a blank id, and the plain Fake's own
// always-include-.id behaviour let that bug reach a real router before a
// unit test ever caught it. This override exists so it cannot happen again
// silently.
func (f *dhcpClientCollisionFake) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	rows, err := f.Fake.Print(ctx, path, opts)
	if err != nil || opts == nil || contains(opts.PropList, ".id") {
		return rows, err
	}
	out := make([]routeros.Object, len(rows))
	for i, row := range rows {
		out[i] = routeros.Object{}
		for k, v := range row {
			if k != ".id" {
				out[i][k] = v
			}
		}
	}
	return out, nil
}

// TestApplyRecoversFromCHRsOwnBootTimeDHCPClient covers a real router
// finding (Task 22 fix round 1): CHR creates its own (foreign, untagged)
// DHCP client on the WAN interface within seconds of any fresh boot, before
// Amberwall's own take-over script or a from-scratch converge gets a chance
// to add its differently-identified one — RouterOS refuses the add outright
// ("dhcp-client on that interface already exists"), and a from-scratch bulk
// apply against a bare CHR has no other way past it (confirmed directly:
// the fallback path in ensureManagedCHR hits exactly this on its very first
// /ip/dhcp-client add).
//
// execOp must adopt the conflicting foreign row in place with a Set — same
// .id, comment now aw:wan:dhcp-client — never remove it and add a fresh one,
// even back-to-back in the same call: confirmed directly, twice, against a
// real CHR, that removing an interface's own DHCP-assigned lease leaves the
// router's REST API unreachable for well over a minute, an interface-level
// disruption far wider than the one connection that issued the remove, no
// matter how quickly a replacement is added afterward. A Set changes only
// the dhcp-client's behavioural flags and comment, never the lease itself,
// so it never touches the address at all.
func TestApplyRecoversFromCHRsOwnBootTimeDHCPClient(t *testing.T) {
	base := routeros.NewFake()
	base.Tables["ip/dhcp-client"] = []routeros.Object{{".id": "*1", "interface": "ether1", "name": "client1"}} // CHR's own, foreign
	f := &dhcpClientCollisionFake{Fake: base}
	op := Op{Kind: OpAdd, Menu: "/ip/dhcp-client", Path: "ip/dhcp-client", Ref: "aw:wan:dhcp-client",
		Props: map[string]string{"interface": "ether1", "add-default-route": "yes", "use-peer-dns": "no", "use-peer-ntp": "no", "comment": "aw:wan:dhcp-client"}}
	if err := execOp(context.Background(), f, op, map[string]string{}, nil); err != nil {
		t.Fatalf("execOp = %v", err)
	}
	if len(f.removeCalls) != 0 {
		t.Errorf("recovery must never remove the interface's own dhcp-client row, got Remove(%v)", f.removeCalls)
	}
	rows := base.Tables["ip/dhcp-client"]
	if len(rows) != 1 {
		t.Fatalf("dhcp-client rows = %+v, want exactly one (the same physical row, adopted in place)", rows)
	}
	if rows[0][".id"] != "*1" {
		t.Errorf("the surviving row's id = %q, want the original foreign row's *1 (adopted, not replaced)", rows[0][".id"])
	}
	if rows[0]["comment"] != "aw:wan:dhcp-client" {
		t.Errorf("the surviving row = %+v, want Amberwall's own tagged one", rows[0])
	}
}

// TestRemoveSkipsAnIdThisApplyJustAdopted closes the second M2a carry-forward
// carried into M2b as a known gap. The applier adopts an
// existing untagged /ip/dhcp-client in place with a Set rather than removing
// and re-adding it (removing an interface's own DHCP-assigned lease left REST
// unreachable for over a minute, confirmed twice against a real CHR). With
// "also remove anything that was added" ticked, the same apply then carries a
// remove for that very id — adds run before removes — and would delete what it
// had just adopted.
func TestRemoveSkipsAnIdThisApplyJustAdopted(t *testing.T) {
	base := routeros.NewFake()
	base.Tables["ip/dhcp-client"] = []routeros.Object{{".id": "*7", "interface": "ether1"}} // the router's own, foreign
	f := &dhcpClientCollisionFake{Fake: base}
	plan := Plan{Ops: []Op{
		{Kind: OpAdd, Menu: "/ip/dhcp-client", Path: "ip/dhcp-client", Ref: "aw:wan:dhcp",
			Props: map[string]string{"interface": "ether1", "comment": "aw:wan:dhcp"}},
		{Kind: OpRemove, Menu: "/ip/dhcp-client", Path: "ip/dhcp-client", Ref: "anon:abc", ID: "*7"},
	}}
	res := Apply(context.Background(), f, plan, &recordingGuard{}, okProbe, nil)
	if !res.OK {
		t.Fatalf("apply = %+v", res)
	}
	rows := base.Tables["ip/dhcp-client"]
	if len(rows) != 1 || rows[0][".id"] != "*7" || rows[0]["comment"] != "aw:wan:dhcp" {
		t.Fatalf("dhcp-client = %+v, want the adopted row still there", rows)
	}
	if len(f.removeCalls) != 0 {
		t.Errorf("an apply must not remove a row it adopted in the same run, got Remove(%v)", f.removeCalls)
	}
	// Skipping it silently would be the other half of the same defect: the
	// result must not claim to have run an operation it did not run, and the
	// owner asked for that row to be gone.
	for _, line := range res.Ops {
		if strings.HasPrefix(line, "/ip/dhcp-client remove") {
			t.Errorf("res.Ops claims the skipped remove ran: %q", line)
		}
	}
	want := []Warning{{Words: "Amberwall left one setting in place that this change was to remove, because the same " +
		"change had just taken it over.",
		Detail: "one /ip/dhcp-client row was taken over rather than removed: this apply had already adopted that same " +
			"row in place, and removing it would have deleted what it had just adopted"}}
	if !slices.Equal(res.Warnings, want) {
		t.Errorf("warnings = %+v, want %+v: a skipped remove must be reported, not dropped", res.Warnings, want)
	}
}

// TestRemoveStillRunsForAnIdNothingAdopted is the other side of the same
// bookkeeping: only the id this apply took over in place is spared, and a
// remove naming any other row still runs.
func TestRemoveStillRunsForAnIdNothingAdopted(t *testing.T) {
	base := routeros.NewFake()
	base.Tables["ip/dhcp-client"] = []routeros.Object{
		{".id": "*7", "interface": "ether1"},
		{".id": "*8", "interface": "ether9"},
	}
	f := &dhcpClientCollisionFake{Fake: base}
	plan := Plan{Ops: []Op{
		{Kind: OpAdd, Menu: "/ip/dhcp-client", Path: "ip/dhcp-client", Ref: "aw:wan:dhcp",
			Props: map[string]string{"interface": "ether1", "comment": "aw:wan:dhcp"}},
		{Kind: OpRemove, Menu: "/ip/dhcp-client", Path: "ip/dhcp-client", Ref: "anon:abc", ID: "*8"},
	}}
	res := Apply(context.Background(), f, plan, &recordingGuard{}, okProbe, nil)
	if !res.OK {
		t.Fatalf("apply = %+v", res)
	}
	if len(f.removeCalls) != 1 || f.removeCalls[0] != "ip/dhcp-client/*8" {
		t.Errorf("removeCalls = %v, want the untouched row removed", f.removeCalls)
	}
}

// TestApplySetsADeferredPropertyOnARowItJustAdded: the differ splits a
// from-scratch bridge add into the add itself and a trailing vlan-filtering
// Set (Task 27's ordering fix), and that Set cannot carry an .id — the row it
// names does not exist when the plan is built. The applier resolves it the
// same way a move already does, from the ids this apply recorded, and never
// PATCHes an empty id.
func TestApplySetsADeferredPropertyOnARowItJustAdded(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["interface/bridge"] = []routeros.Object{}
	plan := Plan{Ops: []Op{
		{Kind: OpAdd, Menu: "/interface/bridge", Path: "interface/bridge", Ref: "aw:net:bridge",
			Props: map[string]string{"name": "bridge", "comment": "aw:net:bridge"}},
		{Kind: OpSet, Menu: "/interface/bridge", Path: "interface/bridge", Ref: "aw:net:bridge",
			Props: map[string]string{"vlan-filtering": "yes"}},
	}}
	res := Apply(context.Background(), f, plan, &recordingGuard{}, okProbe, nil)
	if !res.OK {
		t.Fatalf("apply = %+v", res)
	}
	rows := f.Tables["interface/bridge"]
	if len(rows) != 1 || rows[0]["vlan-filtering"] != "yes" {
		t.Fatalf("bridge = %+v, want one row carrying vlan-filtering=yes", rows)
	}
	for _, call := range f.Calls {
		if call == "set interface/bridge " {
			t.Errorf("a set with no id must resolve the ref, never PATCH an empty id: %v", f.Calls)
		}
	}
}

// TestApplyDoesNotRecoverUnrelatedAddFailures confirms the recovery is
// scoped precisely to the one confirmed collision, not a general "retry any
// add failure" — an unrelated 400 must still fail normally.
func TestApplyDoesNotRecoverUnrelatedAddFailures(t *testing.T) {
	f := &failingClient{Client: routeros.NewFake(), failOn: 1}
	op := Op{Kind: OpAdd, Menu: "/ip/dhcp-client", Path: "ip/dhcp-client", Ref: "aw:wan:dhcp-client",
		Props: map[string]string{"interface": "ether1"}}
	if err := execOp(context.Background(), f, op, map[string]string{}, nil); err == nil {
		t.Fatal("expected an unrelated Add failure to propagate, not be silently recovered")
	}
}

func TestApplyStopsAndAbortsOnAnOperationError(t *testing.T) {
	f := applyFake()
	c := &failingClient{Client: f, failOn: 2}
	g := &recordingGuard{kind: GuardSafeMode}
	probed := false
	res := Apply(context.Background(), c, samplePlan(), g, func(context.Context) ProbeResult {
		probed = true
		return ProbeResult{OK: true}
	}, func(Progress) {})
	if res.OK {
		t.Fatal("a failed operation must fail the apply")
	}
	if probed {
		t.Error("the probe must not run after an operation failed")
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Fatalf("guard calls = %v", g.calls)
	}
	if res.FailedOp == nil || res.FailedOp.Ref != "aw:net:main:dhcp" {
		t.Fatalf("failedOp = %+v", res.FailedOp)
	}
	// RouterOS's own message, verbatim (master §7.7)
	if !strings.Contains(res.Error, "already have such address") {
		t.Errorf("error = %q, want RouterOS's message verbatim", res.Error)
	}
	// the third op was skipped
	if len(f.Tables["ip/firewall/filter"]) != 1 {
		t.Error("operations after the failure must be skipped")
	}
}

// TestFailedOpMasksWriteOnlyPropertiesAtConstruction is I1 (whole-branch
// review): Result.FailedOp is serialised verbatim by GET /apply/current, so
// a passphrase/key/password left in Props would reach that response in
// clear. The mask must be applied where FailedOp is built, not rely on
// every later formatting layer remembering to do it.
func TestFailedOpMasksWriteOnlyPropertiesAtConstruction(t *testing.T) {
	f := &failingClient{Client: routeros.NewFake(), failOn: 1}
	plan := Plan{Ops: []Op{
		{Kind: OpSet, Menu: "/interface/wifi/security", Path: "interface/wifi/security", Ref: "aw:wifi:sec:home", ID: "*1",
			Props: map[string]string{"passphrase": "correct horse battery", "authentication-types": "wpa2-psk"}},
	}}
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), f, plan, g, okProbe, func(Progress) {})
	if res.OK {
		t.Fatal("want the forced Set failure to fail the apply")
	}
	if res.FailedOp == nil {
		t.Fatal("want a FailedOp")
	}
	if res.FailedOp.Props["passphrase"] != "***" {
		t.Errorf("FailedOp.Props[passphrase] = %q, want the masked placeholder", res.FailedOp.Props["passphrase"])
	}
	if res.FailedOp.Props["authentication-types"] != "wpa2-psk" {
		t.Errorf("a non-secret prop must survive unmasked: %+v", res.FailedOp.Props)
	}
	// the original plan's own Props must not be mutated out from under it
	if plan.Ops[0].Props["passphrase"] != "correct horse battery" {
		t.Errorf("Apply must mask a copy, not the plan's own Props: %+v", plan.Ops[0].Props)
	}
}

// refusingClient refuses every Set the way RouterOS refuses a value it will
// not take: its detail repeats the value (bench finding 45; the bench record
// has "invalid value  for tx-power, an integer required").
type refusingClient struct{ routeros.Client }

func (c refusingClient) Set(_ context.Context, _, _ string, props map[string]string) error {
	return &routeros.Error{Status: 400, Message: "Bad Request",
		Detail: "invalid value " + props["passphrase"] + " for passphrase, wpa2-psk kept"}
}

// TestResultErrorMasksARefusedSecret is bench finding 45's product half.
// RouterOS's words for a refused value become Result.Error, which GET
// /apply/current serves and the apply_failed alarm carries, and the aborted
// progress message. The failed op's secrets are masked there as they are in
// FailedOp, and the rest of RouterOS's words stay.
func TestResultErrorMasksARefusedSecret(t *testing.T) {
	plan := Plan{Ops: []Op{
		{Kind: OpSet, Menu: "/interface/wifi/security", Path: "interface/wifi/security", Ref: "aw:wifi:sec:home", ID: "*1",
			Props: map[string]string{"passphrase": "correct horse battery", "authentication-types": "wpa2-psk"}},
	}}
	var aborted []string
	res := Apply(context.Background(), refusingClient{routeros.NewFake()}, plan, &recordingGuard{kind: GuardSafeMode}, okProbe,
		func(p Progress) {
			if p.Phase == "aborted" {
				aborted = append(aborted, p.Message)
			}
		})
	if res.OK {
		t.Fatal("want the refused Set to fail the apply")
	}
	if !strings.HasSuffix(res.Error, "invalid value *** for passphrase, wpa2-psk kept") {
		t.Errorf("Result.Error = %q, want RouterOS's words with the passphrase masked", res.Error)
	}
	if len(aborted) != 1 || aborted[0] != res.Error {
		t.Errorf("aborted progress = %q, want one message, the masked Result.Error", aborted)
	}
}

// TestMaskedFailureMasksOnlyTheOpsSecrets pins each term of the mask.
func TestMaskedFailureMasksOnlyTheOpsSecrets(t *testing.T) {
	const text = "invalid value correct horse battery for passphrase, no such item"
	security := func(pass string) *Op {
		return &Op{Menu: "/interface/wifi/security", Props: map[string]string{"passphrase": pass, "authentication-types": "wpa2-psk"}}
	}
	cases := []struct {
		name string
		op   *Op
		want string
	}{
		{"a secret's value", security("correct horse battery"), "invalid value *** for passphrase, no such item"},
		{"an empty secret masks nothing", security(""), text},
		{"a write-only switch is not a secret", &Op{Menu: "/ip/dns/forwarders", Props: map[string]string{"verify-doh-cert": "no"}}, text},
		{"no op, as for a failed probe", nil, text},
	}
	for _, c := range cases {
		if got := maskedFailure(c.op, text); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// Every name the mask knows, each with its value twice in the words:
	// RouterOS may repeat a value, and every copy is masked.
	if len(secretPropNames) < 7 {
		t.Fatalf("secretPropNames has %d names, want at least the 7 it had when this was written", len(secretPropNames))
	}
	for name := range secretPropNames {
		op := &Op{Menu: "/any", Props: map[string]string{name: "s3cret"}}
		got := maskedFailure(op, "invalid value s3cret for "+name+" (s3cret is too short)")
		if want := "invalid value *** for " + name + " (*** is too short)"; got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestApplyAbortsWhenTheProbeFails(t *testing.T) {
	f := applyFake()
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), f, samplePlan(), g,
		func(context.Context) ProbeResult {
			return ProbeResult{OK: false, Failed: "addresses are being handed out",
				Checks: []ProbeCheck{{Name: "addresses are being handed out", OK: false, Detail: "no working address handout named aw-dhcp-main"}}}
		}, func(Progress) {})
	if res.OK {
		t.Fatal("a failed probe must fail the apply")
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Fatalf("guard calls = %v", g.calls)
	}
	if !strings.Contains(res.Error, "addresses are being handed out") {
		t.Errorf("error = %q, want the failing check named plainly", res.Error)
	}
	if res.Probe.Failed != "addresses are being handed out" {
		t.Errorf("probe = %+v", res.Probe)
	}
}

// TestApplyNamesTheFailedCheckAndWhatItFound: the error of a change the
// check after it failed names the check and, in brackets, what it found,
// when it found anything to say.
func TestApplyNamesTheFailedCheckAndWhatItFound(t *testing.T) {
	for _, c := range []struct{ name, detail, want string }{
		{"with what it found", "the router has no route to the internet",
			"the router was not healthy after the change: internet route (the router has no route to the internet)"},
		{"with nothing to say", "", "the router was not healthy after the change: internet route"},
	} {
		t.Run(c.name, func(t *testing.T) {
			probe := func(context.Context) ProbeResult {
				return ProbeResult{Failed: "internet route", Checks: []ProbeCheck{
					{Name: "router answers", OK: true, Detail: "uptime 1d2h3m"},
					{Name: "internet route", Detail: c.detail},
				}}
			}
			res := Apply(context.Background(), applyFake(), samplePlan(), &recordingGuard{kind: GuardSafeMode}, probe, nil)
			if res.OK || res.Error != c.want {
				t.Errorf("result = OK %v, error %q; want error %q", res.OK, res.Error, c.want)
			}
		})
	}
}

// sequenceGuard is a recordingGuard whose Abort also lands in seq, the list
// a test's progress callback appends each phase to, so one list holds both
// in the order they happened.
type sequenceGuard struct {
	recordingGuard
	seq *[]string
}

func (g *sequenceGuard) Abort(ctx context.Context) error {
	*g.seq = append(*g.seq, "guard abort")
	return g.recordingGuard.Abort(ctx)
}

// TestApplySaysItIsPuttingTheRouterBackWhileItDoes: safe mode puts a failed
// change back, and takes as long as the router takes to undo it. So Apply says
// "reverting", with the failure's words, before it asks the guard, and
// "aborted" only once the guard has returned. The scheduler guard puts the
// change back only later, when its restore runs, and with no guard there is
// nothing to put back: neither says "reverting".
func TestApplySaysItIsPuttingTheRouterBackWhileItDoes(t *testing.T) {
	failedCheck := func(context.Context) ProbeResult {
		return ProbeResult{OK: false, Failed: "internet route",
			Checks: []ProbeCheck{{Name: "internet route", OK: false, Detail: "no default route"}}}
	}
	for _, c := range []struct {
		name   string
		kind   GuardKind
		failOn int // the write the router refuses, 1-based; 0 for none
		probe  func(context.Context) ProbeResult
		want   string
	}{
		{"an operation fails under safe mode", GuardSafeMode, 2, okProbe, "started,op,op,reverting,guard abort,aborted"},
		{"the check after the change fails under safe mode", GuardSafeMode, 0, failedCheck,
			"started,op,op,op,probe,reverting,guard abort,aborted"},
		{"an operation fails under the scheduler guard", GuardScheduler, 1, okProbe, "started,op,guard abort,aborted"},
		{"an operation fails with no guard", GuardNone, 2, okProbe, "started,op,op,guard abort,aborted"},
		{"the check after the change fails with no guard", GuardNone, 0, failedCheck,
			"started,op,op,op,probe,guard abort,aborted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var seq []string
			var reverting []Progress
			g := &sequenceGuard{recordingGuard: recordingGuard{kind: c.kind}, seq: &seq}
			res := Apply(context.Background(), &failingClient{Client: applyFake(), failOn: c.failOn}, samplePlan(), g, c.probe,
				func(p Progress) {
					seq = append(seq, p.Phase)
					if p.Phase == "reverting" {
						reverting = append(reverting, p)
					}
				})
			if res.OK || res.Error == "" {
				t.Fatalf("result = %+v, want a failed apply", res)
			}
			if got := strings.Join(seq, ","); got != c.want {
				t.Errorf("progress and guard = %s, want %s", got, c.want)
			}
			for _, p := range reverting {
				if want := (Progress{Phase: "reverting", Total: 3, Message: res.Error}); !reflect.DeepEqual(p, want) {
					t.Errorf("reverting = %+v, want %+v", p, want)
				}
			}
		})
	}
}

func TestApplyRefusesToStartWhenTheGuardWillNotOpen(t *testing.T) {
	g := &recordingGuard{kind: GuardSafeMode, openErr: errors.New("dial +ct: connection refused")}
	f := applyFake()
	res := Apply(context.Background(), f, samplePlan(), g, okProbe, func(Progress) {})
	if res.OK || !strings.Contains(res.Error, "connection refused") {
		t.Fatalf("result = %+v", res)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("nothing may be written when the guard will not open: %v", f.Calls)
	}
	// there is nothing to release: a failed Open must not be followed by an Abort
	if strings.Join(g.calls, ",") != "open" {
		t.Errorf("guard calls = %v, want no abort after Open itself failed", g.calls)
	}
}

// fakeApplyClock gives the apply a clock that stands still until a wait for
// safe mode moves it on by the wait's length, so no test waits for real. It
// returns the waits, in order.
func fakeApplyClock(t *testing.T) *[]time.Duration {
	t.Helper()
	savedNow, savedSleep := applyNow, safeModeHeldSleep
	t.Cleanup(func() { applyNow, safeModeHeldSleep = savedNow, savedSleep })
	now := time.Date(2026, 11, 8, 19, 44, 0, 0, time.UTC)
	var waits []time.Duration
	applyNow = func() time.Time { return now }
	safeModeHeldSleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		now = now.Add(d)
		return nil
	}
	return &waits
}

// contextBound answers a read as a router behind a real connection does: not
// at all once the call's context has ended.
type contextBound struct{ routeros.Client }

func (c contextBound) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.Client.Print(ctx, path, opts)
}

// TestApplySaysWhatIsKnownOfTheRouterAfterAFailedChange: a failed change's
// result, and the event that ends it, say what is known of the router
// afterwards. Safe mode's put-back counts only when a new session has taken
// safe mode and the router has been up at least as long as the change has
// run: a router that restarted during the change may have kept part of it,
// and lets a new session take safe mode at once. Each wait for safe mode
// moves the apply's clock on, and the change's time starts once the guard is
// open. The result and the event carry the error's household sentence, when
// it has one, and a change Amberwall made never says Amberwall changed
// nothing.
func TestApplySaysWhatIsKnownOfTheRouterAfterAFailedChange(t *testing.T) {
	const s = time.Second
	refused := errors.New("dial +ct: connection refused")
	dropped := errors.New("closing the connection: broken pipe")
	held := routeros.ErrSafeModeHeld
	restoreAt := time.Date(2026, 11, 8, 21, 30, 0, 0, time.UTC)
	routerGone := func(context.Context) ProbeResult {
		return ProbeResult{Failed: "router answers",
			Checks: []ProbeCheck{{Name: "router answers", Detail: "the router did not answer"}}}
	}
	for _, c := range []struct {
		name    string
		router  *safeModeRouter // the safe-mode guard's router; nil for guard
		guard   Guard
		failOn  int // the write the router refuses, 1-based; 0 for none
		probe   func(context.Context) ProbeResult
		ended   bool   // the apply's own context ends as the check after the change fails
		uptime  string // the router's uptime once the change is let go; "" when it does not say
		want    Outcome
		phase   string // the last event's
		wantLog string // what the safe-mode router saw
		waits   []time.Duration
		words   string // the household sentence the result and the last event carry; "" for none
	}{
		{name: "the guard never opens", guard: &recordingGuard{kind: GuardSafeMode, openErr: refused},
			probe: okProbe, uptime: "1d", want: OutcomeNotStarted, phase: "failed"},
		{name: "the guard never opens, as the router is still putting a change back",
			guard: &recordingGuard{kind: GuardSafeMode, openErr: held}, probe: okProbe, uptime: "1d",
			want: OutcomeNotStarted, phase: "failed", waits: heldForAMinute, words: safeModeHeldWords},
		{name: "safe mode puts it back, and the router was up before the change began",
			router: &safeModeRouter{takes: []error{nil, refused, nil}}, failOn: 2, probe: okProbe, uptime: "2s",
			want: OutcomePutBack, phase: "aborted", wantLog: "take,drop,refused,take,release", waits: []time.Duration{2 * s}},
		{name: "the router restarted during the change",
			router: &safeModeRouter{takes: []error{nil, refused, refused, nil}, dropErr: dropped}, probe: routerGone,
			uptime: "5s", want: OutcomeRestarted, phase: "aborted", wantLog: "take,drop,refused,refused,take,release",
			waits: []time.Duration{2 * s, 4 * s}},
		{name: "the apply's own time ends as the check fails", router: &safeModeRouter{}, probe: routerGone, ended: true,
			uptime: "1d", want: OutcomePutBack, phase: "aborted", wantLog: "take,drop,take,release"},
		{name: "safe mode was held at first: the wait for it is not the change's time",
			router: &safeModeRouter{takes: []error{held, nil}}, failOn: 2, probe: okProbe, uptime: "1s",
			want: OutcomePutBack, phase: "aborted", wantLog: "held,take,drop,take,release", waits: heldForAMinute[:1]},
		{name: "the router has not finished putting it back after a minute",
			router: &safeModeRouter{takes: []error{nil, held}}, failOn: 2, probe: okProbe, uptime: "1d",
			want: OutcomeUnconfirmed, phase: "aborted", wantLog: "take,drop" + strings.Repeat(",held", 9), waits: heldForAMinute},
		{name: "the drop fails, and the router has not finished after a minute",
			router: &safeModeRouter{takes: []error{nil, held}, dropErr: dropped}, failOn: 2, probe: okProbe, uptime: "1d",
			want: OutcomeUnconfirmed, phase: "aborted", wantLog: "take,drop" + strings.Repeat(",held", 9), waits: heldForAMinute},
		{name: "the router does not say how long it has been up", router: &safeModeRouter{}, failOn: 2, probe: okProbe,
			want: OutcomeUnconfirmed, phase: "aborted", wantLog: "take,drop,take,release"},
		{name: "the router's uptime is not one Amberwall can read", router: &safeModeRouter{}, failOn: 2, probe: okProbe,
			uptime: "a while", want: OutcomeUnconfirmed, phase: "aborted", wantLog: "take,drop,take,release"},
		{name: "the scheduler guard puts it back later", guard: &recordingGuard{kind: GuardScheduler, restoreAt: restoreAt},
			failOn: 2, probe: okProbe, uptime: "1d", want: OutcomeScheduled, phase: "aborted"},
		{name: "no guard", guard: NoGuard(), failOn: 2, probe: okProbe, uptime: "1d", want: OutcomeUnprotected, phase: "aborted"},
		{name: "keeping the change fails",
			guard: &recordingGuard{kind: GuardSafeMode, commitErr: errors.New("routeros: leaving safe mode: console closed: EOF")},
			probe: okProbe, uptime: "1d", want: OutcomeReleaseFailed, phase: "failed"},
		{name: "keeping the change fails, and the router still holds safe mode after a minute",
			router: &safeModeRouter{takes: []error{nil, held}, releases: []error{errors.New("console closed: EOF")}},
			probe:  okProbe, uptime: "1d", want: OutcomeReleaseFailed, phase: "failed",
			wantLog: "take,release failed" + strings.Repeat(",held", 9), waits: heldForAMinute},
		{name: "keeping the change fails under the scheduler guard",
			guard: &recordingGuard{kind: GuardScheduler, commitErr: errors.New("connection reset by peer"), restoreAt: restoreAt},
			probe: okProbe, uptime: "1d", want: OutcomeReleaseFailed, phase: "failed"},
		{name: "the change works", router: &safeModeRouter{}, probe: okProbe, uptime: "1d", phase: "done",
			wantLog: "take,release"},
	} {
		t.Run(c.name, func(t *testing.T) {
			waits := fakeApplyClock(t)
			f := applyFake()
			if c.uptime != "" {
				f.Tables["system/resource"] = []routeros.Object{{"uptime": c.uptime}}
			}
			g := c.guard
			if c.router != nil {
				g = newSafeModeGuardWith(c.router.open)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			probe := func(ctx context.Context) ProbeResult {
				if c.ended {
					cancel()
				}
				return c.probe(ctx)
			}
			var last Progress
			res := Apply(ctx, contextBound{&failingClient{Client: f, failOn: c.failOn}}, samplePlan(), g, probe,
				func(p Progress) { last = p })
			if res.Outcome != c.want {
				t.Errorf("outcome = %q, want %q (result %+v)", res.Outcome, c.want, res)
			}
			if last.Phase != c.phase || last.Outcome != c.want {
				t.Errorf("last event = %+v, want phase %q with outcome %q", last, c.phase, c.want)
			}
			if c.router != nil {
				if got := strings.Join(c.router.log, ","); got != c.wantLog {
					t.Errorf("the router saw %s, want %s", got, c.wantLog)
				}
			}
			if !slices.Equal(*waits, c.waits) {
				t.Errorf("waits = %v, want %v", *waits, c.waits)
			}
			for _, w := range res.Warnings {
				if strings.Contains(w.Detail, "\n") {
					t.Errorf("warning %+v, want its detail on one line", w)
				}
			}
			if res.Words != c.words || last.Words != c.words {
				t.Errorf("words = %q, and the last event's %q, want %q", res.Words, last.Words, c.words)
			}
			if c.want != OutcomeNotStarted && strings.Contains(res.Error, "changed nothing") {
				t.Errorf("error = %q, but Amberwall had made the change", res.Error)
			}
			// Only the scheduler guard has a time of its own to put a change
			// back at, and the event that ends a failed change carries it, as
			// the result does, for the screens.
			for what, at := range map[string]*time.Time{"result": res.RestoreAt, "last event": last.RestoreAt} {
				if g.Kind() == GuardScheduler {
					if at == nil || !at.Equal(restoreAt) {
						t.Errorf("the %s's restore time = %v, want %v", what, at, restoreAt)
					}
				} else if at != nil {
					t.Errorf("the %s's restore time = %v, want none", what, *at)
				}
			}
		})
	}
}

// TestApplyWaitsWhileSafeModeIsStillHeld is O2 of the launch-safety spec
// (PW-77). Straight after a refused apply the router can still be undoing it,
// and until it has finished, safe mode cannot be taken: SafeMode answers
// routeros.ErrSafeModeHeld. Apply waits and tries again, 2 s, 4 s and 8 s,
// then every 10 s, for at most SafeModeHeldWait in all, and says once that it
// is waiting. Any other error is not retried. The guard is the real safe-mode
// guard on a fake connection, so its own wrapping of the error is tested too,
// and the sleeper is replaced, so no test waits for real.
func TestApplyWaitsWhileSafeModeIsStillHeld(t *testing.T) {
	const s = time.Second
	const held = "The router was still undoing a change that didn't go through, so Amberwall changed nothing. Try again in a few minutes."
	cases := []struct {
		name        string
		opens       []error // what each Open's dial returns, in turn; the last one repeats
		sleepErr    error   // what every wait returns
		wantOK      bool
		wantError   string // res.Error, whole
		wantOpens   int
		wantSleeps  []time.Duration
		wantWaiting int // progress messages saying it is waiting
	}{
		{name: "held twice, then open", opens: []error{routeros.ErrSafeModeHeld, routeros.ErrSafeModeHeld, nil},
			wantOK: true, wantOpens: 3, wantSleeps: []time.Duration{2 * s, 4 * s}, wantWaiting: 1},
		{name: "always held", opens: []error{routeros.ErrSafeModeHeld},
			wantError: held, wantOpens: 9,
			wantSleeps: []time.Duration{2 * s, 4 * s, 8 * s, 10 * s, 10 * s, 10 * s, 10 * s, 6 * s}, wantWaiting: 1},
		{name: "any other error", opens: []error{errors.New("dial +ct: connection refused")},
			wantError: "reconcile: could not put the router into safe mode: dial +ct: connection refused", wantOpens: 1},
		{name: "the apply ends while it waits", opens: []error{routeros.ErrSafeModeHeld}, sleepErr: context.DeadlineExceeded,
			wantError: held, wantOpens: 1, wantSleeps: []time.Duration{2 * s}, wantWaiting: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			saved := safeModeHeldSleep
			t.Cleanup(func() { safeModeHeldSleep = saved })
			var sleeps []time.Duration
			safeModeHeldSleep = func(_ context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				return c.sleepErr
			}
			opens := 0
			conn := &fakeSafeMode{}
			g := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) {
				err := c.opens[min(opens, len(c.opens)-1)]
				opens++
				if err != nil {
					return nil, err
				}
				return conn, nil
			})
			f := applyFake()
			waiting := 0
			res := Apply(context.Background(), f, samplePlan(), g, okProbe, func(p Progress) {
				if p.Message == "Waiting for the router to finish undoing the last change…" {
					waiting++
					if p.Phase != "started" {
						t.Errorf("the waiting message came in phase %q, want the apply's own \"started\"", p.Phase)
					}
				}
			})
			if res.OK != c.wantOK || res.Error != c.wantError {
				t.Errorf("result = OK %v, error %q; want OK %v, error %q", res.OK, res.Error, c.wantOK, c.wantError)
			}
			if opens != c.wantOpens {
				t.Errorf("%d opens, want %d", opens, c.wantOpens)
			}
			if !slices.Equal(sleeps, c.wantSleeps) {
				t.Errorf("waits = %v, want %v", sleeps, c.wantSleeps)
			}
			if waiting != c.wantWaiting {
				t.Errorf("%d waiting messages, want %d", waiting, c.wantWaiting)
			}
			if c.wantOK && strings.Join(conn.calls, ",") != "commit" {
				t.Errorf("safe-mode calls = %v, want the change committed", conn.calls)
			}
			if !c.wantOK && len(f.Calls) != 0 {
				t.Errorf("nothing may be written when safe mode never opened: %v", f.Calls)
			}
		})
	}
}

// TestSafeModeHeldSleepWaitsUntilTheApplyEnds pins the one real wait O2 adds:
// it lasts as long as it is asked to, and ends when the apply's own context
// does.
func TestSafeModeHeldSleepWaitsUntilTheApplyEnds(t *testing.T) {
	start := time.Now()
	if err := safeModeHeldSleep(context.Background(), 50*time.Millisecond); err != nil {
		t.Errorf("a 50ms wait = %v, want nil", err)
	}
	if took := time.Since(start); took < 50*time.Millisecond {
		t.Errorf("a 50ms wait took %s", took)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if err := safeModeHeldSleep(ctx, 2*time.Second); !errors.Is(err, context.Canceled) {
		t.Errorf("a wait under an ended context = %v, want context.Canceled", err)
	}
	if took := time.Since(start); took >= time.Second {
		t.Errorf("a 2s wait under an ended context took %s, want it to end at once", took)
	}
}

// TestApplyReportsFailureWhenCommitFails covers the sixth failure-matrix case
// (spec §4): a guard whose Commit itself errors is not a success, and must not
// try a second Abort — the guard's own semantics (e.g. safe mode's session
// closing either way) already turn a failed commit into a revert.
func TestApplyReportsFailureWhenCommitFails(t *testing.T) {
	f := applyFake()
	g := &recordingGuard{kind: GuardSafeMode, commitErr: errors.New("routeros: 500 Internal Server Error: session lost")}
	res := Apply(context.Background(), f, samplePlan(), g, okProbe, func(Progress) {})
	if res.OK {
		t.Fatal("a failed commit must fail the apply")
	}
	if strings.Join(g.calls, ",") != "open,commit" {
		t.Fatalf("guard calls = %v, want no second Abort after Commit itself failed", g.calls)
	}
	if !strings.Contains(res.Error, "session lost") {
		t.Errorf("error = %q, want the guard's own commit failure verbatim", res.Error)
	}
}

func TestApplyResolvesMoveRefsAfterTheAddsLand(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["ip/firewall/filter"] = []routeros.Object{
		{".id": "*1", "chain": "input", "action": "accept", "comment": "aw:fw:in:established"},
	}
	plan := Plan{Ops: []Op{
		{Kind: OpAdd, Menu: "/ip/firewall/filter", Path: "ip/firewall/filter", Ref: "aw:fw:in:mgmt",
			Props: map[string]string{"chain": "input", "action": "accept", "comment": "aw:fw:in:mgmt"}},
		{Kind: OpMove, Menu: "/ip/firewall/filter", Path: "ip/firewall/filter",
			Ref: "aw:fw:in:mgmt", BeforeRef: "aw:fw:in:established"},
	}}
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), f, plan, g, okProbe, func(Progress) {})
	if !res.OK {
		t.Fatalf("result = %+v", res)
	}
	rows := f.Tables["ip/firewall/filter"]
	if len(rows) != 2 || rows[0]["comment"] != "aw:fw:in:mgmt" {
		t.Fatalf("order after apply = %+v", rows)
	}
}

func TestApplyBoundsEachOperation(t *testing.T) {
	old := OpTimeout
	OpTimeout = 20 * time.Millisecond
	t.Cleanup(func() { OpTimeout = old })
	// The add's answer is lost, so Apply waits and reads the row again before
	// it fails: the wait is not a real one.
	fakeApplyClock(t)
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), &slowClient{Client: applyFake(), delay: 200 * time.Millisecond},
		samplePlan(), g, okProbe, func(Progress) {})
	if res.OK {
		t.Fatal("an operation that outlives its timeout must fail the apply")
	}
	if !strings.Contains(res.Error, "deadline") && !strings.Contains(res.Error, "timed out") {
		t.Errorf("error = %q", res.Error)
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("guard calls = %v", g.calls)
	}
}

// TestApplyBoundsTheWholeApply is TestApplyBoundsEachOperation's sibling: it
// shrinks ApplyBound instead of OpTimeout, so the whole-apply deadline — not
// any single operation's — is what fires. OpTimeout is left at its default
// (30s), well past both ApplyBound and the client's own delay, so it can
// never be the one that trips first.
func TestApplyBoundsTheWholeApply(t *testing.T) {
	old := ApplyBound
	ApplyBound = 20 * time.Millisecond
	t.Cleanup(func() { ApplyBound = old })
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), &slowClient{Client: applyFake(), delay: 200 * time.Millisecond},
		samplePlan(), g, okProbe, func(Progress) {})
	if res.OK {
		t.Fatal("a plan whose ops outlast ApplyBound must fail the apply")
	}
	if !strings.Contains(res.Error, "deadline") && !strings.Contains(res.Error, "timed out") {
		t.Errorf("error = %q", res.Error)
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("guard calls = %v", g.calls)
	}
}

// TestApplyAbortsRatherThanHangOnAnAlreadyCancelledContext covers a caller
// handing Apply a context that is already done before the first op ever
// runs (e.g. an HTTP request whose client disconnected). recordingGuard's
// Open ignores ctx — same as NoGuard's real Open — so it "succeeds" and
// there is something to release; the slowClient then notices the
// cancellation on the first op. Apply must resolve immediately (not hang
// until ApplyBound's full ten minutes) and must not panic.
func TestApplyAbortsRatherThanHangOnAnAlreadyCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(ctx, &slowClient{Client: applyFake(), delay: 200 * time.Millisecond},
		samplePlan(), g, okProbe, func(Progress) {})
	if res.OK {
		t.Fatal("an apply started on an already-cancelled context must not succeed")
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("guard calls = %v, want exactly one abort", g.calls)
	}
}

type slowClient struct {
	routeros.Client
	delay time.Duration
}

func (c *slowClient) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	select {
	case <-time.After(c.delay):
		return c.Client.Add(ctx, path, props)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// lostAnswerClient is a router whose answer to one write, the lostOn'th
// (1-based), never arrives: it makes that write first when made is true, and
// returns lost either way. When spell is set, it keeps every add and set in
// spell's spelling, as a router keeps a value its own way. Its first reads
// fail with the errors in reads, one a read, and the rest answer as the
// router does.
type lostAnswerClient struct {
	*routeros.Fake
	lostOn int
	made   bool
	lost   error
	spell  func(props map[string]string)
	reads  []error
	writes int
}

// write answers one write, do being the router's own.
func (c *lostAnswerClient) write(do func() error) error {
	c.writes++
	if c.writes != c.lostOn {
		return do()
	}
	if c.made {
		if err := do(); err != nil {
			return err
		}
	}
	return c.lost
}

func (c *lostAnswerClient) Add(ctx context.Context, path string, props map[string]string) (id string, err error) {
	err = c.write(func() error {
		id, err = c.Fake.Add(ctx, path, c.spelt(props))
		return err
	})
	return id, err
}

func (c *lostAnswerClient) Set(ctx context.Context, path, id string, props map[string]string) error {
	return c.write(func() error { return c.Fake.Set(ctx, path, id, c.spelt(props)) })
}

// spelt is props as the router keeps them: a copy in spell's spelling, when
// spell is set.
func (c *lostAnswerClient) spelt(props map[string]string) map[string]string {
	if c.spell == nil {
		return props
	}
	out := make(map[string]string, len(props))
	for k, v := range props {
		out[k] = v
	}
	c.spell(out)
	return out
}

func (c *lostAnswerClient) Remove(ctx context.Context, path, id string) error {
	return c.write(func() error { return c.Fake.Remove(ctx, path, id) })
}

func (c *lostAnswerClient) Move(ctx context.Context, path, id, before string) error {
	return c.write(func() error { return c.Fake.Move(ctx, path, id, before) })
}

func (c *lostAnswerClient) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if len(c.reads) > 0 {
		err := c.reads[0]
		c.reads = c.reads[1:]
		return nil, err
	}
	return c.Fake.Print(ctx, path, opts)
}

// TestApplyChecksTheRouterWhenAWritesAnswerIsLost: when a write's answer is
// lost (its time runs out, or the connection is reset or closed before the
// answer is whole) while the change is still running, Apply waits as it does
// for safe mode and reads the row again by its identity. The write counts as
// done when the router holds it: for an add or a set, the row is there with
// every value the write planned; for a remove, no row answers to it. Anything
// else fails the change as it always has, at once for a write that can't be
// checked: a value the router never shows, a move, a menu Amberwall doesn't
// read. A read that fails fails the change, and only a read whose answer is
// lost too, or that could not reach the router, is tried again, after the
// next wait. A write that could not reach the router was never made, so it
// fails at once. The row is read as the differ reads it: the router's own
// spelling of a value (false for no, a default it leaves out) is that value,
// and a value that differs is not.
func TestApplyChecksTheRouterWhenAWritesAnswerIsLost(t *testing.T) {
	const s = time.Second
	const at = "https://192.168.88.1/rest/ip/dhcp-server/*7"
	deadline := context.DeadlineExceeded
	reset := &url.Error{Op: "Patch", URL: at,
		Err: &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}}
	closed := &url.Error{Op: "Patch", URL: at, Err: io.EOF}
	refused := &routeros.Error{Status: 400, Message: "Bad Request", Detail: "failure: already have such address"}
	broken := &routeros.Error{Status: 500, Message: "Internal Server Error"}
	// dialFailed is a request that never reached the router, for errno's reason.
	dialFailed := func(errno syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errno)}
	}
	passphrase := Plan{Ops: []Op{{Kind: OpSet, Menu: "/interface/wifi/security", Path: "interface/wifi/security",
		Ref: "aw:wifi:sec:home", ID: "*3", Props: map[string]string{"passphrase": "dummy value"}}}}
	move := Plan{Ops: []Op{{Kind: OpMove, Menu: "/ip/firewall/filter", Path: "ip/firewall/filter",
		Ref: "aw:fw:in:mgmt", BeforeRef: "aw:rule:old"}}}
	unread := Plan{Ops: []Op{{Kind: OpAdd, Menu: "/certificate", Path: "certificate", Ref: "name:aw-web",
		Props: map[string]string{"name": "aw-web", "common-name": "home-router"}}}}
	unset := Plan{Ops: []Op{{Kind: OpSet, Menu: "/ip/firewall/filter", Path: "ip/firewall/filter",
		Ref: "aw:fw:in:evening", ID: "*5", Props: map[string]string{"time": render.NotSet}}}}
	address := Plan{Ops: []Op{{Kind: OpAdd, Menu: "/ip/address", Path: "ip/address", Ref: "aw:net:main:address",
		Props: map[string]string{"address": "192.168.88.1/24", "interface": "bridge", "disabled": "no", "comment": "aw:net:main:address"}}}}
	for _, c := range []struct {
		name     string
		plan     Plan // samplePlan when empty: an add, a set and a remove, in that order
		lostOn   int
		made     bool
		lost     error
		spell    func(map[string]string) // the router's own spelling of what it keeps
		reads    []error
		sleepErr error // what every wait returns
		wantOK   bool
		waits    []time.Duration
		wantEnd  string // the end res.Error must have, when it isn't ": " and the write's own error
	}{
		{name: "a set the router made goes on", lostOn: 2, made: true, lost: deadline, wantOK: true, waits: []time.Duration{2 * s}},
		{name: "a set the router didn't make fails", lostOn: 2, lost: deadline, waits: []time.Duration{2 * s}},
		{name: "an add the router made goes on", lostOn: 1, made: true, lost: deadline, wantOK: true, waits: []time.Duration{2 * s}},
		{name: "an add the router didn't make fails", lostOn: 1, lost: deadline, waits: []time.Duration{2 * s}},
		{name: "a remove the router made goes on", lostOn: 3, made: true, lost: deadline, wantOK: true, waits: []time.Duration{2 * s}},
		{name: "a remove the router didn't make fails", lostOn: 3, lost: deadline, waits: []time.Duration{2 * s}},
		{name: "a read that fails fails the change", lostOn: 3, made: true, lost: deadline, reads: []error{broken},
			waits: []time.Duration{2 * s}, wantEnd: ": " + deadline.Error() + "\n" + broken.Error()},
		{name: "reads whose answers are all lost fail the change", lostOn: 3, made: true, lost: deadline,
			reads: slices.Repeat([]error{deadline}, len(safeModeHeldWaits())), waits: safeModeHeldWaits()},
		{name: "a read whose answer is lost is tried again", lostOn: 2, made: true, lost: deadline, reads: []error{deadline},
			wantOK: true, waits: []time.Duration{2 * s, 4 * s}},
		{name: "a read with no network to the router is tried again", lostOn: 2, made: true, lost: deadline,
			reads: []error{dialFailed(syscall.ENETUNREACH)}, wantOK: true, waits: []time.Duration{2 * s, 4 * s}},
		{name: "a read with no route to the router is tried again", lostOn: 2, made: true, lost: deadline,
			reads: []error{dialFailed(syscall.EHOSTUNREACH)}, wantOK: true, waits: []time.Duration{2 * s, 4 * s}},
		{name: "a read whose connection is refused is tried again", lostOn: 2, made: true, lost: deadline,
			reads: []error{dialFailed(syscall.ECONNREFUSED)}, wantOK: true, waits: []time.Duration{2 * s, 4 * s}},
		{name: "a read with the network down is tried again", lostOn: 2, made: true, lost: deadline,
			reads: []error{dialFailed(syscall.ENETDOWN)}, wantOK: true, waits: []time.Duration{2 * s, 4 * s}},
		{name: "a read with no address to send from is tried again", lostOn: 2, made: true, lost: deadline,
			reads: []error{dialFailed(syscall.EADDRNOTAVAIL)}, wantOK: true, waits: []time.Duration{2 * s, 4 * s}},
		{name: "a write that could not reach the router fails at once", lostOn: 2, lost: dialFailed(syscall.ENETUNREACH)},
		{name: "a reset connection is a lost answer", lostOn: 2, made: true, lost: reset, wantOK: true, waits: []time.Duration{2 * s}},
		{name: "a connection closed before the answer is a lost answer", lostOn: 2, made: true, lost: closed, wantOK: true,
			waits: []time.Duration{2 * s}},
		{name: "an answer cut short is a lost answer", lostOn: 2, made: true, lost: io.ErrUnexpectedEOF, wantOK: true,
			waits: []time.Duration{2 * s}},
		{name: "a refusal is no lost answer", lostOn: 2, made: true, lost: refused},
		{name: "the change's own time runs out during a wait", lostOn: 2, made: true, lost: deadline, sleepErr: deadline,
			waits: []time.Duration{2 * s}},
		{name: "a value the router never shows can't be checked", plan: passphrase, lostOn: 1, made: true, lost: deadline},
		{name: "a move can't be checked", plan: move, lostOn: 1, made: true, lost: deadline},
		{name: "a menu Amberwall doesn't read can't be checked", plan: unread, lostOn: 1, made: true, lost: deadline},
		{name: "a clear on a row the router no longer has fails", plan: unset, lostOn: 1, lost: deadline,
			waits: []time.Duration{2 * s}},
		{name: "a no the router keeps as false goes on", plan: address, lostOn: 1, made: true, lost: deadline,
			spell: func(p map[string]string) { p["disabled"] = "false" }, wantOK: true, waits: []time.Duration{2 * s}},
		{name: "a default the router leaves out goes on", plan: address, lostOn: 1, made: true, lost: deadline,
			spell: func(p map[string]string) { delete(p, "disabled") }, wantOK: true, waits: []time.Duration{2 * s}},
		{name: "a yes the router keeps where no was written fails", plan: address, lostOn: 1, made: true, lost: deadline,
			spell: func(p map[string]string) { p["disabled"] = "true" }, waits: []time.Duration{2 * s}},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := safeModeHeldSleep
			t.Cleanup(func() { safeModeHeldSleep = saved })
			var waits []time.Duration
			safeModeHeldSleep = func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				return c.sleepErr
			}
			plan := c.plan
			if len(plan.Ops) == 0 {
				plan = samplePlan()
			}
			f := applyFake()
			f.Tables["ip/dhcp-server"][0]["comment"] = "aw:net:main:dhcp"
			f.Tables["ip/firewall/filter"] = append(f.Tables["ip/firewall/filter"],
				routeros.Object{".id": "*4", "chain": "input", "comment": "aw:fw:in:mgmt"})
			f.Tables["interface/wifi/security"] = []routeros.Object{{".id": "*3", "name": "home", "comment": "aw:wifi:sec:home"}}
			f.Tables["certificate"] = []routeros.Object{}
			f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "uptime": "1w2d"}}
			g := &recordingGuard{kind: GuardSafeMode}
			client := &lostAnswerClient{Fake: f, lostOn: c.lostOn, made: c.made, lost: c.lost, spell: c.spell, reads: c.reads}
			res := Apply(context.Background(), client, plan, g, okProbe, func(Progress) {})
			if c.wantOK {
				if !res.OK || strings.Join(g.calls, ",") != "open,commit" || len(res.Ops) != len(plan.Ops) {
					t.Errorf("result = %+v, guard calls %v; want the change to go on and be kept", res, g.calls)
				}
			} else {
				lostOp := plan.Ops[c.lostOn-1]
				suffix := ": " + c.lost.Error()
				if c.wantEnd != "" {
					suffix = c.wantEnd
				}
				if res.OK || strings.Join(g.calls, ",") != "open,abort" || res.FailedOp == nil || res.FailedOp.Ref != lostOp.Ref ||
					!strings.HasSuffix(res.Error, suffix) {
					t.Errorf("result = %+v, guard calls %v; want the change to fail on %s with an error ending %q", res, g.calls, lostOp.Ref, suffix)
				}
			}
			if !slices.Equal(waits, c.waits) {
				t.Errorf("waits = %v, want %v", waits, c.waits)
			}
		})
	}
}

// TestApplyStopsWhenTheRouterRestartedWhileAWritesAnswerWasLost: the router
// restarts while the first write's answer is on its way back (a power cut).
// RouterOS keeps the write through the restart, but the restart ended
// Amberwall's safe-mode session, so nothing would undo what is written from
// then on. The router has been up for less time than the change has run, so
// the change stops after the lost write, and its outcome says the router
// restarted.
func TestApplyStopsWhenTheRouterRestartedWhileAWritesAnswerWasLost(t *testing.T) {
	fakeApplyClock(t)
	f := applyFake()
	f.Tables["ip/dhcp-server"][0]["comment"] = "aw:net:main:dhcp"
	// The router has just come back up: up for one second.
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "uptime": "1s"}}
	conn := &fakeSafeMode{commitErr: errors.New("routeros: safe mode release: EOF")} // the session died with the restart
	g := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) { return conn, nil })
	client := &lostAnswerClient{Fake: f, lostOn: 1, made: true, lost: context.DeadlineExceeded}
	res := Apply(context.Background(), client, samplePlan(), g, okProbe, func(Progress) {})
	if client.writes != 1 {
		t.Errorf("%d writes were sent; after a restart that ended safe mode, want none after the lost one", client.writes)
	}
	if res.OK {
		t.Errorf("the change was kept; want it stopped after the lost write")
	}
	if res.Outcome != OutcomeRestarted {
		t.Errorf("outcome = %q, want %q: the router restarted during the change", res.Outcome, OutcomeRestarted)
	}
}

// TestApplyStopsAfterALostAnswerWhenTheRouterDoesNotSayHowLongItHasBeenUp: a
// router that holds the lost write but doesn't say how long it has been up may
// have restarted, which ends safe mode, so the change stops after the lost
// write.
func TestApplyStopsAfterALostAnswerWhenTheRouterDoesNotSayHowLongItHasBeenUp(t *testing.T) {
	fakeApplyClock(t)
	f := applyFake()
	f.Tables["ip/dhcp-server"][0]["comment"] = "aw:net:main:dhcp"
	conn := &fakeSafeMode{commitErr: errors.New("routeros: safe mode release: EOF")}
	g := newSafeModeGuardWith(func(context.Context) (safeModeConn, error) { return conn, nil })
	client := &lostAnswerClient{Fake: f, lostOn: 1, made: true, lost: context.DeadlineExceeded}
	res := Apply(context.Background(), client, samplePlan(), g, okProbe, func(Progress) {})
	if client.writes != 1 {
		t.Errorf("%d writes were sent; with no word of how long the router has been up, want none after the lost one",
			client.writes)
	}
	if res.OK {
		t.Errorf("the change was kept; want it stopped after the lost write")
	}
}

// TestApplyUnderTheSchedulerGoesOnAfterALostAnswerTheRouterMade: only safe
// mode ends with a restart, so only safe mode asks how long the router has
// been up. Under the scheduler guard a lost answer the router made goes on to
// the end and is kept, though the router doesn't say how long it has been up.
func TestApplyUnderTheSchedulerGoesOnAfterALostAnswerTheRouterMade(t *testing.T) {
	fakeApplyClock(t)
	f := applyFake()
	f.Tables["ip/dhcp-server"][0]["comment"] = "aw:net:main:dhcp"
	g := &recordingGuard{kind: GuardScheduler}
	client := &lostAnswerClient{Fake: f, lostOn: 1, made: true, lost: context.DeadlineExceeded}
	plan := samplePlan()
	res := Apply(context.Background(), client, plan, g, okProbe, func(Progress) {})
	if !res.OK || client.writes != len(plan.Ops) || strings.Join(g.calls, ",") != "open,commit" {
		t.Errorf("result = %+v, %d writes, guard calls %v; want all %d writes and the change kept",
			res, client.writes, g.calls, len(plan.Ops))
	}
}

// TestApplyALostAnswerWhoseCheckMeetsAChangedCertificateSaysSo: a re-read the
// router's web certificate refuses keeps its own error, so the change fails
// with the words for a changed certificate.
func TestApplyALostAnswerWhoseCheckMeetsAChangedCertificateSaysSo(t *testing.T) {
	fakeApplyClock(t)
	f := applyFake()
	f.Tables["ip/dhcp-server"][0]["comment"] = "aw:net:main:dhcp"
	certificate := &routeros.CertificateMismatchError{Pinned: strings.Repeat("a", 64), Presented: strings.Repeat("c", 64)}
	g := &recordingGuard{kind: GuardSafeMode}
	client := &lostAnswerClient{Fake: f, lostOn: 2, made: true, lost: context.DeadlineExceeded, reads: []error{certificate}}
	res := Apply(context.Background(), client, samplePlan(), g, okProbe, func(Progress) {})
	if res.OK || res.Error != certificateChangedWords {
		t.Errorf("result = %+v; want the change to fail with %q", res, certificateChangedWords)
	}
}

// unansweredReads is a router that has stopped answering reads of one menu:
// each read of path waits until its call's context ends, as a read does
// behind a connection that drops every packet. It counts the reads that
// reached it while their context was still alive. Every other call is the
// client's own.
type unansweredReads struct {
	routeros.Client
	path  string
	reads int
}

func (c *unansweredReads) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path != c.path {
		return c.Client.Print(ctx, path, opts)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.reads++
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestApplyBoundsTheCheckOfALostAnswer is TestApplyBoundsEachOperation's
// sibling for the check after a lost answer: a router that has stopped
// answering holds every read for a whole operation's time, and the check
// still stops after three operations' time, before its waits run out. The
// waits are not real ones, so only the reads take time.
func TestApplyBoundsTheCheckOfALostAnswer(t *testing.T) {
	old := OpTimeout
	OpTimeout = 20 * time.Millisecond
	t.Cleanup(func() { OpTimeout = old })
	fakeApplyClock(t)
	client := &unansweredReads{path: "ip/dhcp-server",
		Client: &lostAnswerClient{Fake: applyFake(), lostOn: 2, made: true, lost: context.DeadlineExceeded}}
	g := &recordingGuard{kind: GuardSafeMode}
	res := Apply(context.Background(), client, samplePlan(), g, okProbe, func(Progress) {})
	if res.OK || strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("result = %+v, guard calls %v; want the change to fail and be put back", res, g.calls)
	}
	if n := len(safeModeHeldWaits()); client.reads >= n {
		t.Errorf("the check read the router %d times, want fewer than %d: it must stop after three operations' time",
			client.reads, n)
	}
}

// TestResultOmitsRestoreAtUnlessAGuardExposesOne locks in the JSON shape a
// consumer (the SSE payload, a version row) relies on: encoding/json's
// omitempty does not treat a zero time.Time as empty, so a plain time.Time
// field would always serialise — RestoreAt must be a pointer, nil unless the
// guard actually armed a restore.
func TestResultOmitsRestoreAtUnlessAGuardExposesOne(t *testing.T) {
	f := applyFake()
	g := &recordingGuard{kind: GuardSafeMode} // restoreAt left zero, like the real safe-mode guard
	res := Apply(context.Background(), f, samplePlan(), g, okProbe, func(Progress) {})
	if res.RestoreAt != nil {
		t.Fatalf("RestoreAt = %v, want nil", res.RestoreAt)
	}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "restoreAt") {
		t.Errorf("marshalled result = %s, want no restoreAt key", data)
	}
}

// TestResultCarriesRestoreAtWhenTheGuardHasOne is the scheduler-guard
// counterpart: a change that did not work under it carries RestoreAt, as
// RFC3339, for the restore that puts it back.
func TestResultCarriesRestoreAtWhenTheGuardHasOne(t *testing.T) {
	f := applyFake()
	restoreAt := time.Date(2026, 9, 3, 13, 15, 0, 0, time.UTC)
	g := &recordingGuard{kind: GuardScheduler, restoreAt: restoreAt}
	failed := func(context.Context) ProbeResult { return ProbeResult{Failed: "internet route"} }
	res := Apply(context.Background(), f, samplePlan(), g, failed, func(Progress) {})
	if res.RestoreAt == nil || !res.RestoreAt.Equal(restoreAt) {
		t.Fatalf("RestoreAt = %v, want %v", res.RestoreAt, restoreAt)
	}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"restoreAt":"2026-09-03T13:15:00Z"`) {
		t.Errorf("marshalled result = %s, want restoreAt present as RFC3339", data)
	}
}

// TestResolveRefAsksTheAddressListMenuForStaticRowsOnly pins the second of the
// two places a menu is printed with proplist(m) — ReadLive is the other (D4).
// resolveRef re-reads a menu when a Set or Move names a row that did not exist
// when the plan was built, and it must send the menu's own ReadQuery like every
// other reader: the two call sites disagreeing about what the router's
// address-list looks like is exactly how a row Amberwall already holds gets
// added back on top of itself.
//
// The seeded row carries no "dynamic" property, which is a static row: a real
// router reports one there ("false"), and a query or a fake that read its
// absence as "not this row" would resolve the wrong row, or none at all —
// *2 is the dynamic one, and only the static *1 answers to this ref.
func TestResolveRefAsksTheAddressListMenuForStaticRowsOnly(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["ip/firewall/address-list"] = []routeros.Object{
		{".id": "*1", "list": "aw-mgmt", "address": "192.168.88.10", "comment": "aw:fw:mgmt:host"},
		{".id": "*2", "list": "aw-mgmt", "address": "192.168.88.11", "comment": "aw:fw:mgmt:second", "dynamic": "true"},
	}
	spy := &printSpy{Client: f, opts: map[string]*routeros.PrintOptions{}}
	op := Op{Kind: OpSet, Menu: "/ip/firewall/address-list", Path: "ip/firewall/address-list",
		Ref: "aw:fw:mgmt:host", Props: map[string]string{"address": "192.168.88.99"}}
	if err := execOp(context.Background(), spy, op, map[string]string{}, nil); err != nil {
		t.Fatalf("execOp = %v", err)
	}
	got := spy.opts["ip/firewall/address-list"]
	if got == nil || !slices.Equal(got.Query, []string{"dynamic=false"}) {
		t.Errorf("resolveRef query = %v, want [dynamic=false]", got)
	}
	if f.Tables["ip/firewall/address-list"][0]["address"] != "192.168.88.99" {
		t.Errorf("address-list = %+v, want the static row resolved and set", f.Tables["ip/firewall/address-list"])
	}
}

// TestAMaskedResultHidesSecretsAndLeavesItsSource pins Result.masked, which
// every Result goes through before GET /api/v1/apply/current can serve it
// (launch-safety spec S5): the error and every warning's words and detail are
// masked, a plain sentence comes out unchanged, and the Result it was made
// from keeps its own warnings.
func TestAMaskedResultHidesSecretsAndLeavesItsSource(t *testing.T) {
	const said = `the router said: add name=aw-home passphrase="dummy value`
	const plain = "Your router still differs from the configuration in 2 places."
	const want = "the router said: add name=aw-home passphrase=••••••••"
	res := Result{Error: said, Warnings: []Warning{{Words: plain}, {Words: said, Detail: said}}}
	got := res.masked()
	if got.Error != want {
		t.Errorf("error = %q, want %q", got.Error, want)
	}
	if masked := []Warning{{Words: plain}, {Words: want, Detail: want}}; !slices.Equal(got.Warnings, masked) {
		t.Errorf("warnings = %+v, want %+v", got.Warnings, masked)
	}
	if !slices.Equal(res.Warnings, []Warning{{Words: plain}, {Words: said, Detail: said}}) {
		t.Errorf("the source's warnings = %+v, want them as they were", res.Warnings)
	}
}
