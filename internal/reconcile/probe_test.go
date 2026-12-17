package reconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/google/go-cmp/cmp"
)

func healthyRouter() *routeros.Fake {
	f := routeros.NewFake()
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "uptime": "1d2h3m", "version": "7.24.1 (stable)"}}
	f.Tables["ip/dhcp-server"] = []routeros.Object{
		{".id": "*1", "name": "aw-dhcp-main", "disabled": "false"},
		{".id": "*2", "name": "aw-dhcp-guest", "disabled": "false"},
	}
	f.Tables["ip/route"] = []routeros.Object{{".id": "*3", "dst-address": "0.0.0.0/0", "gateway": "10.0.0.1", "active": "true", "disabled": "false"}}
	f.Tables["interface/wifi"] = []routeros.Object{{".id": "*4", "name": "wifi1", "running": "true", "disabled": "false"}}
	return f
}

func healthySpec() ProbeSpec {
	return ProbeSpec{
		MainDHCPServers: []string{"aw-dhcp-main"},
		ExpectWifi:      true,
		WifiInterfaces:  []string{"wifi1"},
		DNSAddr:         "192.0.2.1:53",
		DNSName:         "example.com",
		Resolve:         func(context.Context, string, string) error { return nil },
	}
}

func checkNamed(res ProbeResult, name string) *ProbeCheck {
	for i := range res.Checks {
		if res.Checks[i].Name == name {
			return &res.Checks[i]
		}
	}
	return nil
}

// noProbeWaits replaces the probe's wait before each new look at a check that
// failed with one that returns at once, as the real one does when its context
// has ended, so no test waits for real.
func noProbeWaits(t *testing.T) {
	t.Helper()
	saved := probeRetrySleep
	t.Cleanup(func() { probeRetrySleep = saved })
	probeRetrySleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
}

func TestProbeHealthyRouterPassesEveryCheck(t *testing.T) {
	res := Probe(context.Background(), healthyRouter(), healthySpec())
	if !res.OK || res.Failed != "" {
		t.Fatalf("probe = %+v", res)
	}
	for _, want := range []string{"router answers", "addresses are being handed out", "internet route", "name lookups", "Wi-Fi is on the air"} {
		c := checkNamed(res, want)
		if c == nil || !c.OK {
			t.Errorf("check %q = %+v", want, c)
		}
	}
}

func TestProbeFailsWhenTheRouterStopsHandingOutAddresses(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["ip/dhcp-server"] = []routeros.Object{{".id": "*1", "name": "aw-dhcp-main", "disabled": "true"}}
	res := Probe(context.Background(), f, healthySpec())
	if res.OK {
		t.Fatal("a disabled DHCP server must fail the probe")
	}
	if res.Failed != "addresses are being handed out" {
		t.Errorf("failed = %q", res.Failed)
	}
	if c := checkNamed(res, "addresses are being handed out"); c == nil || c.OK || c.Detail == "" {
		t.Errorf("check = %+v, want a detail naming the server", c)
	}
}

func TestProbeFailsWhenOneOfTwoMainNetworksLosesItsServer(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["ip/dhcp-server"] = []routeros.Object{
		{".id": "*1", "name": "aw-dhcp-main", "disabled": "false"},
		{".id": "*2", "name": "aw-dhcp-annex", "disabled": "true"},
	}
	spec := healthySpec()
	spec.MainDHCPServers = []string{"aw-dhcp-main", "aw-dhcp-annex"}

	res := Probe(context.Background(), f, spec)
	if res.OK || res.Failed != "addresses are being handed out" {
		t.Fatalf("probe = %+v", res)
	}
	c := checkNamed(res, "addresses are being handed out")
	if c == nil || c.OK || !strings.Contains(c.Detail, "aw-dhcp-annex") {
		t.Errorf("check = %+v, want a detail naming aw-dhcp-annex", c)
	}
}

func TestProbeFailsWithoutAnInternetRoute(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["ip/route"] = []routeros.Object{}
	res := Probe(context.Background(), f, healthySpec())
	if res.OK || res.Failed != "internet route" {
		t.Fatalf("probe = %+v", res)
	}
}

func TestProbeFailsWithAnInactiveDefaultRoute(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["ip/route"] = []routeros.Object{{".id": "*3", "dst-address": "0.0.0.0/0", "gateway": "10.0.0.1", "active": "false", "disabled": "false"}}
	res := Probe(context.Background(), f, healthySpec())
	if res.OK || res.Failed != "internet route" {
		t.Fatalf("probe = %+v, want an inactive default route to fail the probe", res)
	}
	c := checkNamed(res, "internet route")
	if c == nil || c.OK || c.Detail != "the route to the internet exists but is not active" {
		t.Errorf("check = %+v, want a detail saying the route exists but is not active", c)
	}

	// The same route, now active, passes.
	f.Tables["ip/route"][0]["active"] = "true"
	res = Probe(context.Background(), f, healthySpec())
	if !res.OK {
		t.Fatalf("probe = %+v", res)
	}
	if c := checkNamed(res, "internet route"); c == nil || !c.OK {
		t.Errorf("check = %+v, want it to pass once active", c)
	}
}

func TestProbeFailsWhenNamesDoNotResolve(t *testing.T) {
	noProbeWaits(t)
	spec := healthySpec()
	spec.Resolve = func(context.Context, string, string) error { return errors.New("i/o timeout") }
	res := Probe(context.Background(), healthyRouter(), spec)
	if res.OK || res.Failed != "name lookups" {
		t.Fatalf("probe = %+v", res)
	}
	if c := checkNamed(res, "name lookups"); c == nil || c.Detail != "i/o timeout" {
		t.Errorf("check = %+v, want the resolver's own error", c)
	}
}

func TestProbeSkipsDNSWhenNoResolverIsConfigured(t *testing.T) {
	spec := healthySpec()
	spec.DNSAddr = ""
	spec.Resolve = func(context.Context, string, string) error { t.Fatal("must not resolve"); return nil }
	res := Probe(context.Background(), healthyRouter(), spec)
	if !res.OK {
		t.Fatalf("probe = %+v", res)
	}
	c := checkNamed(res, "name lookups")
	if c == nil || !c.OK || c.Detail != "skipped" {
		t.Errorf("check = %+v, want a skipped-but-passing check", c)
	}
}

// TestProbeWifiPassesWhenNotRunningButNotDisabled: /interface/wifi's
// "running" flag reads true on RouterOS 7.24.5 only while a device is
// connected, so an interface with nobody on it is still on the air. It
// passes when it exists and is not disabled, and the check says nothing of
// the flag, in its detail or as a warning.
func TestProbeWifiPassesWhenNotRunningButNotDisabled(t *testing.T) {
	f := healthyRouter()
	f.Tables["interface/wifi"] = []routeros.Object{{".id": "*4", "name": "wifi1", "running": "false", "disabled": "false"}}
	res := Probe(context.Background(), f, healthySpec())
	if !res.OK || res.Failed != "" {
		t.Fatalf("probe = %+v, want a not-running-but-enabled radio to still pass", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if c == nil || !c.OK || strings.Contains(c.Detail, "running") {
		t.Errorf("check = %+v, want it passed, with nothing said of the running flag", c)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v, want none", res.Warnings)
	}
	// Wired profiles have no Wi-Fi to check at all.
	spec := healthySpec()
	spec.ExpectWifi = false
	if res := Probe(context.Background(), f, spec); !res.OK || checkNamed(res, "Wi-Fi is on the air") != nil {
		t.Fatalf("wired probe = %+v", res)
	}
	// Never the generic /interface list's running flag.
	for _, call := range f.Calls {
		if call == "print interface" {
			t.Error("Wi-Fi health must come from /interface/wifi, never the generic interface list")
		}
	}
}

// TestProbeWifiFailsWhenTheInterfaceIsDisabled is C1's failure-mode fixture:
// unlike "not running", a disabled interface (REST's "yes" spelling, boolean-
// normalised the same way as every other flag Probe reads) does fail the
// check — that is the one signal a rendered-but-dark radio can give.
func TestProbeWifiFailsWhenTheInterfaceIsDisabled(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["interface/wifi"] = []routeros.Object{{".id": "*4", "name": "wifi1", "running": "false", "disabled": "yes"}}
	res := Probe(context.Background(), f, healthySpec())
	if res.OK || res.Failed != "Wi-Fi is on the air" {
		t.Fatalf("probe = %+v, want a disabled interface to fail the probe", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if c == nil || c.OK || !strings.Contains(c.Detail, "wifi1") {
		t.Errorf("check = %+v, want a detail naming wifi1", c)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v, want none — a disabled interface is a failure, not a warning", res.Warnings)
	}
}

func TestProbeWifiRequiresEveryExpectedInterface(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["interface/wifi"] = []routeros.Object{
		{".id": "*4", "name": "wifi1", "running": "true", "disabled": "false"},
		{".id": "*5", "name": "wifi2", "running": "false", "disabled": "true"},
	}
	spec := healthySpec()
	spec.WifiInterfaces = []string{"wifi1", "wifi2"}

	res := Probe(context.Background(), f, spec)
	if res.OK || res.Failed != "Wi-Fi is on the air" {
		t.Fatalf("probe = %+v, want a disabled band to fail the probe", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if c == nil || c.OK || !strings.Contains(c.Detail, "wifi2") {
		t.Errorf("check = %+v, want a detail naming wifi2", c)
	}

	// Bring wifi2 up: every expected interface is now on the air.
	f.Tables["interface/wifi"][1]["disabled"] = "false"
	f.Tables["interface/wifi"][1]["running"] = "true"
	res = Probe(context.Background(), f, spec)
	if !res.OK {
		t.Fatalf("probe = %+v", res)
	}
	if c := checkNamed(res, "Wi-Fi is on the air"); c == nil || !c.OK {
		t.Errorf("check = %+v, want it to pass once both bands are up", c)
	}

	// A profile whose rendered set has no Wi-Fi (rb5009) skips the check
	// entirely, however the live router's own /interface/wifi answers.
	rb5009Spec := ProbeSpecFor(loadDoc(t, "rb5009-home.yaml"), renderFixture(t, "rb5009-home.yaml"), func() string { return "" })
	if res := Probe(context.Background(), f, rb5009Spec); !res.OK || checkNamed(res, "Wi-Fi is on the air") != nil {
		t.Fatalf("rb5009 probe = %+v, want the Wi-Fi check skipped", res)
	}
}

// The states a radio reports for itself, as RouterOS's /interface/wifi/monitor
// answers over REST, with the reason under ".about": the bench ax3's answers.
var (
	radioRunning = routeros.Object{"channel": "5845/ax", "state": "running", "tx-power": "8"}
	radioFailed  = routeros.Object{".about": "no available channels", "state": "failed"}
	radioCAC     = routeros.Object{".about": "DFS channel availability check (1 min)", "channel": "5700/ax/eeCe/D", "state": "cac"}
)

// radioRouter is a router whose radios each answer /interface/wifi/monitor
// with their own state, and that keeps every monitor request it is sent. A
// radio missing from states answers with an error. Once anything is set,
// the radios answer with afterWrite's states, when there are any.
type radioRouter struct {
	*routeros.Fake
	states     map[string]routeros.Object
	afterWrite map[string]routeros.Object
	asked      []map[string]string
}

func (r *radioRouter) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	if path != "interface/wifi/monitor" {
		return r.Fake.Command(ctx, path, args)
	}
	r.asked = append(r.asked, args)
	state, ok := r.states[args["numbers"]]
	if !ok {
		return nil, &routeros.Error{Status: 400, Message: "Bad Request", Detail: "no such item"}
	}
	return []routeros.Object{state}, nil
}

func (r *radioRouter) Set(ctx context.Context, path, id string, props map[string]string) error {
	if r.afterWrite != nil {
		r.states = r.afterWrite
	}
	return r.Fake.Set(ctx, path, id, props)
}

// newRadioRouter is healthyRouter with the hAP ax3's four Wi-Fi interfaces,
// whose two radios answer with states.
func newRadioRouter(states map[string]routeros.Object) *radioRouter {
	f := healthyRouter()
	f.Tables["interface/wifi"] = []routeros.Object{
		{".id": "*4", "name": "wifi2", "disabled": "false"},
		{".id": "*5", "name": "wifi1", "disabled": "false"},
		{".id": "*6", "name": "wifi2-guest", "disabled": "false"},
		{".id": "*7", "name": "wifi1-guest", "disabled": "false"},
	}
	return &radioRouter{Fake: f, states: states}
}

// ax3Spec is what the hAP ax3 fixture's render asks of the router.
func ax3Spec(t *testing.T) ProbeSpec {
	return ProbeSpecFor(loadDoc(t, "hap-ax3-home.yaml"), renderFixture(t, "hap-ax3-home.yaml"), func() string { return "" })
}

// TestProbeFailsWhenARadioHasFailed: a radio that reports itself failed, as
// RouterOS does when it has no channel it may use, has taken every network
// on its band off the air, though each interface is still there and
// switched on.
func TestProbeFailsWhenARadioHasFailed(t *testing.T) {
	noProbeWaits(t)
	r := newRadioRouter(map[string]routeros.Object{"wifi2": radioFailed, "wifi1": radioRunning})
	res := Probe(context.Background(), r, ax3Spec(t))
	if res.OK || res.Failed != "Wi-Fi is on the air" {
		t.Fatalf("probe = %+v, want the failed radio to fail it", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (failed: no available channels), wifi1 (running)"; c == nil || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
}

// TestProbePassesARadioWaitingOnADFSCheck: on a DFS channel a radio listens
// for radar, a minute or more, before it broadcasts. That is not a fault.
func TestProbePassesARadioWaitingOnADFSCheck(t *testing.T) {
	r := newRadioRouter(map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioCAC})
	res := Probe(context.Background(), r, ax3Spec(t))
	if !res.OK {
		t.Fatalf("probe = %+v, want a radio waiting on its DFS check to pass", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (running), wifi1 (cac: DFS channel availability check (1 min))"; c == nil || !c.OK || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
}

// TestProbePassesARadioInAStateItDoesNotKnow: only "failed" fails the check. A
// radio in any other state, one this build does not know included, is named
// with its state, and the change is kept.
func TestProbePassesARadioInAStateItDoesNotKnow(t *testing.T) {
	noProbeWaits(t)
	r := newRadioRouter(map[string]routeros.Object{"wifi2": {"state": "searching"}, "wifi1": radioRunning})
	res := Probe(context.Background(), r, ax3Spec(t))
	c := checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (searching), wifi1 (running)"; !res.OK || c == nil || c.Detail != want {
		t.Fatalf("probe = %+v, want it to pass, with the detail %q", res, want)
	}
}

// TestProbePassesARadioThatHadFailedBeforeTheChange: a radio that had
// already failed before the change's first write did not fail because of
// it. The check says so and passes, and a radio that failed since still
// fails it.
func TestProbePassesARadioThatHadFailedBeforeTheChange(t *testing.T) {
	noProbeWaits(t)
	r := newRadioRouter(map[string]routeros.Object{"wifi2": radioFailed, "wifi1": radioRunning})
	spec := ax3Spec(t)
	spec.FailedBefore = map[string]bool{"wifi2": true}
	res := Probe(context.Background(), r, spec)
	if !res.OK {
		t.Fatalf("probe = %+v, want a radio that had failed before the change to pass", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (failed before the change: no available channels), wifi1 (running)"; c == nil || !c.OK || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}

	r.states["wifi1"] = radioFailed
	res = Probe(context.Background(), r, spec)
	if res.OK || res.Failed != "Wi-Fi is on the air" {
		t.Fatalf("probe = %+v, want the radio that failed since to fail it", res)
	}
	c = checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (failed before the change: no available channels), wifi1 (failed: no available channels)"; c == nil || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
}

// TestProbeNamesTheStateNowOfARadioThatHadFailedBeforeTheChange: a radio
// that had failed before the change and runs after it is named with its state
// now. Only a radio that is failed still is said to have failed before the
// change.
func TestProbeNamesTheStateNowOfARadioThatHadFailedBeforeTheChange(t *testing.T) {
	r := newRadioRouter(map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioRunning})
	spec := ax3Spec(t)
	spec.FailedBefore = map[string]bool{"wifi2": true}
	res := Probe(context.Background(), r, spec)
	c := checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (running), wifi1 (running)"; !res.OK || c == nil || !c.OK || c.Detail != want {
		t.Fatalf("probe = %+v, want it to pass, with the detail %q", res, want)
	}
}

// TestProbePassesARadioWhoseStateCannotBeRead: a radio that answers with an
// error, or with no state, says nothing either way, and the check does not
// fail on it: a router whose radios cannot be asked must still take changes.
func TestProbePassesARadioWhoseStateCannotBeRead(t *testing.T) {
	r := newRadioRouter(map[string]routeros.Object{"wifi1": {}}) // wifi2 answers with an error
	res := Probe(context.Background(), r, ax3Spec(t))
	if !res.OK {
		t.Fatalf("probe = %+v, want radios that could not be read to pass", res)
	}
	c := checkNamed(res, "Wi-Fi is on the air")
	if want := "wifi2 (its state could not be read), wifi1 (its state could not be read)"; c == nil || !c.OK || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
}

// TestFailedRadiosAsksEachRadioOnce: the reading before the change asks
// each radio for its state once, by name, and keeps the ones that report
// themselves failed.
func TestFailedRadiosAsksEachRadioOnce(t *testing.T) {
	r := newRadioRouter(map[string]routeros.Object{"wifi2": radioFailed, "wifi1": radioCAC})
	got := failedRadios(context.Background(), r, []string{"wifi2", "wifi1"})
	if diff := cmp.Diff(map[string]bool{"wifi2": true}, got); diff != "" {
		t.Errorf("failed radios (-want +got):\n%s", diff)
	}
	want := []map[string]string{{"numbers": "wifi2", "once": ""}, {"numbers": "wifi1", "once": ""}}
	if diff := cmp.Diff(want, r.asked); diff != "" {
		t.Errorf("monitor requests (-want +got):\n%s", diff)
	}
}

// TestARouterWithNoRadiosIsNeverAskedForOne: the RB5009 has no radios, so
// neither the reading before the change nor the check asks the router for
// a radio's state.
func TestARouterWithNoRadiosIsNeverAskedForOne(t *testing.T) {
	r := newRadioRouter(map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioRunning})
	wired := ProbeSpecFor(loadDoc(t, "rb5009-home.yaml"), renderFixture(t, "rb5009-home.yaml"), func() string { return "" })
	if got := failedRadios(context.Background(), r, wired.Radios); len(got) != 0 {
		t.Errorf("failed radios = %v, want none", got)
	}
	if res := Probe(context.Background(), r, wired); !res.OK {
		t.Fatalf("probe = %+v", res)
	}
	if len(r.asked) != 0 {
		t.Errorf("monitor requests = %v, want none", r.asked)
	}
}

// TestProbeDHCPServerDisabledYesAlsoFails is C1's secondary finding: the
// disabled check compared against the literal "true" only, so RouterOS's
// "yes" spelling (managed.go documents both spellings exist across menus)
// failed open — a disabled DHCP server read as still handing out addresses.
func TestProbeDHCPServerDisabledYesAlsoFails(t *testing.T) {
	noProbeWaits(t)
	f := healthyRouter()
	f.Tables["ip/dhcp-server"] = []routeros.Object{{".id": "*1", "name": "aw-dhcp-main", "disabled": "yes"}}
	res := Probe(context.Background(), f, healthySpec())
	if res.OK || res.Failed != "addresses are being handed out" {
		t.Fatalf("probe = %+v, want disabled=\"yes\" to fail exactly like disabled=\"true\"", res)
	}
}

func TestProbeFailsWhenTheRouterDoesNotAnswer(t *testing.T) {
	noProbeWaits(t)
	f := routeros.NewFake() // nothing seeded → every print 404s
	res := Probe(context.Background(), f, healthySpec())
	if res.OK || res.Failed != "router answers" {
		t.Fatalf("probe = %+v", res)
	}
	if len(res.Checks) != 1 {
		t.Errorf("an unreachable router must short-circuit the rest: %+v", res.Checks)
	}
}

// blockingClient never answers Print; it waits on the context it is given,
// the way a hung REST call would, so tests can prove ProbeTimeout actually
// bounds Probe rather than just being threaded through unused. The other
// Client methods are promoted from the embedded *routeros.Fake and are never
// called by Probe.
type blockingClient struct{ *routeros.Fake }

func (blockingClient) Print(ctx context.Context, _ string, _ *routeros.PrintOptions) ([]routeros.Object, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestProbeStopsAtItsTimeoutBoundInsteadOfHanging(t *testing.T) {
	old := ProbeTimeout
	ProbeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { ProbeTimeout = old })

	start := time.Now()
	res := Probe(context.Background(), blockingClient{routeros.NewFake()}, healthySpec())
	elapsed := time.Since(start)

	if res.OK {
		t.Fatalf("probe = %+v, want a timeout failure", res)
	}
	if res.Failed != "router answers" {
		t.Errorf("failed = %q, want the check that hung", res.Failed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Probe took %s, want it bounded near ProbeTimeout (%s), not hanging", elapsed, ProbeTimeout)
	}
}

// TestProbeLooksAgainAtACheckThatFailed: a check that fails is looked at
// again after about 1, 2, 4 and 8 s, inside ProbeTimeout, so an internet link
// that drops for a few seconds does not undo a change that did not cause it.
// Only the check that failed is looked at again, and the probe stops waiting
// when its time runs out. The wait is replaced, so no test waits for real.
func TestProbeLooksAgainAtACheckThatFailed(t *testing.T) {
	const s = time.Second
	firstLook := []string{"print system/resource", "print ip/dhcp-server", "print ip/route", "print interface/wifi"}
	cases := []struct {
		name       string
		backAfter  int   // the wait after which the route is active again; 0 for never
		sleepErr   error // what every wait returns
		wantOK     bool
		wantDetail string // the internet route check's
		wantWaits  []time.Duration
		wantLooks  int // at the route
	}{
		{name: "back after the first wait", backAfter: 1, wantOK: true, wantDetail: "via 10.0.0.1",
			wantWaits: []time.Duration{s}, wantLooks: 2},
		{name: "back after the last wait", backAfter: 4, wantOK: true, wantDetail: "via 10.0.0.1",
			wantWaits: []time.Duration{s, 2 * s, 4 * s, 8 * s}, wantLooks: 5},
		{name: "never back", wantDetail: "the route to the internet exists but is not active",
			wantWaits: []time.Duration{s, 2 * s, 4 * s, 8 * s}, wantLooks: 5},
		{name: "the probe's time runs out while it waits", sleepErr: context.DeadlineExceeded,
			wantDetail: "the route to the internet exists but is not active", wantWaits: []time.Duration{s}, wantLooks: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := healthyRouter()
			f.Tables["ip/route"][0]["active"] = "false"
			saved := probeRetrySleep
			t.Cleanup(func() { probeRetrySleep = saved })
			var waits []time.Duration
			probeRetrySleep = func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				if len(waits) == c.backAfter {
					f.Tables["ip/route"][0]["active"] = "true"
				}
				return c.sleepErr
			}
			res := Probe(context.Background(), f, healthySpec())
			if res.OK != c.wantOK {
				t.Errorf("probe = %+v, want OK %v", res, c.wantOK)
			}
			if r := checkNamed(res, "internet route"); r == nil || r.Detail != c.wantDetail {
				t.Errorf("internet route = %+v, want the detail %q", r, c.wantDetail)
			}
			if diff := cmp.Diff(c.wantWaits, waits); diff != "" {
				t.Errorf("waits (-want +got):\n%s", diff)
			}
			var total time.Duration
			for _, w := range waits {
				total += w
			}
			if total >= ProbeTimeout {
				t.Errorf("the waits add up to %s, want them inside ProbeTimeout (%s)", total, ProbeTimeout)
			}
			want := append(slices.Clone(firstLook), slices.Repeat([]string{"print ip/route"}, c.wantLooks-1)...)
			if diff := cmp.Diff(want, f.Calls); diff != "" {
				t.Errorf("requests (-want +got):\n%s", diff)
			}
		})
	}
}

// TestProbeLooksAgainAtARouterThatDidNotAnswer: while the router does not
// answer, nothing else is asked, since nothing else can be trusted. Once it
// answers, every check runs, in order, and each look after that asks again
// only what still fails. The probe names the first check that still fails
// after the last look.
func TestProbeLooksAgainAtARouterThatDidNotAnswer(t *testing.T) {
	f := healthyRouter()
	resource := f.Tables["system/resource"]
	delete(f.Tables, "system/resource") // the router does not answer at first
	f.Tables["ip/dhcp-server"][0]["disabled"] = "true"
	f.Tables["ip/route"] = []routeros.Object{}
	f.Tables["interface/wifi"][0]["disabled"] = "true"
	saved := probeRetrySleep
	t.Cleanup(func() { probeRetrySleep = saved })
	waits := 0
	probeRetrySleep = func(context.Context, time.Duration) error {
		waits++
		switch waits {
		case 1:
			f.Tables["system/resource"] = resource // the router answers
		case 2:
			f.Tables["ip/dhcp-server"][0]["disabled"] = "false" // and hands out addresses again
		}
		return nil
	}
	res := Probe(context.Background(), f, healthySpec())
	if res.OK || res.Failed != "internet route" {
		t.Fatalf("probe = %+v, want the internet route to fail it", res)
	}
	type seen struct {
		Name string
		OK   bool
	}
	var got []seen
	for _, c := range res.Checks {
		got = append(got, seen{c.Name, c.OK})
	}
	want := []seen{{"router answers", true}, {"addresses are being handed out", true}, {"internet route", false},
		{"name lookups", true}, {"Wi-Fi is on the air", false}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("checks (-want +got):\n%s", diff)
	}
	wantCalls := []string{
		"print system/resource",
		"print system/resource", "print ip/dhcp-server", "print ip/route", "print interface/wifi",
		"print ip/dhcp-server", "print ip/route", "print interface/wifi",
		"print ip/route", "print interface/wifi",
		"print ip/route", "print interface/wifi",
	}
	if diff := cmp.Diff(wantCalls, f.Calls); diff != "" {
		t.Errorf("requests (-want +got):\n%s", diff)
	}
	if waits != 4 {
		t.Errorf("%d waits, want 4", waits)
	}
}

// TestProbeWaitsForRealBeforeItLooksAgain: outside tests the wait before a new
// look is real, and it ends when the probe's time does.
func TestProbeWaitsForRealBeforeItLooksAgain(t *testing.T) {
	old := ProbeTimeout
	ProbeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { ProbeTimeout = old })
	f := healthyRouter()
	f.Tables["ip/route"] = []routeros.Object{}
	start := time.Now()
	res := Probe(context.Background(), f, healthySpec())
	took := time.Since(start)
	if res.OK || res.Failed != "internet route" {
		t.Fatalf("probe = %+v, want the internet route to fail it", res)
	}
	if took < ProbeTimeout || took > 5*time.Second {
		t.Errorf("the probe took %s, want it to wait out its %s", took, ProbeTimeout)
	}
}

// TestASlowLookupLeavesTimeToLookAtTheRouteAgain: while the internet is down,
// a name lookup can take as long as the resolver gives it. Each look's lookup
// has a bound of its own, so the internet route is still looked at again.
func TestASlowLookupLeavesTimeToLookAtTheRouteAgain(t *testing.T) {
	saved, savedBound, savedTimeout := probeRetrySleep, probeLookupBound, ProbeTimeout
	t.Cleanup(func() { probeRetrySleep, probeLookupBound, ProbeTimeout = saved, savedBound, savedTimeout })
	ProbeTimeout, probeLookupBound = 2*time.Second, 400*time.Millisecond
	f := healthyRouter()
	f.Tables["ip/route"][0]["active"] = "false"
	back := false
	probeRetrySleep = func(ctx context.Context, _ time.Duration) error {
		f.Tables["ip/route"][0]["active"], back = "true", true // the link is back after the first wait
		return ctx.Err()
	}
	spec := healthySpec()
	spec.Resolve = func(ctx context.Context, _, _ string) error {
		if back {
			return nil
		}
		<-ctx.Done() // nobody answers while the internet is down
		return ctx.Err()
	}
	if res := Probe(context.Background(), f, spec); !res.OK {
		t.Fatalf("probe = %+v, want the route looked at again, and passing", res)
	}
}

// TestAWifiChangeIsLookedAtUntilTheFourthLook: after a change that writes
// under /interface/wifi, the Wi-Fi check cannot pass before the fourth look,
// so a radio that fails a few seconds after the change is still seen. A look
// before then that finds no radio failed is not a failure: if the probe's
// time runs out first, the check passes with what it last found. A change
// that writes nothing there passes at the first look, with no wait.
func TestAWifiChangeIsLookedAtUntilTheFourthLook(t *testing.T) {
	all := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	for _, tc := range []struct {
		name       string
		writesWifi bool
		failsFrom  int // the look from which wifi1 reads failed; 0 for none
		outOfTime  int // the wait at which the probe's time runs out; 0 for none
		ok         bool
		detail     string
		waits      []time.Duration
	}{
		{name: "a radio that fails after the first look", writesWifi: true, failsFrom: 2,
			detail: "wifi2 (running), wifi1 (failed: no available channels)", waits: all},
		{name: "radios that stay up", writesWifi: true, ok: true,
			detail: "wifi2 (running), wifi1 (running)", waits: all[:3]},
		{name: "the probe's time runs out before the fourth look", writesWifi: true, outOfTime: 2, ok: true,
			detail: "wifi2 (running), wifi1 (running)", waits: all[:2]},
		{name: "a change that writes nothing under interface/wifi", ok: true,
			detail: "wifi2 (running), wifi1 (running)", waits: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := probeRetrySleep
			t.Cleanup(func() { probeRetrySleep = saved })
			r := newRadioRouter(map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioRunning})
			var waits []time.Duration
			probeRetrySleep = func(ctx context.Context, d time.Duration) error {
				waits = append(waits, d)
				if len(waits) == tc.outOfTime {
					return context.DeadlineExceeded
				}
				if len(waits)+1 == tc.failsFrom {
					r.states = map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioFailed}
				}
				return ctx.Err()
			}
			spec := ax3Spec(t)
			spec.WritesWifi = tc.writesWifi
			res := Probe(context.Background(), r, spec)
			c := checkNamed(res, "Wi-Fi is on the air")
			if res.OK != tc.ok || c == nil || c.Detail != tc.detail {
				t.Errorf("probe = %+v, want OK %v and the detail %q", res, tc.ok, tc.detail)
			}
			if !slices.Equal(waits, tc.waits) {
				t.Errorf("waits = %v, want %v", waits, tc.waits)
			}
		})
	}
}

func TestProbeSpecFromIntent(t *testing.T) {
	spec := ProbeSpecFor(loadDoc(t, "hap-ax3-home.yaml"), renderFixture(t, "hap-ax3-home.yaml"), func() string { return "192.0.2.1:53" })
	if len(spec.MainDHCPServers) != 1 || spec.MainDHCPServers[0] != "aw-dhcp-main" {
		t.Errorf("main dhcp servers = %v", spec.MainDHCPServers)
	}
	if !spec.ExpectWifi || spec.DNSAddr != "192.0.2.1:53" {
		t.Errorf("spec = %+v", spec)
	}
	// The renderer's own wifi.go binds a master interface per band plus a
	// virtual interface per extra SSID on that band (golden fixture: two
	// bands, two SSIDs → four rows), in this order.
	wantWifi := []string{"wifi2", "wifi1", "wifi2-guest", "wifi1-guest"}
	if len(spec.WifiInterfaces) != len(wantWifi) {
		t.Fatalf("wifi interfaces = %v, want %v", spec.WifiInterfaces, wantWifi)
	}
	for i, name := range wantWifi {
		if spec.WifiInterfaces[i] != name {
			t.Errorf("wifi interfaces = %v, want %v", spec.WifiInterfaces, wantWifi)
			break
		}
	}

	// Of those, the two radios: the check reads each one's own state.
	if diff := cmp.Diff([]string{"wifi2", "wifi1"}, spec.Radios); diff != "" {
		t.Errorf("radios (-want +got):\n%s", diff)
	}

	wired := ProbeSpecFor(loadDoc(t, "rb5009-home.yaml"), renderFixture(t, "rb5009-home.yaml"), func() string { return "" })
	if wired.ExpectWifi || len(wired.WifiInterfaces) != 0 || len(wired.Radios) != 0 {
		t.Errorf("a profile with no radios must not expect Wi-Fi: %+v", wired)
	}
}

// TestProbeSpecListsOnlyTheRadiosSwitchedOn: a radio the render switches
// off, by itself or because its first network is off, is not on the air, so
// its state is not read.
func TestProbeSpecListsOnlyTheRadiosSwitchedOn(t *testing.T) {
	no := false
	for _, tc := range []struct {
		name string
		edit func(d *intent.Document)
		want []string
	}{
		{"a radio switched off", func(d *intent.Document) {
			r := d.Wifi.Radios["2g"]
			r.Enabled = false
			d.Wifi.Radios["2g"] = r
		}, []string{"wifi1"}},
		{"the radios' first network switched off", func(d *intent.Document) { d.Wifi.SSIDs[0].Enabled = &no }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tc.edit(doc)
			spec := ProbeSpecFor(doc, mustRender(t, doc), func() string { return "" })
			if diff := cmp.Diff(tc.want, spec.Radios); diff != "" {
				t.Errorf("the radios whose state the check reads (-want +got):\n%s", diff)
			}
		})
	}
}

// TestProbeSpecForResolvesDNSAddrFreshOnEveryCall is I5 (whole-branch
// review): ManagerConfig.DNSAddr became a func, evaluated by ProbeSpecFor
// itself, precisely so the daemon's own router address — unknown at
// start-up on a fresh install — is read fresh on every apply rather than
// frozen the moment ManagerConfig was built.
func TestProbeSpecForResolvesDNSAddrFreshOnEveryCall(t *testing.T) {
	host := ""
	dnsAddr := func() string { return host }
	doc, set := loadDoc(t, "hap-ax3-home.yaml"), renderFixture(t, "hap-ax3-home.yaml")

	if spec := ProbeSpecFor(doc, set, dnsAddr); spec.DNSAddr != "" {
		t.Fatalf("DNSAddr = %q, want empty before the router has ever connected", spec.DNSAddr)
	}
	host = "192.0.2.1:53" // the router connects sometime after construction
	if spec := ProbeSpecFor(doc, set, dnsAddr); spec.DNSAddr != "192.0.2.1:53" {
		t.Fatalf("DNSAddr = %q, want the freshly-known address, not one frozen at an earlier call", spec.DNSAddr)
	}
	// A nil func (a caller that never wires DNSAddr at all) must not panic
	// and must behave exactly like the check being off.
	if spec := ProbeSpecFor(doc, set, nil); spec.DNSAddr != "" {
		t.Fatalf("DNSAddr = %q, want empty for a nil resolver func", spec.DNSAddr)
	}
}

// TestManagerDNSAddrBecomingKnownAfterConstructionIsUsedOnTheNextProbe is
// I5's manager-level proof: ManagerConfig.DNSAddr must not be read once and
// frozen inside defaultProbe's closure — a fresh install's daemon starts
// before the first Connect, so the address becomes known only afterward, and
// the very next apply's probe must pick it up rather than staying "skipped"
// forever. ProbeTimeout is shrunk so the (deliberately unreachable, RFC 5737
// TEST-NET-1) resolve attempt below cannot make this test slow — its outcome
// is not checked, only that it was attempted at all.
func TestManagerDNSAddrBecomingKnownAfterConstructionIsUsedOnTheNextProbe(t *testing.T) {
	old := ProbeTimeout
	ProbeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { ProbeTimeout = old })

	m, _, _ := managedManager(t)
	doc := loadDoc(t, "hap-ax3-home.yaml")

	m.cfg.DNSAddr = func() string { return "" }
	probe, _ := m.defaultProbe(context.Background(), doc, Plan{})
	res := probe(context.Background())
	if c := checkNamed(res, "name lookups"); c == nil || c.Detail != "skipped" {
		t.Fatalf("check = %+v, want skipped before the router has ever connected", c)
	}

	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" } // the router connects
	probe, _ = m.defaultProbe(context.Background(), doc, Plan{})
	res = probe(context.Background())
	if c := checkNamed(res, "name lookups"); c == nil || c.Detail == "skipped" {
		t.Fatalf("check = %+v, want the DNS check to actually run on the next probe once the address is known", c)
	}
}

// TestAChangeThatFailsARadioIsPutBack: through the manager, the radios are
// read before the change's first write and again after its last, and a
// radio that failed in between fails the check, so the guard puts the
// change back.
func TestAChangeThatFailsARadioIsPutBack(t *testing.T) {
	noProbeWaits(t)
	ctx := context.Background()
	m, _, f := managedManager(t)
	r := &radioRouter{Fake: f,
		states:     map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioRunning},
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
		t.Fatalf("result = %+v, want the failed radio to fail the check", state.Result)
	}
	c := checkNamed(state.Result.Probe, "Wi-Fi is on the air")
	if want := "wifi2 (running), wifi1 (failed: no available channels)"; c == nil || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
	if strings.Join(g.calls, ",") != "open,abort" {
		t.Errorf("guard calls = %v, want the change put back", g.calls)
	}
}

// TestARadioThatHadFailedBeforeTheChangeDoesNotUndoIt: a radio that had
// failed before the change, and is failed still, does not stop the change.
func TestARadioThatHadFailedBeforeTheChangeDoesNotUndoIt(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	r := &radioRouter{Fake: f, states: map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioFailed}}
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
	if !state.Result.OK {
		t.Fatalf("result = %+v, want the change kept", state.Result)
	}
	c := checkNamed(state.Result.Probe, "Wi-Fi is on the air")
	if want := "wifi2 (running), wifi1 (failed before the change: no available channels)"; c == nil || !c.OK || c.Detail != want {
		t.Errorf("check = %+v, want the detail %q", c, want)
	}
	if strings.Join(g.calls, ",") != "open,commit" {
		t.Errorf("guard calls = %v, want the change kept", g.calls)
	}
}

// TestTheReadingBeforeTheChangeAsksOnlyARouterWithRadios: the manager's
// reading before a change asks each of the hAP ax3's two radios once, and
// asks an RB5009, which has none, nothing; nor does its check.
func TestTheReadingBeforeTheChangeAsksOnlyARouterWithRadios(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	r := &radioRouter{Fake: f, states: map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioRunning}}
	m.cfg.Client = func() (routeros.Client, error) { return r, nil }

	_, before := m.defaultProbe(ctx, loadDoc(t, "hap-ax3-home.yaml"), Plan{})
	before(ctx)
	want := []map[string]string{{"numbers": "wifi2", "once": ""}, {"numbers": "wifi1", "once": ""}}
	if diff := cmp.Diff(want, r.asked); diff != "" {
		t.Errorf("the hAP ax3's monitor requests (-want +got):\n%s", diff)
	}

	r.asked = nil
	probe, before := m.defaultProbe(ctx, loadDoc(t, "rb5009-home.yaml"), Plan{})
	before(ctx)
	if res := probe(ctx); checkNamed(res, "Wi-Fi is on the air") != nil {
		t.Errorf("probe = %+v, want no Wi-Fi check on a router with no radios", res)
	}
	if len(r.asked) != 0 {
		t.Errorf("the RB5009's monitor requests = %v, want none", r.asked)
	}
}

// TestOnlyAChangeUnderInterfaceWifiIsLookedAtFourTimes: the manager tells the
// probe whether the change writes under /interface/wifi, from the change's own
// operations. A change to the 5 GHz radio's channel width has its radios read
// at four looks; a change to the lease time, at one.
func TestOnlyAChangeUnderInterfaceWifiIsLookedAtFourTimes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wifi  bool
		asked int // monitor requests: one per radio before the change, and one per radio at each look
	}{
		{name: "the lease time", asked: 4},
		{name: "the 5 GHz radio's channel width", wifi: true, asked: 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			noProbeWaits(t)
			ctx := context.Background()
			m, _, f := managedManager(t) // its draft changes the lease time
			if tc.wifi {
				doc := loadDoc(t, "hap-ax3-home.yaml")
				radio := doc.Wifi.Radios["5g"]
				radio.ChannelWidth = "20/40mhz"
				doc.Wifi.Radios["5g"] = radio
				yaml, err := doc.YAML()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := m.PutDraft(ctx, "ajay", string(yaml)); err != nil {
					t.Fatal(err)
				}
			}
			r := &radioRouter{Fake: f, states: map[string]routeros.Object{"wifi2": radioRunning, "wifi1": radioRunning}}
			m.cfg.Client = func() (routeros.Client, error) { return r, nil }
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
			p, err := m.Preview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
				t.Fatal(err)
			}
			state := waitForApply(t, m)
			if !state.Result.OK || len(r.asked) != tc.asked {
				t.Errorf("result = %+v after %d monitor requests, want it to pass after %d", state.Result, len(r.asked), tc.asked)
			}
		})
	}
}

// refusedPath answers from a fake, except a print of path, which is refused
// on one of the router's pins.
type refusedPath struct {
	routeros.Client
	path string
	err  error
}

func (c refusedPath) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == c.path {
		return nil, c.err
	}
	return c.Client.Print(ctx, path, opts)
}

// TestEachCheckRefusedOnThePinSaysSoInPlainWords: each check, refused alone
// on the router's certificate, says the pin's sentence in its detail, and no
// check's detail carries the refusal's own words.
func TestEachCheckRefusedOnThePinSaysSoInPlainWords(t *testing.T) {
	noProbeWaits(t)
	r := routerPinnedElsewhere(t)
	for _, c := range []struct{ name, path string }{
		{"router answers", "system/resource"},
		{"addresses are being handed out", "ip/dhcp-server"},
		{"internet route", "ip/route"},
		{"Wi-Fi is on the air", "interface/wifi"},
		{"name lookups", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := healthySpec()
			if c.path == "" {
				spec.Resolve = func(context.Context, string, string) error { return r.err }
			}
			res := Probe(context.Background(), refusedPath{Client: healthyRouter(), path: c.path, err: r.err}, spec)
			if res.OK || res.Failed != c.name {
				t.Fatalf("probe = %+v, want the %q check to fail it", res, c.name)
			}
			check := checkNamed(res, c.name)
			if check == nil {
				t.Fatalf("probe = %+v, want a %q check", res, c.name)
			}
			r.assertWords(t, "the check's detail", check.Detail, certificateWords)
			for _, got := range res.Checks {
				for _, l := range r.leaks {
					if strings.Contains(got.Detail, l.text) {
						t.Errorf("the %q check's detail carries %s: %q", got.Name, l.what, got.Detail)
					}
				}
			}
		})
	}
}
