package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestRouterManagerConnectPersistsAndStartsPollers(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	fake.Tables["interface"] = []routeros.Object{
		{".id": "*1", "name": "ether1", "rx-byte": "1", "tx-byte": "2", "running": "true", "link-downs": "0"}}
	stubConnectFakes(t, 3, fake)

	m := newRouterManager(st, eng)
	out := make(chan collect.Observation, 64)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	t.Setenv("AW_DEV_FAST_POLL", "1")
	m.start(runCtx, out) // nothing configured yet → no runner
	info, err := m.Info(ctx)
	if err != nil || info.Configured {
		t.Fatalf("pre-connect info = %+v %v", info, err)
	}
	info, err = m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Configured || info.Host != "192.168.88.1" || info.User != "amberwall" ||
		info.RESTFingerprint != "aa11" || info.SSHFingerprint != "bb22" {
		t.Fatalf("info = %+v", info)
	}
	// Credentials persisted: password encrypted, fingerprints plain.
	if pw, ok, err := st.Settings.GetSecret(ctx, "router.password"); err != nil || !ok || pw != "generated-pw" {
		t.Fatalf("password = %q %v %v", pw, ok, err)
	}
	if raw, _, _ := st.Settings.Get(ctx, "router.password"); raw == "generated-pw" {
		t.Fatal("router password stored in clear")
	}
	if fp, ok, _ := st.Settings.Get(ctx, "router.rest_fingerprint"); !ok || fp != "aa11" {
		t.Fatalf("rest fingerprint = %q", fp)
	}
	// Pollers actually run against the (fake) REST client.
	select {
	case o := <-out:
		if o.Kind == "" {
			t.Fatalf("obs = %+v", o)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no observations after connect")
	}
}

// TestRouterManagerLaunchInvokesOnConnected covers fix round 1, item 6:
// onConnected is the hook serve.go uses to refresh the syslog receiver's
// allow-list without a restart, so it must fire from every path that
// (re)establishes a router connection — the initial start (when a router is
// already configured, e.g. after a restart), Connect, and a confirmed re-pin
// all run launch, and launch is the one place that must invoke it. Mirrors
// TestRouterManagerConnectPersistsAndStartsPollers's fakes; resetDeviceMode,
// the sibling hook launch already carries, has no dedicated test of its own
// to mirror more directly.
func TestRouterManagerLaunchInvokesOnConnected(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	stubConnectFakes(t, 3, fake)

	m := newRouterManager(st, eng)
	var calls int
	m.onConnected = func() { calls++ }
	out := make(chan collect.Observation, 8)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	t.Setenv("AW_DEV_FAST_POLL", "1")

	// start(): nothing configured yet → launch never runs → no call.
	m.start(runCtx, out)
	if calls != 0 {
		t.Fatalf("onConnected calls after an unconfigured start = %d, want 0", calls)
	}

	// Connect(): the initial connection — launch runs, onConnected must fire.
	if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("onConnected calls after Connect = %d, want 1", calls)
	}

	// A fresh manager's initial start(), with a router already configured
	// (e.g. amberwalld restarting after the Connect above persisted it), also
	// runs launch and must invoke onConnected.
	m2 := newRouterManager(st, eng)
	var calls2 int
	m2.onConnected = func() { calls2++ }
	out2 := make(chan collect.Observation, 8)
	runCtx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	m2.start(runCtx2, out2)
	if calls2 != 1 {
		t.Fatalf("onConnected calls after a configured start = %d, want 1", calls2)
	}
}

// TestRouterManagerLaunchPassesTheConfiguredWANInterfaceToTheRunner covers the
// other half of the M1 carry-forward (spec §12): the ARP poller needs the
// router's configured WAN interface as a fallback before
// /interface/list/member's WAN list exists (an unmanaged router, or one that
// has not applied since M2a). reconcile.Manager writes that setting whenever
// the current version changes (Adopt, finishApply); launch must read it back
// and wire it into the runner it builds, exactly like fastPollIntervals.
func TestRouterManagerLaunchPassesTheConfiguredWANInterfaceToTheRunner(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	fake.Tables["ip/arp"] = []routeros.Object{
		{".id": "*1", "address": "192.168.88.20", "mac-address": "AA:BB:CC:00:00:01", "interface": "bridge", "complete": "true"},
		{".id": "*2", "address": "203.0.113.9", "mac-address": "AA:BB:CC:00:00:02", "interface": "ether1", "complete": "true"},
	}
	// No interface/list/member seeded at all: the router has no WAN list yet
	// (unmanaged, or managed by a pre-M2a version), so the runner has nothing
	// to ask and must fall back to the setting launch reads.
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return fake, nil }
	defer func() { newClient = oldClient }()

	// Stands in for reconcile.Manager already having recorded this at
	// adopt/apply time — launch must read it back on every (re)connect.
	if err := st.Settings.Set(ctx, "router.wan_interface", "ether1"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AW_ROUTER_HOST", "192.0.2.1")
	t.Setenv("AW_ROUTER_PASSWORD", "x")
	t.Setenv("AW_DEV_FAST_POLL", "1")

	m := newRouterManager(st, eng)
	out := make(chan collect.Observation, 64)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.start(runCtx, out)

	deadline := time.After(3 * time.Second)
	for {
		select {
		case o := <-out:
			if o.Kind != collect.KindARP {
				continue
			}
			for _, e := range o.ARP {
				if e.Interface == "ether1" {
					t.Fatalf("a WAN-side neighbour reached the inventory despite the configured fallback: %+v", o.ARP)
				}
			}
			if len(o.ARP) != 1 {
				t.Fatalf("arp = %+v, want the one LAN-side row", o.ARP)
			}
			return
		case <-deadline:
			t.Fatal("no ARP observation arrived")
		}
	}
}

// TestRouterManagerShutdownRacingALaunchNeverStartsOrLeaksARunner is Task 23
// review fix round 1: shutdown (nee wait) used to call runnerWG.Wait with no
// lock at all, while launch called runnerWG.Add under m.mu — a Connect or
// Repin handler in flight at SIGTERM (bootstrapRouter alone can take
// minutes) could call launch -> Add after runServe's join had already
// returned. That is exactly the ordering the stdlib documents as WaitGroup
// misuse (a positive-delta Add must happen before, never concurrently with,
// a Wait that could observe zero), and — worse — could leave a runner
// running to touch the store right behind runServe's own st.Close(): the
// "database is closed" noise Task 23 exists to remove, reintroduced through
// the one door Task 23 itself left open.
//
// shutdown now sets closed and cancels the current runner under m.mu before
// ever calling runnerWG.Wait, and launch checks closed at the top of its own
// locked section: a racing launch either completes its own Add-and-start
// strictly before shutdown's critical section (so is correctly waited for),
// or observes closed and never calls Add at all. There is no interleaving
// left where Add can race Wait. This races launch and shutdown against each
// other many times, synchronised to start together through a channel, and
// after each round asserts both that shutdown left the manager closed and
// that no runner is still running (any leaked Add would either hang the
// final runnerWG.Wait below or panic outright as a WaitGroup misuse — the
// latter is far likelier to actually surface under -race).
func TestRouterManagerShutdownRacingALaunchNeverStartsOrLeaksARunner(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return fake, nil }
	defer func() { newClient = oldClient }()
	conn := routerConn{host: "192.0.2.1", user: "amberwall", password: "x", configured: true}

	for i := 0; i < 30; i++ {
		m := newRouterManager(st, eng)
		runCtx, cancel := context.WithCancel(ctx)
		// Nothing is configured in settings/env, so start only records
		// runCtx/out — it does not itself call launch, leaving launch and
		// shutdown below as the only two racers.
		m.start(runCtx, make(chan collect.Observation, 64))

		begin := make(chan struct{})
		var racers sync.WaitGroup
		racers.Add(2)
		go func() { defer racers.Done(); <-begin; m.launch(conn) }()
		go func() { defer racers.Done(); <-begin; m.shutdown() }()
		close(begin)
		racers.Wait() // no panic here already proves the race is safe

		m.mu.Lock()
		closed := m.closed
		m.mu.Unlock()
		if !closed {
			t.Fatalf("iteration %d: shutdown must leave the manager permanently closed", i)
		}
		// A launch that arrives strictly after shutdown must also start
		// nothing — closed never resets.
		m.launch(conn)

		done := make(chan struct{})
		go func() { m.runnerWG.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("iteration %d: a runner was still running after shutdown (raced, or a later launch started one)", i)
		}
		cancel()
	}
}

// TestDefaultBootstrapRouterVersionGatePrecedesWrites is a composition test of
// the REAL defaultBootstrapRouter (bootstrapRouter is deliberately left
// pointing at it — no wholesale var swap) against an in-process SSH fake
// (internal/routeros/sshtest). It exists because Bootstrap enables www-ssl and
// creates a full-admin user: gating the version *after* that (as the REST leg
// used to) would mean switching on CVE-2025-10948's surface on a router
// precisely to learn that router is too old to have it switched on. The
// master spec's take-over procedure reads the version over SSH first for
// exactly this reason, and this test pins that ordering.
//
// The REST-side fingerprint fetch is stubbed (fetchRESTFingerprint is a
// package var made for exactly this) rather than backed by a real TLS/REST
// fake: standing one up on top of an SSH-only fake is disproportionate here
// since the SSH-side ordering — gate, then bootstrap — is the point, and
// Task 11's other tests already cover the REST leg.
func TestDefaultBootstrapRouterVersionGatePrecedesWrites(t *testing.T) {
	t.Run("old version blocks every write", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		eng := engine.New(st, engine.Config{})
		srv := sshtest.Start(t, "adminpw")
		var got []string
		srv.Exec = func(cmd string) (string, int) {
			got = append(got, cmd)
			if strings.Contains(cmd, "/system/resource/print") {
				// Real RouterOS right-aligns property names with variable
				// padding, e.g. "                  version: 7.24.1 (stable)".
				return "                  version: 7.14 (stable)\n", 0
			}
			return "", 0
		}
		oldFetch := fetchRESTFingerprint
		fetchRESTFingerprint = func(context.Context, string, string, string) (string, error) {
			t.Fatal("fetchRESTFingerprint must not run when the version gate rejects the router")
			return "", nil
		}
		defer func() { fetchRESTFingerprint = oldFetch }()

		m := newRouterManager(st, eng)
		// Only the aw:-row check is answered here; bootstrapRouter stays
		// pointing at the real default, which is what this test exists to
		// exercise, and the SSH fake answers it. Swapping bootstrapRouter —
		// as stubConnectFakes does — would make this test pass without the
		// gate ever running.
		oldCount := countAmberwallRows
		countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
		defer func() { countAmberwallRows = oldCount }()
		_, err = m.Connect(ctx, api.ConnectRequest{Host: srv.Addr, User: "admin", Password: "adminpw"})
		if err == nil {
			t.Fatal("expected the version gate to reject RouterOS 7.14")
		}
		if !strings.Contains(err.Error(), "7.14") || !strings.Contains(err.Error(), "7.24.1") {
			t.Fatalf("error = %v (must name the found version and the 7.24.1 floor)", err)
		}
		for _, cmd := range got {
			if strings.Contains(cmd, "/certificate") || strings.Contains(cmd, "/user") || strings.Contains(cmd, "www-ssl") {
				t.Fatalf("a bootstrap write ran before the version gate: %q (all SSH commands seen: %v)", cmd, got)
			}
		}
		if len(got) != 1 {
			t.Fatalf("expected only the version probe to reach the router, got %v", got)
		}
		if _, ok, _ := st.Settings.Get(ctx, "router.host"); ok {
			t.Error("router.host was persisted despite the version gate rejecting the router")
		}
		if _, ok, _ := st.Settings.Get(ctx, "router.rest_fingerprint"); ok {
			t.Error("router.rest_fingerprint was persisted despite the version gate rejecting the router")
		}
		if _, ok, _ := st.Settings.GetSecret(ctx, "router.password"); ok {
			t.Error("router.password was persisted despite the version gate rejecting the router")
		}
	})

	t.Run("a version at the old floor and below the new one blocks too", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		eng := engine.New(st, engine.Config{})
		srv := sshtest.Start(t, "adminpw")
		var got []string
		srv.Exec = func(cmd string) (string, int) {
			got = append(got, cmd)
			if strings.Contains(cmd, "/system/resource/print") {
				return "                  version: 7.20.1 (stable)\n", 0
			}
			return "", 0
		}
		oldFetch := fetchRESTFingerprint
		fetchRESTFingerprint = func(context.Context, string, string, string) (string, error) {
			t.Fatal("fetchRESTFingerprint must not run when the version gate rejects the router")
			return "", nil
		}
		defer func() { fetchRESTFingerprint = oldFetch }()

		m := newRouterManager(st, eng)
		// Only the aw:-row check is answered (see the first subtest): the
		// real bootstrapRouter is this test's subject.
		oldCount := countAmberwallRows
		countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
		defer func() { countAmberwallRows = oldCount }()
		if _, err := m.Connect(ctx, api.ConnectRequest{Host: srv.Addr, User: "admin", Password: "adminpw"}); err == nil {
			t.Fatal("expected the raised gate to reject RouterOS 7.20.1")
		} else if !strings.Contains(err.Error(), "7.20.1") || !strings.Contains(err.Error(), "7.24.1") {
			t.Fatalf("error = %v (must name the found version and the 7.24.1 floor)", err)
		}
		if len(got) != 1 {
			t.Fatalf("expected only the version probe to reach the router, got %v", got)
		}
		if _, ok, _ := st.Settings.Get(ctx, "router.host"); ok {
			t.Error("router.host was persisted despite the version gate rejecting the router")
		}
	})

	t.Run("current version proceeds to bootstrap", func(t *testing.T) {
		ctx := context.Background()
		st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		eng := engine.New(st, engine.Config{})
		srv := sshtest.Start(t, "adminpw")
		var got []string
		srv.Exec = func(cmd string) (string, int) {
			got = append(got, cmd)
			if strings.Contains(cmd, "/system/resource/print") {
				return "                  version: 7.24.1 (stable)\n", 0
			}
			return "", 0
		}
		sentinel := errors.New("stop after bootstrap: REST leg intentionally not faked")
		oldFetch := fetchRESTFingerprint
		fetchRESTFingerprint = func(context.Context, string, string, string) (string, error) { return "", sentinel }
		defer func() { fetchRESTFingerprint = oldFetch }()

		m := newRouterManager(st, eng)
		// Only the aw:-row check is answered (see the first subtest): the
		// real bootstrapRouter is this test's subject.
		oldCount := countAmberwallRows
		countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
		defer func() { countAmberwallRows = oldCount }()
		_, err = m.Connect(ctx, api.ConnectRequest{Host: srv.Addr, User: "admin", Password: "adminpw"})
		// The fetch's failure comes wrapped with api.ConnectRESTError
		// (launch-safety spec T8): ErrConnectREST, with the sentinel's words.
		if !errors.Is(err, api.ErrConnectREST) || !strings.Contains(err.Error(), sentinel.Error()) {
			t.Fatalf("expected the stubbed post-bootstrap REST-fingerprint failure, got %v", err)
		}
		joined := strings.Join(got, "\n")
		for _, want := range []string{"/certificate", "www-ssl", "/user", "/user/ssh-keys import"} {
			if !strings.Contains(joined, want) {
				t.Errorf("bootstrap did not run for a current-version router; missing %q among %v", want, got)
			}
		}
		if !strings.Contains(joined, "/user/ssh-keys remove [find user=amberwall info=amberwall]") {
			t.Error("Connect must replace Amberwall's own key rather than adding another")
		}
	})
}

// TestConnectRefusesARouterBelowTheFloorWithAVersionError is launch-safety
// spec T11 at Connect: a router below routeros.MinVersion, here by one patch,
// is refused with a *routeros.VersionError that names the version it runs,
// the one it needs and the architecture the same read gave, and reads as the
// household's sentence. The real bootstrap reads the version and stops
// there: nothing else reaches the router, and nothing is stored.
func TestConnectRefusesARouterBelowTheFloorWithAVersionError(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	srv := sshtest.Start(t, "adminpw")
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "/system/resource/print") {
			return "                  version: 7.24.0 (stable)\n" +
				"        architecture-name: arm64\n", 0
		}
		return "", 0
	}
	oldCount := countAmberwallRows
	countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
	t.Cleanup(func() { countAmberwallRows = oldCount })
	m := newRouterManager(st, eng)
	_, err := m.Connect(ctx, api.ConnectRequest{Host: srv.Addr, User: "admin", Password: "adminpw"})
	var ve *routeros.VersionError
	if !errors.As(err, &ve) {
		t.Fatalf("Connect = %v, want a *routeros.VersionError", err)
	}
	if ve.Have != "7.24.0" || ve.Need != routeros.MinVersion || ve.Arch != "arm64" {
		t.Errorf("the error = %+v, want Have 7.24.0, Need %s and Arch arm64", *ve, routeros.MinVersion)
	}
	want := "This router runs RouterOS 7.24.0. Amberwall needs " + routeros.MinVersion + " or newer. " +
		"If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
		"If it hasn't: on this computer, download RouterOS for arm64 from mikrotik.com/download, with the extra packages. " +
		"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
		"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot. Then try again."
	if err.Error() != want {
		t.Errorf("the error says %q, want %q", err.Error(), want)
	}
	if cmds := srv.Commands(); len(cmds) != 1 {
		t.Errorf("the router was sent %q, want only the version read", cmds)
	}
	if v, ok, _ := st.Settings.Get(ctx, "router.host"); ok {
		t.Errorf("router.host = %q was stored by a refused connect", v)
	}
}

// TestConnectWarnsAboveTheTestedVersion is T11's ceiling at Connect: a router
// newer than routeros.TestedVersion connects as any other does, and
// Connect's answer, and the Router screen's read after it, carry the
// take-over's warning without its last sentence. A router on TestedVersion
// itself carries none. The version is the one the bootstrap read: no poller
// has reported here.
func TestConnectWarnsAboveTheTestedVersion(t *testing.T) {
	for _, tc := range []struct{ version, want string }{
		{routeros.TestedVersion, ""},
		{"7.99.0", "This router runs RouterOS 7.99.0. Amberwall has been tested with versions up to " +
			routeros.TestedVersion + ". Newer versions usually work."},
	} {
		t.Run(tc.version, func(t *testing.T) {
			ctx := context.Background()
			r := newVouchRig(t, vouches(vouchPresented))
			console := r.srv.Exec
			r.srv.Exec = func(cmd string) (string, int) {
				if strings.Contains(cmd, "/system/resource/print") {
					return "                  version: " + tc.version + " (stable)\n", 0
				}
				return console(cmd)
			}
			info, err := r.m.Connect(ctx, api.ConnectRequest{Host: r.host, User: "admin", Password: "adminpw"})
			if err != nil {
				t.Fatal(err)
			}
			if info.VersionWarning != tc.want {
				t.Errorf("Connect's answer warns %q, want %q", info.VersionWarning, tc.want)
			}
			if info, err := r.m.Info(ctx); err != nil || info.VersionWarning != tc.want {
				t.Errorf("the Router screen's read warns %q (%v), want %q", info.VersionWarning, err, tc.want)
			}
		})
	}
}

// TestRouterInfoWarnsByTheVersionTheRouterLastReported is T11's ceiling on
// the Router screen's read after Connect. The resource poll reports the
// version every few seconds, and the read follows it: a router updated past
// routeros.TestedVersion gets the warning, and one on TestedVersion has
// none. With no router connected there is no warning, whatever the last
// poll said.
func TestRouterInfoWarnsByTheVersionTheRouterLastReported(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	report := func(version string) {
		t.Helper()
		if err := eng.Process(ctx, collect.Observation{Kind: collect.KindResource, At: time.Now(),
			Resource: &collect.ResourceStats{Version: version + " (stable)"}}); err != nil {
			t.Fatal(err)
		}
	}
	report("7.99.0")
	if info, err := m.Info(ctx); err != nil || info.Configured || info.VersionWarning != "" {
		t.Fatalf("with no router connected, configured = %t and the read warns %q (%v), want no warning",
			info.Configured, info.VersionWarning, err)
	}
	stubConnectFakes(t, 3, routeros.NewFake())
	if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil {
		t.Fatal(err)
	}
	report("7.99.0")
	want := "This router runs RouterOS 7.99.0. Amberwall has been tested with versions up to " +
		routeros.TestedVersion + ". Newer versions usually work."
	if info, err := m.Info(ctx); err != nil || info.VersionWarning != want {
		t.Errorf("after the poll reported 7.99.0 the read warns %q (%v), want %q", info.VersionWarning, err, want)
	}
	report(routeros.TestedVersion)
	if info, err := m.Info(ctx); err != nil || info.VersionWarning != "" {
		t.Errorf("after the poll reported %s the read warns %q (%v), want none",
			routeros.TestedVersion, info.VersionWarning, err)
	}
}

func TestTheRouterScreenKnowsTheBoard(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	report := func(board string) {
		t.Helper()
		if err := eng.Process(ctx, collect.Observation{Kind: collect.KindResource, At: time.Now(),
			Resource: &collect.ResourceStats{Version: routeros.TestedVersion + " (stable)", BoardName: board}}); err != nil {
			t.Fatal(err)
		}
	}
	// A router no poll has read and no connect bootstrapped: neither field.
	if info, err := m.Info(ctx); err != nil || info.Board != "" || info.Experimental {
		t.Fatalf("with nothing read, board = %q experimental = %t (%v), want neither", info.Board, info.Experimental, err)
	}
	// The connect's bootstrap read names the board before any poll runs;
	// the stub's bootstrap reports the tested board.
	stubConnectFakes(t, 3, routeros.NewFake())
	info, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
	if err != nil {
		t.Fatal(err)
	}
	if info.Board != "hAP ax^3" || info.Experimental {
		t.Errorf("Connect's answer names board %q experimental = %t, want the tested board, not experimental", info.Board, info.Experimental)
	}
	if info, err := m.Info(ctx); err != nil || info.Board != "hAP ax^3" || info.Experimental {
		t.Errorf("after the connect the read names board %q experimental = %t (%v), want the tested board, not experimental", info.Board, info.Experimental, err)
	}
	// The next resource poll replaces it, and an untested board says so:
	// the poll carries a different board than the bootstrap's.
	report("Chateau")
	if info, err := m.Info(ctx); err != nil || info.Board != "Chateau" || !info.Experimental {
		t.Errorf("after the poll read Chateau the read names board %q experimental = %t (%v), want the poll's board, experimental", info.Board, info.Experimental, err)
	}
}

// TestTheRouterScreenListsAFailedRadio: while a router is connected and
// answers, the Router screen's read lists each radio the engine last read as
// failed, with the router's reason, and a radio that comes back leaves the
// list. While Amberwall hasn't heard from the router lately, the list is
// empty. The runner a connect starts reads the radios with the other pollers.
func TestTheRouterScreenListsAFailedRadio(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	m := newRouterManager(st, eng)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.start(runCtx, make(chan collect.Observation, 64)) // nothing configured yet → no runner
	read := func(state, about string) {
		t.Helper()
		if err := eng.Process(ctx, collect.Observation{Kind: collect.KindRadios, At: time.Now(),
			Radios: []collect.RadioState{{Name: "wifi1", Band: "5g", State: state, About: about}}}); err != nil {
			t.Fatal(err)
		}
	}
	heard := func(at time.Time) {
		t.Helper()
		if err := eng.Process(ctx, collect.Observation{Kind: collect.KindInterfaces, At: at}); err != nil {
			t.Fatal(err)
		}
	}
	read("failed", "no available channels")
	heard(time.Now())
	if info, err := m.Info(ctx); err != nil || len(info.FailedRadios) != 0 {
		t.Fatalf("with no router connected the read lists %+v (%v), want no radio", info.FailedRadios, err)
	}
	stubConnectFakes(t, 3, routeros.NewFake())
	if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil {
		t.Fatal(err)
	}
	heard(time.Now().Add(-time.Minute))
	if info, err := m.Info(ctx); err != nil || info.Reachable || len(info.FailedRadios) != 0 {
		t.Fatalf("last heard a minute ago, the read lists %+v (reachable %v, %v), want no radio", info.FailedRadios, info.Reachable, err)
	}
	heard(time.Now())
	info, err := m.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := (engine.FailedRadio{Name: "wifi1", Band: "5g", Reason: "no available channels"}); len(info.FailedRadios) != 1 || info.FailedRadios[0] != want {
		t.Errorf("connected, the read lists %+v, want %+v", info.FailedRadios, want)
	}
	reads := false
	for _, c := range info.Collectors {
		reads = reads || c.Name == "radios"
	}
	if !reads {
		t.Errorf("the runner's pollers are %+v, want the radios among them", info.Collectors)
	}
	read("running", "")
	if info, err := m.Info(ctx); err != nil || len(info.FailedRadios) != 0 {
		t.Errorf("after the radio came back the read lists %+v (%v), want no radio", info.FailedRadios, err)
	}
}

// TestAStoredPinSurvivesARestartUnderTheEnvFallback is the M1 carry-forward
// (Task 28): the CHR/demo path takes its host and credentials from
// AW_ROUTER_*, and load() used to take the env branch unconditionally
// whenever router.host was unset in settings — which it always is on this
// path, since only Connect (never taken here) ever writes it. So a re-pin
// (M1's Repin served this path too) wrote the new fingerprint to settings,
// and the very next load() ignored it and read AW_ROUTER_FINGERPRINT back
// instead, forever. Nothing re-pins this path any more (M5c §3.10), but a
// fingerprint stored before still wins.
func TestAStoredPinSurvivesARestartUnderTheEnvFallback(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	t.Setenv("AW_ROUTER_HOST", "127.0.0.1:8443")
	t.Setenv("AW_ROUTER_FINGERPRINT", "old-fingerprint")
	if err := st.Settings.Set(ctx, "router.rest_fingerprint", "new-fingerprint"); err != nil {
		t.Fatal(err)
	}
	// A fresh manager over the same store simulates a restart: the env var
	// is unchanged (still "old-fingerprint"), but the stored fingerprint must
	// win.
	again := newRouterManager(st, eng)
	conn, err := again.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if conn.restFP != "new-fingerprint" {
		t.Fatalf("restFP = %q after a restart, want the stored %q to survive rather than reverting to the env value",
			conn.restFP, "new-fingerprint")
	}
}

// TestLoadLogsOnceWhenAStoredFingerprintOverridesTheEnvVar is review round 1,
// minor 6: changing AW_ROUTER_HOST to point at another device silently kept
// the old pin (whatever router.rest_fingerprint a previous re-pin had
// stored) with no trace in the log to explain why. load runs on nearly
// every operation (currentClient, dialSSH, Info, ...), so this must log
// once, not on every call, and must never write the fingerprint's full
// value — only enough of a prefix to eyeball-match elsewhere.
func TestLoadLogsOnceWhenAStoredFingerprintOverridesTheEnvVar(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	const stored = "abcdef0123456789abcdef0123456789"
	if err := st.Settings.Set(ctx, "router.rest_fingerprint", stored); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AW_ROUTER_HOST", "127.0.0.1:8443")
	t.Setenv("AW_ROUTER_FINGERPRINT", "old-env-fingerprint")

	buf := withCapturedDefaultLog(t)
	m := newRouterManager(st, eng)
	for i := 0; i < 3; i++ {
		if _, err := m.load(ctx); err != nil {
			t.Fatal(err)
		}
	}

	logged := buf.String()
	if strings.Contains(logged, stored) {
		t.Fatalf("log must never carry the fingerprint's full value: %q", logged)
	}
	if !strings.Contains(logged, "127.0.0.1:8443") {
		t.Fatalf("log must name the host: %q", logged)
	}
	if n := strings.Count(logged, stored[:12]); n != 1 {
		t.Fatalf("expected exactly one log line (three load calls, one log), got %d in %q", n, logged)
	}
	// P21: a re-pinned fingerprint silently overriding the env var is worth
	// more than Info — the operator may be pointed at the wrong router.
	if !strings.Contains(logged, "level=WARN") {
		t.Fatalf("the re-pinned-fingerprint notice must log at Warn: %q", logged)
	}
}

// TestConnectAndDisconnectAreSingleFlighted is the M1 carry-forward (Task
// 28): Connect and Disconnect both change the one stored router
// configuration, and Connect rebuilds the one runner via launch, so two
// running at once could persist two different fingerprints, bootstrap the
// router twice, or delete what a Connect is about to write. A second
// concurrent call must be rejected immediately with api.ErrAlreadyConnecting
// (mapped to 409 by the API layer), not block behind the first or run
// alongside it.
func TestConnectAndDisconnectAreSingleFlighted(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return fake, nil }
	defer func() { newClient = oldClient }()

	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	// The aw:-row check D21 puts before the bootstrap is not what this test
	// exercises, and its real default would dial a router: answer it here.
	oldCount := countAmberwallRows
	countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
	defer func() { countAmberwallRows = oldCount }()
	oldBootstrap := bootstrapRouter
	bootstrapRouter = func(context.Context, string, string, string) (bootstrapOutcome, error) {
		entered <- struct{}{}
		<-release
		return bootstrapOutcome{restUser: "amberwall", restPassword: "generated-pw",
			restFP: "aa11", sshFP: "bb22",
			sshPrivPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"}, nil
	}
	defer func() { bootstrapRouter = oldBootstrap }()

	m := newRouterManager(st, eng)

	firstDone := make(chan error, 1)
	go func() {
		_, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
		firstDone <- err
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first Connect never reached bootstrapRouter")
	}

	// The first Connect is now blocked inside bootstrapRouter, holding
	// connectMu. A second Connect and a Disconnect must both be
	// rejected right away rather than blocking behind it or running
	// concurrently with it (which would panic here: entered has capacity 8,
	// but bootstrapRouter blocks forever on release below, so a second entry
	// would just prove the mutex let it through).
	done2 := make(chan error, 1)
	go func() {
		_, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
		done2 <- err
	}()
	select {
	case err := <-done2:
		if !errors.Is(err, api.ErrAlreadyConnecting) {
			t.Fatalf("concurrent Connect = %v, want api.ErrAlreadyConnecting", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a concurrent Connect must be rejected immediately, not block")
	}

	// A Disconnect that got through here would delete the settings the
	// in-flight Connect is about to write.
	disconnectDone := make(chan error, 1)
	go func() { disconnectDone <- m.Disconnect(ctx) }()
	select {
	case err := <-disconnectDone:
		if !errors.Is(err, api.ErrAlreadyConnecting) {
			t.Fatalf("Disconnect while Connect holds the lock = %v, want api.ErrAlreadyConnecting", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a concurrent Disconnect must be rejected immediately, not block")
	}

	close(release)
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("the first Connect must still succeed once unblocked: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first Connect never returned")
	}
}

// TestReconnectIsSingleFlightedWithConnect is review round 1, minor 10: the
// dispatch notes named reconnect (internal/takeover.Config's Reconnect,
// wired in serve.go) as a third entry point connectMu must cover alongside
// Connect and Repin, but nothing exercised it directly. A reconnect while
// Connect holds the lock must be rejected immediately with
// api.ErrAlreadyConnecting, the same as a concurrent Connect.
func TestReconnectIsSingleFlightedWithConnect(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return fake, nil }
	defer func() { newClient = oldClient }()

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	// The aw:-row check before the bootstrap answers itself here for the same
	// reason as in TestConnectAndDisconnectAreSingleFlighted: its real default
	// would dial a router.
	oldCount := countAmberwallRows
	countAmberwallRows = func(context.Context, string, string, string) (int, error) { return 3, nil }
	defer func() { countAmberwallRows = oldCount }()
	oldBootstrap := bootstrapRouter
	bootstrapRouter = func(context.Context, string, string, string) (bootstrapOutcome, error) {
		entered <- struct{}{}
		<-release
		return bootstrapOutcome{restUser: "amberwall", restPassword: "generated-pw",
			restFP: "aa11", sshFP: "bb22",
			sshPrivPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"}, nil
	}
	defer func() { bootstrapRouter = oldBootstrap }()

	m := newRouterManager(st, eng)
	firstDone := make(chan error, 1)
	go func() {
		_, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
		firstDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first Connect never reached bootstrapRouter")
	}

	reconnectDone := make(chan error, 1)
	go func() { reconnectDone <- m.reconnect(ctx) }()
	select {
	case err := <-reconnectDone:
		if !errors.Is(err, api.ErrAlreadyConnecting) {
			t.Fatalf("reconnect while Connect holds the lock = %v, want api.ErrAlreadyConnecting", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reconnect must be rejected immediately, not block")
	}

	close(release)
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("the first Connect must still succeed once unblocked: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the first Connect never returned")
	}
}

// genCountingFake tags every Print call with its client's generation. The
// sleep runs outside Fake's own internal lock (routeros/fake.go's f.mu),
// widening the window a race would need to land in.
type genCountingFake struct {
	*routeros.Fake
	gen     int
	mu      *sync.Mutex
	active  map[int]int
	overlap *bool
}

func (f *genCountingFake) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	f.mu.Lock()
	f.active[f.gen]++
	distinct := 0
	for _, n := range f.active {
		if n > 0 {
			distinct++
		}
	}
	if distinct > 1 {
		*f.overlap = true
	}
	f.mu.Unlock()
	time.Sleep(15 * time.Millisecond)
	out, err := f.Fake.Print(ctx, path, opts)
	f.mu.Lock()
	f.active[f.gen]--
	f.mu.Unlock()
	return out, err
}

// TestRouterManagerLaunchWaitsForThePreviousRunnerBeforeStartingTheNext is
// the M1 carry-forward (m2b.md:535-537, P22): launch used to cancel the
// previous runner's context and start a new one immediately, so for a brief
// window two runners could poll the same router together.
func TestRouterManagerLaunchWaitsForThePreviousRunnerBeforeStartingTheNext(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng := engine.New(st, engine.Config{})
	fake := routeros.NewFake()
	var mu sync.Mutex
	active := map[int]int{}
	overlap := false
	gen := 0
	oldClient := newClient
	newClient = func(routeros.RESTConfig) (routeros.Client, error) {
		gen++
		return &genCountingFake{Fake: fake, gen: gen, mu: &mu, active: active, overlap: &overlap}, nil
	}
	defer func() { newClient = oldClient }()
	t.Setenv("AW_DEV_FAST_POLL", "1")

	m := newRouterManager(st, eng)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.start(runCtx, make(chan collect.Observation, 256))
	conn := routerConn{host: "192.0.2.1", user: "amberwall", password: "x", configured: true}

	for range 4 {
		m.launch(conn)
		time.Sleep(25 * time.Millisecond)
	}
	m.shutdown()

	mu.Lock()
	defer mu.Unlock()
	if overlap {
		t.Fatal("two runner generations were both mid-Print at once: a relaunch started a new runner before the previous one's goroutines had stopped")
	}
}

// --- D21: connect warns, disconnect forgets ---------------------------------

// openTestStore is the store + engine every router-manager test builds, closed
// with the test.
func openTestStore(t *testing.T) (*store.Store, *engine.Engine) {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, engine.New(st, engine.Config{})
}

// connectCalls is what stubConnectFakes' doubles recorded.
type connectCalls struct {
	counts, bootstraps                  int
	countHost, countUser, countPassword string
}

// connectedRouterID is the router's ID stubConnectFakes' bootstrap reports,
// and the one seedManaged binds: the router Connect connects is the one
// Amberwall manages (launch-safety spec O1).
const connectedRouterID = "serial:TESTSERIAL013"

// stubConnectFakes points the three package vars the connect flow reads —
// countAmberwallRows, bootstrapRouter and newClient — at test doubles, and
// records what the first two were asked. countAmberwallRows and
// bootstrapRouter are swapped for the same reason bootstrapRouter always was:
// neither may dial a router from a test. rows is what the aw:-row check
// answers; client is the REST client Connect ends up polling with. The
// bootstrap reports connectedRouterID as the router's ID.
func stubConnectFakes(t *testing.T, rows int, client routeros.Client) *connectCalls {
	t.Helper()
	calls := &connectCalls{}
	oldCount, oldBootstrap, oldClient := countAmberwallRows, bootstrapRouter, newClient
	t.Cleanup(func() { countAmberwallRows, bootstrapRouter, newClient = oldCount, oldBootstrap, oldClient })
	countAmberwallRows = func(_ context.Context, host, user, password string) (int, error) {
		calls.counts++
		calls.countHost, calls.countUser, calls.countPassword = host, user, password
		return rows, nil
	}
	bootstrapRouter = func(context.Context, string, string, string) (bootstrapOutcome, error) {
		calls.bootstraps++
		return bootstrapOutcome{restUser: "amberwall", restPassword: "generated-pw",
			restFP: "aa11", sshFP: "bb22", sshPrivPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
			id: connectedRouterID, board: "hAP ax^3"}, nil
	}
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return client, nil }
	return calls
}

// TestConnectRefusesARouterAmberwallNeverSetUp is D21's first half: pointing
// the connect screen at a router Amberwall has never set up (a virgin router,
// or somebody else's) used to succeed, and the household got a dashboard full
// of drift for a configuration Amberwall never wrote. The refusal has to
// happen BEFORE the bootstrap and leave nothing stored, or "nothing was
// written" is only half true.
func TestConnectRefusesARouterAmberwallNeverSetUp(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	calls := stubConnectFakes(t, 0, routeros.NewFake())
	m := newRouterManager(st, eng)

	_, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
	if !errors.Is(err, api.ErrNotSetUpByAmberwall) {
		t.Fatalf("Connect = %v, want api.ErrNotSetUpByAmberwall (the router holds no aw: rows)", err)
	}
	if calls.counts != 1 {
		t.Fatalf("the aw:-row check ran %d times, want once", calls.counts)
	}
	if calls.countHost != "192.168.88.1" || calls.countUser != "admin" || calls.countPassword != "defadmin" {
		t.Fatalf("the check signed in as %q %q %q, want the submitted credentials",
			calls.countHost, calls.countUser, calls.countPassword)
	}
	if calls.bootstraps != 0 {
		t.Fatalf("bootstrapRouter ran %d times; a router Amberwall has never set up must not be written to", calls.bootstraps)
	}
	if v, ok, err := st.Settings.Get(ctx, "router.host"); err != nil || ok {
		t.Fatalf("router.host = %q ok=%v err=%v, want nothing stored by a refused connect", v, ok, err)
	}
	if v, ok, err := st.Settings.GetSecret(ctx, "router.password"); err != nil || ok {
		t.Fatalf("router.password = %q ok=%v err=%v, want nothing stored by a refused connect", v, ok, err)
	}
	if info, err := m.Info(ctx); err != nil || info.Configured {
		t.Fatalf("info after a refused connect = %+v %v, want not configured", info, err)
	}
}

// TestConnectChecksTheRouterUnlessConfirmed is the other two answers that
// check can give: a household who pressed "Connect anyway" (confirmNotSetUp)
// has said this is the router they mean, and a router that does carry
// Amberwall's own rows is the ordinary case. Both reach the bootstrap; the
// confirmed one must not ask the router at all — a refused connect that
// re-checked would leave "Connect anyway" unable to connect the very router
// it exists for.
func TestConnectChecksTheRouterUnlessConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rows       int
		confirm    bool
		wantCounts int
	}{
		{"a confirmed connect writes anyway", 0, true, 0},
		{"a router that already carries Amberwall's rows", 3, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, eng := openTestStore(t)
			calls := stubConnectFakes(t, tc.rows, routeros.NewFake())
			m := newRouterManager(st, eng)
			if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin", ConfirmNotSetUp: tc.confirm}); err != nil {
				t.Fatal(err)
			}
			if calls.bootstraps != 1 {
				t.Fatalf("bootstrapRouter ran %d times, want once", calls.bootstraps)
			}
			if calls.counts != tc.wantCounts {
				t.Fatalf("the aw:-row check ran %d times, want %d", calls.counts, tc.wantCounts)
			}
			if v, ok, _ := st.Settings.Get(ctx, "router.host"); !ok || v != "192.168.88.1" {
				t.Fatalf("router.host = %q ok=%v, want it persisted by a successful connect", v, ok)
			}
		})
	}
}

// TestConnectToAnotherRouterNeverPairsItsCredentialsWithTheOldID pins the
// order O1's record lives by: RecordConnect writes which router this is
// before Connect writes the new router's host, credentials and fingerprints.
// The other order briefly — or, when the record fails, for good — leaves the
// old router's ID and managed flag beside the new router's credentials, so
// ownsRouter passes and every gated write goes to a router Amberwall does
// not manage (found in review on PR #2). Both subtests point a data
// directory bound to router A at router B (another ID) and watch the store
// with SQLite triggers.
func TestConnectToAnotherRouterNeverPairsItsCredentialsWithTheOldID(t *testing.T) {
	const (
		routerA = "serial:AAAAAAAAAAAA"
		routerB = connectedRouterID // what stubConnectFakes' bootstrap reports
	)
	// connectA is the data directory's state once router A is the router
	// Amberwall manages, connected again.
	connectA := func(t *testing.T, st *store.Store) {
		t.Helper()
		ctx := context.Background()
		for k, v := range map[string]string{
			"router.host": "10.0.0.1", "router.user": "amberwall",
			"router.rest_fingerprint": "fp-A", "router.ssh_fingerprint": "ssh-A",
			reconcile.SettingRouterID: routerA, reconcile.SettingBoundRouterID: routerA,
			reconcile.SettingManaged: "1",
		} {
			if err := st.Settings.Set(ctx, k, v); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.Settings.SetSecret(ctx, "router.password", "pw-A"); err != nil {
			t.Fatal(err)
		}
	}
	// rawStore opens the database the store holds, so a test can watch it
	// with triggers.
	rawStore := func(t *testing.T, dir string) *sql.DB {
		t.Helper()
		raw, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "amberwall.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		return raw
	}
	open := func(t *testing.T) (context.Context, *store.Store, *engine.Engine, string) {
		t.Helper()
		ctx := context.Background()
		dir := t.TempDir()
		st, err := store.Open(ctx, dir, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return ctx, st, engine.New(st, engine.Config{}), dir
	}

	t.Run("the old router's ID is gone when the new host is written", func(t *testing.T) {
		ctx, st, eng, dir := open(t)
		connectA(t, st)
		stubConnectFakes(t, 3, routeros.NewFake())
		raw := rawStore(t, dir)
		if _, err := raw.ExecContext(ctx,
			`CREATE TABLE seen (host TEXT, id TEXT, bound TEXT, managed TEXT)`); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.ExecContext(ctx, `CREATE TRIGGER seen_host_update AFTER UPDATE ON settings
			WHEN NEW.key = 'router.host' BEGIN
				INSERT INTO seen SELECT NEW.value,
					(SELECT value FROM settings WHERE key = 'router.id'),
					(SELECT value FROM settings WHERE key = 'render.router_id'),
					(SELECT value FROM settings WHERE key = 'router.managed');
			END`); err != nil {
			t.Fatal(err)
		}
		m := newRouterManager(st, eng)
		if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.2", User: "admin", Password: "typed"}); err != nil {
			t.Fatalf("Connect = %v, want no error", err)
		}
		var host, id, bound string
		var managed sql.NullString
		if err := raw.QueryRowContext(ctx, `SELECT host, id, bound, managed FROM seen`).
			Scan(&host, &id, &bound, &managed); err != nil {
			t.Fatal(err)
		}
		if host != "192.168.88.2" {
			t.Fatalf("the trigger fired for router.host = %q, want the connect to 192.168.88.2", host)
		}
		if id != routerB {
			t.Fatalf("when the new host was written, router.id = %q, want the new router's ID, not %q", id, routerA)
		}
		if managed.Valid && managed.String == "1" {
			t.Fatalf("router.managed was %q when the new host was written, with router.id %q beside bound %q",
				managed.String, id, bound)
		}
	})

	t.Run("a failed RecordConnect leaves the old router's ID with the old router's credentials", func(t *testing.T) {
		ctx, st, eng, dir := open(t)
		connectA(t, st)
		stubConnectFakes(t, 3, routeros.NewFake())
		raw := rawStore(t, dir)
		if _, err := raw.ExecContext(ctx, `CREATE TRIGGER fail_router_id BEFORE INSERT ON settings
			WHEN NEW.key = 'router.id' BEGIN SELECT RAISE(ABORT, 'injected store failure'); END`); err != nil {
			t.Fatal(err)
		}
		m := newRouterManager(st, eng)
		if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.2", User: "admin", Password: "typed"}); err == nil {
			t.Fatal("Connect = nil, want the failed record's error")
		}
		get := func(k string) string { v, _, _ := st.Settings.Get(ctx, k); return v }
		if get("router.host") != "10.0.0.1" {
			t.Fatal("router.host is no longer the old router's")
		}
		if get("router.rest_fingerprint") != "fp-A" {
			t.Fatal("router.rest_fingerprint is no longer the old router's")
		}
		if pw, _, _ := st.Settings.GetSecret(ctx, "router.password"); pw != "pw-A" {
			t.Fatal("router.password is no longer the old router's")
		}
		if get(reconcile.SettingRouterID) != routerA {
			t.Fatal("router.id is no longer the old router's")
		}
		var dialled routeros.RESTConfig
		newClient = func(c routeros.RESTConfig) (routeros.Client, error) { dialled = c; return routeros.NewFake(), nil }
		if _, err := m.currentClient(); err != nil {
			t.Fatal(err)
		}
		if dialled.Host != "10.0.0.1" {
			t.Fatalf("the client a gated write would use dials %q, want the old router's host", dialled.Host)
		}
	})
}

// TestDefaultCountAmberwallRowsParsesTheRoutersAnswer is the one seam
// stubConnectFakes cannot cover: the real SSH check. It runs against the
// in-process SSH fake with the answer a real RouterOS gives (CRLF, and only
// the number on the line) and pins both halves of the contract — the console
// command counts aw: rows in both menus, and nothing but a clean integer is
// read as a count. An unparsed answer must be an error, never a silent zero:
// zero is the refusal that asks the household a question.
func TestDefaultCountAmberwallRowsParsesTheRoutersAnswer(t *testing.T) {
	ctx := context.Background()
	srv := sshtest.Start(t, "adminpw")
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "comment~\"^aw:\"") {
			return "7\r\n", 0
		}
		return "8\r\n", 0
	}
	n, err := defaultCountAmberwallRows(ctx, srv.Addr, "admin", "adminpw")
	if err != nil || n != 7 {
		t.Fatalf("count = %d %v, want 7 (the answer carries a CRLF)", n, err)
	}
	cmds := srv.Commands()
	if len(cmds) != 1 {
		t.Fatalf("commands = %v, want exactly the one count", cmds)
	}
	for _, want := range []string{":put", "/ip/firewall/filter find where comment~\"^aw:\"",
		"/interface/list find where comment~\"^aw:\""} {
		if !strings.Contains(cmds[0], want) {
			t.Fatalf("command = %q, want it to carry %q", cmds[0], want)
		}
	}

	srv.Exec = func(string) (string, int) { return "no such command\n", 0 }
	if n, err := defaultCountAmberwallRows(ctx, srv.Addr, "admin", "adminpw"); err == nil {
		t.Fatalf("count = %d with no error; an answer that is not a number must not read as zero rows", n)
	}
}

// TestDisconnectForgetsOnlyTheRouter is D21's second half. Disconnect forgets
// the router: every router.* setting goes — the connect credentials, the
// pinned fingerprints and reconcile's own bookkeeping, which is what makes
// the take-over door come back — while everything already on the router, and
// everything Amberwall remembers about it, stays. It also stops the pollers:
// a forgotten router must not keep being read.
func TestDisconnectForgetsOnlyTheRouter(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	t.Setenv("AW_DEV_FAST_POLL", "1")
	m := newRouterManager(st, eng)
	out := make(chan collect.Observation, 256)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.start(runCtx, out)
	if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-out:
	case <-time.After(3 * time.Second):
		t.Fatal("no observations after connect")
	}

	// Everything else a configured household has. router.current_version and
	// router.managed are reconcile's own rather than Connect's, so a sweep
	// that removed only the keys Connect writes would leave the router
	// half-forgotten — still claiming a managed version.
	for k, v := range map[string]string{
		"router.current_version": "7", "router.managed": "1", "router.wan_interface": "ether1",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "render.admin_password", "the-generated-admin-password"); err != nil {
		t.Fatal(err)
	}
	// The router Amberwall manages (launch-safety spec O1), a render.*
	// setting like the password above. Connect recorded router.id.
	setAll(t, st, map[string]string{reconcile.SettingBoundRouterID: connectedRouterID})
	version, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay",
		Source: "takeover", State: "applied", Guard: "reset", LiveHash: "abc",
		Summary: []string{"Set the router up from scratch"}, Intent: []byte("schemaVersion: 2\n")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Drafts.Put(ctx, store.Draft{At: time.Now(), User: "ajay", Source: "network",
		BaseVersion: version.ID, Intent: json.RawMessage("schemaVersion: 2\n")}); err != nil {
		t.Fatal(err)
	}
	job, err := st.Takeover.Put(ctx, store.TakeoverJob{State: "failed", Step: "reset",
		StartedAt: time.Now(), RouterHost: "192.168.88.1", User: "ajay"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.PutSnapshot(ctx, store.TakeoverSnapshot{JobID: job.ID,
		Export: "the router as it was", Backup: []byte("binary backup"), RouterBackup: "before-ambersnap"}); err != nil {
		t.Fatal(err)
	}

	if err := m.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	for _, k := range []string{"router.host", "router.user", "router.rest_fingerprint",
		"router.ssh_fingerprint", "router.password", "router.ssh_key",
		"router.current_version", "router.managed", "router.wan_interface", reconcile.SettingRouterID} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || ok {
			t.Errorf("%s survived Disconnect: %q ok=%v err=%v", k, v, ok, err)
		}
	}
	if v, ok, err := st.Settings.GetSecret(ctx, "render.admin_password"); err != nil || !ok || v != "the-generated-admin-password" {
		t.Errorf("render.admin_password = %q ok=%v err=%v, want it kept and still readable", v, ok, err)
	}
	if v, ok, err := st.Settings.Get(ctx, reconcile.SettingBoundRouterID); err != nil || !ok || v != connectedRouterID {
		t.Errorf("%s = %q ok=%v err=%v, want the router Amberwall manages kept", reconcile.SettingBoundRouterID, v, ok, err)
	}
	if _, ok, err := st.Versions.Get(ctx, version.ID); err != nil || !ok {
		t.Errorf("version %d = ok=%v err=%v, want the history kept", version.ID, ok, err)
	}
	if _, ok, err := st.Drafts.Get(ctx); err != nil || !ok {
		t.Errorf("draft = ok=%v err=%v, want the pending change kept", ok, err)
	}
	if got, ok, err := st.Takeover.Latest(ctx); err != nil || !ok || got.ID != job.ID {
		t.Errorf("take-over job = %+v ok=%v err=%v, want job %d kept", got, ok, err, job.ID)
	}
	if snap, ok, err := st.Takeover.Snapshot(ctx, job.ID); err != nil || !ok || snap.Export != "the router as it was" {
		t.Errorf("take-over snapshot = %+v ok=%v err=%v, want the before-Amberwall copy kept", snap, ok, err)
	}
	if info, err := m.Info(ctx); err != nil || info.Configured {
		t.Fatalf("info after disconnect = %+v %v, want not configured (the two doors come back)", info, err)
	}
	// The pollers really stopped: with AW_DEV_FAST_POLL=1 they read every
	// 50 ms, so a window that would have carried several observations and
	// carries none is evidence the runner returned rather than merely being
	// unregistered.
	time.Sleep(150 * time.Millisecond) // a read already in flight may still land
drain:
	for {
		select {
		case <-out:
		default:
			break drain
		}
	}
	select {
	case o := <-out:
		t.Fatalf("an observation arrived after disconnect: %+v", o)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestDisconnectForgetsTheRoutersFailedRadios: a router disconnected while
// one of its radios has failed leaves no failed radio behind for the next
// router's Router screen, and the radio's alert is closed when Disconnect
// returns: the runner is stopped, so no read is coming to close it. A store
// that refuses to close the alert does not fail the Disconnect, since the
// router is forgotten all the same: the alert stays open until the next
// router's first radio read closes it.
func TestDisconnectForgetsTheRoutersFailedRadios(t *testing.T) {
	for _, tc := range []struct {
		name     string
		refuses  bool // the store refuses to close an alert, as a full disk would
		wantOpen int
	}{
		{name: "the store closes the alert"},
		{name: "the store refuses to close the alert", refuses: true, wantOpen: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			st, err := store.Open(ctx, dir, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			eng := engine.New(st, engine.Config{})
			setAll(t, st, map[string]string{"router.host": "192.168.88.1"})
			at := time.Now().Add(-3 * time.Minute)
			for m := 0; m <= 2; m++ {
				if err := eng.Process(ctx, collect.Observation{Kind: collect.KindRadios, At: at.Add(time.Duration(m) * time.Minute),
					Radios: []collect.RadioState{{Name: "wifi1", Band: "5g", State: "failed", About: "no available channels"}}}); err != nil {
					t.Fatal(err)
				}
			}
			open := func() []store.Alarm {
				t.Helper()
				alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "radio_failed", State: "new"})
				if err != nil {
					t.Fatal(err)
				}
				return alarms
			}
			if len(eng.FailedRadios()) != 1 || len(open()) != 1 {
				t.Fatalf("before the Disconnect: failed radios %+v, open alerts %+v; want one of each", eng.FailedRadios(), open())
			}
			if tc.refuses {
				db, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec("CREATE TRIGGER broken BEFORE UPDATE ON alarms BEGIN SELECT RAISE(ABORT, 'the disk is full'); END"); err != nil {
					t.Fatal(err)
				}
			}
			if err := newRouterManager(st, eng).Disconnect(ctx); err != nil {
				t.Fatalf("Disconnect = %v, want nil: the router is forgotten all the same", err)
			}
			if got := eng.FailedRadios(); len(got) != 0 {
				t.Errorf("failed radios %+v after the Disconnect, want none", got)
			}
			if a := open(); len(a) != tc.wantOpen {
				t.Errorf("open radio alerts %+v after the Disconnect, want %d", a, tc.wantOpen)
			}
		})
	}
}

// TestDisconnectRefusesWhileTheRouterIsBusy is the gate's half of D21's second
// half: forgetting the router tears down the runner and deletes the settings
// a running apply or take-over is reading and writing, so a busy router is
// refused — and refused before anything is deleted. What "busy" means is
// pinned by TestRouterBusyGate in serve_test.go; this pins what the manager
// does with that answer.
func TestDisconnectRefusesWhileTheRouterIsBusy(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	if err := st.Settings.Set(ctx, "router.host", "192.168.88.1"); err != nil {
		t.Fatal(err)
	}
	m := newRouterManager(st, eng)
	m.busy = func(context.Context) error { return api.ErrRouterBusy }

	if err := m.Disconnect(ctx); !errors.Is(err, api.ErrRouterBusy) {
		t.Fatalf("Disconnect while busy = %v, want api.ErrRouterBusy", err)
	}
	if v, ok, _ := st.Settings.Get(ctx, "router.host"); !ok || v != "192.168.88.1" {
		t.Fatalf("router.host = %q ok=%v, want it untouched by a refused disconnect", v, ok)
	}
}

// TestDisconnectRefusesARouterFromTheEnvironment is finding 4 of the
// whole-branch review. load() falls back to AW_ROUTER_HOST when router.host is
// not in the store, so a disconnect on an env-configured install — the CHR rig
// and the docker demo, which is what household installs are not — stopped the
// runner, emptied the syslog allow-list and deleted every router.* setting
// while Info went on reporting configured, because the next load simply read
// the environment again. That is a half-forgotten router with no screen able
// to say so. The refusal comes before anything moves, and api maps it to the
// sentence that names the setting to remove.
func TestDisconnectRefusesARouterFromTheEnvironment(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	t.Setenv("AW_ROUTER_HOST", "192.168.88.1")
	t.Setenv("AW_ROUTER_PASSWORD", "x")
	t.Setenv("AW_DEV_FAST_POLL", "1")
	// Everything else a configured install carries: reconcile's own
	// bookkeeping and the pinned fingerprint. None of it may go while the host
	// can only be changed in the environment.
	for k, v := range map[string]string{
		"router.current_version": "7", "router.managed": "1", "router.rest_fingerprint": "aa11",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	m := newRouterManager(st, eng)
	out := make(chan collect.Observation, 256)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.start(runCtx, out) // the env fallback is a configured router: its pollers run
	select {
	case <-out:
	case <-time.After(3 * time.Second):
		t.Fatal("no observations from the env-configured router")
	}

	if err := m.Disconnect(ctx); !errors.Is(err, api.ErrRouterFromEnvironment) {
		t.Fatalf("Disconnect of a router from the environment = %v, want api.ErrRouterFromEnvironment", err)
	}
	for _, k := range []string{"router.current_version", "router.managed", "router.rest_fingerprint"} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || !ok {
			t.Errorf("%s = %q ok=%v err=%v, want every setting left alone by the refusal", k, v, ok, err)
		}
	}
	if info, err := m.Info(ctx); err != nil || !info.Configured {
		t.Fatalf("info after a refused disconnect = %+v %v, want the router still configured", info, err)
	}
	// The runner is still the one nothing stopped: with the fast poll it reads
	// every 50 ms, so a window that carries observations is evidence it was
	// never cancelled.
	time.Sleep(150 * time.Millisecond)
drain:
	for {
		select {
		case <-out:
		default:
			break drain
		}
	}
	select {
	case <-out:
	case <-time.After(3 * time.Second):
		t.Fatal("the pollers stopped although the disconnect was refused")
	}

	// A router.host in the STORE wins over the environment — load reads the
	// store first — so an install that has one, which is every household that
	// ever ran Connect, still disconnects while AW_ROUTER_HOST happens to be
	// set on that box. A refusal keyed on the env var alone would take the
	// household's own door away.
	if err := st.Settings.Set(ctx, "router.host", "192.168.88.1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Disconnect(ctx); err != nil {
		t.Fatalf("Disconnect with router.host in the store = %v, want it to forget the router", err)
	}
	for _, k := range []string{"router.host", "router.current_version", "router.managed", "router.rest_fingerprint"} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || ok {
			t.Errorf("%s = %q ok=%v err=%v, want it swept by a real disconnect", k, v, ok, err)
		}
	}
}

// TestConnectBoundsTheAwRowCheck is fix round 1, finding 1. The pre-bootstrap
// check runs before the bootstrap's own 2-minute context exists, and the
// incoming ctx is the HTTP request's — the server sets no deadline on one — so
// without a bound of its own a router that completes the handshake and then
// stalls on the count would hold connectMu, and with it every other
// Connect and Disconnect (each of which returns ErrAlreadyConnecting at
// once), for as long as the browser keeps the request open.
func TestConnectBoundsTheAwRowCheck(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	var got context.Context
	oldCount := countAmberwallRows
	countAmberwallRows = func(c context.Context, _, _, _ string) (int, error) {
		got = c
		return 3, nil
	}
	defer func() { countAmberwallRows = oldCount }()

	m := newRouterManager(st, eng)
	if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("the aw: row check never ran")
	}
	deadline, ok := got.Deadline()
	if !ok {
		t.Fatal("the aw: row check ran with no deadline: a router that stalls on the command would hold connectMu until the client gives up")
	}
	if left := time.Until(deadline); left <= 0 || left > 15*time.Second {
		t.Fatalf("the aw: row check's deadline is %v away, want a bound of no more than 15s and not the bootstrap's 2 minutes", left)
	}
}

// TestConnectReturnsWhenTheAwRowCheckEnds is the other half of finding 1:
// however the check ends — its own deadline, or the caller going away — Connect
// must return rather than stay parked inside it. (This one passes pre-fix too,
// because the parent's cancellation reaches the check either way; the bound
// itself is what TestConnectBoundsTheAwRowCheck pins.)
func TestConnectReturnsWhenTheAwRowCheckEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	entered := make(chan struct{})
	oldCount := countAmberwallRows
	countAmberwallRows = func(c context.Context, _, _, _ string) (int, error) {
		close(entered)
		<-c.Done() // a router that took the connection and then never answered
		return 0, c.Err()
	}
	defer func() { countAmberwallRows = oldCount }()

	m := newRouterManager(st, eng)
	done := make(chan error, 1)
	go func() {
		_, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the aw: row check never ran")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Connect = %v, want the caller's cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Connect stayed parked in a stalled aw: row check after its context ended")
	}
}

// TestDisconnectRefreshesTheSyslogAllowList is fix round 1, finding 2:
// forgetting the router has to reach the syslog receiver, or it keeps
// accepting lines from a router Amberwall no longer manages. serve wires
// onConnected to exactly "recompute routerAddrs and hand them to the receiver",
// and routerAddrs reads router.host — which Disconnect has just deleted — so
// the hook must run after the delete. The test wires that same hook body.
func TestDisconnectRefreshesTheSyslogAllowList(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	stubConnectFakes(t, 3, routeros.NewFake())
	m := newRouterManager(st, eng)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m.start(runCtx, make(chan collect.Observation, 64))
	if _, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil {
		t.Fatal(err)
	}
	var calls int
	var hostAtHook string
	var allow []netip.Addr
	m.onConnected = func() {
		calls++
		hostAtHook, _, _ = st.Settings.Get(ctx, "router.host")
		allow = routerAddrs(ctx, st) // serve's own hook body
	}
	if err := m.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("onConnected ran %d times, want once after a disconnect", calls)
	}
	if hostAtHook != "" {
		t.Fatalf("router.host was still %q when the hook ran: the allow-list it computes would name the router this call has just forgotten", hostAtHook)
	}
	if len(allow) != 0 {
		t.Fatalf("the syslog allow-list after a disconnect = %v, want empty (the receiver must stop accepting the forgotten router)", allow)
	}
}

// TestDisconnectClosesFinishedTakeovers: after a Disconnect, "Set up a router
// from scratch" must open on the sign-in form, not on the last set-up's ending,
// so Disconnect closes every finished take-over. One still going stays open:
// the household is part-way through it. The close comes after the version to
// restore is kept and before router.* goes, so a Disconnect that fails or is
// refused leaves the take-overs as they were.
func TestDisconnectClosesFinishedTakeovers(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	setAll(t, st, map[string]string{"router.host": "192.168.88.1", "router.current_version": "7"})
	done, err := st.Takeover.Put(ctx, store.TakeoverJob{State: "done", Step: "audit", StartedAt: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	open, err := st.Takeover.Put(ctx, store.TakeoverJob{State: "preflight", Step: "preflight", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	m := newRouterManager(st, eng)
	m.busy = func(context.Context) error { return api.ErrRouterBusy }
	if err := m.Disconnect(ctx); !errors.Is(err, api.ErrRouterBusy) {
		t.Fatalf("a busy Disconnect = %v, want ErrRouterBusy", err)
	}
	if got, _, err := st.Takeover.Get(ctx, done.ID); err != nil || got.Closed {
		t.Fatalf("a refused Disconnect closed the done set-up (%v)", err)
	}
	m.busy = nil
	st.Takeover.WriteHook = func() {
		_, kept, _ := st.Settings.Get(ctx, "render.restore_version")
		_, host, _ := st.Settings.Get(ctx, "router.host")
		if !kept || !host {
			t.Errorf("the take-overs were closed with the version to restore kept %v and router.host still there %v; want both", kept, host)
		}
	}
	if err := m.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _, err := st.Takeover.Get(ctx, done.ID); err != nil || !got.Closed {
		t.Errorf("the done set-up must be closed by a Disconnect (%v)", err)
	}
	if got, _, err := st.Takeover.Get(ctx, open.ID); err != nil || got.Closed {
		t.Errorf("the set-up still going must stay open (%v)", err)
	}
}

// seedManaged leaves st as a take-over or an adoption leaves it: one applied
// version of Amberwall's settings, made current, router.managed set with it,
// and connectedRouterID bound as the router connected and the one Amberwall
// manages (launch-safety spec O1).
func seedManaged(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay",
		Source: "takeover", State: "applied", Guard: "reset", LiveHash: "abc",
		Summary: []string{"Set the router up from scratch"}, Intent: []byte("schemaVersion: 2\n")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	setAll(t, st, map[string]string{reconcile.SettingManaged: "1",
		reconcile.SettingRouterID: connectedRouterID, reconcile.SettingBoundRouterID: connectedRouterID})
}

// TestRouterInfoSaysWhetherAmberwallLooksAfterTheRouter is bench 2026-09-27
// finding 35: the Router screen told a household whose router Amberwall
// manages that Amberwall "only reads from your router — it changes nothing".
// Managed is the router.managed flag, and both answers the screen shows carry
// it: Info's, and Connect's, which is the one on screen straight after a
// connect. The last row is why it is the flag and not the version history:
// Disconnect keeps the history and clears the flag, and a Connect of another
// router leaves it cleared (launch-safety spec O1), so the list schedule and
// Adopt follow the flag until a take-over, an adoption or an apply sets it.
func TestRouterInfoSaysWhetherAmberwallLooksAfterTheRouter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, st *store.Store, m *routerManager)
		want  bool
	}{
		{"no version of Amberwall's settings yet", func(*testing.T, *store.Store, *routerManager) {}, false},
		{"a take-over or an adoption, which sets router.managed", func(t *testing.T, st *store.Store, _ *routerManager) {
			seedManaged(t, st)
		}, true},
		{"a Disconnect and another router since, which keep the versions and clear router.managed", func(t *testing.T, st *store.Store, m *routerManager) {
			ctx := context.Background()
			seedManaged(t, st)
			if info, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"}); err != nil || !info.Managed {
				t.Fatalf("Connect before the Disconnect = managed %v, %v; want managed true", info.Managed, err)
			}
			if err := m.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := st.Versions.Current(ctx); err != nil || !ok {
				t.Fatalf("Versions.Current after the Disconnect: ok=%v err=%v, want the version history kept", ok, err)
			}
			// The router Connect connects next stands in for another one: the
			// router Amberwall manages is now a different router.
			setAll(t, st, map[string]string{reconcile.SettingBoundRouterID: "serial:OTHER0000001"})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, eng := openTestStore(t)
			stubConnectFakes(t, 3, routeros.NewFake())
			m := newRouterManager(st, eng)
			tc.setup(t, st, m)
			info, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
			if err != nil {
				t.Fatal(err)
			}
			if info.Managed != tc.want {
				t.Errorf("Connect's answer: managed = %v, want %v", info.Managed, tc.want)
			}
			info, err = m.Info(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if info.Managed != tc.want {
				t.Errorf("Info: managed = %v, want %v", info.Managed, tc.want)
			}
		})
	}
}

// TestConnectSaysWhetherAmberwallManagesTheRouter is launch-safety spec O1's
// Connect. It records the router's ID as router.id. Amberwall manages the
// router again only when it is the one bound (render.router_id), it still
// carries Amberwall's rows, and there is a current version: then Connect sets
// router.managed and restores router.current_version and
// router.wan_interface from that version, as recordVersion writes them.
// Every other Connect deletes all three, a Connect while another router was
// connected among them, so nothing is written to a router Amberwall does not
// manage.
func TestConnectSaysWhetherAmberwallManagesTheRouter(t *testing.T) {
	const other = "serial:OTHER0000001"
	for _, tc := range []struct {
		name    string
		rows    int  // what the check for Amberwall's rows answers
		confirm bool // "Connect anyway", which skips that check
		noID    bool // the bootstrap finds no ID
		version bool // a current version, whose WAN is ether1
		before  map[string]string
		managed bool
	}{
		{"the router Amberwall manages, connected again", 3, false, false, true,
			map[string]string{reconcile.SettingBoundRouterID: connectedRouterID}, true},
		{"another router", 3, false, false, true,
			map[string]string{reconcile.SettingBoundRouterID: other}, false},
		{"another router, while the one Amberwall manages is connected", 3, false, false, true,
			map[string]string{reconcile.SettingBoundRouterID: other, reconcile.SettingRouterID: other,
				reconcile.SettingManaged: "1", reconcile.SettingCurrentVersion: "1", reconcile.SettingWANInterface: "ether1"}, false},
		{"the router Amberwall manages, connected anyway, which skips the check for its rows", 0, true, false, true,
			map[string]string{reconcile.SettingBoundRouterID: connectedRouterID}, false},
		{"the router Amberwall manages, with no version of its settings", 3, false, false, false,
			map[string]string{reconcile.SettingBoundRouterID: connectedRouterID}, false},
		{"a data directory from before O1, which binds no router", 3, false, false, true, nil, false},
		{"a router with no ID, where no router is bound", 3, false, true, true, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, eng := openTestStore(t)
			stubConnectFakes(t, tc.rows, routeros.NewFake())
			id := connectedRouterID
			if tc.noID {
				id = ""
				stub := bootstrapRouter
				bootstrapRouter = func(ctx context.Context, host, user, password string) (bootstrapOutcome, error) {
					out, err := stub(ctx, host, user, password)
					out.id = ""
					return out, err
				}
			}
			want := map[string]string{}
			if tc.version {
				v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay",
					Source: "takeover", State: "applied", Guard: "reset", LiveHash: "abc",
					Summary: []string{"Set the router up from scratch"},
					Intent:  []byte("schemaVersion: 2\nwan:\n  interface: ether1\n")})
				if err != nil {
					t.Fatal(err)
				}
				if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
					t.Fatal(err)
				}
				if tc.managed {
					want = map[string]string{reconcile.SettingManaged: "1",
						reconcile.SettingCurrentVersion: strconv.FormatInt(v.ID, 10), reconcile.SettingWANInterface: "ether1"}
				}
			}
			setAll(t, st, tc.before)
			m := newRouterManager(st, eng)
			info, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin", ConfirmNotSetUp: tc.confirm})
			if err != nil {
				t.Fatal(err)
			}
			if got, _, _ := st.Settings.Get(ctx, reconcile.SettingRouterID); got != id {
				t.Errorf("router.id = %q, want %q", got, id)
			}
			for _, k := range []string{reconcile.SettingManaged, reconcile.SettingCurrentVersion, reconcile.SettingWANInterface} {
				got, ok, err := st.Settings.Get(ctx, k)
				if err != nil {
					t.Fatal(err)
				}
				if w, set := want[k]; ok != set || got != w {
					t.Errorf("%s = %q (set %v), want %q (set %v)", k, got, ok, w, set)
				}
			}
			if info.Managed != tc.managed {
				t.Errorf("Connect's answer: managed = %v, want %v", info.Managed, tc.managed)
			}
		})
	}
}

// TestRouterInfoSaysWhenTheRouterIsADifferentOne is launch-safety spec O1 on
// the Router screen and Maintain. differentRouter is set when both IDs are
// known and differ. setUpSerial is the serial of the router Amberwall set up,
// only then, and only for a router bound by its serial: a host key means
// nothing to a household.
func TestRouterInfoSaysWhenTheRouterIsADifferentOne(t *testing.T) {
	for _, tc := range []struct {
		name       string
		bound      string // render.router_id; "" binds no router
		disconnect bool   // a Disconnect after the Connect
		different  bool
		serial     string
	}{
		{"the router Amberwall set up", connectedRouterID, false, false, ""},
		{"another router, where the one Amberwall set up has a serial", "serial:OTHER0000001", false, true, "OTHER0000001"},
		{"another router, where the one Amberwall set up has none", "hostkey:SHA256:chr-host-key", false, true, ""},
		{"a data directory that binds no router", "", false, false, ""},
		{"no router connected, after a Disconnect", "serial:OTHER0000001", true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, eng := openTestStore(t)
			stubConnectFakes(t, 3, routeros.NewFake())
			if tc.bound != "" {
				setAll(t, st, map[string]string{reconcile.SettingBoundRouterID: tc.bound})
			}
			m := newRouterManager(st, eng)
			answers := map[string]api.RouterInfo{}
			info, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.disconnect {
				answers["Connect's answer"] = info
			} else if err := m.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
			if answers["Info"], err = m.Info(ctx); err != nil {
				t.Fatal(err)
			}
			for name, got := range answers {
				if got.DifferentRouter != tc.different || got.SetUpSerial != tc.serial {
					t.Errorf("%s: differentRouter %v, setUpSerial %q; want %v, %q",
						name, got.DifferentRouter, got.SetUpSerial, tc.different, tc.serial)
				}
			}
		})
	}
}

// TestRouterInfoFailsWhenRouterManagedCannotBeRead: "managed": false is a
// claim the Router screen says out loud, so a store that cannot read the flag
// fails the call, as a failed read in load does, rather than reading as a
// router Amberwall only reads from (info's fingerprint reads are best effort:
// none of them is a claim). The fault must be the flag's read alone: load
// reads router.host from the same table first, even for a router set from
// AW_ROUTER_HOST, so a closed store fails load instead. So the settings table
// is swapped for a view that reads every key as the table did and
// router.managed as NULL, which a string cannot hold (a database-level fault,
// as internal/reconcile/vpn_test.go's dropped table is).
func TestRouterInfoFailsWhenRouterManagedCannotBeRead(t *testing.T) {
	ctx := context.Background()
	t.Setenv("AW_ROUTER_HOST", "")
	dir := t.TempDir()
	st, err := store.Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	setAll(t, st, map[string]string{"router.host": "192.168.88.1", reconcile.SettingManaged: "1"})
	db, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`ALTER TABLE settings RENAME TO settings_table`,
		`CREATE VIEW settings AS SELECT key, CASE WHEN key = 'router.managed' THEN NULL ELSE value END AS value FROM settings_table`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// The fault is the flag's read and nothing before it: router.host, which
	// load reads first, still answers.
	if host, _, err := st.Settings.Get(ctx, "router.host"); err != nil || host != "192.168.88.1" {
		t.Fatalf("router.host = %q, %v; want it still read", host, err)
	}
	if _, _, err := st.Settings.Get(ctx, reconcile.SettingManaged); err == nil {
		t.Fatal("router.managed still reads: the fault is not in place")
	}
	m := newRouterManager(st, engine.New(st, engine.Config{}))
	if info, err := m.Info(ctx); err == nil {
		t.Fatalf("Info = managed %v with no error, want the failed read of router.managed", info.Managed)
	}
}

// TestConnectFailsWhenRouterManagedCannotBeRead is the same claim for
// Connect's own answer, which the connect screen shows at once: a store that
// cannot read the flag fails the call. Connect writes the router's settings
// before it reads the flag, and a view takes no writes, so the fault goes in
// between the two: newClient, which launch calls after the writes and before
// Connect reads its answer.
func TestConnectFailsWhenRouterManagedCannotBeRead(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// The view reads router.managed as NULL only where the row exists, and
	// Connect keeps the row only for the router Amberwall manages (O1).
	seedManaged(t, st)
	db, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stubConnectFakes(t, 3, routeros.NewFake())
	launched := false
	newClient = func(routeros.RESTConfig) (routeros.Client, error) {
		launched = true
		for _, q := range []string{
			`ALTER TABLE settings RENAME TO settings_table`,
			`CREATE VIEW settings AS SELECT key, CASE WHEN key = 'router.managed' THEN NULL ELSE value END AS value FROM settings_table`,
		} {
			if _, err := db.ExecContext(ctx, q); err != nil {
				t.Error(err)
			}
		}
		return routeros.NewFake(), nil
	}
	m := newRouterManager(st, engine.New(st, engine.Config{}))
	info, err := m.Connect(ctx, api.ConnectRequest{Host: "192.168.88.1", User: "admin", Password: "defadmin"})
	if !launched {
		t.Fatalf("Connect = %v before it launched: the fault was never put in", err)
	}
	if _, _, err := st.Settings.Get(ctx, reconcile.SettingManaged); err == nil {
		t.Fatal("router.managed still reads: the fault is not in place")
	}
	if err == nil {
		t.Fatalf("Connect = managed %v with no error, want the failed read of router.managed", info.Managed)
	}
}
