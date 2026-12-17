//go:build integration

package reconcile

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func chrEnv(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

const (
	// signInRetryEvery is how long a sign-in that must succeed waits between
	// attempts while the CHR refuses it; signInWaitAtMost is how long it goes
	// on for, from the first attempt.
	//
	// RouterOS 7.23.6 and later long-term, and 7.24.3 and later (7.25 among
	// them), slow every sign-in after a failed one and refuse even the right
	// credentials for a while after a few (CVE-2026-16347). The managed phase
	// runs this package's tests, and neither it nor the fallback target fails
	// a sign-in on purpose, so a wait here means some other sign-in failed
	// first.
	signInRetryEvery = 10 * time.Second
	signInWaitAtMost = 2 * time.Minute
)

// signInWaitingOutRefusals signs in to the CHR for a test that must succeed.
//
// A refusal is waited out, because the delay a failed sign-in leaves behind is
// RouterOS's and not the test's: one attempt every signInRetryEvery until
// signInWaitAtMost has passed since the first, each attempt with a timeout of
// its own so a caller's context cannot cut the wait short. Any other failure,
// and the last refusal once the wait is over, goes back to the caller, which
// owns the message.
func signInWaitingOutRefusals(t *testing.T, cfg routeros.SSHConfig) (*routeros.SSH, error) {
	t.Helper()
	first := time.Now()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s, err := routeros.DialSSH(ctx, cfg)
		cancel()
		if err == nil {
			return s, nil
		}
		if routeros.ClassifySSHError(err) != routeros.SSHFailureAuthRefused {
			return nil, err
		}
		if time.Since(first) >= signInWaitAtMost {
			return nil, err
		}
		t.Logf("the CHR refused the sign-in as %s; waiting out RouterOS's failed-login delay: %v", cfg.User, err)
		time.Sleep(signInRetryEvery)
	}
}

// pemBytes renders an *ssh.MarshalPrivateKey block back to PEM bytes.
func pemBytes(block *pem.Block) []byte { return pem.EncodeToMemory(block) }

// chrRig is a Manager wired to the live CHR, already managed.
type chrRig struct {
	m    *Manager
	st   *store.Store
	rest routeros.Client
	ssh  func(ctx context.Context) (*routeros.SSH, error)
	doc  string
}

// rigFeeds stands in for internal/feeds on the rig: nothing here fetches
// anything, and the numbers exist so the resolver entries and the cache size
// have something to render. Documentation-range addresses, because they are
// never anybody's real resolver.
type rigFeeds struct{}

func (rigFeeds) Rows(context.Context) ([]store.Feed, error) {
	return []store.Feed{{Key: "rig-list", Kind: "adlist", Entries: 12000, LastOK: time.Now()}}, nil
}

func (rigFeeds) Addresses(key string) ([]string, error) {
	if strings.HasSuffix(key, "-v6") {
		return []string{"2001:db8::10", "2001:db8::11"}, nil
	}
	return []string{"192.0.2.10", "192.0.2.11"}, nil
}

func (rigFeeds) RefreshKeys(context.Context, []string) error { return nil }
func (rigFeeds) SetIntent(*intent.Document)                  {}

// Assembled is nil, the same as a service before its first cycle: the phases
// that read it (spec §5's sync) are not what the rig exercises here.
func (rigFeeds) Assembled() *feeds.Assembly { return nil }

// Matcher is nil, the same as a service before its first cycle: nothing on the
// rig fetches, so there is no matcher to hand back, and a nil one is what the
// manager holds until a cycle lands — which must mean "no warning", never a
// panic (Task 5).
func (rigFeeds) Matcher() *feeds.Matcher { return nil }

// fallbackCreds caches the amberwall password and private-key PEM the
// fallback path's first bootstrap this binary run produces, so every later
// test can reuse them instead of re-bootstrapping. The Makefile's
// integration-managed-fallback advertises the fallback path as a valid way
// to run this whole suite, so every test in it has to actually work that
// way, not just the first.
//
// Confirmed directly (Task 22 fix round 1): the first fallback test's own
// forced converge disables the CHR's "admin" account through the ordinary
// managed /user menu (system.go's rendered admin row, disabled=yes — the
// correct, intended end state, not a bug), so every later test's own
// from-scratch bootstrap attempt — the rig's bootstrap admin login (AW_CHR_PASSWORD's default) — then fails
// outright. The router really is managed by Amberwall's own user and key
// after that first converge, exactly as if AW_CHR_MANAGED=1 had been set;
// later tests dial with those same credentials rather than re-bootstrapping.
// Guarded by a mutex for tidiness, even though -p 1 already keeps this
// package's tests on one goroutine.
var (
	fallbackCredsMu       sync.Mutex
	fallbackCredsPassword string
	fallbackCredsKeyPEM   string
)

// cachedFallbackCreds returns the fallback path's cached credentials, if an
// earlier test in this run already bootstrapped the CHR.
func cachedFallbackCreds() (password, keyPEM string, ok bool) {
	fallbackCredsMu.Lock()
	defer fallbackCredsMu.Unlock()
	return fallbackCredsPassword, fallbackCredsKeyPEM, fallbackCredsPassword != ""
}

// cacheFallbackCreds records the fallback path's first bootstrap for every
// later test in this run to reuse.
func cacheFallbackCreds(password, keyPEM string) {
	fallbackCredsMu.Lock()
	defer fallbackCredsMu.Unlock()
	fallbackCredsPassword, fallbackCredsKeyPEM = password, keyPEM
}

// ensureManagedCHR brings the CHR to the managed state and adopts it.
//
// Preferred path: make integration-takeover already took the router over
// with the real take-over job, and make integration-managed sourced the
// AW_CHR_MANAGED=1 it left behind. Fallback (spec
// §9): bootstrap the default CHR over SSH as M1 does (or, after the first
// such bootstrap this run, reuse its credentials — see the fallback
// credential cache above), then adopt and force an apply so the engine
// itself converges the router.
// Either way the test starts from "the router runs Amberwall's rendered
// configuration".
func ensureManagedCHR(t *testing.T) *chrRig {
	t.Helper()
	ctx := context.Background()
	doc, err := os.ReadFile("../intent/testdata/chr-ci.yaml")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var awPassword, keyPEM string
	if os.Getenv("AW_CHR_MANAGED") == "1" {
		awPassword = os.Getenv("AW_CHR_AW_PASSWORD")
		raw, err := os.ReadFile(os.Getenv("AW_CHR_KEY"))
		if err != nil {
			t.Fatalf("managed rig key: %v", err)
		}
		keyPEM = string(raw)
	} else if cachedPassword, cachedKeyPEM, ok := cachedFallbackCreds(); ok {
		t.Log("fallback rig: reusing the amberwall credentials an earlier test's fallback bootstrap created")
		awPassword, keyPEM = cachedPassword, cachedKeyPEM
	} else {
		t.Log("CHR is not in the managed state; converging it with a forced apply (spec §9 fallback)")
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		block, err := xssh.MarshalPrivateKey(priv, "amberwall")
		if err != nil {
			t.Fatal(err)
		}
		signer, err := xssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
			User: "admin", Password: chrEnv("AW_CHR_PASSWORD", "chr-ci-password")})
		if err != nil {
			t.Fatalf("ssh to CHR: %v", err)
		}
		defer func() { _ = s.Close() }()
		res, err := routeros.Bootstrap(ctx, s, routeros.BootstrapOptions{
			PublicKey: string(xssh.MarshalAuthorizedKey(signer))})
		if err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		awPassword, keyPEM = res.Password, string(pemBytes(block))
		cacheFallbackCreds(awPassword, keyPEM)
	}

	if err := st.Settings.SetSecret(ctx, "router.password", awPassword); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, "router.ssh_key", keyPEM); err != nil {
		t.Fatal(err)
	}
	// The router connected is the one Amberwall manages (O1), as a take-over
	// or a Connect would record it.
	bindTestRouter(t, st)
	host := chrEnv("AW_CHR_HOST", "127.0.0.1:8443")
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: "amberwall",
		Password: awPassword, Insecure: true}) // CHR CI rig only, as in Phase 0
	if err != nil {
		t.Fatal(err)
	}
	sshHost := chrEnv("AW_CHR_SSH", "127.0.0.1:2222")
	dial := func(ctx context.Context) (*routeros.SSH, error) {
		return routeros.DialSSH(ctx, routeros.SSHConfig{Host: sshHost, User: "amberwall",
			PrivateKey: []byte(keyPEM)})
	}
	m := NewManager(ManagerConfig{
		Store:  st,
		Client: func() (routeros.Client, error) { return rest, nil },
		SSH:    dial,
		// QEMU user-mode networking does not forward UDP/53 into the guest, so
		// the probe's DNS check is skipped here (decision P11).
		DNSAddr: func() string { return "" },
		// Nothing on the rig fetches a list; this only gives the resolver
		// entries and the cache size something to render (Task 22).
		Feeds: rigFeeds{},
	})
	rig := &chrRig{m: m, st: st, rest: rest, ssh: dial, doc: string(doc)}

	res, err := m.Adopt(ctx, "ci", AdoptRequest{Intent: rig.doc, HostIP: "10.0.2.2",
		CertName: "aw-rest", SSHKeyFile: "amberwall.pub"})
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if !res.Managed {
		// Fallback path: converge with a forced apply. This apply's own
		// finishApply is what makes the router managed (it records the first
		// version and sets it current) — there is no second adopt call here
		// (M10, whole-branch review; the comment used to claim one).
		t.Logf("converging the CHR: %d changes", res.Preview.OpCount)
		if err := m.StartApply(ctx, "ci", res.Preview.LiveHash, true); err != nil {
			t.Fatalf("forced converge: %v", err)
		}
		state := waitApply(t, m, 8*time.Minute)
		if !state.Result.OK {
			t.Fatalf("forced converge failed: %+v", state.Result)
		}
	}
	return rig
}

func waitApply(t *testing.T, m *Manager, within time.Duration) ApplyState {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if st := m.ApplyState(); !st.Running && st.Result != nil {
			return st
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the apply never finished")
	return ApplyState{}
}

// 1 — adopt a converged router: empty diff, version 1.
func TestManagedIntegrationAdoptGivesVersionOne(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	cur, ok, err := rig.st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current = %v %v", ok, err)
	}
	if cur.State != "applied" || (cur.Source != "adopt" && cur.Source != "adopt-converge" && cur.Source != "import") {
		t.Fatalf("version = %+v", cur)
	}
	// a second read of the whole managed set must now be empty of work
	p, err := rig.m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range p.Items {
		t.Logf("residual drift: %s %s %s", item.Menu, item.Kind, item.Key)
	}
	if len(p.Items) != 0 {
		t.Fatalf("an adopted router must show no drift, got %d items", len(p.Items))
	}
}

// §4.4 phase 2: after Adopt, the engine watches ether1 by name (D2). The
// rig runs no runner, so the check assembles the chain the daemon runs: the
// setting recordVersion wrote names the poller (as RunnerOptions.WANInterface
// and the live runner's SetWANInterface do in the daemon), the poller reads
// the real CHR, and the engine watches what the observation names. On this
// CHR the DHCP client also names ether1, so the unit tests are the real pin
// of the naming itself; this one checks the name the manager records against
// the real router.
func TestManagedIntegrationTheEngineWatchesTheAdoptedWAN(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	wan, ok, err := rig.st.Settings.Get(ctx, SettingWANInterface)
	if err != nil || !ok {
		t.Fatalf("router.wan_interface = %q %v, want the adopted WAN recorded", wan, err)
	}
	if wan != "ether1" {
		t.Fatalf("router.wan_interface = %q, want ether1: the rig's internet is on ether1 (spec §4.4 phase 2)", wan)
	}
	// The engine gets a store of its own, so the check writes nothing into
	// the rig's.
	est, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = est.Close() })
	poller := collect.NewInterfacePoller()
	poller.(interface{ SetWANInterface(string) }).SetWANInterface(wan)
	obs, err := poller.Poll(ctx, rig.rest)
	if err != nil {
		t.Fatal(err)
	}
	if obs.WANName != wan {
		t.Fatalf("observation WANName = %q, want %q: the poller carries the recorded name", obs.WANName, wan)
	}
	e := engine.New(est, engine.Config{})
	if err := e.Process(ctx, obs); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.WAN.Interface != wan {
		t.Fatalf("the engine watches %q, want %q: after Adopt the engine watches the chosen port by name", s.WAN.Interface, wan)
	}
}

// addition — every managed menu reads against real RouterOS. This is the only
// check that a .proplist naming a property a menu does not have is a
// projection and not an error.
func TestManagedIntegrationEveryManagedMenuReads(t *testing.T) {
	rig := ensureManagedCHR(t)
	catalogue := render.Managed()
	live, err := ReadLive(context.Background(), rig.rest, catalogue)
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	// Every one of them, not just "at least 20": confirmed directly against a
	// real CHR 7.24.1 (Task 22) that every managed menu answers 200 over REST,
	// with real rows or an empty array, and none 404s — unlike a genuinely
	// missing menu on other hardware (Wi-Fi on an RB5009), CHR's own REST
	// surface exposes every menu in the catalogue regardless of which
	// features the virtual hardware actually has.
	if len(live.Menus) != len(catalogue) {
		var got, want []string
		for _, m := range live.Menus {
			got = append(got, m.Menu.Script)
		}
		for _, m := range catalogue {
			want = append(want, m.Script)
		}
		t.Fatalf("%d of %d managed menus answered (got %v, catalogue %v) — the catalogue or the proplist is wrong",
			len(live.Menus), len(catalogue), got, want)
	}
}

// 2 — an intent change applies under safe mode and becomes version 2.
func TestManagedIntegrationSafeModeApply(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	doc.Networks[0].DHCP.LeaseTime = "8h"
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Guard != GuardSafeMode || p.OpCount == 0 {
		t.Fatalf("preview = %+v", p)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitApply(t, rig.m, 5*time.Minute)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if !state.Result.Probe.OK {
		t.Fatalf("probe = %+v", state.Result.Probe)
	}
	rows, err := rig.rest.Print(ctx, "ip/dhcp-server", &routeros.PrintOptions{PropList: []string{"name", "lease-time"}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row["name"] == "aw-dhcp-main" && strings.HasPrefix(row["lease-time"], "8h") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the change did not reach the router: %+v", rows)
	}
}

// addition (Task 22 fix round 1, review item 2) — proves Menu.RESTAlias's
// write-side translation against real RouterOS, not just its read side.
// /ip/service's "address" is the name the renderer stores, though a script
// line writes it as available-from; RouterOS's REST API reports it back only
// under the different name "available-from" (see live.go's normalizeRow),
// and this change makes execOp write it under that same REST name too.
// Change managementSources, apply, and read /ip/service back under REST's
// own name showing the new list — the only way to prove the write, not just
// the read, agrees with what changedProps compares against on the next check.
func TestManagedIntegrationManagementSourcesApply(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	doc.Security.ManagementSources = append(doc.Security.ManagementSources, "203.0.113.0/24")
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.OpCount == 0 {
		t.Fatalf("preview = %+v (expected the ssh/winbox/www-ssl address lists to change)", p)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitApply(t, rig.m, 5*time.Minute)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	rows, err := rig.rest.Print(ctx, "ip/service", &routeros.PrintOptions{
		PropList: []string{"name", "available-from", "dynamic"}, Query: []string{"name=www-ssl"}})
	if err != nil {
		t.Fatal(err)
	}
	// RouterOS decorates /ip/service with a *dynamic* row per live session to
	// the service — same name, no address list on it, `connection=true` — so
	// how many rows come back is a property of how many connections happen to
	// be open, not of the configuration. Confirmed on the CHR rig (M2b
	// Task 14): with `make integration-takeover` running before this phase
	// this read returned five rows, four of them session rows, and the one
	// static row carried exactly the value being asserted. Filtering for the
	// static row is what makes the assertion about the setting.
	var static []routeros.Object
	for _, row := range rows {
		if row["dynamic"] != "true" {
			static = append(static, row)
		}
	}
	if len(static) != 1 || !strings.Contains(static[0]["available-from"], "203.0.113.0/24") {
		t.Fatalf("the new managementSources CIDR did not reach the router under REST's own %q name: %+v", "available-from", rows)
	}
}

// RC-4 (launch-safety spec T4): a review reads Amberwall's own address again,
// over the router's console as the service user amberwall, and the CHR
// reports 10.0.2.2: the address QEMU's user-mode network gives this host, and
// the one the rig adopted with. So a review that changes nothing about the
// address carries no change to it and says nothing about it.
func TestManagedIntegrationReadsItsOwnAddressAsAmberwall(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	if addr, fresh := rig.m.hostAddress(ctx); addr != "10.0.2.2" || !fresh {
		t.Fatalf("hostAddress = %q, fresh %v; want 10.0.2.2, read from the router", addr, fresh)
	}
	if _, err := rig.m.PutDraft(ctx, "ci", rig.doc); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range p.Findings {
		if strings.HasPrefix(f.Rule, "host-address-") {
			t.Errorf("review finding %+v, want none about Amberwall's address", f)
		}
	}
	for _, op := range p.Ops {
		if strings.Contains(op, "aw:fw:mgmt:host") {
			t.Errorf("review operation %q, want none on Amberwall's address", op)
		}
	}
}

// Amberwall's own log action, pointed elsewhere on the router by hand, is
// pointed back at Amberwall by the next reviewed change: one operation, set by
// .id. A second review has nothing left to do, so RouterOS reads back the
// address, the port and the source as Amberwall writes them, and the
// operation doesn't come back review after review. The test puts the action
// back as it found it.
func TestManagedIntegrationAReviewPointsTheLogBackAtAmberwall(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	cur, ok, err := rig.st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	set, err := renderedOf(cur)
	if err != nil {
		t.Fatal(err)
	}
	action, ok := renderedLogAction(set)
	if !ok {
		t.Fatal("the rig's version renders no log action")
	}
	const path = "system/logging/action"
	name := action.Props["name"]
	rows, err := rig.rest.Print(ctx, path, &routeros.PrintOptions{Query: []string{"name=" + name}})
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if len(rows) == 0 {
		// The fallback rig never ran the take-over script, so it has no
		// action of Amberwall's: give it the rendered one, and take it away
		// afterwards.
		if id, err = rig.rest.Add(ctx, path, action.Props); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := rig.rest.Remove(context.Background(), path, id); err != nil {
				t.Errorf("the log action could not be removed: %v", err)
			}
		})
	} else {
		id = rows[0][".id"]
		was := map[string]string{}
		for _, k := range []string{"remote", "remote-port", "src-address"} {
			if v := rows[0][k]; v != "" {
				was[k] = v
			}
		}
		t.Cleanup(func() {
			if err := rig.rest.Set(context.Background(), path, id, was); err != nil {
				t.Errorf("the log action could not be put back: %v", err)
			}
		})
	}
	if err := rig.rest.Set(ctx, path, id, map[string]string{"remote": "10.0.2.99"}); err != nil {
		t.Fatal(err)
	}
	review := func() Preview {
		t.Helper()
		if _, err := rig.m.PutDraft(ctx, "ci", rig.doc); err != nil {
			t.Fatal(err)
		}
		p, err := rig.m.Preview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := review()
	op := "/system/logging/action set name:" + name + " remote=10.0.2.2 remote-port=" + action.Props["remote-port"] +
		" src-address=" + action.Props["src-address"]
	if len(p.Ops) != 1 || p.Ops[0] != op {
		t.Fatalf("ops = %q, want %q alone", p.Ops, op)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
		t.Fatalf("the apply = %+v", state.Result)
	}
	after, err := rig.rest.Print(ctx, path, &routeros.PrintOptions{Query: []string{"name=" + name}})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0][".id"] != id || after[0]["remote"] != "10.0.2.2" {
		t.Fatalf("the log action = %+v, want %s at 10.0.2.2", after, id)
	}
	if again := review(); again.OpCount != 0 {
		t.Errorf("a second review wants %q, want nothing", again.Ops)
	}
}

// 3 — drift: an untagged rule, a port forward and a network port appear, are
// found and named, and re-assert removes them (launch-safety spec RC-12).
func TestManagedIntegrationDriftAndReassert(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	id, err := rig.rest.Add(ctx, "ip/firewall/filter", map[string]string{
		"chain": "forward", "action": "drop", "dst-address": "203.0.113.9", "comment": "added by hand"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.rest.Remove(context.Background(), "ip/firewall/filter", id) })
	// Launch-safety spec RC-12: a port forward and a network port someone
	// added by hand. The port's interface is a tunnel made for it, which no
	// menu Amberwall manages holds; its cleanup is registered first, so it
	// runs after the port's.
	nat, err := rig.rest.Add(ctx, "ip/firewall/nat", map[string]string{
		"chain": "dstnat", "action": "dst-nat", "protocol": "tcp", "dst-port": "25565",
		"in-interface-list": "WAN", "to-addresses": "192.168.88.20", "to-ports": "25565"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.rest.Remove(context.Background(), "ip/firewall/nat", nat) })
	eoip, err := rig.rest.Add(ctx, "interface/eoip", map[string]string{
		"name": "hand-eoip", "remote-address": "192.0.2.1", "tunnel-id": "99"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.rest.Remove(context.Background(), "interface/eoip", eoip) })
	port, err := rig.rest.Add(ctx, "interface/bridge/port", map[string]string{"bridge": "bridge", "interface": "hand-eoip"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rig.rest.Remove(context.Background(), "interface/bridge/port", port) })
	rep, err := rig.m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var summaries []string
	for _, it := range rep.Items {
		if it.Kind != DriftUntagged {
			t.Fatalf("drift = %+v, want only what was added by hand", rep.Items)
		}
		summaries = append(summaries, it.Summary)
	}
	slices.Sort(summaries)
	if want := []string{
		"Someone added a network port outside Amberwall: hand-eoip on bridge",
		"Someone added a port forward outside Amberwall: TCP 25565 to 192.168.88.20",
		"Someone added a protection rule outside Amberwall: 'added by hand' to 203.0.113.9",
	}; !slices.Equal(summaries, want) {
		t.Fatalf("drift summaries = %q, want %q", summaries, want)
	}
	if _, err := rig.m.Reassert(ctx, "ci", true); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range p.Lines {
		lines = append(lines, l.Text)
	}
	if want := []string{
		"Remove the port forward someone added outside Amberwall: TCP 25565 to 192.168.88.20",
		"Remove the protection rule someone added outside Amberwall: 'added by hand' to 203.0.113.9",
		"Remove the network port someone added outside Amberwall: hand-eoip on bridge",
	}; !slices.Equal(lines, want) {
		t.Errorf("review lines = %q, want %q", lines, want)
	}
	warned := false
	for _, f := range p.Findings {
		warned = warned || (f.Rule == "removes-additions" && strings.HasPrefix(f.Message, "This removes 3 things someone added"))
	}
	if !warned {
		t.Errorf("findings = %+v, want removes-additions for 3 things", p.Findings)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
		t.Fatalf("re-assert apply = %+v", state.Result)
	}
	for _, q := range []struct{ path, query string }{
		{"ip/firewall/filter", "comment=added by hand"},
		{"ip/firewall/nat", "dst-port=25565"},
		{"interface/bridge/port", "interface=hand-eoip"},
	} {
		rows, err := rig.rest.Print(ctx, q.path, &routeros.PrintOptions{PropList: []string{".id"}, Query: []string{q.query}})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Errorf("%s %s survived re-assert: %+v", q.path, q.query, rows)
		}
	}
}

// TestManagedIntegrationADriftCheckReportsARowRemovedByHand: an Amberwall row
// removed on the router by hand is a missing item, and putting the router back
// adds it again. The clean checks on a converged rig pin that RouterOS's own
// read-back gives no false missing item.
func TestManagedIntegrationADriftCheckReportsARowRemovedByHand(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	const comment = "aw:dns:relay:mask.icloud.com"
	query := &routeros.PrintOptions{PropList: []string{".id"}, Query: []string{"comment=" + comment}}
	rows, err := rig.rest.Print(ctx, "ip/dns/static", query)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("the rig has %d rows %s, want one", len(rows), comment)
	}
	if err := rig.rest.Remove(ctx, "ip/dns/static", rows[0][".id"]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		if left, err := rig.rest.Print(ctx, "ip/dns/static", query); err == nil && len(left) == 0 {
			_, _ = rig.rest.Add(ctx, "ip/dns/static", map[string]string{"name": "mask.icloud.com", "type": "NXDOMAIN",
				"match-subdomain": "yes", "disabled": "no", "comment": comment})
		}
	})
	rep, err := rig.m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Kind != DriftMissing || rep.Items[0].Key != "dns:relay:mask.icloud.com" {
		t.Fatalf("drift = %+v, want the relay block missing", rep.Items)
	}
	if _, err := rig.m.Reassert(ctx, "ci", false); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
		t.Fatalf("put back = %+v", state.Result)
	}
	if rep, err = rig.m.CheckDrift(ctx); err != nil || len(rep.Items) != 0 {
		t.Fatalf("drift after putting the router back = %+v %v, want none", rep.Items, err)
	}
}

// 4 — guard revert: a failing probe must leave the router exactly as it was.
func TestManagedIntegrationGuardRevertsOnProbeFailure(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	before, err := ReadLive(ctx, rig.rest, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	doc.Networks[0].DHCP.LeaseTime = "3h"
	yaml, _ := doc.YAML()
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	rig.m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			return ProbeResult{OK: false, Failed: "internet route",
				Checks: []ProbeCheck{{Name: "internet route", OK: false, Detail: "test hook"}}}
		}, nil
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitApply(t, rig.m, 5*time.Minute)
	if state.Result.OK {
		t.Fatal("a failing probe must fail the apply")
	}
	// RouterOS reverts on the safe-mode connection dropping; poll for it
	// rather than sleeping a fixed duration (fix round 1, review item 4c),
	// since the exact revert timing is not guaranteed.
	after := pollForLiveHash(t, ctx, rig.rest, before.Hash(), 30*time.Second)
	if after.Hash() != before.Hash() {
		t.Fatal("safe mode did not revert the change: the live hash moved")
	}
	rig.m.probeFor = rig.m.defaultProbe

	// O2 of the launch-safety spec (RC-9): the same change, applied again
	// straight after the revert, succeeds. Under KVM the router used to
	// answer this apply's Ctrl-X with "Safe Mode is taken by current user in
	// another session" while it was still undoing the refused one, and the
	// apply gave up after 10 s (PW-77). SafeMode now knows that question, and
	// Apply waits for up to SafeModeHeldWait.
	p, err = rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	again := time.Now()
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state = waitApply(t, rig.m, 5*time.Minute)
	t.Logf("the apply straight after the revert took %s", time.Since(again).Round(100*time.Millisecond))
	if !state.Result.OK {
		t.Fatalf("the apply straight after the revert = %+v, want it to succeed", state.Result)
	}
	rows, err := rig.rest.Print(ctx, "ip/dhcp-server", &routeros.PrintOptions{PropList: []string{"name", "lease-time"}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range rows {
		if row["name"] == "aw-dhcp-main" && strings.HasPrefix(row["lease-time"], "3h") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the apply straight after the revert did not reach the router: %+v", rows)
	}
}

// TestManagedIntegrationSafeModeAbortReturnsAfterTheUndo: dropping safe mode
// starts RouterOS's undo, which runs on the router's own clock and takes 0.4 s
// or more. Abort returns only once the router has finished, so one read at
// once sees the change gone: the next review is planned from the router as it
// was put back. The change is the main network's lease time, made over REST
// while safe mode is held, as Apply makes its changes.
func TestManagedIntegrationSafeModeAbortReturnsAfterTheUndo(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	dhcp, ok := rowsByProp(t, rig, "ip/dhcp-server", "comment", ".id", "comment", "lease-time")["aw:net:main:dhcp"]
	if !ok || dhcp["lease-time"] == "" || dhcp["lease-time"] == "7h" {
		t.Fatalf("aw:net:main:dhcp = %v, want a row with a lease time other than 7h", dhcp)
	}
	before := dhcp["lease-time"]
	set := func(v string) error {
		return rig.rest.Set(context.Background(), "ip/dhcp-server", dhcp[".id"], map[string]string{"lease-time": v})
	}
	// Cleanups run last first: a guard still open is dropped, and then the
	// lease time is put back by hand, whatever the test saw.
	t.Cleanup(func() { _ = set(before) })
	g := NewSafeModeGuard(rig.ssh)
	if err := openGuard(ctx, g, func() { t.Log("waiting for the router to let go of safe mode") }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Abort(context.Background()) })
	if err := set("7h"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := g.Abort(ctx); err != nil {
		t.Fatalf("Abort = %v", err)
	}
	t.Logf("Abort returned after %s", time.Since(start).Round(10*time.Millisecond))
	row := rowsByProp(t, rig, "ip/dhcp-server", "comment", "comment", "lease-time")["aw:net:main:dhcp"]
	if row["lease-time"] != before {
		t.Fatalf("aw:net:main:dhcp lease-time = %q straight after Abort, want %q: Abort returned before the router had put the change back",
			row["lease-time"], before)
	}
}

// pollForLiveHash re-reads the live managed set every 500ms until its hash
// matches want or within elapses, returning whichever Live it last read
// either way — the caller makes the pass/fail decision, this just avoids a
// fixed sleep for a revert whose exact timing is not guaranteed.
func pollForLiveHash(t *testing.T, ctx context.Context, c routeros.Client, want string, within time.Duration) Live {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		live, err := ReadLive(ctx, c, render.Managed())
		if err != nil {
			t.Fatal(err)
		}
		if live.Hash() == want || time.Now().After(deadline) {
			return live
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// addition — the scheduler guard's RouterOS date/time strings are otherwise
// unverified against a real router. Open then immediately commit, so the
// restore can never fire.
func TestManagedIntegrationSchedulerGuardOpenCommit(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	// A restore point an earlier apply left behind, under the name the
	// manager gives one: Open must remove it.
	leftoverPW, err := routeros.GeneratePassword()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.rest.Command(ctx, "system/backup/save",
		map[string]string{"name": "aw-pre-1700000000", "password": leftoverPW}); err != nil {
		t.Fatalf("saving a leftover restore point: %v", err)
	}
	files := func(name string) int {
		t.Helper()
		rows, err := rig.rest.Print(ctx, "file", &routeros.PrintOptions{
			PropList: []string{"name"}, Query: []string{"name=" + name}})
		if err != nil {
			t.Errorf("reading the file menu: %v", err)
			return -1
		}
		return len(rows)
	}
	if n := files("aw-pre-1700000000.backup"); n != 1 {
		t.Fatalf("the leftover restore point: %d files before Open, want 1", n)
	}
	g := NewSchedulerGuard(rig.rest, "aw-pre-citest", time.Now)
	if err := g.Open(ctx); err != nil {
		t.Fatalf("open: %v", err)
	}
	rows, err := rig.rest.Print(ctx, "system/scheduler", &routeros.PrintOptions{
		PropList: []string{"name", "comment", "start-date", "start-time", "interval", "on-event"},
		Query:    []string{"comment=aw:guard:restore"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("scheduler rows = %+v", rows)
	}
	if rows[0]["start-time"] == "" || rows[0]["start-date"] == "" {
		t.Fatalf("RouterOS did not accept the schedule strings: %+v", rows[0])
	}
	if n := files("aw-pre-1700000000.backup"); n != 0 {
		t.Errorf("Open left the restore point an earlier apply left behind on the router")
	}
	if n := files("aw-pre-citest.backup"); n != 1 {
		t.Errorf("Open's own restore point: %d files, want 1", n)
	}
	// A backup saved with no password starts with RouterOS's header for one,
	// 88 ac a1 b1, and holds the settings in clear (RC-15, CHR 7.24.1).
	if s, err := rig.ssh(ctx); err != nil {
		t.Errorf("ssh to the CHR: %v", err)
	} else {
		backup, err := s.Download(ctx, "aw-pre-citest.backup")
		_ = s.Close()
		switch {
		case err != nil:
			t.Errorf("downloading the restore point: %v", err)
		case len(backup) == 0:
			t.Error("the restore point downloaded empty")
		case bytes.HasPrefix(backup, []byte{0x88, 0xac, 0xa1, 0xb1}):
			t.Error("aw-pre-citest.backup starts with the header of a backup saved with no password, 88 ac a1 b1")
		default:
			t.Logf("aw-pre-citest.backup: %d bytes, starting % x", len(backup), backup[:min(4, len(backup))])
		}
	}
	if err := g.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	rows, err = rig.rest.Print(ctx, "system/scheduler", &routeros.PrintOptions{
		PropList: []string{"comment"}, Query: []string{"comment=aw:guard:restore"}})
	if err != nil || len(rows) != 0 {
		t.Fatalf("the guard's scheduler survived commit: %+v %v", rows, err)
	}
	if n := files("aw-pre-citest.backup"); n != 0 {
		t.Errorf("Commit left the restore point on the router")
	}
}

// 5 — rollback to version 1 produces a new version identical to it.
func TestManagedIntegrationRollback(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	first, _, err := rig.st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstHash := first.LiveHash
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	doc.Networks[0].DHCP.LeaseTime = "6h"
	yaml, _ := doc.YAML()
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, _ := rig.m.Preview(ctx)
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	// The notes ride the answer beside the draft; this test is about the
	// router, and manager_rollback_test.go pins the sentence itself.
	if _, _, err := rig.m.Rollback(ctx, "ci", first.ID); err != nil {
		t.Fatal(err)
	}
	p, err = rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitApply(t, rig.m, 5*time.Minute)
	if !state.Result.OK {
		t.Fatalf("rollback apply = %+v", state.Result)
	}
	cur, _, _ := rig.st.Versions.Current(ctx)
	if !strings.HasPrefix(cur.Source, "rollback:") {
		t.Fatalf("current source = %q", cur.Source)
	}
	// the rendered set matches version 1's …
	lines, err := rig.m.VersionDiff(ctx, cur.ID, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 0 {
		t.Fatalf("a rollback must render identically to its target: %+v", lines)
	}
	// … and so does the router
	live, err := ReadLive(ctx, rig.rest, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	if live.Hash() != firstHash {
		t.Fatalf("live hash after rollback = %s, want %s", live.Hash(), firstHash)
	}
}

// 6 — DNS protection end to end (spec §13). Two halves: what Amberwall
// renders, and what the router actually does with a list.
//
// Placed before the scheduler-restore phase below and not at the end of the
// file: that one reboots the CHR and its own comment says nothing may run
// after it, so "append the phase" means "append it to the phases", not to
// the file.
func TestManagedIntegrationDNSProtection(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)

	// ── half one: what the apply puts on the router ──────────────────────
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	doc.DNS.Upstream = intent.Upstream{Mode: "doh", Provider: "quad9"}
	doc.DNS.Adlists = []intent.Adlist{{Key: "rig-list", Enabled: true,
		URL: "https://lists.example/rig.txt"}}
	doc.DNS.SafeSearch.Enabled = true
	doc.DNS.ForceLocalDNS = true
	doc.DNS.BlockDNSBypass = true
	// So the IPv6 half of the resolver list renders. The probe reads nothing
	// IPv6 (probe.go's ProbeSpecFor), so this cannot fail the apply on a rig
	// with no IPv6 upstream.
	doc.WAN.IPv6.Enabled = true
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	// The CHR is shared with every other phase and with the next run of this
	// one, and this phase leaves IPv6 and a whole DNS section behind it. Put
	// the fixture back on the way out, so a re-run starts from the same place
	// this one did.
	t.Cleanup(func() {
		back := context.Background()
		if _, err := rig.m.PutDraft(back, "ci", rig.doc); err != nil {
			t.Errorf("the fixture could not be parked for the reset: %v", err)
			return
		}
		p, err := rig.m.Preview(back)
		if err != nil {
			t.Errorf("the reset could not be previewed: %v", err)
			return
		}
		if err := rig.m.StartApply(back, "ci", p.LiveHash, false); err != nil {
			t.Errorf("the reset could not be applied: %v", err)
			return
		}
		if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK {
			t.Errorf("the reset failed: %+v", state.Result)
		}
	})
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK || !state.Result.Probe.OK {
		t.Fatalf("apply = %+v", state.Result)
	}

	// The apply converged: the same document, previewed again against the
	// router it was just written to, has nothing left to do. This is what
	// catches a property RouterOS stores in a different spelling from the one
	// the renderer wrote — the phantom that re-set the IPv6 resolver rows on
	// every apply until they carried their /128 (R25). A successful apply
	// deletes its draft (finishApply), so the document is parked again first.
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	again, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.OpCount != 0 {
		for _, op := range again.Ops {
			t.Logf("residual operation: %s", op)
		}
		t.Fatalf("a second preview of the applied document wants %d more operations; an apply must converge", again.OpCount)
	}

	// The adlist row, and the production value of ssl-verify.
	adlists, err := rig.rest.Print(ctx, "ip/dns/adlist",
		&routeros.PrintOptions{PropList: []string{"comment", "url", "ssl-verify"}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range adlists {
		if row["comment"] == "aw:dns:adlist:rig-list" {
			found = true
			t.Logf("the adlist row as the router reports it: %+v", row)
			if row["url"] != "https://lists.example/rig.txt" {
				t.Errorf("adlist url = %q", row["url"])
			}
			// Only if it ever answers at all — see below.
			if v, reported := row["ssl-verify"]; reported && !boolTrue(v) {
				t.Errorf("the router reports ssl-verify = %q on a row the renderer wrote yes for", v)
			}
		}
	}
	if !found {
		t.Fatalf("the adlist row never reached the router: %+v", adlists)
	}
	// The router will not say what ssl-verify it is holding: RouterOS 7.24.1
	// accepts the property on a write and never reports it back — not over
	// REST, not in print detail, and get prints an empty value (bench ax3,
	// M2a; render/managed.go marks it WriteOnly for exactly this). Confirmed
	// again on the CHR by the row logged above, which comes back with no
	// ssl-verify key at all. So the promise is checked where it can be: in
	// the set the applier rendered from, which is also the thing half two's
	// rig-only ssl-verify=no row must never be allowed to change.
	params, err := rig.m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	set, err := render.Render(doc, params)
	if err != nil {
		t.Fatal(err)
	}
	rendered := false
	for _, o := range set.Objects {
		if o.Menu == "/ip/dns/adlist" && o.Key == "dns:adlist:rig-list" {
			rendered = true
			if o.Props["ssl-verify"] != "yes" {
				t.Errorf("the renderer must always verify a list's certificate: ssl-verify = %q", o.Props["ssl-verify"])
			}
		}
	}
	if !rendered {
		t.Fatal("the renderer wrote no /ip/dns/adlist row for the list in the applied document")
	}

	// The safe-search rewrites and the port-53 redirect.
	statics, err := rig.rest.Print(ctx, "ip/dns/static",
		&routeros.PrintOptions{PropList: []string{"comment", "name", "cname", "type"}})
	if err != nil {
		t.Fatal(err)
	}
	safe := 0
	for _, row := range statics {
		if strings.HasPrefix(row["comment"], "aw:dns:safesearch:") {
			safe++
			if row["type"] != "CNAME" || row["cname"] == "" {
				t.Errorf("safe-search row = %+v", row)
			}
		}
	}
	if safe != 8 {
		t.Fatalf("%d safe-search rows, want the renderer's eight", safe)
	}
	nat, err := rig.rest.Print(ctx, "ip/firewall/nat",
		&routeros.PrintOptions{PropList: []string{"comment", "action", "dst-port", "to-ports"}})
	if err != nil {
		t.Fatal(err)
	}
	redirects := 0
	for _, row := range nat {
		if strings.HasPrefix(row["comment"], "aw:fw:nat:dns-") {
			redirects++
			if row["action"] != "redirect" || row["dst-port"] != "53" || row["to-ports"] != "53" {
				t.Errorf("redirect row = %+v", row)
			}
		}
	}
	if redirects != 2 {
		t.Fatalf("%d port-53 redirects, want one for UDP and one for TCP", redirects)
	}

	// aw-doh-resolvers is the sync's list now, not the renderer's (decision
	// D4: the renderer emits only the rules, and list membership is derived
	// state), so an apply must leave both menus' worth of it empty — the
	// rows, dynamic and timeouted, are TestManagedIntegrationListSync's to
	// prove, as D4's own reading of M3a's R25 is.
	for _, menu := range []string{"ip/firewall/address-list", "ipv6/firewall/address-list"} {
		rows, err := rig.rest.Print(ctx, menu,
			&routeros.PrintOptions{PropList: []string{"comment", "list", "address"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row["list"] == "aw-doh-resolvers" {
				t.Errorf("%s holds a rendered aw-doh-resolvers row, which D4 moved to the sync: %+v", menu, row)
			}
		}
	}

	// The cache size the feeds source implies, in the step the renderer
	// writes it in (D12).
	dns, err := rig.rest.Print(ctx, "ip/dns", &routeros.PrintOptions{PropList: []string{"cache-size"}})
	if err != nil || len(dns) == 0 {
		t.Fatalf("ip/dns = %+v %v", dns, err)
	}
	if want := strconv.Itoa(render.DNSCacheSize(feeds.CacheKiB(12000))); dns[0]["cache-size"] != want {
		t.Errorf("cache-size = %q, want %q", dns[0]["cache-size"], want)
	}

	// ── half two: what the router does with a list it has really loaded ──
	// Served from the host on every interface, because the CHR reaches the
	// host at 10.0.2.2 under QEMU user networking and cannot reach a listener
	// bound to 127.0.0.1.
	body := "blocked.example\nother.example\nthird.example\nfourth.example\n"
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://%s:%d/aw-rig.txt", chrEnv("AW_CHR_HOST_ADDR", "10.0.2.2"), port)

	// ssl-verify=no lives here and nowhere else: this row is the rig's, and
	// the production renderer always writes yes (asserted above).
	id, err := rig.rest.Add(ctx, "ip/dns/adlist", map[string]string{
		"url": url, "ssl-verify": "no", "comment": "rig-only"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := rig.rest.Remove(context.Background(), "ip/dns/adlist", id); err != nil {
			t.Errorf("the rig's own adlist row could not be removed: %v", err)
		}
	}()

	// RouterOS fetches an adlist a few seconds after the row appears; the
	// spike measured about five.
	names := waitForNameCount(t, rig, "rig-only", 30*time.Second)
	if names != 4 {
		t.Fatalf("the router counted %d names, want the four the list has", names)
	}

	ssh, err := rig.ssh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ssh.Close() }()
	before := matchCount(t, rig, "rig-only")
	t.Logf("the router loaded %d names from the test's list; match-count starts at %d", names, before)

	// The spike's finding, kept as a regression: exactly the listed name.
	// What the router answers is logged, not just asserted: this phase is the
	// only place D9 is checked against real RouterOS, and a future reader
	// deserves the evidence rather than the verdict.
	out, err := ssh.ExecRaw(ctx, ":put [:resolve blocked.example]")
	if err != nil || !strings.Contains(out, "0.0.0.0") {
		t.Fatalf(":resolve blocked.example = %q %v, want 0.0.0.0", out, err)
	}
	hit := matchCount(t, rig, "rig-only")
	t.Logf(":resolve blocked.example = %q; match-count %d → %d", strings.TrimSpace(out), before, hit)
	if hit != before+1 {
		t.Fatalf("match-count = %d, want %d: a listed name must count as a match", hit, before+1)
	}
	// A subdomain of it and an upper-cased spelling of it are not matches:
	// the router's rule is exact and case-sensitive (D9). Both go upstream
	// and fail there, which is what a resolver with no such name does.
	for _, name := range []string{"www.blocked.example", "BLOCKED.EXAMPLE"} {
		out, err := ssh.ExecRaw(ctx, ":put [:resolve "+name+"]")
		t.Logf(":resolve %s = %q (%v)", name, strings.TrimSpace(out), err)
		if strings.Contains(out, "0.0.0.0") {
			t.Fatalf(":resolve %s answered 0.0.0.0: the adlist rule is not exact any more", name)
		}
	}
	got := matchCount(t, rig, "rig-only")
	t.Logf("match-count after the two unlisted names: %d", got)
	if got != before+1 {
		t.Fatalf("match-count = %d after two unlisted names, want %d", got, before+1)
	}
}

// waitForNameCount polls until the router reports it has loaded the list.
func waitForNameCount(t *testing.T, rig *chrRig, comment string, within time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if n := adlistNumber(t, rig, comment, "name-count"); n > 0 {
			return n
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("the router never loaded the list at %s", comment)
	return 0
}

func matchCount(t *testing.T, rig *chrRig, comment string) int {
	t.Helper()
	return adlistNumber(t, rig, comment, "match-count")
}

// adlistNumber reads one counter off the adlist row with this comment. A
// counter RouterOS has not reported yet reads as zero, which is what an
// unloaded list really has.
func adlistNumber(t *testing.T, rig *chrRig, comment, prop string) int {
	t.Helper()
	rows, err := rig.rest.Print(context.Background(), "ip/dns/adlist",
		&routeros.PrintOptions{PropList: []string{"comment", prop}})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row["comment"] != comment {
			continue
		}
		n, cerr := strconv.Atoi(row[prop])
		if cerr != nil {
			return 0
		}
		return n
	}
	return 0
}

// 7 — the list sync end to end (spec §13). Two threat feeds served by the
// test itself, one on each side of ImportAbove, so both write paths run
// against a real router; a permanent aw-doh-resolvers row seeded first, so
// the M3a-to-M3b migration is exercised; and a second sync that must be a
// no-op, which is the only proof that the form Amberwall sends and the form
// RouterOS reports back are the same string (decision P22).
func TestManagedIntegrationListSync(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)

	// ── the lists, served from the host ──────────────────────────────────
	// Over TLS, because Fetch refuses any other scheme (ErrInsecureURL) and
	// that guard is worth more than a plain-HTTP server's convenience: this
	// phase hands the fetcher the test server's own client instead, so
	// nothing in internal/feeds has to be opened for it.
	//
	// Both bodies are spaced so that Assemble's own aggregation cannot merge
	// any two rows (D6): a feed of adjacent /32s comes back shorter — the
	// five below as three, and the two hundred and fifty as SIX, which is
	// under ImportAbove, so the import path this phase exists to drive would
	// never run at all.
	small := make([]string, 0, 5)
	for i := range 5 {
		small = append(small, fmt.Sprintf("203.0.113.%d", 2*i+1))
	}
	big := make([]string, 0, ImportAbove+50)
	for i := range ImportAbove + 50 {
		big = append(big, fmt.Sprintf("198.51.%d.%d/32", i/128, (i%128)*2))
	}
	bodies := map[string]string{
		"feodo":     strings.Join(small, "\n") + "\n",
		"cins-army": strings.Join(big, "\n") + "\n",
	}
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, bodies[strings.TrimPrefix(r.URL.Path, "/")])
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.StartTLS()
	defer srv.Close()
	// The address the server's certificate is for, not srv.URL: a wildcard
	// listener reports itself as "[::]", and the test certificate names
	// 127.0.0.1 (logged below, so a failure here reads as itself).
	base := fmt.Sprintf("https://127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	t.Logf("the lists are served at %s (the test certificate names %v)",
		base, srv.Certificate().IPAddresses)

	// ── a real feeds service, pointed at it ──────────────────────────────
	hostIP, _, err := rig.st.Settings.Get(ctx, SettingHostIP)
	if err != nil {
		t.Fatal(err)
	}
	svc := feeds.New(feeds.Config{
		Store: rig.st, Dir: t.TempDir(),
		HostIP:     func() string { return hostIP },
		RewriteURL: func(key, _ string) string { return base + "/" + key },
		HTTPClient: srv.Client(),
	})
	prevFeeds := rig.m.cfg.Feeds
	rig.m.cfg.Feeds = svc
	t.Cleanup(func() { rig.m.cfg.Feeds = prevFeeds })

	// ── a permanent resolver row, the way M3a left one ───────────────────
	stale, err := rig.rest.Add(ctx, "ip/firewall/address-list", map[string]string{
		"list": "aw-doh-resolvers", "address": "192.0.2.99", "comment": "aw:fw:doh:192.0.2.99"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Only if the sync did not already remove it, which is what this
		// phase is here to prove.
		_ = rig.rest.Remove(context.Background(), "ip/firewall/address-list", stale)
	})

	// ── the apply: two feeds on, hits logged, bypass blocking on ─────────
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	doc.Protect.ThreatFeeds = []intent.ThreatFeed{
		{Key: "feodo", Enabled: true},
		{Key: "spamhaus-drop", Enabled: false},
		{Key: "dshield", Enabled: false},
		{Key: "cins-army", Enabled: true},
		{Key: "firehol-level1", Enabled: false},
	}
	doc.Protect.LogHits = true
	doc.DNS.BlockDNSBypass = true
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Put the fixture back, and empty every owned list, so a re-run
		// starts where this one did. The rows are dynamic with a one-week
		// timeout, so leaving them would not break anything — but a CHR with
		// two hundred and fifty stale rows makes the next run's failure
		// harder to read.
		back := context.Background()
		svc.SetIntent(nil)
		if err := svc.Refresh(back); err == nil {
			_ = rig.m.SyncLists(back)
		}
		if _, err := rig.m.PutDraft(back, "ci", rig.doc); err != nil {
			t.Errorf("the fixture could not be parked for the reset: %v", err)
			return
		}
		p, err := rig.m.Preview(back)
		if err != nil {
			t.Errorf("the reset could not be previewed: %v", err)
			return
		}
		if err := rig.m.StartApply(back, "ci", p.LiveHash, false); err != nil {
			t.Errorf("the reset could not be applied: %v", err)
			return
		}
		if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK {
			t.Errorf("the reset failed: %+v", state.Result)
		}
	})
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK || !state.Result.Probe.OK {
		t.Fatalf("apply = %+v", state.Result)
	}

	// The bypass drops carry the log the switch turns on (D8, decision P29).
	filters, err := rig.rest.Print(ctx, "ip/firewall/filter",
		&routeros.PrintOptions{PropList: []string{"comment", "log", "log-prefix"}})
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := map[string]string{
		"aw:fw:fwd:block-dot": "aw-bypass:dot:",
		"aw:fw:fwd:block-doh": "aw-bypass:doh:",
	}
	seenPrefix := map[string]bool{}
	for _, row := range filters {
		want, ok := wantPrefix[row["comment"]]
		if !ok {
			continue
		}
		seenPrefix[row["comment"]] = true
		t.Logf("%s as the router reports it: %+v", row["comment"], row)
		if !boolTrue(row["log"]) || row["log-prefix"] != want {
			t.Errorf("%s = %+v, want log=yes and log-prefix=%s", row["comment"], row, want)
		}
	}
	if len(seenPrefix) != len(wantPrefix) {
		t.Fatalf("the bypass drops are not on the router: %v", seenPrefix)
	}
	// And so do the raw threat rules, with the direction in the prefix (D11).
	raws, err := rig.rest.Print(ctx, "ip/firewall/raw",
		&routeros.PrintOptions{PropList: []string{"comment", "log", "log-prefix"}})
	if err != nil {
		t.Fatal(err)
	}
	rawPrefix := map[string]string{}
	for _, row := range raws {
		rawPrefix[row["comment"]] = row["log-prefix"]
	}
	if rawPrefix["aw:fw:raw:threat-src:feodo"] != "aw-threat:feodo:in:" ||
		rawPrefix["aw:fw:raw:threat-dst:feodo"] != "aw-threat:feodo:out:" {
		t.Fatalf("the raw rules' prefixes = %+v", rawPrefix)
	}

	// ── the first sync ───────────────────────────────────────────────────
	if err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	a := svc.Assembled()
	if a == nil {
		t.Fatal("the cycle produced no assembly")
	}
	if err := rig.m.SyncLists(ctx); err != nil {
		t.Fatalf("SyncLists: %v", err)
	}

	count := func(list string) []routeros.Object {
		t.Helper()
		rows, err := rig.rest.Print(ctx, "ip/firewall/address-list", &routeros.PrintOptions{
			PropList: []string{".id", "address", "dynamic", "timeout"},
			Query:    []string{"list=" + list}})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	for _, c := range []struct {
		list   string
		want   int
		method string
	}{
		{"aw-threat-feodo", 5, "rest"},
		{"aw-threat-cins-army", ImportAbove + 50, "import"},
	} {
		rows := count(c.list)
		t.Logf("%s holds %d rows; the first one reads %+v", c.list, len(rows), firstOf(rows))
		if len(rows) != c.want {
			t.Fatalf("%s holds %d rows, want %d", c.list, len(rows), c.want)
		}
		// Every row dynamic, with a timeout: sixty thousand rows must never
		// enter the router's configuration store (deviation §15.1).
		for _, row := range rows {
			if !boolTrue(row["dynamic"]) {
				t.Fatalf("%s has a permanent row: %+v", c.list, row)
			}
			if row["timeout"] == "" || row["timeout"] == "0s" {
				t.Fatalf("%s has a row with no timeout: %+v", c.list, row)
			}
		}
		states, err := rig.m.ListStates(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range states {
			if s.List != c.list {
				continue
			}
			found = true
			t.Logf("%s: %+v", c.list, s)
			if s.Method != c.method || s.Present != c.want || s.Error != "" {
				t.Fatalf("%s state = %+v, want method %q and %d present", c.list, s, c.method, c.want)
			}
		}
		if !found {
			t.Fatalf("no stored state for %s", c.list)
		}
	}
	// The permanent M3a row is gone: it is not in the assembly, so the delta
	// removed it (spec §5 step 2).
	for _, row := range count("aw-doh-resolvers") {
		if row["address"] == "192.0.2.99" {
			t.Fatalf("the permanent resolver row survived the first sync: %+v", row)
		}
	}
	// The script was removed from the router's file store whatever happened.
	ssh, err := rig.ssh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ssh.Close() }()
	files, err := ssh.ExecRaw(ctx, "/file print detail where name~\"aw-lists-\"")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files, "aw-lists-") {
		t.Fatalf("a list script was left on the router:\n%s", files)
	}

	// ── the second sync: a no-op, and the timeouts refreshed ─────────────
	// This is the assertion that matters most in the whole milestone. If the
	// form Amberwall sends and the form RouterOS reports back do not
	// canonicalise to the same string (decision P22), every sync re-adds
	// every row for ever and nothing else in this suite notices.
	before := count("aw-threat-cins-army")
	time.Sleep(2 * time.Second) // so a refreshed timeout is observably larger
	if err := rig.m.SyncLists(ctx); err != nil {
		t.Fatalf("the second SyncLists: %v", err)
	}
	after := count("aw-threat-cins-army")
	if len(after) != len(before) {
		t.Fatalf("the second sync changed the row count: %d → %d — the delta does not converge",
			len(before), len(after))
	}
	states, err := rig.m.ListStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range states {
		t.Logf("after the second sync: %+v", s)
		if strings.HasPrefix(s.List, "aw-threat-") && s.Method != "none" {
			t.Fatalf("%s used method %q on a second sync of the same rows; want none", s.List, s.Method)
		}
	}
	// The timeout refresh ran: every row's remaining week started again rather
	// than continuing to count down (spec §5 step 5, decision P5). Keyed by
	// address, because a second sync is free to renumber .id, and asserted
	// row by row: a build that stopped refreshing would let every list expire
	// about a week later with protection quietly thinning, and this is the
	// only place on the rig that would notice. `before` is read right after
	// the first sync's own refresh and `after` right after the second's, so
	// an unrefreshed row reads the two seconds this test slept through,
	// smaller, and fails.
	if len(before) == 0 {
		t.Fatal("the first sync left aw-threat-cins-army empty")
	}
	beforeByAddr := make(map[string]time.Duration, len(before))
	for _, row := range before {
		d, ok := parseRouterDuration(row["timeout"])
		if !ok {
			t.Fatalf("the router reported timeout %q, which this test cannot read: %+v", row["timeout"], row)
		}
		beforeByAddr[row["address"]] = d
	}
	for _, row := range after {
		was, known := beforeByAddr[row["address"]]
		if !known {
			t.Errorf("the second sync added %s: %+v", row["address"], row)
			continue
		}
		now, ok := parseRouterDuration(row["timeout"])
		if !ok {
			t.Errorf("%s reads timeout %q after the second sync: %+v", row["address"], row["timeout"], row)
			continue
		}
		t.Logf("%s: timeout %v before, %v after the second sync", row["address"], was, now)
		if now < was {
			t.Errorf("%s counted down through a sync that should have refreshed it: %v → %v",
				row["address"], was, now)
		}
	}

	// ── switching a feed off: one console command, not 250 REST removes ──
	// Decision P49, and the only proof of the remove [find list=…] syntax
	// against real RouterOS before the bench. It also proves the command
	// takes THAT list and not every row on the router, which is the failure
	// that would be catastrophic and silent.
	off, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	off.Protect.ThreatFeeds = []intent.ThreatFeed{
		{Key: "feodo", Enabled: true},
		{Key: "cins-army", Enabled: false},
	}
	off.Protect.LogHits = true
	off.DNS.BlockDNSBypass = true
	svc.SetIntent(off)
	if err := svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	// P32: a switched-off feed's list is emitted EMPTY rather than omitted,
	// which is what gives the sync something to converge towards.
	emptied := false
	for _, l := range svc.Assembled().Lists {
		if l.Name == "aw-threat-cins-army" && len(l.Rows) == 0 {
			emptied = true
		}
	}
	if !emptied {
		t.Fatalf("the assembly did not emit an empty aw-threat-cins-army: %+v", svc.Assembled().Lists)
	}
	if err := rig.m.SyncLists(ctx); err != nil {
		t.Fatalf("the clearing SyncLists: %v", err)
	}
	if rows := count("aw-threat-cins-army"); len(rows) != 0 {
		t.Fatalf("aw-threat-cins-army still holds %d rows after the feed was switched off: %+v",
			len(rows), firstOf(rows))
	}
	// The feed that stayed on is untouched, which is what proves the command
	// was scoped to one list.
	if rows := count("aw-threat-feodo"); len(rows) != 5 {
		t.Fatalf("aw-threat-feodo holds %d rows, want the five it had: the removal took another list with it",
			len(rows))
	}
	// And so is the management list, which Amberwall's own renderer owns.
	mgmt, err := rig.rest.Print(ctx, "ip/firewall/address-list", &routeros.PrintOptions{
		PropList: []string{".id", "address"}, Query: []string{"list=aw-mgmt"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(mgmt) == 0 {
		t.Fatal("the removal command emptied aw-mgmt; [find list=…] is not scoping to the list")
	}
	for _, st := range mustStates(t, rig) {
		if st.List == "aw-threat-cins-army" {
			t.Logf("after the clear-out: %+v", st)
			if st.Method != "import" || st.Present != 0 || st.Wanted != 0 {
				t.Fatalf("aw-threat-cins-army state = %+v, want an empty list cleared by a console command", st)
			}
		}
	}
}

// parseRouterDuration reads the remaining-time string a dynamic address-list
// row carries — RouterOS writes "6d23h59m59s", mixing units time.ParseDuration
// rejects, and "1w" on the day a row is written. The sync's own timeout
// assertion compares two of these across a sync whose whole job is to put the
// remaining week back, so a row that lost its timeout at all is unreadable and
// reported as such rather than silently comparing as zero.
func parseRouterDuration(s string) (time.Duration, bool) {
	var total time.Duration
	var n, digits int
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			n = n*10 + int(c-'0')
			digits++
		case c == 'w' || c == 'd' || c == 'h' || c == 'm' || c == 's':
			if digits == 0 {
				return 0, false
			}
			switch c {
			case 'w':
				total += time.Duration(n) * 7 * 24 * time.Hour
			case 'd':
				total += time.Duration(n) * 24 * time.Hour
			case 'h':
				total += time.Duration(n) * time.Hour
			case 'm':
				total += time.Duration(n) * time.Minute
			case 's':
				total += time.Duration(n) * time.Second
			}
			n, digits = 0, 0
		default:
			return 0, false
		}
	}
	// digits != 0 means the string ended in a bare number, and total == 0 one
	// that added up to nothing: "0s" is a row with no protection left.
	return total, digits == 0 && total > 0
}

// mustStates is rig.m.ListStates or a fatal.
func mustStates(t *testing.T, rig *chrRig) []ListState {
	t.Helper()
	states, err := rig.m.ListStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return states
}

// firstOf is the first row, or an empty one, for a log line.
func firstOf(rows []routeros.Object) routeros.Object {
	if len(rows) == 0 {
		return routeros.Object{}
	}
	return rows[0]
}

// applyDoc parks doc as the draft and applies it, failing the test unless the
// apply and its probe both succeed. It returns the preview it applied, so a
// caller can assert on the work the apply actually had to do.
func applyDoc(t *testing.T, rig *chrRig, doc *intent.Document) Preview {
	t.Helper()
	ctx := context.Background()
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK || !state.Result.Probe.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	return p
}

// rowsByProp indexes a menu's live rows by one property, so a test can ask for
// the row Amberwall's own comment (or, for Kid-Control, its name) identifies
// without ever touching a .id. prop must be one of props.
func rowsByProp(t *testing.T, rig *chrRig, menu, prop string, props ...string) map[string]routeros.Object {
	t.Helper()
	rows, err := rig.rest.Print(context.Background(), menu, &routeros.PrintOptions{PropList: props})
	if err != nil {
		t.Fatalf("print %s: %v", menu, err)
	}
	out := map[string]routeros.Object{}
	for _, row := range rows {
		if v := row[prop]; v != "" {
			out[v] = row
		}
	}
	return out
}

// handEditLeaseTime is RC-11's hand edit (launch-safety spec O3): the main
// network's lease time, set to 12h over REST, as a person does in WinBox. No
// pause, resume or remote-access device touches that row. The .id serves the
// edit alone, read in the same breath, as a person picks the row on the
// screen. still fails the test unless the router still holds the edit. undo
// puts the fixture's 1d back; a test that fails before its undo gets it from
// the cleanup.
func handEditLeaseTime(t *testing.T, rig *chrRig) (still func(after string), undo func()) {
	t.Helper()
	dhcp, ok := rowsByProp(t, rig, "ip/dhcp-server", "comment", ".id", "comment", "lease-time")["aw:net:main:dhcp"]
	if !ok {
		t.Fatal("no /ip/dhcp-server row carries comment=aw:net:main:dhcp")
	}
	if dhcp["lease-time"] != "1d" {
		t.Fatalf("aw:net:main:dhcp lease-time = %q before the hand edit, want the fixture's 1d", dhcp["lease-time"])
	}
	set := func(v string) error {
		return rig.rest.Set(context.Background(), "ip/dhcp-server", dhcp[".id"], map[string]string{"lease-time": v})
	}
	if err := set("12h"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			_ = set("1d")
		}
	})
	still = func(after string) {
		t.Helper()
		row := rowsByProp(t, rig, "ip/dhcp-server", "comment", "comment", "lease-time")["aw:net:main:dhcp"]
		if row["lease-time"] != "12h" {
			t.Fatalf("aw:net:main:dhcp lease-time = %q after %s, want the hand edit's 12h", row["lease-time"], after)
		}
	}
	undo = func() {
		t.Helper()
		if err := set("1d"); err != nil {
			t.Fatalf("the hand edit could not be undone: %v", err)
		}
	}
	return still, undo
}

// driftIsTheHandEdit fails the test unless the drift check reports
// handEditLeaseTime's edit and nothing else: the drift an instant change left
// alone stays drift against the new version (launch-safety spec O3).
func driftIsTheHandEdit(t *testing.T, rig *chrRig, after string) {
	t.Helper()
	rep, err := rig.m.CheckDrift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range rep.Items {
		t.Logf("drift after %s: %s %s %s", after, item.Menu, item.Kind, item.Key)
	}
	if len(rep.Items) != 1 || rep.Items[0].Menu != "/ip/dhcp-server" || rep.Items[0].Kind != DriftChanged ||
		rep.Items[0].Key != "net:main:dhcp" {
		t.Fatalf("drift after %s: %d items, want the hand edit alone", after, len(rep.Items))
	}
}

// 12 — the fixture's group, devices and rules reach the CHR through the
// INCREMENTAL apply (spec §13). Nothing in the product had ever created a
// rule, a pause rule or a Kid-Control row on real RouterOS this way: Phase 0's
// spike put objects like these there once, through run-after-reset, and a
// router taken over may already carry them. So the test strips them first and
// puts them back — the second apply is the one under test, and it is the
// ordinary render, read, diff, apply pipeline every household change goes
// through.
func TestManagedIntegrationRulesPauseAndBedtime(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	full, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	// The fixture is this test's input; an edit that emptied it again would
	// leave every assertion below trivially true.
	if len(full.Groups) != 1 || len(full.Devices) != 2 || len(full.Rules) != 3 {
		t.Fatalf("chr-ci.yaml must carry one group, two devices and three rules, got %d/%d/%d",
			len(full.Groups), len(full.Devices), len(full.Rules))
	}
	var paused, scheduled string
	for _, d := range full.Devices {
		if d.Paused {
			paused = d.Key
		}
		if d.Schedule != nil && d.Schedule.Enabled {
			scheduled = d.Key
		}
	}
	if paused == "" || scheduled == "" {
		t.Fatalf("the fixture needs one paused device and one on a bedtime, got %q and %q", paused, scheduled)
	}

	// The CHR is shared with every other phase and with the next run of this
	// one. A failure below could leave it stripped, so put the fixture back.
	t.Cleanup(func() {
		if !t.Failed() {
			return // the test ends at the fixture, which is where it started
		}
		back := context.Background()
		if _, err := rig.m.PutDraft(back, "ci", rig.doc); err != nil {
			t.Errorf("the fixture could not be parked for the reset: %v", err)
			return
		}
		pv, err := rig.m.Preview(back)
		if err != nil {
			t.Errorf("the reset could not be previewed: %v", err)
			return
		}
		if err := rig.m.StartApply(back, "ci", pv.LiveHash, false); err != nil {
			t.Errorf("the reset could not be applied: %v", err)
			return
		}
		if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK {
			t.Errorf("the reset failed: %+v", state.Result)
		}
	})

	// ── strip, so the apply under test is a genuine create ───────────────
	bare := *full
	bare.Devices, bare.Groups, bare.Rules = []intent.Device{}, []intent.Group{}, []intent.Rule{}
	applyDoc(t, rig, &bare)
	// Every menu the assertions below read is checked for survivors, not just
	// the two that carry a comment on every row: a row the strip failed to
	// remove would satisfy those assertions with work the apply under test
	// never did, and the op count cannot tell the difference.
	for comment := range rowsByProp(t, rig, "ip/firewall/filter", "comment", "comment") {
		if strings.HasPrefix(comment, "aw:rule:") || strings.HasPrefix(comment, "aw:pause:") {
			t.Fatalf("%s survived an apply of a document with no rules and no paused device", comment)
		}
	}
	for comment := range rowsByProp(t, rig, "ip/dns/static", "comment", "comment") {
		if strings.HasPrefix(comment, "aw:rule:") && strings.HasSuffix(comment, ":dns") {
			t.Fatalf("%s survived an apply of a document with no rules", comment)
		}
	}
	for comment := range rowsByProp(t, rig, "ip/dhcp-server/lease", "comment", "comment") {
		if strings.HasPrefix(comment, "aw:dev:") && strings.HasSuffix(comment, ":lease") {
			t.Fatalf("%s survived an apply of a document with no devices", comment)
		}
	}
	for comment := range rowsByProp(t, rig, "ip/firewall/address-list", "comment", "comment") {
		if strings.HasPrefix(comment, "aw:dev:") &&
			(strings.HasSuffix(comment, ":member") || strings.HasSuffix(comment, ":group")) {
			t.Fatalf("%s survived an apply of a document with no devices", comment)
		}
	}
	for name := range rowsByProp(t, rig, "ip/kid-control", "name", "name") {
		if strings.HasPrefix(name, "aw-kc-") {
			t.Fatalf("kid-control row %s survived an apply of a document with no bedtime", name)
		}
	}
	for user := range rowsByProp(t, rig, "ip/kid-control/device", "user", "user") {
		if strings.HasPrefix(user, "aw-kc-") {
			t.Fatalf("kid-control device row %s survived an apply of a document with no bedtime", user)
		}
	}

	// ── and put them back, through the ordinary pipeline ─────────────────
	p := applyDoc(t, rig, full)
	if p.OpCount == 0 {
		t.Fatal("the apply under test had nothing to do; the strip above did not strip")
	}
	t.Logf("the incremental apply did %d operations", p.OpCount)

	// The rules and the pause, found by comment — aw:rule:<key> and
	// aw:pause:<key> are the identities CLAUDE.md fixes, and .id is never used.
	filters := rowsByProp(t, rig, "ip/firewall/filter", "comment",
		"comment", "action", "chain", "disabled", "dst-address", "dst-address-list", "dst-port",
		"in-interface-list", "protocol", "reject-with", "src-address-list", "src-mac-address", "time")
	for _, r := range full.Rules {
		row, ok := filters["aw:rule:"+r.Key]
		if !ok {
			t.Fatalf("no /ip/firewall/filter row carries comment=aw:rule:%s", r.Key)
		}
		if row["chain"] != "forward" || row["action"] != "drop" {
			t.Errorf("aw:rule:%s = %+v, want a forward drop", r.Key, row)
		}
		switch r.Scope.Type {
		case "group":
			if row["src-address-list"] != "aw-grp-"+r.Scope.Ref {
				t.Errorf("aw:rule:%s scope = %+v", r.Key, row)
			}
		case "device":
			if row["src-address-list"] != "aw-dev-"+r.Scope.Ref {
				t.Errorf("aw:rule:%s scope = %+v", r.Key, row)
			}
		case "all":
			if row["in-interface-list"] != "!WAN" {
				t.Errorf("aw:rule:%s scope = %+v", r.Key, row)
			}
		}
		if r.Schedule != nil && row["time"] == "" {
			t.Errorf("aw:rule:%s lost its schedule: %+v", r.Key, row)
		}
		t.Logf("aw:rule:%s as the router reports it: %+v", r.Key, row)
	}
	pause, ok := filters["aw:pause:"+paused]
	if !ok {
		t.Fatalf("no /ip/firewall/filter row carries comment=aw:pause:%s", paused)
	}
	wantMAC := strings.ToUpper(full.Device(paused).MAC)
	if pause["action"] != "reject" || !strings.EqualFold(pause["src-mac-address"], wantMAC) {
		t.Errorf("the pause rule = %+v, want a reject matched on %s", pause, wantMAC)
	}
	t.Logf("the pause rule as the router reports it: %+v", pause)

	// A scoped domain block writes a /ip/dns/static row beside its filter
	// rule, under its own :dns comment.
	var domain intent.Rule
	for _, r := range full.Rules {
		if r.Target.Type == "domain" {
			domain = r
		}
	}
	if domain.Key == "" {
		t.Fatal("the fixture must carry a domain rule")
	}
	statics := rowsByProp(t, rig, "ip/dns/static", "comment",
		"comment", "address-list", "forward-to", "match-subdomain", "name", "type")
	static, ok := statics["aw:rule:"+domain.Key+":dns"]
	if !ok {
		t.Fatalf("the scoped domain block wrote no /ip/dns/static row: %+v", statics)
	}
	if static["name"] != domain.Target.Value || static["address-list"] != "aw-dom-"+domain.Key {
		t.Errorf("the domain row = %+v", static)
	}

	// The leases, and the membership rows a rule's scope matches on. The lists
	// are rows of their own now: RouterOS fills a lease's address-lists only
	// while the lease is bound, so a static lease made for a device already on
	// a dynamic one fills nothing until the device next speaks DHCP, and a
	// static row added while a bound lease still fills the list is refused
	// outright (D2; bench 2026-09-19, probes 1 and 2). The lease therefore
	// carries an explicitly empty list.
	leases := rowsByProp(t, rig, "ip/dhcp-server/lease", "comment",
		"comment", "address", "address-lists", "mac-address", "server")
	lists := rowsByProp(t, rig, "ip/firewall/address-list", "comment",
		"comment", "address", "list")
	for _, d := range full.Devices {
		row, ok := leases["aw:dev:"+d.Key+":lease"]
		if !ok {
			t.Fatalf("no lease carries comment=aw:dev:%s:lease", d.Key)
		}
		if row["address"] != d.ReservedIP {
			t.Errorf("lease %s address = %q, want %s", d.Key, row["address"], d.ReservedIP)
		}
		if row["address-lists"] != "" {
			t.Errorf("lease %s address-lists = %q, want empty: the lists are rows of their own", d.Key, row["address-lists"])
		}
		member, ok := lists["aw:dev:"+d.Key+":member"]
		if !ok {
			t.Fatalf("no /ip/firewall/address-list row carries comment=aw:dev:%s:member", d.Key)
		}
		if member["list"] != "aw-dev-"+d.Key || member["address"] != d.ReservedIP {
			t.Errorf("the membership row = %+v, want list=aw-dev-%s address=%s", member, d.Key, d.ReservedIP)
		}
		if d.Group == "" {
			continue
		}
		group, ok := lists["aw:dev:"+d.Key+":group"]
		if !ok {
			t.Fatalf("no /ip/firewall/address-list row carries comment=aw:dev:%s:group", d.Key)
		}
		if group["list"] != "aw-grp-"+d.Group || group["address"] != d.ReservedIP {
			t.Errorf("the group membership row = %+v, want list=aw-grp-%s address=%s", group, d.Group, d.ReservedIP)
		}
	}

	// The two menus that can carry no comment at all (CLAUDE.md): the bedtime
	// profile is identified by name=aw-kc-<key> and its binding by
	// user=aw-kc-<key>, and on real RouterOS both must come back with no
	// comment — which is the exception itself, proved rather than assumed.
	kcRows, err := rig.rest.Print(ctx, "ip/kid-control",
		&routeros.PrintOptions{PropList: []string{"name", "comment", "mon", "sat"}})
	if err != nil {
		t.Fatal(err)
	}
	profiles := 0
	for _, row := range kcRows {
		if !strings.HasPrefix(row["name"], "aw-kc-") {
			continue
		}
		profiles++
		if row["name"] != "aw-kc-"+scheduled {
			t.Errorf("kid-control row = %+v, want aw-kc-%s", row, scheduled)
		}
		if row["comment"] != "" {
			t.Errorf("a /ip/kid-control row came back with comment=%q; this menu is supposed to carry none", row["comment"])
		}
		if row["mon"] == "" || row["sat"] == "" {
			t.Errorf("the bedtime windows did not land: %+v", row)
		}
		t.Logf("the bedtime profile as the router reports it: %+v", row)
	}
	if profiles != 1 {
		t.Fatalf("%d kid-control rows named aw-kc-*, want one: %+v", profiles, kcRows)
	}
	kcDevices, err := rig.rest.Print(ctx, "ip/kid-control/device",
		&routeros.PrintOptions{PropList: []string{"name", "user", "mac-address", "comment"}})
	if err != nil {
		t.Fatal(err)
	}
	bindings := 0
	for _, row := range kcDevices {
		if row["user"] != "aw-kc-"+scheduled {
			continue
		}
		bindings++
		if !strings.EqualFold(row["mac-address"], strings.ToUpper(full.Device(scheduled).MAC)) {
			t.Errorf("the bedtime binding = %+v", row)
		}
		if row["comment"] != "" {
			t.Errorf("a /ip/kid-control/device row came back with comment=%q; this menu is supposed to carry none", row["comment"])
		}
		t.Logf("the bedtime binding as the router reports it: %+v", row)
	}
	if bindings != 1 {
		t.Fatalf("%d kid-control device rows for aw-kc-%s, want one: %+v", bindings, scheduled, kcDevices)
	}

	// A second apply of the same document is a no-op. This is what catches a
	// property RouterOS stores in a spelling the renderer did not write — the
	// phantom that re-set the IPv6 resolver rows on every apply (R25). A
	// successful apply deletes its draft, so the document is parked again.
	if _, err := rig.m.PutDraft(ctx, "ci", rig.doc); err != nil {
		t.Fatal(err)
	}
	again, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.OpCount != 0 {
		for _, op := range again.Ops {
			t.Logf("residual operation: %s", op)
		}
		t.Fatalf("a second preview of the applied fixture wants %d more operations; an apply must converge", again.OpCount)
	}

	// RC-11 (launch-safety spec O3): a hand edit over REST, then a pause and a
	// resume through the product's own instant path. Each writes its own row
	// and nothing else, and the hand edit survives both. The document parked
	// above is still the pending change, and each instant change flips it too,
	// so its review offers the hand edit back and nothing else: after the
	// pause, that also says the pause row landed in its place.
	still, undo := handEditLeaseTime(t, rig)
	ownRowOnly := func(what string) {
		t.Helper()
		state := waitApply(t, rig.m, 5*time.Minute)
		if !state.Result.OK {
			t.Fatalf("the %s = %+v", what, state.Result)
		}
		if len(state.Result.Ops) == 0 {
			t.Fatalf("the %s wrote nothing", what)
		}
		for _, op := range state.Result.Ops {
			t.Logf("the %s: %s", what, op)
			if f := strings.Fields(op); len(f) < 3 || f[2] != "aw:pause:"+scheduled {
				t.Errorf("the %s wrote %q, want its own row alone", what, op)
			}
		}
		still("the " + what)
		driftIsTheHandEdit(t, rig, "the "+what)
		review, err := rig.m.Preview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(review.Ops) != 1 || review.Ops[0] != "/ip/dhcp-server set aw:net:main:dhcp lease-time=1d" {
			t.Fatalf("the review after the %s wants %q, want the hand edit put back alone", what, review.Ops)
		}
	}
	laptop := full.Device(scheduled)
	dev := storeDevice(t, rig.st, laptop.MAC, laptop.Name, nil)
	until := time.Now().Add(time.Hour)
	if err := rig.m.SetPause(ctx, "ci", PauseRequest{Kind: "device", Device: dev, Until: &until}); err != nil {
		t.Fatalf("SetPause: %v", err)
	}
	ownRowOnly("pause")
	if _, ok := rowsByProp(t, rig, "ip/firewall/filter", "comment", "comment")["aw:pause:"+scheduled]; !ok {
		t.Fatalf("no /ip/firewall/filter row carries comment=aw:pause:%s after the pause", scheduled)
	}
	if err := rig.m.ClearPause(ctx, "ci", "device", scheduled); err != nil {
		t.Fatalf("ClearPause: %v", err)
	}
	ownRowOnly("resume")
	if row, ok := rowsByProp(t, rig, "ip/firewall/filter", "comment", "comment")["aw:pause:"+scheduled]; ok {
		t.Fatalf("the resume left the pause row on the router: %+v", row)
	}
	// With the hand edit undone, the review wants nothing again.
	undo()
	if again, err = rig.m.Preview(ctx); err != nil {
		t.Fatal(err)
	}
	if again.OpCount != 0 {
		t.Fatalf("the review after the hand edit was undone wants %q, want nothing", again.Ops)
	}
}

// 7a — RC-10, launch-safety spec O1 on the live CHR. A rule paused with a
// deadline, then a Disconnect and a Connect of the same CHR: router.managed
// comes back with the Connect, and the overdue pause ends on the next tick.
// Then the same pause, a Disconnect, and render.router_id rewritten before the
// Connect, standing in for a second router: the Connect leaves the router
// unmanaged, and the next tick writes nothing to it. The Disconnect and the
// Connect are cmd/amberwalld's, done to the store as they do it. The rig's
// client and SSH dial carry their own credentials, so O1's settings are all
// that stands between a tick and the router.
func TestManagedIntegrationOwnershipFollowsTheRouter(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	const rule = "no-doc-range" // chr-ci.yaml's, on
	disabled := func() string {
		t.Helper()
		row, ok := rowsByProp(t, rig, "ip/firewall/filter", "comment", "comment", "disabled")["aw:rule:"+rule]
		if !ok {
			t.Fatalf("no /ip/firewall/filter row carries comment=aw:rule:%s", rule)
		}
		return row["disabled"]
	}
	if got := disabled(); got != "false" {
		t.Fatalf("aw:rule:%s disabled=%q before the test, want the fixture's rule on", rule, got)
	}
	// The CHR's ID as Connect's bootstrap finds it: a CHR has no serial, so it
	// is its host key (routeros.RouterID), which the take-over binds too.
	s, err := rig.ssh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hostKey := s.HostKeyFingerprint()
	_ = s.Close()
	id := routeros.RouterID("", hostKey)
	bind := func() {
		setSetting(t, rig.st, SettingRouterID, id)
		setSetting(t, rig.st, SettingBoundRouterID, id)
	}
	setSetting(t, rig.st, "router.ssh_fingerprint", hostKey)
	bind()
	// What cmd/amberwalld's Connect writes back after a Disconnect, as the rig
	// holds it: the service account's password and key, each moved back
	// sealed, as it is stored, and the host key read off the CHR above.
	creds := map[string]string{}
	for _, k := range []string{SettingRouterPassword, "router.ssh_key"} {
		if creds[k] = settingOf(t, rig.st, k); creds[k] == "" {
			t.Fatalf("the rig holds no %s", k)
		}
	}
	connect := func() {
		t.Helper()
		for k, v := range creds {
			setSetting(t, rig.st, k, v)
		}
		setSetting(t, rig.st, "router.ssh_fingerprint", hostKey)
		if err := RecordConnect(ctx, rig.st, id, true); err != nil {
			t.Fatal(err)
		}
	}

	// The CHR is shared with every other phase. A failure below could leave
	// the rule paused and the CHR unbound or disconnected, so bind it and
	// connect it again, and put the fixture back.
	t.Cleanup(func() {
		if !t.Failed() {
			return // the test ends with the rule on, where it started
		}
		back := context.Background()
		bind()
		connect()
		if _, err := rig.m.PutDraft(back, "ci", rig.doc); err != nil {
			t.Errorf("the fixture could not be parked for the reset: %v", err)
			return
		}
		pv, err := rig.m.Preview(back)
		if err != nil {
			t.Errorf("the reset could not be previewed: %v", err)
			return
		}
		if err := rig.m.StartApply(back, "ci", pv.LiveHash, false); err != nil {
			t.Errorf("the reset could not be applied: %v", err)
			return
		}
		if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK {
			t.Errorf("the reset failed: %+v", state.Result)
		}
	})

	until := time.Now().Add(time.Hour)
	pause := func() {
		t.Helper()
		if err := rig.m.SetPause(ctx, "ci", PauseRequest{Kind: "rule", RuleKey: rule, Until: &until}); err != nil {
			t.Fatal(err)
		}
		if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
			t.Fatalf("the pause = %+v", state.Result)
		}
		if got := disabled(); got != "true" {
			t.Fatalf("aw:rule:%s disabled=%q after the pause, want it off on the router", rule, got)
		}
	}
	disconnect := func() {
		t.Helper()
		if err := KeepRestoreVersion(ctx, rig.st); err != nil {
			t.Fatal(err)
		}
		if err := rig.st.Settings.DeletePrefix(ctx, "router."); err != nil {
			t.Fatal(err)
		}
	}
	// waits is a tick on a router Amberwall does not manage: the rule stays
	// off, the pause row stays, and no apply starts.
	waits := func(when string) {
		t.Helper()
		before := rig.m.ApplyState().StartedAt
		if err := rig.m.ResumeDue(ctx, until.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if st := rig.m.ApplyState(); st.Running || !st.StartedAt.Equal(before) {
			t.Errorf("%s: a tick started an apply (%+v)", when, st)
			waitApply(t, rig.m, 5*time.Minute) // the router is read below once it has landed
		}
		if got := disabled(); got != "true" {
			t.Errorf("%s: aw:rule:%s disabled=%q, want the rule still paused: nothing may be written", when, rule, got)
		}
		if _, ok, err := rig.st.Pauses.Get(ctx, "rule", rule); err != nil || !ok {
			t.Errorf("%s: the pause row: ok=%v err=%v, want it kept", when, ok, err)
		}
	}

	// ── the same CHR, connected again ────────────────────────────────────
	pause()
	disconnect()
	waits("disconnected")
	connect()
	cur, ok, err := rig.st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("the current version: ok=%v err=%v", ok, err)
	}
	for k, want := range map[string]string{SettingManaged: "1", SettingCurrentVersion: strconv.FormatInt(cur.ID, 10)} {
		if got := settingOf(t, rig.st, k); got != want {
			t.Fatalf("%s = %q after the Connect of the same CHR, want %q", k, got, want)
		}
	}
	if err := rig.m.ResumeDue(ctx, until.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
		t.Fatalf("the overdue resume = %+v", state.Result)
	}
	if got := disabled(); got != "false" {
		t.Fatalf("aw:rule:%s disabled=%q after the tick, want the overdue pause ended", rule, got)
	}
	if _, ok, err := rig.st.Pauses.Get(ctx, "rule", rule); err != nil || ok {
		t.Fatalf("the pause row: ok=%v err=%v, want it gone with the pause", ok, err)
	}

	// ── a second router ──────────────────────────────────────────────────
	pause()
	disconnect()
	setSetting(t, rig.st, SettingBoundRouterID, "serial:RC10-SECOND-ROUTER")
	connect()
	if got := settingOf(t, rig.st, SettingManaged); got != "" {
		t.Fatalf("%s = %q after a Connect of another router, want it deleted", SettingManaged, got)
	}
	waits("another router")

	// The CHR bound again, as it was, so the pause ends and the rig is left
	// with the fixture: the rule on.
	disconnect()
	setSetting(t, rig.st, SettingBoundRouterID, id)
	connect()
	if err := rig.m.ResumeDue(ctx, until.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if state := waitApply(t, rig.m, 5*time.Minute); !state.Result.OK {
		t.Fatalf("the resume once the CHR is bound again = %+v", state.Result)
	}
	if got := disabled(); got != "false" {
		t.Errorf("aw:rule:%s disabled=%q at the end, want the fixture's rule on", rule, got)
	}
}

// 7b — a WireGuard peer can be added and then removed incrementally, on the
// live CHR, through the product's own instant path (spec §13). Nothing in
// this project had ever removed a peer from real RouterOS: Task 1 proved the
// whole configuration lands and stays converged, and WireGuard is the one
// menu with a history of failing where generic reasoning said it would not
// (Phase 0's spike died on /interface/wireguard/add). The load-bearing
// assertions are the negative ones — after the removal the two fixture peers
// are still there and /interface/wireguard itself survives; a remove that
// took too much would otherwise look exactly like a pass.
func TestManagedIntegrationWireGuardPeerAddAndRemove(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	full, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's two peers are what the removal must leave alone; an edit
	// that dropped them would make every survival assertion below trivially
	// true.
	if len(full.VPN.WireGuard.Peers) != 2 {
		t.Fatalf("chr-ci.yaml must carry exactly two WireGuard peers, got %d",
			len(full.VPN.WireGuard.Peers))
	}
	// The address the allocator must choose on this fixture: deterministic,
	// so the router row is asserted against it, never against whatever the
	// add produced.
	wantAddr, err := nextPeerAddress(full.VPN.WireGuard.Subnet, full.VPN.WireGuard.Peers)
	if err != nil {
		t.Fatal(err)
	}

	// The CHR is shared with every other phase and with the next run of this
	// one. A failure after the add would leave rig-temp on the router, so
	// put the fixture back before yielding it.
	t.Cleanup(func() {
		if !t.Failed() {
			return // the test ends at the fixture, which is where it started
		}
		back := context.Background()
		if _, err := rig.m.PutDraft(back, "ci", rig.doc); err != nil {
			t.Errorf("the fixture could not be parked for the reset: %v", err)
			return
		}
		pv, err := rig.m.Preview(back)
		if err != nil {
			t.Errorf("the reset could not be previewed: %v", err)
			return
		}
		if err := rig.m.StartApply(back, "ci", pv.LiveHash, false); err != nil {
			t.Errorf("the reset could not be applied: %v", err)
			return
		}
		if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK {
			t.Errorf("the reset failed: %+v", state.Result)
		}
	})

	// RC-11 (launch-safety spec O3): a hand edit over REST first. The add and
	// the removal each write the peer's own row alone, and the hand edit
	// survives both.
	still, undo := handEditLeaseTime(t, rig)

	// ── add, through the product's own instant path ──────────────────────
	created, err := rig.m.AddPeer(ctx, "ci", "Rig temp", true)
	if err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	// The add must be incremental: one operation, the peer's own row. The
	// count is read from the finished apply's own Result, which is published
	// before AddPeer returns.
	if ops := rig.m.ApplyState().Result.Ops; len(ops) != 1 {
		t.Fatalf("adding the peer took %d operations, want 1: %v", len(ops), ops)
	}
	still("the add")
	if created.Key != "rig-temp" {
		t.Fatalf("AddPeer minted key %q, want rig-temp", created.Key)
	}
	if created.Config == "" {
		t.Fatal("AddPeer returned no client config for a peer the router has confirmed")
	}
	peers := rowsByProp(t, rig, "interface/wireguard/peers", "comment",
		"comment", "allowed-address", "interface", "name", "public-key")
	row, ok := peers["aw:vpn:peer:"+created.Key]
	if !ok {
		t.Fatalf("no /interface/wireguard/peers row carries comment=aw:vpn:peer:%s; the router has: %v",
			created.Key, peers)
	}
	if row["allowed-address"] != wantAddr {
		t.Errorf("aw:vpn:peer:%s allowed-address = %q, want the allocator's %s",
			created.Key, row["allowed-address"], wantAddr)
	}
	t.Logf("aw:vpn:peer:%s as the router reports it: %+v", created.Key, row)
	driftIsTheHandEdit(t, rig, "the add")

	// ── remove the same peer, incrementally ──────────────────────────────
	if err := rig.m.RemovePeer(ctx, "ci", created.Key); err != nil {
		t.Fatalf("RemovePeer: %v", err)
	}
	// The same incremental rule on the removal — the sharper edge: a
	// remove-everything-and-re-add regression would still pass the survival
	// and drift assertions below, so this count is the only guard against it.
	if ops := rig.m.ApplyState().Result.Ops; len(ops) != 1 {
		t.Fatalf("removing the peer took %d operations, want 1: %v", len(ops), ops)
	}
	still("the removal")
	peers = rowsByProp(t, rig, "interface/wireguard/peers", "comment",
		"comment", "allowed-address", "interface", "name", "public-key")
	if row, ok := peers["aw:vpn:peer:"+created.Key]; ok {
		t.Fatalf("rig-temp survived its own removal: %+v", row)
	}
	for _, p := range full.VPN.WireGuard.Peers {
		row, ok := peers["aw:vpn:peer:"+p.Key]
		if !ok {
			t.Fatalf("the removal took fixture peer %s off the router with rig-temp", p.Key)
		}
		if row["allowed-address"] != p.Address {
			t.Errorf("fixture peer aw:vpn:peer:%s allowed-address = %q, want %s",
				p.Key, row["allowed-address"], p.Address)
		}
		t.Logf("aw:vpn:peer:%s as the router reports it: %+v", p.Key, row)
	}
	// The interface itself survived: removing a peer must not remove
	// /interface/wireguard.
	ifaces := rowsByProp(t, rig, "interface/wireguard", "comment", "comment", "name", "listen-port")
	wg, ok := ifaces["aw:vpn:wg"]
	if !ok {
		t.Fatalf("the removal took /interface/wireguard down; the menu holds: %v", ifaces)
	}
	if wg["name"] != "wireguard1" {
		t.Errorf("/interface/wireguard row = %+v, want name=wireguard1", wg)
	}
	t.Logf("the interface as the router reports it: %+v", wg)
	driftIsTheHandEdit(t, rig, "the removal")
	// With the hand edit undone, the router matches the document again.
	undo()
	rep, err := rig.m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range rep.Items {
		t.Logf("drift after the undo: %s %s %s", item.Menu, item.Kind, item.Key)
	}
	if len(rep.Items) != 0 {
		t.Fatalf("the router does not match the document after the hand edit was undone: %d drift items", len(rep.Items))
	}
}

// addition (controller ruling) — the scheduler guard's restore must be proven
// to actually fire against real RouterOS, not just to write plausible-looking
// date/time strings (TestManagedIntegrationSchedulerGuardOpenCommit above
// never lets it reach that point). Shorten the delay, open the guard, make a
// visible change behind its back over REST, then wait for RouterOS's own
// backup-load reboot and confirm both that the change is gone and that the
// guard's own scheduler row went with it (it predates the row: the backup was
// saved before the row was armed, so restoring it removes both together).
//
// Runs last: it reboots the CHR, so nothing else in this suite may run after
// it. If the restore never fires, that is evidence against the guard's
// on-event/start-time strings, not a flaky test — it must be reported as
// such, not retried away.
func TestManagedIntegrationSchedulerRestoreFires(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	doc, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	renderedIdentity := doc.Router.Identity // "aw-chr"

	saved := SchedulerRestoreDelay
	SchedulerRestoreDelay = 30 * time.Second
	t.Cleanup(func() { SchedulerRestoreDelay = saved })

	g := NewSchedulerGuard(rig.rest, "aw-restore-fire-test", time.Now)
	if err := g.Open(ctx); err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Logf("restore armed for %s", g.RestoreAt())

	// A visible change made behind the guard's back, exactly as an apply that
	// never commits would leave one: the guard has no idea this happened, only
	// that its own Commit was never called. /system/identity is a Singleton
	// menu with no .id at all over REST (see execOp's OpSet case), so this
	// goes through the same POST .../set convention the applier uses.
	if _, err := rig.rest.Command(ctx, "system/identity/set", map[string]string{"name": "aw-chr-restore-test"}); err != nil {
		t.Fatalf("set identity: %v", err)
	}

	t.Log("waiting up to 3m for RouterOS's scheduled restore to reboot the CHR")
	deadline := time.Now().Add(3 * time.Minute)
	restored := false
	var lastErr error
	for time.Now().Before(deadline) {
		time.Sleep(3 * time.Second)
		rows, err := rig.rest.Print(ctx, "system/identity", &routeros.PrintOptions{PropList: []string{"name"}})
		if err != nil {
			lastErr = err
			continue
		}
		lastErr = nil
		if len(rows) > 0 && rows[0]["name"] == renderedIdentity {
			restored = true
			break
		}
	}
	if !restored {
		t.Fatalf("BLOCKED: the scheduler restore did not fire within 3 minutes of %s (last identity read error: %v) — "+
			"this is evidence against the guard's on-event/start-time strings against real RouterOS, not a flaky test",
			g.RestoreAt(), lastErr)
	}
	t.Log("the CHR rebooted and the identity is back to the rendered value")

	rows, err := rig.rest.Print(ctx, "system/scheduler", &routeros.PrintOptions{
		PropList: []string{"comment"}, Query: []string{"comment=" + guardComment}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("a restore scheduler row survived the restore it fired: %+v", rows)
	}
}
