//go:build integration

// The take-over against a real RouterOS CHR, under QEMU, in CI.
//
// Plan decision P12: the take-over stops being the rig's *setup script* and
// becomes the rig's *subject*. `make integration-takeover` runs this file
// against a CHR that has just booted and, when the good take-over passes,
// writes /tmp/aw-chr-managed.env — so `make integration-managed` then runs
// the engine suite against a router the real job took over. That target
// refuses to start without the file.
//
// **The order of the four tests in this file is load-bearing**, because there
// is one CHR and each test needs it in a particular state. Go runs a package's
// tests in source order, and that is what sequences them:
//
//  1. the deliberately broken take-over, against the freshly booted CHR, run
//     twice: its script gains one line the router refuses, once straight after
//     the WAN connection and once straight after the early guard, so each run
//     ends "partial" and is put back with "restore", which leaves the router
//     exactly as it was before Amberwall — admin, the label password, the old
//     identity;
//  2. a review nobody confirmed, against that put-back router: its timer is
//     fired by hand and its set-up file comes off. Nothing is reset, so the
//     router is still as (1) left it;
//  3. the good take-over, against that same router. Its being able to sign
//     in as admin at all is the strongest evidence the restore above really
//     took. It ends with the CHR managed and the env file written;
//  4. reboot mid-apply, against the router (3) left behind.
//
// That ordering is why the good take-over is not a sub-test of the broken one
// (as the plan sketched it): every test here runs exactly once, none of them
// skips, and the CHR still ends managed.

package takeover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

const (
	// chrIntent is the configuration CI takes the CHR over with. Not the
	// defaults: QEMU presents host-forwarded traffic as arriving on the WAN
	// side from 10.0.2.2, so the rendered firewall would otherwise lock the
	// runner out of its own CHR (M2a decision P17).
	chrIntent = "../intent/testdata/chr-ci.yaml"
	// chrHostIP is Amberwall's own address as the CHR sees it, pinned rather
	// than discovered: QEMU presents a host-forwarded connection as coming
	// from the user-net gateway, and CI's rendered firewall is written
	// against exactly that address (M2a decision P17).
	chrHostIP = "10.0.2.2"
	// beforeIdentity is the name the CHR is given before any take-over runs.
	//
	// It is what makes the restore's confirmation mean something. The restore
	// is confirmed only when the pre-reset identity answers at the pre-reset
	// address (probeRestore), and a stock CHR answers to "MikroTik". So
	// does a router whose take-over stopped before step 4 set its identity,
	// which is why classify.go calls a router answering to it one the script
	// never reached only when it has no service user either
	// (looksLikeFactoryDefaults). A distinctive name cannot be produced by a
	// half-run take-over, by a reset, or by the rendered script (which sets
	// "aw-chr"), so a router answering to it has genuinely been put back.
	beforeIdentity = "chr-before-amberwall"
	// beforeStaticName is a static DNS name the CHR is given beside
	// beforeIdentity, before the broken take-over: a setting of the
	// household's own, like RC-15's second marker. RC-15 found both its
	// markers in clear in a before-Amberwall copy saved with no password.
	// The copy is locked now, and noMarkersInTheCopy checks that neither of
	// these two shows in it (launch-safety spec T12).
	beforeStaticName = "household-marker.example"
)

// ── the rig ────────────────────────────────────────────────────────────────

// chrRig is the CHR as this suite reaches it: the SSH and REST addresses the
// host forwards to the guest, and the password that signs in over both. Which
// password depends on which end of a take-over the CHR is at — the label one
// (admin) before, the generated service one (amberwall) after.
type chrRig struct{ ssh, rest, password string }

// chrEnv reads one of the rig's environment overrides. The names and defaults
// are the ones internal/reconcile's own integration suite already uses.
func chrEnv(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// envFile is where the good take-over hands the CHR on to the managed phase.
func envFile() string { return chrEnv("AW_CHR_ENV_FILE", "/tmp/aw-chr-managed.env") }

// keyFile is where the private half of the key the take-over generated is
// written for the managed phase, which reads it by path (AW_CHR_KEY).
func keyFile() string { return chrEnv("AW_CHR_KEY", "/tmp/aw-chr-amberwall") }

// freshCHR is a CHR that has just booted and been given an admin password by
// scripts/chr/console.py, and that nothing else has touched.
//
// **Nothing else has touched it** is the point of this whole phase since Task
// 14b: a virgin RouterOS serves no REST at all (www-ssl disabled, /certificate
// empty), and step 1 reads the router over the SSH session it just signed in
// on, so the take-over must work against exactly this router. An earlier
// version of this file signed a certificate and enabled www-ssl here first,
// which quietly meant the rig never ran the fresh-router path at all.
//
// It refuses to run against one that has already been taken over: the
// take-over is the subject here, and a router that is already managed would
// not even accept the admin login, let alone prove anything. scripts/chr/run.sh
// deletes the env file as it boots a new CHR, so a file that says "managed"
// describes the CHR that is running now.
func freshCHR(t *testing.T) *chrRig {
	t.Helper()
	if os.Getenv("AW_CHR_MANAGED") == "1" || loadEnvFile(envFile())["AW_CHR_MANAGED"] == "1" {
		t.Skip("this CHR has already been taken over; make chr-stop && make chr-start for the take-over phase")
	}
	return &chrRig{
		ssh:      chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
		rest:     chrEnv("AW_CHR_HOST", "127.0.0.1:8443"),
		password: chrEnv("AW_CHR_PASSWORD", "chr-ci-password"),
	}
}

// managedCHR is the CHR the good take-over left behind, read from the env file
// that test wrote, along with the private key it also wrote out.
func managedCHR(t *testing.T) (*chrRig, string) {
	t.Helper()
	env := loadEnvFile(envFile())
	if env["AW_CHR_MANAGED"] != "1" {
		t.Skip("no managed CHR: the take-over above did not finish")
	}
	key, err := os.ReadFile(env["AW_CHR_KEY"])
	if err != nil {
		t.Fatalf("the managed rig's key file: %v", err)
	}
	return &chrRig{ssh: env["AW_CHR_SSH"], rest: env["AW_CHR_HOST"], password: env["AW_CHR_AW_PASSWORD"]}, string(key)
}

// loadEnvFile reads a KEY=value file. A file that is not there is not an
// error: "no managed CHR" is one of the answers its callers act on.
func loadEnvFile(path string) map[string]string {
	out := map[string]string{}
	body, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out
}

// writeManagedEnv hands the CHR on to make integration-managed (plan
// decision P12), with every key the managed phase reads — including
// AW_CHR_KEY, which internal/reconcile's ensureManagedCHR reads by path to get
// the private key its safe-mode guard dials with.
//
// Nothing here is printed: the password and the key are the router's, and this
// file is the only place they are written down outside the store.
func writeManagedEnv(t *testing.T, rig *chrRig, password, keyPEM string) {
	t.Helper()
	// Unlinked first: os.WriteFile
	// truncates a file that is already there and leaves its mode alone, so a
	// previous run's world-readable file would keep being world-readable while
	// this one filled it with a new password and a new private key. Creating
	// them fresh is what makes the 0600 below true.
	for _, path := range []string{keyFile(), envFile()} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keyFile(), []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("AW_CHR_MANAGED=1\nAW_CHR_HOST=%s\nAW_CHR_SSH=%s\nAW_CHR_AW_PASSWORD=%s\nAW_CHR_KEY=%s\n",
		rig.rest, rig.ssh, password, keyFile())
	if err := os.WriteFile(envFile(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("the CHR is managed by the take-over job; wrote %s", envFile())
}

// chrJob builds a real Job against the CHR and a fresh store, with nothing
// stubbed that talks to the router: this is the point of the suite.
func chrJob(t *testing.T, rig *chrRig) (*Job, *store.Store) {
	t.Helper()
	st := emptyStore(t)
	j, _ := chrJobIn(st, rig)
	return j, st
}

// chrJobIn is chrJob over a store the caller opened, and it hands back the
// manager the job records its take-over through. The reset-and-restore halves
// keep one store across two CHRs (restore_integration_test.go), and the first
// applies its change through that manager, as serve.go's one manager would.
//
// The two seams that are redirected are redirected because of QEMU's port
// forwarding rather than to weaken anything. The job addresses the router by
// the one host it signed in to (Job.target), and on this rig SSH and REST are
// two different host ports of the same guest, so DialREST and RESTFingerprint
// are pointed at the REST one. The fingerprint is still learned from the
// router and still pinned, exactly as production does.
func chrJobIn(st *store.Store, rig *chrRig) (*Job, *reconcile.Manager) {
	mgr := managerOver(st, rig)
	j := New(Config{
		Store: st, Manager: mgr,
		DialSSH: routeros.DialSSH,
		DialREST: func(c routeros.RESTConfig) (routeros.Client, error) {
			c.Host = rig.rest
			return routeros.NewREST(c)
		},
		RESTFingerprint: func(ctx context.Context, _ string) (string, error) {
			return DefaultRESTFingerprint(ctx, rig.rest)
		},
		HostIP: func(context.Context, *routeros.SSH, string) (string, error) { return chrHostIP, nil },
		// The syslog receiver is not running here, so step 6's "the router is
		// sending its log" check has nothing to read. It warns rather than
		// fails either way; a clock that is always now keeps the warning out
		// of the rig's output.
		LastSyslogAt: time.Now,
		SyslogPort:   514,
		Now:          time.Now,
		// Audit is mgr.TakeoverAuditStep() (Task 21 fix round 1, ruling
		// R45), the same one helper cmd/amberwalld/serve.go's production
		// wiring uses — not a closure of this test's own — so step 9 on the
		// real CHR proves the exact code path production runs, including
		// the fix for the silent no-op a plain, gated CheckDrift used to be
		// while Confirm's job still holds HoldApply at this point.
		Audit: mgr.TakeoverAuditStep(),
	})
	return j, mgr
}

// managerOver builds a reconcile.Manager pointed at the CHR as the amberwall
// service user, reading the credentials out of the store on every dial rather
// than closing over them.
//
// That is what lets one helper serve both ends of the suite: during a
// take-over those credentials do not exist yet (nothing calls these two before
// step 8 records them), and after one they are exactly what the job wrote.
func managerOver(st *store.Store, rig *chrRig) *reconcile.Manager {
	return reconcile.NewManager(reconcile.ManagerConfig{
		Store: st,
		Client: func() (routeros.Client, error) {
			password, err := secret(context.Background(), st, "router.password")
			if err != nil {
				return nil, err
			}
			return routeros.NewREST(routeros.RESTConfig{Host: rig.rest, User: serviceUser,
				Password: password, Insecure: true, Timeout: 30 * time.Second})
		},
		SSH: func(ctx context.Context) (*routeros.SSH, error) {
			key, err := secret(ctx, st, "router.ssh_key")
			if err != nil {
				return nil, err
			}
			return routeros.DialSSH(ctx, routeros.SSHConfig{Host: rig.ssh, User: serviceUser,
				PrivateKey: []byte(key)})
		},
		// QEMU user-mode networking does not forward UDP/53 into the guest, so
		// the post-apply probe's DNS check is skipped here (M2a decision P11).
		DNSAddr: func() string { return "" },
		Now:     time.Now,
	})
}

// chrClientAs is a REST client for the CHR. Insecure: this one is the *test's*
// own client rather than the job's, and pinning here would only re-test the
// pin the job already made.
func chrClientAs(t *testing.T, rig *chrRig, user, password string) routeros.Client {
	t.Helper()
	c, err := routeros.NewREST(routeros.RESTConfig{Host: rig.rest, User: user,
		Password: password, Insecure: true, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const (
	// signInRetryEvery is how long a sign-in that must succeed waits between
	// attempts while the CHR refuses it; signInWaitAtMost is how long it goes
	// on for, from the first attempt.
	//
	// RouterOS 7.23.6 and later long-term, and 7.24.3 and later (7.25 among
	// them), slow every sign-in after a failed one and refuse even the right
	// credentials for a while after a few (CVE-2026-16347). In the integration
	// phase this package's values tests share their CHR with cmd/amberwalld's
	// two that fail sign-ins on purpose; the take-over, managed and restore
	// phases run no such test, so a wait there means some other sign-in failed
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

// dialCHR opens one SSH session to the CHR. The credentials are the caller's
// because which ones work depends on where in a take-over the router is, and
// they are not interchangeable: **RouterOS refuses password authentication
// over SSH for any user that has an SSH key imported**, which after a
// take-over is exactly the amberwall user. Confirmed on the CHR rig (Task 14),
// where dialling it with the service password RouterOS's REST API accepts
// fails with "attempted methods [none], no supported methods remain". Its REST
// password and its SSH key are two separate credentials, and the job's own
// code has always known it — connect() dials the key and never the password.
func dialCHR(t *testing.T, rig *chrRig, cfg routeros.SSHConfig) *routeros.SSH {
	t.Helper()
	cfg.Host = rig.ssh
	s, err := signInWaitingOutRefusals(t, cfg)
	if err != nil {
		t.Fatalf("ssh to the CHR as %s: %v", cfg.User, err)
	}
	return s
}

// asAdmin is the label credentials, which is what signs in to a CHR no
// take-over has touched (or one a restore has put back).
func asAdmin(rig *chrRig) routeros.SSHConfig {
	return routeros.SSHConfig{User: "admin", Password: rig.password}
}

// secret reads one sealed setting, for the closures above that must not call
// t.Fatal: they run on the manager's own goroutines, where a Fatal would kill
// the wrong one.
func secret(ctx context.Context, st *store.Store, key string) (string, error) {
	v, ok, err := st.Settings.GetSecret(ctx, key)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("the rig has no %s stored yet", key)
	}
	return v, nil
}

// secretFrom is secret for a test's own goroutine. The values it returns are
// the router's credentials and are never logged.
func secretFrom(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	v, err := secret(context.Background(), st, key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// describeVersion is the only way this file is allowed to put a store.Version
// into its output.
//
// A version read back through Versions.Current comes out **decrypted**, and
// three of its fields are secrets: Rendered is the take-over script, which
// carries `/user add name=amberwall password=…` and the new admin password;
// Export is `/export terse show-sensitive`; Intent carries the Wi-Fi
// passphrases and the WireGuard key. A `%+v` of one prints all three, and it
// would print them at exactly the worst moment — an assertion failing in a
// public CI log that somebody is about to paste somewhere.
//
// The four fields here are the four the assertions are about, and none of them
// is a secret.
func describeVersion(v store.Version) string {
	return fmt.Sprintf("id=%d source=%q guard=%q state=%q", v.ID, v.Source, v.Guard, v.State)
}

// settingFrom reads one plain setting.
func settingFrom(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	v, _, err := st.Settings.Get(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// printNames lists one column of a menu, for the file-store assertions.
func printNames(t *testing.T, c routeros.Client, path string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{PropList: []string{"name"}})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r["name"])
	}
	return out
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// setIdentity gives the CHR the name it will have to answer to again before a
// restore counts as confirmed. See beforeIdentity.
func setIdentity(t *testing.T, rig *chrRig, name string) {
	t.Helper()
	s := dialCHR(t, rig, asAdmin(rig))
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.Exec(ctx, "/system/identity set name="+name); err != nil {
		t.Fatalf("naming the CHR: %v", err)
	}
}

// addStaticName gives the CHR a static DNS name, a setting the
// before-Amberwall copy holds. See beforeStaticName.
func addStaticName(t *testing.T, rig *chrRig, name string) {
	t.Helper()
	s := dialCHR(t, rig, asAdmin(rig))
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.Exec(ctx, "/ip/dns/static add name="+name+" address=192.0.2.15"); err != nil {
		t.Fatalf("giving the CHR a static DNS name: %v", err)
	}
}

// identityOverSSH is the name the CHR answers to, read with the credentials
// given. It is how the test checks a restore for itself, rather than taking
// the job's word for it.
func identityOverSSH(t *testing.T, rig *chrRig) string {
	t.Helper()
	s := dialCHR(t, rig, asAdmin(rig))
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return identityOf(ctx, s)
}

// sshFingerprintOf is the CHR's SSH host key as it is right now. Every reset
// regenerates it, which is what the good take-over's fingerprint assertions
// are built on.
func sshFingerprintOf(t *testing.T, rig *chrRig) string {
	t.Helper()
	s := dialCHR(t, rig, asAdmin(rig))
	defer func() { _ = s.Close() }()
	return s.HostKeyFingerprint()
}

// restFingerprintOf is the CHR's REST certificate as it is right now.
func restFingerprintOf(t *testing.T, rig *chrRig) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fp, err := DefaultRESTFingerprint(ctx, rig.rest)
	if err != nil {
		// A CHR with no certificate on www-ssl yet answers nothing here, and
		// that is a perfectly good "before" value: whatever the take-over
		// pins, it will not be this.
		t.Logf("the CHR is not serving REST yet (%v); that is the pre-take-over state", err)
		return ""
	}
	return fp
}

// waitForJobState polls the job until it reaches want, logging each new step
// as it lands — which in CI is the whole story of a take-over. A job that ends
// in some *other* terminal state fails immediately rather than waiting the
// window out: there is nothing left that could change it.
//
// It is spelt differently from helpers_test.go's own waitForState, which polls
// every millisecond against a fake and takes no interest in the steps: five
// minutes of that against a real store would be three hundred thousand
// queries.
func waitForJobState(t *testing.T, j *Job, want State, within time.Duration) Status {
	t.Helper()
	deadline := time.Now().Add(within)
	seen := 0
	last := Status{}
	for time.Now().Before(deadline) {
		st, err := j.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		last = st
		for ; seen < len(st.Messages); seen++ {
			m := st.Messages[seen]
			t.Logf("  %-9s %-7s %s", m.Step, m.Status, m.Message)
		}
		if st.State == want {
			return st
		}
		if st.State.finished() {
			t.Fatalf("the set-up ended %q, want %q: %s", st.State, want, st.Error)
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("the set-up was still %q at step %q after %s", last.State, last.Step, within)
	return last
}

// waitForRouter polls REST until the CHR answers again.
func waitForRouter(t *testing.T, rig *chrRig, user, password string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := chrClientAs(t, rig, user, password).Print(ctx, "system/resource", nil)
		cancel()
		if err == nil {
			return
		}
		time.Sleep(5 * time.Second)
	}
	t.Fatalf("the CHR did not come back within %s", within)
}

// uptimeOf is how long the CHR says it has been up. It is the reboot test's
// own evidence that a reboot happened at all.
func uptimeOf(t *testing.T, rig *chrRig, user, password string) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rows, err := chrClientAs(t, rig, user, password).Print(ctx, "system/resource",
		&routeros.PrintOptions{PropList: []string{"uptime"}})
	if err != nil || len(rows) == 0 {
		t.Fatalf("reading the router's uptime: %v", err)
	}
	return parseRouterDuration(t, rows[0]["uptime"])
}

// parseRouterDuration reads RouterOS's own compact duration — "2m41s",
// "1w2d3h4m5s" — which is not a Go duration and has no parser anywhere else in
// the tree that this could borrow.
func parseRouterDuration(t *testing.T, s string) time.Duration {
	t.Helper()
	units := map[rune]time.Duration{'w': 7 * 24 * time.Hour, 'd': 24 * time.Hour,
		'h': time.Hour, 'm': time.Minute, 's': time.Second}
	var total time.Duration
	n := 0
	for _, r := range s {
		unit, ok := units[r]
		switch {
		case r >= '0' && r <= '9':
			n = n*10 + int(r-'0')
		case ok:
			total += time.Duration(n) * unit
			n = 0
		default:
			t.Fatalf("the router reported an uptime this test cannot read: %q", s)
		}
	}
	return total
}

// waitForApplyPhase blocks until the running apply reports the given phase, so
// the reboot lands mid-apply rather than before or after it.
//
// An apply that *ends* without ever reaching the phase is reported the moment
// it does, with the router's own reason — waiting the window out and then
// saying only "the phase never came" hides the one thing worth knowing, and
// the phase before the ops is the safe-mode guard opening its console session,
// which is the part with a real failure mode of its own (the
// first-login license prompt).
func waitForApplyPhase(t *testing.T, m *reconcile.Manager, phase string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		st := m.ApplyState()
		if st.Running && st.Progress.Phase == phase {
			return
		}
		if !st.Running && st.Result != nil {
			t.Fatalf("the apply ended in phase %q before it ever reached %q: %s",
				st.Progress.Phase, phase, st.Result.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := m.ApplyState()
	t.Fatalf("the apply never reached phase %q within %s (running=%v, phase=%q, op %d of %d, %s)",
		phase, within, st.Running, st.Progress.Phase, st.Progress.Index, st.Progress.Total, st.Progress.Message)
}

// waitForApplyEnd blocks until the apply has finished, however it finished.
func waitForApplyEnd(t *testing.T, m *reconcile.Manager, within time.Duration) reconcile.ApplyState {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if st := m.ApplyState(); !st.Running && st.Result != nil {
			return st
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("the apply had not finished %s after the router was rebooted out from under it", within)
	return reconcile.ApplyState{}
}

// ── 1. the deliberately broken take-over ───────────────────────────────────

// TestTakeoverIntegrationBrokenScriptEndsPartialAndRestores is spec §10's
// deliberately broken take-over, against the freshly booted CHR, with the
// refused line in each of the three places the tests hold it: straight after
// the WAN connection, straight after the early guard, before the WAN, and
// straight before the script's last line, which switches admin off.
//
// Its settings are chr-ci.yaml's, which the take-over accepts. Between the
// review and the confirm, the test adds one line to the script on the router
// (refuseALine): a line RouterOS's parser accepts and its runtime refuses —
// the S3 pattern — so the dry-run is clean and the run-after-reset stops
// part-way. The first two placements leave the router reachable over SSH as
// the service user and not over REST at all (design §7.7's own row); the
// third leaves one that answers over both, as a finished take-over does, and
// only step 6's check that the router ran every line tells it apart. That is
// "partial", and "Put back what you had" is what undoes it, which hands the
// next placement a router nothing has taken over.
//
// The line replaces chr-broken.yaml (M5c spec §2.6), whose one wrong port the
// take-over now refuses before anything reaches the router. Wherever it goes,
// the router's citation of it shows what ran first, and the computer running
// the test, on the router's WAN side, reaches the partial router through the
// early guard's fw:in:mgmt-wan (enteredThroughTheGuard). The set-up file is
// gone by then (RC-3, noSetUpFileOn).
//
// It runs first on purpose: it needs a router nothing has taken over, and it
// hands the next test one again.
func TestTakeoverIntegrationBrokenScriptEndsPartialAndRestores(t *testing.T) {
	rig := freshCHR(t)
	setIdentity(t, rig, beforeIdentity)
	// Once: each restore puts it back for the next placement, as it does the
	// name.
	addStaticName(t, rig, beforeStaticName)
	// Task 14b's premise, checked on the real thing before anything relies on
	// it: this router serves no REST at all, so nothing could have read it
	// that way and step 1 has to work over the console. It is the first thing
	// the whole phase does, on the only CHR in the run that is certainly
	// untouched.
	if fp := restFingerprintOf(t, rig); fp != "" {
		t.Fatal("this CHR already serves REST, so it is not the virgin router this phase is about; " +
			"boot a new one (make chr-stop && make chr-start)")
	}
	for _, p := range []struct {
		name  string
		place func(script string) (string, int, error)
	}{
		{"straight after the WAN connection", withRefusedLine},
		{"straight after the early guard", withRefusedLineBeforeTheWAN},
		{"straight before admin is switched off", withRefusedLineBeforeAdminOff},
	} {
		if !t.Run(p.name, func(t *testing.T) { brokenTakeover(t, rig, p.place) }) {
			break // a router left unrestored is no start for the next placement
		}
	}
}

// brokenTakeover is one deliberately broken take-over and its restore, with
// the refused line where place puts it.
func brokenTakeover(t *testing.T, rig *chrRig, place func(script string) (string, int, error)) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	j, st := chrJob(t, rig)

	status, err := j.Start(ctx, "ci", StartRequest{Host: rig.ssh, User: "admin", Password: rig.password})
	if err != nil {
		t.Fatal(err)
	}
	// The finder and the side, on the rig the CI runs (Any MikroTik spec D6):
	// the CHR's computer is on its internet side (10.0.2.2, QEMU's first
	// user network), so every run takes the side-wan path.
	if status.Facts.Internet.Port != "ether1" || status.Facts.Internet.State != "connected" {
		t.Fatalf("the finder = %+v, want ether1 connected", status.Facts.Internet)
	}
	if status.Facts.Host.Side != sideWAN {
		t.Fatalf("the side = %q, want wan", status.Facts.Host.Side)
	}
	if !status.Untested {
		t.Fatal("the CHR is an untested board; Status must say so")
	}
	if status.Facts.Identity != beforeIdentity {
		t.Fatalf("the preflight must record the name the router had, so a restore can be confirmed: %q",
			status.Facts.Identity)
	}
	if _, err := j.PutIntent(ctx, "ci", string(mustRead(t, chrIntent))); err != nil {
		t.Fatal(err)
	}
	// The tick is server-enforced (Any MikroTik spec D3): the first Review is
	// refused without it, and runs after it.
	if _, err := j.Review(ctx, "ci", ""); !errors.Is(err, ErrUntestedNotAccepted) {
		t.Fatalf("the first Review = %v, want ErrUntestedNotAccepted", err)
	}
	// The CHR's board is not on hardware's tested list, so every Review
	// needs the first screen's tick (Any MikroTik spec D3).
	if _, err := j.AcceptUntested(ctx, "ci"); err != nil {
		t.Fatal(err)
	}
	review, err := j.Review(ctx, "ci", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(review.DryRun, DryRunSuccessText) {
		t.Fatalf("chr-ci.yaml must dry-run clean before a line is added to it: %q", review.DryRun)
	}
	// The copy Review saved is the one "Put back what you had" loads below,
	// so this one test shows both halves of T12 on one file: the copy shows
	// none of the household's settings, and it still puts the router back.
	noMarkersInTheCopy(ctx, t, j)
	line := refuseALine(t, rig, place)
	if err := j.Confirm(ctx, "ci", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	failed := waitForJobState(t, j, StateFailed, 8*time.Minute)
	if failed.Classification != ClassPartial {
		t.Fatalf("classification = %q, want %q", failed.Classification, ClassPartial)
	}
	if failed.Error == "" {
		t.Error("the wizard needs the failing line, from the router's own log")
	}
	// And it has to be the router's own words rather than Amberwall's summary
	// of them: RouterOS cites the menu and the line of the script it refused,
	// and that citation is the difference between "line 23 of your
	// configuration" and "something went wrong". The number is the added
	// line's own, so the router ran every line before it.
	if cite := fmt.Sprintf("; line %d)", line); !strings.Contains(failed.Error, cite) {
		t.Errorf("the failure must carry the router's own citation of the line it stopped at, %q: %q", cite, failed.Error)
	}
	// The router's own account of what it refused, masked as everything the
	// wizard shows is. It is quoted into the task report, and it is the one
	// thing here that no fake could have produced.
	t.Logf("the router's own account of the failure: %s", failed.Error)
	if !failed.NeedsPassword {
		t.Error("a failed take-over with a copy to put back must ask for the router's password")
	}
	enteredThroughTheGuard(t, rig, st)
	// RC-3: the classifier read the router's log, then took the set-up file
	// off (launch-safety spec T3).
	noSetUpFileOn(t, rig, failedJobKey(t, st), "after the refused line stopped the take-over")

	if _, err := j.Recover(ctx, "ci", currentID(t, j), "restore", rig.password); err != nil {
		t.Fatal(err)
	}
	restored := waitForJobState(t, j, StateRestored, RestoreWait+time.Minute)
	if restored.Classification != ClassRestored {
		t.Errorf("classification after a restore = %q, want %q", restored.Classification, ClassRestored)
	}
	// The restore wait alone can use up most of the test-wide deadline, so the
	// recorded version is read with a deadline of its own (CR-1).
	vctx, vcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer vcancel()
	_, ok, err := st.Versions.Current(vctx)
	if err != nil {
		t.Fatalf("reading the recorded version: %v", err)
	}
	if ok {
		t.Error("a take-over that never verified must not have recorded a version")
	}
	// And the test checks the router for itself rather than believing the job:
	// the name it had before Amberwall, at the address it had before
	// Amberwall, to the password it had before Amberwall.
	if got := identityOverSSH(t, rig); got != beforeIdentity {
		t.Fatalf("the restored CHR answers as %q, want %q", got, beforeIdentity)
	}
}

// noMarkersInTheCopy checks the before-Amberwall copy the job saved, as the
// wizard's download serves it, for the household's settings in clear: the
// CHR's name and its static DNS name (launch-safety spec T12, RC-15 again).
// The export beside it is not locked, so it holds both, and that shows the
// search is for the right words. A copy saved with no password also starts
// with RouterOS's header for one, 88 ac a1 b1, which RC-15 recorded.
func noMarkersInTheCopy(ctx context.Context, t *testing.T, j *Job) {
	t.Helper()
	export, _, err := j.Snapshot(ctx, 0, "export")
	if err != nil {
		t.Fatal(err)
	}
	backup, name, err := j.Snapshot(ctx, 0, "backup")
	if err != nil {
		t.Fatal(err)
	}
	if len(backup) == 0 {
		t.Fatal("the job kept no copy of the router's backup")
	}
	for _, marker := range []string{beforeIdentity, beforeStaticName} {
		if !bytes.Contains(export, []byte(marker)) {
			t.Errorf("the export does not hold %q, so not finding it in the backup proves nothing", marker)
		}
		if bytes.Contains(backup, []byte(marker)) {
			t.Errorf("%s holds %q in clear, so it was saved with no password", name, marker)
		}
	}
	if bytes.HasPrefix(backup, []byte{0x88, 0xac, 0xa1, 0xb1}) {
		t.Errorf("%s starts with the header of a backup saved with no password", name)
	}
	t.Logf("%s: %d bytes, starting % x", name, len(backup), backup[:min(4, len(backup))])
}

// refuseALine adds refusedLine to the script Review left on the router, where
// place puts it (withRefusedLine, withRefusedLineBeforeTheWAN,
// withRefusedLineBeforeAdminOff), and returns its line number, which the
// router's account of the failure must cite. The router must still read the
// script without complaint: its dry-run checks only that it can read a script
// (Spike 4), which is how a line like this one gets as far as the reset at
// all.
func refuseALine(t *testing.T, rig *chrRig, place func(script string) (string, int, error)) int {
	t.Helper()
	s := dialCHR(t, rig, asAdmin(rig))
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	reviewed, err := s.Download(ctx, ScriptName)
	if err != nil {
		t.Fatalf("reading the reviewed script back off the router: %v", err)
	}
	script, line, err := place(string(reviewed))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Upload(ctx, ScriptName, []byte(script)); err != nil {
		t.Fatalf("putting the script back with the refused line in it: %v", err)
	}
	// ExecRaw and masked, as Review's own dry-run is: the output carries the
	// words the script-error scan looks for, and verbose=yes echoes the
	// script's passwords with every line it read.
	out, err := s.ExecRaw(ctx, "/import file-name="+ScriptName+" verbose=yes dry-run")
	if err != nil {
		t.Fatalf("dry-running the script with the refused line in it: %v", reconcile.MaskSecrets(err.Error()))
	}
	if !strings.Contains(out, DryRunSuccessText) {
		t.Fatalf("the script with the refused line in it must still dry-run clean, or this test is not testing what it claims: %s",
			reconcile.MaskSecrets(out))
	}
	t.Logf("added the refused line to the script on the router as line %d", line)
	return line
}

// enteredThroughTheGuard is RC-2's check on the router a refused line left
// (launch-safety spec T2). The early guard ran, so the input chain is there
// and ends in its one drop, and the computer running the test, which sits on
// the router's WAN side (chrHostIP), came in through fw:in:mgmt-wan, the one
// rule that lets a WAN-side computer reach SSH. Every packet of its SSH
// sessions meets that rule before fw:in:established, so the rule's counter
// holds the classifier's session and this one. It signs in as the job does,
// with the key the failed job holds.
func enteredThroughTheGuard(t *testing.T, rig *chrRig, st *store.Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	job, ok, err := st.Takeover.Latest(ctx)
	if err != nil || !ok {
		t.Fatalf("the failed job is not in the store (found %t): %v", ok, err)
	}
	s := dialCHR(t, rig, routeros.SSHConfig{User: serviceUser, PrivateKey: []byte(job.Creds.SSHPrivateKeyPEM)})
	defer func() { _ = s.Close() }()
	drops, err := s.Exec(ctx, `:put [:len [/ip/firewall/filter find comment="aw:fw:in:drop"]]`)
	if err != nil {
		t.Fatalf("counting the input chain's drops: %v", err)
	}
	if got := strings.TrimSpace(drops); got != "1" {
		t.Errorf("the partial router has %s rules commented aw:fw:in:drop, want the early guard's one", got)
	}
	packets, err := s.Exec(ctx, `:put [/ip/firewall/filter get [find comment="aw:fw:in:mgmt-wan"] packets]`)
	if err != nil {
		t.Fatalf("reading fw:in:mgmt-wan's counter: %v", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(packets))
	if err != nil || n == 0 {
		t.Errorf("fw:in:mgmt-wan counted %q packets; the computer on the WAN side must have come in through it",
			strings.TrimSpace(packets))
		return
	}
	t.Logf("the computer on the WAN side came in through fw:in:mgmt-wan: %d packets", n)
}

// failedJobKey is how a failed job signs in: with Amberwall's own key, the one
// sign-in a partial router takes.
func failedJobKey(t *testing.T, st *store.Store) routeros.SSHConfig {
	t.Helper()
	job, ok, err := st.Takeover.Latest(context.Background())
	if err != nil || !ok {
		t.Fatalf("the failed job is not in the store (found %t): %v", ok, err)
	}
	return routeros.SSHConfig{User: serviceUser, PrivateKey: []byte(job.Creds.SSHPrivateKeyPEM)}
}

// noSetUpFileOn is RC-3's check (launch-safety spec T3): the router's file
// store holds no aw-takeover.rsc, asked as the spec asks it. cfg is who signs
// in to ask. when says at what point, for the messages.
func noSetUpFileOn(t *testing.T, rig *chrRig, cfg routeros.SSHConfig, when string) {
	t.Helper()
	s := dialCHR(t, rig, cfg)
	defer func() { _ = s.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := s.Exec(ctx, `/file print where name="`+ScriptName+`"`)
	if err != nil {
		t.Fatalf("reading the router's file store: %v", err)
	}
	if strings.Contains(out, ScriptName) {
		t.Errorf("%s is still on the router %s, with every password the script sets:\n%s", ScriptName, when, out)
		return
	}
	t.Logf("no %s on the router %s", ScriptName, when)
}

// ── 2. a review nobody confirmed ───────────────────────────────────────────

// TestTakeoverIntegrationAReviewNobodyConfirmedExpires is RC-3's second path
// (launch-safety spec T3): a review that passed leaves its set-up file on the
// real router, and when the review's timer fires, the file comes off and the
// job is back at its settings. The timer is held through reviewTimer and
// fired by hand rather than waited out: the timer's own work checks that the
// job is still the review it was armed for, not the time. Nothing is reset,
// so the router is left as the test above put it back.
func TestTakeoverIntegrationAReviewNobodyConfirmedExpires(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rig := freshCHR(t)
	var wait time.Duration
	var fire func()
	was := reviewTimer
	reviewTimer = func(d time.Duration, f func()) *time.Timer {
		wait, fire = d, f
		return time.AfterFunc(time.Hour, func() {})
	}
	t.Cleanup(func() { reviewTimer = was })
	j, _ := chrJob(t, rig)

	status, err := j.Start(ctx, "ci", StartRequest{Host: rig.ssh, User: "admin", Password: rig.password})
	if err != nil {
		t.Fatal(err)
	}
	// The finder and the side, on the rig the CI runs (Any MikroTik spec D6):
	// the CHR's computer is on its internet side (10.0.2.2, QEMU's first
	// user network), so every run takes the side-wan path.
	if status.Facts.Internet.Port != "ether1" || status.Facts.Internet.State != "connected" {
		t.Fatalf("the finder = %+v, want ether1 connected", status.Facts.Internet)
	}
	if status.Facts.Host.Side != sideWAN {
		t.Fatalf("the side = %q, want wan", status.Facts.Host.Side)
	}
	if !status.Untested {
		t.Fatal("the CHR is an untested board; Status must say so")
	}
	if _, err := j.PutIntent(ctx, "ci", string(mustRead(t, chrIntent))); err != nil {
		t.Fatal(err)
	}
	// The CHR's board is not on hardware's tested list, so every Review
	// needs the first screen's tick (Any MikroTik spec D3).
	if _, err := j.AcceptUntested(ctx, "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Review(ctx, "ci", ""); err != nil {
		t.Fatal(err)
	}
	if fire == nil || wait <= 0 || wait > ReviewExpiry {
		t.Fatalf("the review armed its timer for %v (armed: %t); want a timer for at most %v", wait, fire != nil, ReviewExpiry)
	}
	// The file is there to come off: without this, an expiry that removed
	// nothing would pass the check below.
	s := dialCHR(t, rig, asAdmin(rig))
	out, err := s.Exec(ctx, `/file print where name="`+ScriptName+`"`)
	_ = s.Close()
	if err != nil {
		t.Fatalf("reading the router's file store: %v", err)
	}
	if !strings.Contains(out, ScriptName) {
		t.Fatalf("the review left no %s on the router, so its expiry has nothing to take off:\n%s", ScriptName, out)
	}

	fire()
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	last := st.Messages[len(st.Messages)-1]
	if st.State != StateConfigured || last.Step != StepRender || last.Status != "failed" || last.Message != "the review expired" {
		t.Fatalf("once the timer fired the job is %s, its last step %s %s %q; want configured, the review's step failed, %q",
			st.State, last.Step, last.Status, last.Message, "the review expired")
	}
	noSetUpFileOn(t, rig, asAdmin(rig), "after the review expired")
	if err := j.Confirm(ctx, "ci", ConfirmPhrase, "", false); !errors.Is(err, ErrReviewExpired) {
		t.Errorf("Confirm once the review had expired = %v, want ErrReviewExpired", err)
	}
}

// ── 3. the good take-over ──────────────────────────────────────────────────

// TestTakeoverIntegrationTakesOverAFreshCHR is the real job against real
// RouterOS: preflight, review, confirm, reset, wait, verify, clean up, record.
// It is the way the rig reaches its managed state (plan decision P12), in
// place of the old spike-driven take-over: the take-over is now the subject
// of the test, not its setup.
//
// It runs against the router the broken take-over put back, and its very
// first step — signing in as admin with the label password — is what proves
// that restore took on a router, not just in a status column.
func TestTakeoverIntegrationTakesOverAFreshCHR(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rig := freshCHR(t)
	setIdentity(t, rig, beforeIdentity)
	beforeSSHFP := sshFingerprintOf(t, rig)
	beforeRESTFP := restFingerprintOf(t, rig)
	j, st := chrJob(t, rig)

	status, err := j.Start(ctx, "ci", StartRequest{Host: rig.ssh, User: "admin", Password: rig.password})
	if err != nil {
		t.Fatal(err)
	}
	// The finder and the side, on the rig the CI runs (Any MikroTik spec D6):
	// the CHR's computer is on its internet side (10.0.2.2, QEMU's first
	// user network), so every run takes the side-wan path.
	if status.Facts.Internet.Port != "ether1" || status.Facts.Internet.State != "connected" {
		t.Fatalf("the finder = %+v, want ether1 connected", status.Facts.Internet)
	}
	if status.Facts.Host.Side != sideWAN {
		t.Fatalf("the side = %q, want wan", status.Facts.Host.Side)
	}
	if !status.Untested {
		t.Fatal("the CHR is an untested board; Status must say so")
	}
	if status.Facts.Board == "" || status.Facts.Blocker != "" {
		t.Fatalf("preflight = %+v", status.Facts)
	}
	if status.Facts.HostIP != chrHostIP {
		t.Fatalf("the preflight must record the address the router sees Amberwall at: %q", status.Facts.HostIP)
	}
	// The rig's computer is beside the CHR on its internet port, the only
	// side the rig has (launch-safety spec T0): QEMU hands the CHR 10.0.2.15
	// and is itself 10.0.2.2, with the MAC address RC-1 captured.
	wantHost := HostSide{Side: "wan", Subnet: "10.0.2.0/24", RouterAddress: "10.0.2.15",
		UpstreamSubnet: "10.0.2.0/24", Interface: "ether1", MAC: "52:55:0A:00:02:02"}
	if status.Facts.Host != wantHost {
		t.Fatalf("the preflight read the computer's side as %+v, want %+v", status.Facts.Host, wantHost)
	}
	// A fresh CHR's admin user is on (RC-1), so a disabled admin after the
	// take-over is the script's own last line (launch-safety spec T1).
	if status.Facts.AdminOffBefore {
		t.Fatal("the preflight read this CHR's admin user as already off; RC-1 found it on")
	}
	if _, err := j.PutIntent(ctx, "ci", string(mustRead(t, chrIntent))); err != nil {
		t.Fatal(err)
	}
	// The CHR's board is not on hardware's tested list, so every Review
	// needs the first screen's tick (Any MikroTik spec D3).
	if _, err := j.AcceptUntested(ctx, "ci"); err != nil {
		t.Fatal(err)
	}
	review, err := j.Review(ctx, "ci", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(review.DryRun, DryRunSuccessText) {
		t.Fatalf("dry run = %q", review.DryRun)
	}
	if !strings.HasPrefix(review.Backup, "aw-before-") {
		t.Fatalf("the before-Amberwall copy = %q", review.Backup)
	}
	started := time.Now()
	if err := j.Confirm(ctx, "ci", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	done := waitForJobState(t, j, StateDone, 8*time.Minute)
	t.Logf("reset to verified router in %s", time.Since(started).Round(time.Second))

	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || v.Source != "takeover" || v.Guard != "reset" || v.State != "applied" {
		t.Fatalf("version = %s, %v %v", describeVersion(v), ok, err)
	}
	password := secretFrom(t, st, "router.password")
	keyPEM := secretFrom(t, st, "router.ssh_key")
	if settingFrom(t, st, "router.user") != serviceUser || settingFrom(t, st, "router.host") != rig.ssh {
		t.Errorf("the recorded router = %q at %q", settingFrom(t, st, "router.user"), settingFrom(t, st, "router.host"))
	}
	// The REST certificate is not *re*-generated here, because there was none:
	// this router served no REST before the take-over, which is the premise
	// checked at the top of the phase and again on the line below. So what
	// this pair says is the honest thing — nothing to pin before, a pin
	// learned from the router after.
	if beforeRESTFP != "" {
		t.Errorf("this router served REST before the take-over, so it was not the virgin router this phase is about")
	}
	if fp := settingFrom(t, st, "router.rest_fingerprint"); fp == "" {
		t.Error("step 8 must pin the certificate the rendered script created; nothing was pinned")
	}
	// The SSH host key is a different matter: the router did have one, the
	// reset regenerated it, and a pin still matching the old one would mean
	// the take-over had pinned something it never saw.
	if fp := settingFrom(t, st, "router.ssh_fingerprint"); fp == "" || fp == beforeSSHFP {
		t.Errorf("the SSH host key must have been regenerated by the reset and re-pinned; pin is unchanged")
	}
	// The take-over binds the router it set up (launch-safety spec O1). A CHR
	// has no serial, so its ID is that new host key, never the one before.
	want := routeros.RouterID("", settingFrom(t, st, "router.ssh_fingerprint"))
	for _, k := range []string{reconcile.SettingRouterID, reconcile.SettingBoundRouterID} {
		if got := settingFrom(t, st, k); got != want || got == routeros.RouterID("", beforeSSHFP) {
			t.Errorf("%s = %q, want %q: the host key after the reset", k, got, want)
		}
	}

	c := chrClientAs(t, rig, serviceUser, password)
	files := printNames(t, c, "file")
	if slices.Contains(files, ScriptName) {
		t.Error("aw-takeover.rsc must be removed once the take-over is verified — it holds every secret in clear text")
	}
	if !slices.ContainsFunc(files, func(n string) bool { return strings.HasPrefix(n, "aw-before-") }) {
		t.Error("the before-Amberwall backup must survive: it is the only way back")
	}
	if slices.Contains(files, SSHPublicKeyName) {
		t.Errorf("/user/ssh-keys import consumes %s; a copy left behind means the script did not import it", SSHPublicKeyName)
	}
	// The script's last line disabled admin, and the read classify makes
	// after the reset finds it so on a real router (launch-safety spec T1).
	s := dialCHR(t, rig, routeros.SSHConfig{User: serviceUser, PrivateKey: []byte(keyPEM)})
	defer func() { _ = s.Close() }()
	if off, found := adminDisabled(ctx, s); !off || !found {
		t.Errorf("admin after the take-over reads disabled %t (found %t), want disabled", off, found)
	}

	// Decision P3's only real proof: the /certificate import argument spelling
	// is not verified anywhere in this repository or in the Phase 0 spikes, so
	// this asserts the router actually holds the bundle's certificates
	// afterwards — RouterOS prints errors with exit status 0, so a zero exit
	// would prove nothing at all.
	certs, err := c.Print(ctx, "certificate", &routeros.PrintOptions{PropList: []string{"name", "common-name"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) < cacerts.Count() {
		t.Fatalf("certificates = %d, want at least the %d in the bundle plus aw-rest — "+
			"check the /certificate import argument spelling on this RouterOS build", len(certs), cacerts.Count())
	}

	// Step 9 ran: the drift check first (its stored result feeds two of the
	// audit's items — auditFirewall's own doc comment), then the audit
	// itself, giving the wizard's done step its one-line summary (Task 21
	// wires Config.Audit; see chrJob's own Audit closure, which mirrors
	// cmd/amberwalld/serve.go's production wiring).
	audit := done.Messages[len(done.Messages)-1]
	if audit.Step != StepAudit || audit.Status != "ok" {
		t.Fatalf("the last step = %+v, want ok", audit)
	}
	if !regexp.MustCompile(`^\d+ checks passed, \d+ worth fixing, \d+ need fixing(, \d+ not checked)?$`).MatchString(audit.Message) {
		t.Errorf("audit summary = %q, want it to match the checks/worth-fixing/need-fixing shape", audit.Message)
	}
	// And the report is really stored, not just the one-line summary the
	// step message carries: st.Hardening.List is what GET /audit serves
	// (reconcile.Manager.AuditReport), with no router in the room.
	rows, _, err := st.Hardening.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("step 9 must have stored a hardening report; st.Hardening.List is empty")
	}
	// The strongest proof step 9's drift check actually read the router
	// (fix round 1, Important 2): items eight and nine (auditFirewall) read
	// the *stored* drift report, and a gated check left it empty, which
	// auditFirewall reports as "could not check" — a warn, not the pass a
	// take-over onto a router nobody has touched since must produce. Naming
	// (not just counting) the one item this CHR run left "need fixing" is
	// what makes a silent regression to the old counts visible in the log,
	// not just in an assertion nobody reads.
	byID := map[string]store.AuditRow{}
	for _, row := range rows {
		byID[row.ID] = row
		if row.Level == "fail" {
			t.Logf("audit: %s (%q) = fail (need fixing): %s", row.ID, row.Title, row.Reason)
		}
	}
	for _, id := range []string{"firewall-matches", "no-untagged-wan-accept"} {
		row, ok := byID[id]
		if !ok {
			t.Fatalf("no stored row for %q", id)
		}
		if row.Level != "pass" {
			t.Errorf("%s = %s (%q), want pass — step 9's drift check must have actually read the router, "+
				"not reported back whatever an earlier, gated check left stored (fix round 1, Important 1/2)",
				id, row.Level, row.Reason)
		}
	}

	// The script carried M5b's off values (spec §7.4): no DoH, no mDNS
	// relay, a forwarder with no DoH server, and every row stating
	// disabled=no. The router took each one: it reads back as exactly the
	// version it is on, and the DNS settings read as RouterOS spells them off.
	rep, err := managerOver(st, rig).CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range rep.Items {
		t.Logf("drift after the take-over: %s %s %s", item.Menu, item.Kind, item.Key)
	}
	if len(rep.Items) != 0 {
		t.Errorf("a router the take-over has just set up must match its version; got %d drift items", len(rep.Items))
	}
	for _, r := range []struct {
		path  string
		query []string
		want  map[string]string
	}{
		{"ip/dns", nil, map[string]string{"use-doh-server": "", "verify-doh-cert": "false", "mdns-repeat-ifaces": ""}},
		{"ip/dns/forwarders", []string{"comment=aw:dns:forwarder:upstream"}, map[string]string{"doh-servers": "", "disabled": "false"}},
	} {
		var props []string
		for k := range r.want {
			props = append(props, k)
		}
		rows, err := c.Print(ctx, r.path, &routeros.PrintOptions{PropList: props, Query: r.query})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("%s %v: %d rows, want 1", r.path, r.query, len(rows))
		}
		for k, v := range r.want {
			if got, ok := rows[0][k]; !ok || got != v {
				t.Errorf("%s: %s reads %q (present: %v), want %q", r.path, k, got, ok, v)
			}
		}
	}
	writeManagedEnv(t, rig, password, keyPEM)
}

// ── 4. reboot mid-apply ────────────────────────────────────────────────────

// TestTakeoverIntegrationRebootMidApply reboots the router while a safe-mode
// apply is in flight. What RouterOS keeps is its own business: a reboot that
// lands while writes are still arriving can keep the oldest of them, and the
// write in flight can be answered "interrupted" and still land. A reboot can
// also leave an empty, invalid row (no name, type unknown) where a write was
// in flight; the drift check sets such rows aside, and the clean-up removes
// them with any survivor. What the test holds Amberwall to is its own account
// of the apply: no success reported, no version advanced, and every change
// either still pending or on the router.
func TestTakeoverIntegrationRebootMidApply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	rig, keyPEM := managedCHR(t)
	st := emptyStore(t)
	if err := st.Settings.SetSecret(ctx, "router.password", rig.password); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.SetSecret(ctx, "router.ssh_key", keyPEM); err != nil {
		t.Fatal(err)
	}
	// And the router's host key, which a Connect stores beside them. A CHR
	// has no serial, so its host key is the ID Amberwall binds it by
	// (launch-safety spec O1).
	pinned := dialCHR(t, rig, routeros.SSHConfig{User: serviceUser, PrivateKey: []byte(keyPEM)})
	hostKey := pinned.HostKeyFingerprint()
	_ = pinned.Close()
	if err := st.Settings.Set(ctx, "router.ssh_fingerprint", hostKey); err != nil {
		t.Fatal(err)
	}
	m := managerOver(st, rig)

	// Adopting the router the take-over just built is the other half of plan
	// decision P12's claim: the job left the CHR running exactly the rendered
	// configuration, so the diff is empty and the adoption is version 1. A
	// converge here would mean the take-over and the engine disagree about
	// what this document renders to.
	res, err := m.Adopt(ctx, "ci", reconcile.AdoptRequest{Intent: string(mustRead(t, chrIntent)),
		HostIP: chrHostIP, CertName: CertName, SSHKeyFile: SSHPublicKeyName})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Managed {
		for _, line := range res.Preview.Ops {
			t.Logf("residual op: %s", line)
		}
		t.Fatalf("adopting the router the take-over just built must give an empty diff, got %d changes",
			res.Preview.OpCount)
	}
	if !strings.HasPrefix(res.Board, "CHR") {
		t.Fatalf("AdoptResult.Board = %q, want the CHR's own", res.Board)
	}
	adopted, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// As big a change as can still run under safe mode — the guard this is
	// about — because the scheduler guard would arm a restore of its own and
	// that is a different row of the matrix.
	//
	// The size is not what makes the reboot land mid-apply: measured on this
	// rig, the router obeys /system reboot well inside the time one REST call
	// takes and the apply is interrupted at op 1 of 78 every time. What the
	// 78 changes buy is the accounting afterwards — every one of them either
	// still pending or on the router, none lost and none made twice.
	putDraftAddingLocalNames(t, m, reconcile.MaxSafeModeOps-2)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The router is bound now, by its host key (O1).
	for _, k := range []string{reconcile.SettingRouterID, reconcile.SettingBoundRouterID} {
		if got, want := settingFrom(t, st, k), routeros.RouterID("", hostKey); got != want {
			t.Errorf("%s = %q, want %q: a CHR has no serial, so it is bound by its host key", k, got, want)
		}
	}
	if p.Guard != reconcile.GuardSafeMode || p.OpCount == 0 {
		t.Fatalf("preview = %d changes under %q", p.OpCount, p.Guard)
	}
	// Dialled before the apply starts, so that when the moment comes the
	// reboot is one round trip away rather than a whole SSH handshake. By key:
	// RouterOS refuses password authentication over SSH to a user that has one
	// imported, which after a take-over is this one (see dialCHR).
	reboot := dialCHR(t, rig, routeros.SSHConfig{User: serviceUser, PrivateKey: []byte(keyPEM)})
	defer func() { _ = reboot.Close() }()
	// How long the router says it has been up, so the assertions below can
	// prove it really rebooted rather than merely dropped this connection.
	// Without it every assertion here would be satisfied just as well by safe
	// mode reverting on a lost session, which is a different row of §7.7 and
	// already has its own test.
	wasUp := uptimeOf(t, rig, serviceUser, rig.password)

	// The names this apply adds are this test's own, and the managed phase
	// runs next on this CHR, adopting the take-over's configuration: a
	// survivor must not reach it as a leftover. The rows are found afresh,
	// after the reboot, and removed by the id the router gives them now. An
	// empty row RouterOS left mid-write matches no prefix, so it is removed
	// by its id too: the next test on this router would meet it as an entry
	// someone added.
	t.Cleanup(func() {
		c := chrClientAs(t, rig, serviceUser, rig.password)
		rows, err := c.Print(context.Background(), "ip/dns/static",
			&routeros.PrintOptions{PropList: []string{".id", "comment", "name", "regexp"}})
		if err != nil {
			t.Errorf("cleaning up the reboot probe's names: %v", err)
			return
		}
		for _, row := range rows {
			switch {
			case strings.HasPrefix(row["comment"], "aw:dns:local:reboot-probe-"):
				if err := c.Remove(context.Background(), "ip/dns/static", row[".id"]); err != nil {
					t.Errorf("removing the reboot probe's row %s: %v", row["comment"], err)
				}
			case emptyStaticRow(row):
				if err := c.Remove(context.Background(), "ip/dns/static", row[".id"]); err != nil {
					t.Errorf("removing an empty row RouterOS left (%s): %v", row[".id"], err)
				}
			}
		}
	})

	if err := m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	// Two minutes to reach the first op. This is the *first* guarded apply
	// against a router the take-over created minutes ago, so the safe-mode
	// session is also the amberwall user's first interactive console session
	// — the one RouterOS greets with its software licence prompt, which the
	// session answers and then waits out: the console goes on flushing its
	// banner and its replayed log lines after the answer, and the Ctrl-X that
	// opens safe mode is swallowed if it is sent into that flush
	// (internal/routeros/safemode.go's waitForConsoleReady, Task 14c). The
	// first of the three waits on that path — for the licence question — is
	// bounded by a safeModePromptTimeout (30 s) and the other two — for the
	// console to settle, and for the confirmation that safe mode was taken —
	// by a safeModeIOTimeout (10 s) each, so the worst case is about fifty
	// seconds, not thirty; on this rig it is a second or two plus the 400 ms
	// quiet window. The four minutes this used to allow were written
	// around a run that took "over a minute": that run was not slow, it was
	// the swallowed-Ctrl-X defect, and no window could have made it pass — a
	// failed safe mode is a failure, so this window is now short enough to
	// report one rather than sit through it.
	waitForApplyPhase(t, m, "op", 2*time.Minute)
	at := m.ApplyState().Progress
	rebootCtx, cancelReboot := context.WithTimeout(context.Background(), 30*time.Second)
	_, err = reboot.Exec(rebootCtx, "/system reboot")
	cancelReboot()
	// The connection drops as the router goes down; that is the success signal.
	if err != nil && !droppedConnection(err) {
		t.Fatal(err)
	}
	t.Logf("rebooted the router at op %d of %d", at.Index, p.OpCount)

	waitForRouter(t, rig, serviceUser, rig.password, 4*time.Minute)
	if isUp := uptimeOf(t, rig, serviceUser, rig.password); isUp >= wasUp {
		t.Fatalf("the router did not actually reboot — uptime went %s to %s, so everything below "+
			"would only be proving that safe mode reverts on a dropped session", wasUp, isUp)
	}
	state := waitForApplyEnd(t, m, 6*time.Minute)
	if state.Result.OK {
		t.Fatal("an apply interrupted by a reboot must not report success — if this fails, the apply " +
			"finished before the reboot landed and the plan needs to be bigger, not the assertion weaker")
	}
	t.Logf("the apply ended: %s", state.Result.Error)

	// What survived is RouterOS's to decide, not this test's to predict: the
	// test collects it. The adopted version has none of these names, so a
	// reboot that undid every change leaves this empty.
	// A row with no name, no regexp and no comment is RouterOS's own
	// half-made one, left by a write the reboot interrupted: it is logged,
	// counted for the drift check below, and kept out of the survivors.
	live := chrClientAs(t, rig, serviceUser, rig.password)
	rows, err := live.Print(ctx, "ip/dns/static",
		&routeros.PrintOptions{PropList: []string{".id", "comment", "name", "regexp"}})
	if err != nil {
		t.Fatal(err)
	}
	var survivors []string
	var emptyRows []routeros.Object
	for _, row := range rows {
		comment := row["comment"]
		switch {
		case strings.HasPrefix(comment, "aw:dns:local:"):
			survivors = append(survivors, comment)
			t.Logf("a safe-mode change survived the reboot: %s", comment)
		case emptyStaticRow(row):
			emptyRows = append(emptyRows, row)
			t.Logf("RouterOS left an empty row after the reboot: %v", row)
		}
	}
	t.Logf("%d of %d changes survived the reboot", len(survivors), p.OpCount)
	t.Logf("%d empty rows after the reboot", len(emptyRows))
	// Survivors carry Amberwall's own aw: comment, and the current version
	// does not render them, so the diff counts each one as an intended
	// removal (WhyLeftOnRouter), not as drift. An empty row RouterOS left has
	// no comment and no name, so the diff reports it as an entry someone
	// added outside Amberwall; it is what the interrupted write left behind,
	// not a change from outside, so those items are set aside — never more of
	// them than the read above found — and every other item still fails this
	// check. With either kind present it proves that nothing outside the
	// change moved; it cannot prove the router is back where it was.
	rep, err := m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setAside, drifting := 0, 0
	for _, item := range rep.Items {
		if item.Menu == "/ip/dns/static" && item.Kind == reconcile.DriftUntagged &&
			item.Live["name"] == "" && item.Live["comment"] == "" {
			setAside++
			t.Logf("drift set aside as an empty row RouterOS left: %+v", item)
			continue
		}
		t.Logf("drift after the reboot: %s %s %s", item.Menu, item.Kind, item.Key)
		drifting++
	}
	if setAside > len(emptyRows) {
		t.Errorf("%d drift items look like empty rows, but the read after the reboot found %d", setAside, len(emptyRows))
	}
	if drifting > 0 {
		t.Errorf("nothing outside the interrupted change may move on the router; got %d drifting items", drifting)
	}
	// Every change the interrupted apply was making is either still pending
	// or on the router: none is lost, and none would be made twice.
	pending, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := pending.OpCount + len(survivors); got != p.OpCount {
		t.Errorf("every change must be either still pending or on the router: %d pending, %d survived, of %d changes",
			pending.OpCount, len(survivors), p.OpCount)
	}
	// And no version claims the interrupted apply worked.
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if cur.ID != adopted.ID {
		t.Errorf("an apply that never finished must not be the current version: %s", describeVersion(cur))
	}
}

// droppedConnection reports whether an error is the SSH session going away,
// which is what a router obeying /system reboot looks like from here.
func droppedConnection(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "EOF") || strings.Contains(msg, "closed") ||
		strings.Contains(msg, "reset by peer")
}

// emptyStaticRow reports whether a /ip/dns/static row is the half-made one
// RouterOS can leave behind when a reboot lands while a write is in flight:
// no comment, no name and no regexp. RouterOS needs a name or a regexp on
// every static entry, so a row with neither is its own, not a row Amberwall
// or anyone else wrote.
func emptyStaticRow(row routeros.Object) bool {
	return row["comment"] == "" && row["name"] == "" && row["regexp"] == ""
}

// putDraftAddingLocalNames parks a draft that adds n local DNS names to the
// managed document — n separate /ip/dns/static rows, and so n ops, with no
// ordering between them and nothing that could half-work.
func putDraftAddingLocalNames(t *testing.T, m *reconcile.Manager, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	doc, _, err := m.CurrentDocForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		doc.DNS.LocalRecords = append(doc.DNS.LocalRecords, intent.LocalRecord{
			Name: fmt.Sprintf("reboot-probe-%02d.lab", i), Address: fmt.Sprintf("192.168.88.%d", 10+i)})
	}
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ci", string(y)); err != nil {
		t.Fatal(err)
	}
}
