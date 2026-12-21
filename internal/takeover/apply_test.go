package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestConfirmRequiresTheExactPhrase(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	for _, bad := range []string{"", "yes", "TAKEOVER", "take  over", "take over now"} {
		if err := j.Confirm(ctx, "ajay", bad, "", false); !errors.Is(err, ErrWrongPhrase) {
			t.Errorf("Confirm(%q) = %v, want ErrWrongPhrase", bad, err)
		}
	}
	// Surrounding whitespace and case are forgiven; nothing else is.
	if err := j.Confirm(ctx, "ajay", "  Take Over \n", "", false); err != nil {
		t.Fatalf("Confirm = %v", err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
}

func TestConfirmRefusesBeforeReview(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, takenOverFake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrWrongState) {
		t.Fatalf("Confirm before Review = %v, want ErrWrongState", err)
	}
	if j.cfg.Manager.ApplyState().Running {
		t.Error("a refused Confirm must not leave the apply lock held")
	}
}

func TestConfirmRefusesASecondTime(t *testing.T) {
	// The reset goes out once. The state the first Confirm persisted before it
	// returned is what refuses the second, whether it arrives a millisecond or
	// a minute later.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrWrongState) {
		t.Fatalf("a second Confirm = %v, want ErrWrongState", err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
}

func TestConfirmWaitsForNoOneAndRefusesWhileAnApplyRuns(t *testing.T) {
	// A take-over and an apply never overlap (plan decision P1), and the
	// answer is immediate: the reset is not something to queue behind
	// somebody else's write.
	ctx := context.Background()
	j, _, _ := reviewedJob(t)
	release, err := j.cfg.Manager.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, reconcile.ErrApplyInProgress) {
		t.Fatalf("Confirm during an apply = %v, want ErrApplyInProgress", err)
	}
	if State(mustActive(t, j).State) != StateReviewed {
		t.Error("a refused Confirm must leave the set-up where it was, ready to try again")
	}
	release(reconcile.Result{OK: true})
}

func TestConfirmDoesNotResetARouterItCannotRecord(t *testing.T) {
	// The document and the rendered set are read before the reset goes out, so
	// a row that cannot be read fails while the router is still the user's own
	// — rather than after it has been cleared.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	job := mustActive(t, j)
	job.Rendered = []byte("{not json")
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	var ran atomic.Int64
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			ran.Add(1)
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, j, StateFailed, 10*time.Second)
	if st.Classification != ClassNothingChanged {
		t.Errorf("classification = %q, want nothing-changed", st.Classification)
	}
	if ran.Load() != 0 {
		t.Error("the router was reset for a set-up Amberwall could not have recorded")
	}
}

// TestConfirmOnTheRoutersWifiNeedsTheTick is launch-safety spec T7's Confirm,
// one row per condition: a job whose computer, at 192.168.88.30, is on the
// router's Wi-Fi is refused without the tick, with ErrWifiNotAcknowledged,
// before anything reaches the router, and runs with it; the same computer on
// a cable runs without it. Each row differs from the first in one thing.
func TestConfirmOnTheRoutersWifiNeedsTheTick(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arp := "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:01 interface=bridge published=no status=reachable vrf=main\r\n\r\n"
	onWifi := routerCapture(t, "synthetic/interface-wifi-registration-table-print-terse.txt")
	for _, tc := range []struct {
		name    string
		wifi    string
		ticked  bool
		refused bool
	}{
		{name: "on the router's Wi-Fi, without the tick", wifi: onWifi, refused: true},
		{name: "on the router's Wi-Fi, with the tick", wifi: onWifi, ticked: true},
		{name: "wired, without the tick", wifi: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, _, ran := hostSideConsole(t, hostReads{addresses: lan, arp: arp, wifi: tc.wifi})
			j, _ := testJobWith(t, takenOverFake(), srv, hostAt("192.168.88.30"))
			startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
			before, sent := mustActive(t, j), len(ran())
			if !tc.refused {
				srv.Exec = afterResetConsole(srv)
			}
			err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", tc.ticked)
			if !tc.refused {
				if err != nil {
					t.Fatalf("Confirm = %v, want the set-up to run", err)
				}
				waitForFinish(t, j, StateDone)
				return
			}
			if !errors.Is(err, ErrWifiNotAcknowledged) {
				t.Fatalf("Confirm = %v, want ErrWifiNotAcknowledged", err)
			}
			if got := ran()[sent:]; len(got) != 0 {
				t.Errorf("the router was sent %q, want nothing", got)
			}
			if after := mustActive(t, j); after.State != before.State || !after.UpdatedAt.Equal(before.UpdatedAt) {
				t.Errorf("the job is %s, written at %v; want it left %s, as written at %v",
					after.State, after.UpdatedAt, before.State, before.UpdatedAt)
			}
			if j.cfg.Manager.ApplyState().Running {
				t.Error("a refused Confirm must not leave the apply lock held")
			}
		})
	}
}

func TestConfirmHoldsTheApplyLockAndPausesTheCollectors(t *testing.T) {
	ctx := context.Background()
	var paused, resumed atomic.Int64
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.Pause = func() { paused.Add(1) }
		c.Resume = func() { resumed.Add(1) }
	})
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	if !j.cfg.Manager.ApplyState().Running {
		t.Error("the apply lock must be held from the reset onwards, so no apply can overlap the take-over")
	}
	waitForState(t, j, StateDone, 10*time.Second)
	if paused.Load() != 1 || resumed.Load() != 1 {
		t.Errorf("paused=%d resumed=%d, want one of each (spec §4, Pollers and locks)", paused.Load(), resumed.Load())
	}
	// The lock is released, so an ordinary apply can run again.
	waitUntil(t, 5*time.Second, "the apply lock is released after the audit",
		func() bool { return !j.cfg.Manager.ApplyState().Running })
}

func TestConfirmRunsEveryStepAndRecordsVersionOne(t *testing.T) {
	ctx := context.Background()
	j, srv, res := reviewedJob(t)
	// Amberwall's computer is beside the router, on its WAN side, so the
	// router is looked for, and recorded, where the wizard found it.
	onSide(t, j.cfg.Store, sideWAN)
	// After the reset the fake router answers as the taken-over device.
	srv.Exec = afterResetConsole(srv)
	// What Review sealed, read before the job hands it to settings and clears
	// it: every assertion below compares against these rather than printing
	// them.
	sealed := mustActive(t, j).Creds
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	// Finished, not just done: the audit's own event goes out only once the
	// row says done (see lastStep), so a drain straight after the state
	// flips could run before it.
	waitForFinish(t, j, StateDone)

	steps := stepsSeen(drain(j))
	for _, want := range []Step{StepReset, StepWait, StepVerify, StepCleanup, StepRecord, StepAudit} {
		if steps[want] != "ok" {
			t.Errorf("step %s = %q, want ok", want, steps[want])
		}
	}
	// Version 1: source takeover, state applied, guard reset (spec §4 step 8,
	// plan decision P6, spec deviation 5).
	v, ok, err := j.cfg.Store.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if v.Source != "takeover" || v.State != "applied" || v.Guard != "reset" {
		t.Fatalf("version = source %q state %q guard %q", v.Source, v.State, v.Guard)
	}
	if len(v.Summary) == 0 {
		t.Error("the version needs a summary the history can show")
	}
	if v.Export == "" {
		t.Error("the version needs the router's own configuration as it ended up")
	}
	// The settings the engine keeps.
	for k, want := range map[string]string{
		"router.managed": "1", "router.wan_interface": "ether1", "render.host_ip": "10.73.31.204",
		"render.cert_name": CertName, "render.ssh_key_file": SSHPublicKeyName, "router.user": "amberwall",
	} {
		if got, _, _ := j.cfg.Store.Settings.Get(ctx, k); got != want {
			t.Errorf("setting %s = %q, want %q", k, got, want)
		}
	}
	// The service credentials and both fingerprints replace whatever Connect
	// had: the reset regenerated both keys (confirmed on all four bench
	// applies), so a stale pin refuses every later connection.
	if pw, ok, _ := j.cfg.Store.Settings.GetSecret(ctx, "router.password"); !ok || pw != sealed.ServicePassword {
		t.Error("router.password must be the service password the take-over generated")
	}
	if fp, _, _ := j.cfg.Store.Settings.Get(ctx, "router.ssh_fingerprint"); fp != mustSSHTest(t, j).HostKeyFingerprint {
		t.Errorf("router.ssh_fingerprint = %q, want the key the router answered with", fp)
	}
	if fp, _, _ := j.cfg.Store.Settings.Get(ctx, "router.rest_fingerprint"); fp != testRESTFingerprint {
		t.Errorf("router.rest_fingerprint = %q, want the certificate learned after the reset", fp)
	}
	if pw, ok, _ := j.cfg.Store.Settings.GetSecret(ctx, "render.admin_password"); !ok || pw != sealed.AdminPassword {
		t.Error("the generated admin password must be stored: later renders carry the one the script set")
	}
	// The private key the rendered script imported, moved out of the job row
	// and into settings. cmd/amberwalld's dialSSH reads exactly this setting,
	// so without it the safe-mode guard could never open and every later apply
	// would be unguardable.
	key, ok, _ := j.cfg.Store.Settings.GetSecret(ctx, "router.ssh_key")
	if !ok || key != sealed.SSHPrivateKeyPEM {
		t.Error("router.ssh_key must be the private key the take-over generated")
	}
	// The password the before-Amberwall copy was saved with, kept in settings,
	// where `amberwalld router credentials` reads it, and the done step says
	// so (launch-safety spec T12).
	_, saved := savedBackup(t, srv)
	if pw, _, _ := j.cfg.Store.Settings.GetSecret(ctx, "render.backup_password"); pw != saved {
		t.Error("render.backup_password must be the password the backup was saved with")
	}
	if st, _ := j.Status(ctx); !st.BackupLocked {
		t.Error("the done step must say the backup is locked")
	}
	// The public half really was offered to the router: sshtest records the
	// key each connection authenticated with. Public keys are not secret.
	offered, want := strings.Fields(mustSSHTest(t, j).OfferedKey), strings.Fields(sealed.SSHPublicKey)
	if len(offered) < 2 || len(want) < 2 || offered[1] != want[1] {
		t.Errorf("the router was offered %q, want the generated key: verification must dial SSH with it, not just REST",
			mustSSHTest(t, j).OfferedKey)
	}
	if host, _, _ := j.cfg.Store.Settings.Get(ctx, "router.host"); host != srv.Addr {
		t.Errorf("router.host = %q, want the address the job ended up talking to (%s)", host, srv.Addr)
	}
	// Step 7: the script carries every secret in clear text and nothing reads
	// it after the reset.
	if _, ok := srv.File(ScriptName); ok {
		t.Error("aw-takeover.rsc must be removed from the router once the take-over is verified")
	}
	// The "before Amberwall" backup is deliberately still there.
	if _, ok := srv.File(res.Backup + ".backup"); !ok {
		t.Error("the before-Amberwall backup must survive: it is the only way back")
	}
	// The admin password the user typed is gone from memory.
	if st, _ := j.Status(ctx); st.NeedsPassword {
		t.Error("a completed job needs nothing more from the user")
	}
	if j.adminPasswordForTest() != "" {
		t.Error("the typed admin password must be discarded once the job completes (spec §4, Persistence)")
	}
	// And the job row no longer holds the credentials it handed to settings:
	// two copies of the same secret is one more than the product needs.
	if !lastJob(t, j).Creds.Empty() {
		t.Error("a finished job kept its credentials")
	}
}

// S9-1, bench 2: a take-over with the guest Wi-Fi unticked ended "unchecked",
// because step 6 failed on the guest rows the settings themselves switch off.
func TestATakeoverWithTheGuestWifiOffEndsDone(t *testing.T) {
	f := takenOverFake()
	j, srv := reviewedJobEditing(t, f, guestWifiOff)
	_, rows := wifiOf(t, j, mustActive(t, j))
	if !hasRow(rows, "wifi1-guest", "true") {
		t.Fatalf("no guest row is switched off in the rendered settings: %v", rows)
	}
	f.Tables["interface/wifi"] = rows
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
}

// S9-1, bench 2: a row the rendered settings leave on the air but the router
// reports switched off fails step 6, and the job's sentence names the row.
func TestAFailedWifiCheckNamesTheRowInTheJobsSentence(t *testing.T) {
	f := takenOverFake()
	j, srv := reviewedJobEditing(t, f, nil)
	// routerConsole answers no admin read, so record that admin was on before
	// the reset as a real preflight would; classification then names a router
	// whose script ran every line "unchecked" rather than "partial".
	adminWasOn(t, j.cfg.Store)
	_, rows := wifiOf(t, j, mustActive(t, j))
	found := false
	for i, row := range rows {
		if row["name"] == "wifi1-guest" {
			row["disabled"] = "true"
			row["running"] = "false"
			rows[i] = row
			found = true
		}
	}
	if !found {
		t.Fatalf("no guest row in the rendered settings: %v", rows)
	}
	f.Tables["interface/wifi"] = rows
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassUnchecked {
		t.Errorf("classification = %q, want %q", st.Classification, ClassUnchecked)
	}
	if want := "Wi-Fi is switched on (wifi1-guest is switched off)"; st.Error != want {
		t.Errorf("error = %q, want %q", st.Error, want)
	}
}

// TestTheTakeOverBindsTheRouterItSetUp is launch-safety spec O1's binding by
// the take-over: the router it set up is the one Amberwall manages from then
// on, as the router connected and the one bound, whichever router was bound
// before. Its ID is the serial the preflight read, or, for a router with
// none, the host key the router answered with after the reset. The key
// Connect pinned before the reset is not it: the reset made a new one.
func TestTheTakeOverBindsTheRouterItSetUp(t *testing.T) {
	for _, tc := range []struct {
		name   string
		serial bool // the preflight read a serial
	}{
		{"a router with a serial", true},
		{"a router with no serial", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			j, srv, _ := reviewedJob(t)
			srv.Exec = afterResetConsole(srv)
			want := "serial:REDACTED" // the serial routerConsole answers
			if !tc.serial {
				// What the preflight read, less the serial: a router with no
				// routerboard, as a CHR has none.
				job := mustActive(t, j)
				pf, ok := preflightOf(&job)
				if !ok || pf.Serial == "" {
					t.Fatalf("the preflight read serial %q (facts read %v), want one to take away", pf.Serial, ok)
				}
				pf.Serial = ""
				raw, err := json.Marshal(pf)
				if err != nil {
					t.Fatal(err)
				}
				job.Facts = raw
				if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
					t.Fatal(err)
				}
				want = "hostkey:" + srv.HostKeyFingerprint
			}
			for k, v := range map[string]string{
				"router.ssh_fingerprint":       "SHA256:before-the-reset",
				reconcile.SettingBoundRouterID: "serial:OTHER0000001",
			} {
				if err := j.cfg.Store.Settings.Set(ctx, k, v); err != nil {
					t.Fatal(err)
				}
			}
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForFinish(t, j, StateDone)
			for _, k := range []string{reconcile.SettingRouterID, reconcile.SettingBoundRouterID} {
				if got, _, _ := j.cfg.Store.Settings.Get(ctx, k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
		})
	}
}

func TestConfirmRecordsTheCredentialsTheJobRowHolds(t *testing.T) {
	// Step 8 reads the sealed column, never a field on the Job: that is what
	// makes a process resumed after a restart record exactly what the process
	// that generated them would have. Re-sealing a different set into the row
	// before the reset is the only way to tell the two apart from out here.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	job := mustActive(t, j)
	resealed, err := generateCreds()
	if err != nil {
		t.Fatal(err)
	}
	job.Creds = resealed
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	if pw, _, _ := j.cfg.Store.Settings.GetSecret(ctx, "router.password"); pw != resealed.ServicePassword {
		t.Error("step 8 recorded credentials other than the ones sealed in the job row")
	}
}

func TestRecordReconnectsTheServersOwnSession(t *testing.T) {
	// Step 8 hands the new credentials to settings and then tells the server
	// to pick them up, which is also what refreshes the syslog allow-list
	// (spec §4, Pollers and locks). A reconnect that fails does not undo a
	// take-over that worked: the credentials are stored either way.
	ctx := context.Background()
	for _, tc := range []struct{ name, err string }{{"it worked", ""}, {"it failed", "no route to host"}} {
		t.Run(tc.name, func(t *testing.T) {
			var reconnected atomic.Int64
			j, srv, _ := reviewedJobWith(t, func(c *Config) {
				c.Reconnect = func(context.Context) error {
					reconnected.Add(1)
					if tc.err != "" {
						return errors.New(tc.err)
					}
					return nil
				}
			})
			srv.Exec = afterResetConsole(srv)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForState(t, j, StateDone, 10*time.Second)
			if reconnected.Load() != 1 {
				t.Errorf("reconnected %d times, want once", reconnected.Load())
			}
			if _, ok, _ := j.cfg.Store.Versions.Current(ctx); !ok {
				t.Error("the version is recorded whatever the reconnect did")
			}
		})
	}
}

func TestWaitUsesTheGatewayWhenTheHostIsOnTheLan(t *testing.T) {
	// A host inside the managed network waits at the intent's gateway (its
	// own address may change at the next lease). This router answers no host
	// read, so its side is unknown, and an unknown side looks at the gateway
	// first (launch-safety spec T1). A host beside the router waits where the
	// wizard connected: TestWaitUsesTheWizardsAddressWhenAmberwallIsOutsideTheLan.
	ctx := context.Background()
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.HostIP = func(context.Context, *routeros.SSH, string) (string, error) { return "192.168.88.10", nil }
	})
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	got := j.dialedHostsForTest()
	if !slices.Contains(got, "192.168.88.1") || got[len(got)-1] != "192.168.88.1" {
		t.Errorf("dialled %v, want the wait to end up at the intent's gateway", got)
	}
}

func TestWaitUsesTheWizardsAddressWhenAmberwallIsOutsideTheLan(t *testing.T) {
	// The documented bench wiring: Amberwall sits beside the router on the WAN
	// side, keeps its address across the reset, and the router keeps the lease
	// it had (spike S3 saw exactly this).
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	onSide(t, j.cfg.Store, sideWAN)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	got := j.dialedHostsForTest()
	if got[len(got)-1] != srv.Addr {
		t.Errorf("dialled %v, want the wait to end up at the address the wizard connected to (%s)", got, srv.Addr)
	}
	if slices.Contains(got, "192.168.88.1") {
		t.Errorf("dialled %v: a WAN-side host must not wait at the LAN gateway it cannot reach", got)
	}
}

func TestALANComputerOnACustomSubnetIsLookedForAtTheGateway(t *testing.T) {
	// Launch-safety spec T1's failing-first test, "a LAN computer on
	// 10.10.0.0/24 is looked for at the gateway". Amberwall's computer is on
	// the router's own network, so after the reset the router is where the
	// settings put its own address: 10.10.0.1 when the range is kept,
	// 192.168.88.1 when the household moved the main network. Before T1 the
	// wait went to the address the wizard signed in to, because 10.10.0.50 is
	// outside the two networks the defaults build.
	for _, tc := range []struct {
		name    string
		moved   bool
		gateway string
	}{
		{"the range kept", false, "10.10.0.1"},
		{"the main network moved", true, "192.168.88.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, _, _ := hostSideConsole(t, customLAN)
			j, _ := testJobWith(t, takenOverFake(), srv, hostAt("10.10.0.50"))
			st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if tc.moved {
				putEdited(t, j, st, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
			}
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
			srv.Exec = afterResetConsole(srv)
			before := len(j.dialedHostsForTest())
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForFinish(t, j, StateDone)
			// The first dial is the reset's own, at the address the wizard
			// signed in to. Every dial after it looks for the router.
			got := j.dialedHostsForTest()[before:]
			if len(got) < 2 || got[0] != srv.Addr {
				t.Fatalf("dialled %v, want the reset at %s and then the router looked for", got, srv.Addr)
			}
			for _, host := range got[1:] {
				if host != tc.gateway {
					t.Errorf("after the reset dialled %q, want only the gateway %s (all: %v)", host, tc.gateway, got)
				}
			}
		})
	}
}

func TestTheDNSCheckFollowsTheSide(t *testing.T) {
	// Step 6 asks the router's own resolver from Amberwall's computer, which
	// works only from inside the network the take-over built (launch-safety
	// spec T1): from the router's own network, whatever its range, and never
	// from beside or beyond the router, whatever the computer's address. A
	// job whose side preflight could not read keeps the old guess, the two
	// networks the defaults build.
	t.Setenv("AW_PROBE_DNS", "")
	srv, _ := routerConsole(t)
	j, _ := testJob(t, takenOverFake(), srv)
	for _, tc := range []struct {
		name, side, hostIP string
		want               bool
	}{
		{"the LAN side, on a range of its own", sideLAN, "10.10.0.50", true},
		{"the LAN side, on the default range", sideLAN, "192.168.88.10", true},
		{"the WAN side, behind an upstream on 192.168.88.0/24", sideWAN, "192.168.88.20", false},
		{"the WAN side", sideWAN, "10.73.31.204", false},
		{"beyond another router, on 192.168.88.0/24", sideRouted, "192.168.88.20", false},
		{"a side never read, inside the default networks", "", "192.168.88.10", true},
		{"a side never read, outside them", "", "10.73.31.204", false},
	} {
		job := store.TakeoverJob{HostIP: tc.hostIP, Gateway: "192.168.88.1", Facts: sideFacts(t, tc.side)}
		if got := j.dnsCheckFor(&job) != nil; got != tc.want {
			t.Errorf("%s: DNS check = %v, want %v", tc.name, got, tc.want)
		}
	}
	// What turns the check off everywhere still does, on any side.
	lan := store.TakeoverJob{HostIP: "10.10.0.50", Gateway: "10.10.0.1", Facts: sideFacts(t, sideLAN)}
	t.Setenv("AW_PROBE_DNS", "off")
	if j.dnsCheckFor(&lan) != nil {
		t.Error("AW_PROBE_DNS=off must turn the DNS check off on the LAN side too")
	}
	t.Setenv("AW_PROBE_DNS", "")
	lan.Gateway = ""
	if j.dnsCheckFor(&lan) != nil {
		t.Error("a job with no gateway has no resolver to ask")
	}
}

func TestAWaitWithTwoAddressesFindsTheRouterAtTheSecond(t *testing.T) {
	// A side preflight could not read looks at the gateway, then where the
	// wizard found the router (launch-safety spec T1). Here nothing answers
	// at the gateway, so the router is found, and recorded, at the second.
	ctx := context.Background()
	shrinkReconnect(t, time.Second, 20*time.Millisecond)
	j, srv, _ := reviewedJobWith(t, silentAt("192.168.88.1"))
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	if host, _, _ := j.cfg.Store.Settings.Get(ctx, "router.host"); host != srv.Addr {
		t.Errorf("router.host = %q, want the second address, where the router answered (%s)", host, srv.Addr)
	}
}

func TestAWaitThatFindsNothingJoinsTheAddressesWithOr(t *testing.T) {
	// Task 7's deferred minor. The wait's sentence names both addresses it
	// asked, joined with " or ": one sentence about the household's router,
	// not a list of probes.
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	st := storeWithJob(t, StepWait, StateRunning)
	srv, _ := routerConsole(t)
	j, _ := testJobOn(t, st, afterResetFake(), srv, func(c *Config) { c.DialSSH = silentDial })
	job := jobIn(t, st)
	_, err := j.waitForRouter(ctx, &job)
	if err == nil {
		t.Fatal("the wait found a router where every dial was silent")
	}
	want := "did not answer at " + job.Gateway + " or " + job.RouterHost + " within"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("the wait said %q, want it to join both addresses with %q (%q)", err.Error(), " or ", want)
	}
}

func TestTheSyslogCheckMeasuresFromTheResetNotTheLastRowWrite(t *testing.T) {
	// Time passes during a take-over, and the job row's updated_at is
	// re-stamped by every step — including the one written a moment before
	// the check runs. Measured from there, a line that arrived while the
	// router was booting would read as "nothing has arrived yet" on every
	// healthy take-over.
	ctx := context.Background()
	var syslogAt atomic.Int64
	clock := advancingClock(time.Date(2026, 9, 4, 10, 15, 0, 0, time.UTC), time.Second)
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.Now = clock
		c.LastSyslogAt = func() time.Time {
			if v := syslogAt.Load(); v != 0 {
				return time.Unix(0, v)
			}
			return time.Time{}
		}
	})
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			syslogAt.Store(clock().UnixNano()) // the router's first line, right after the reset
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, j, StateDone, 10*time.Second)
	for _, p := range st.Messages {
		if p.Step == StepVerify && p.Status == "ok" && strings.Contains(p.Message, "log lines") {
			t.Errorf("verify warned %q, but a line arrived after the reset went out", p.Message)
		}
	}
	if syslogAt.Load() == 0 {
		t.Fatal("the reset never reached the router, so this proves nothing")
	}
}

func TestTheManagerReadsAsAFinishedApplyAfterATakeOver(t *testing.T) {
	// The take-over holds the apply lock, so GET /apply/current answers for it
	// too. Left as HoldApply found it, that answer would say an apply started
	// and never finished, for the rest of the process's life.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	waitUntil(t, 5*time.Second, "the apply lock is released",
		func() bool { return !j.cfg.Manager.ApplyState().Running })
	st := j.cfg.Manager.ApplyState()
	if st.Progress.Phase != "done" {
		t.Errorf("apply phase = %q, want done", st.Progress.Phase)
	}
	if st.Result == nil || !st.Result.OK {
		t.Errorf("apply result = %+v, want a successful one", st.Result)
	}
}

func TestARefusedResetLeavesTheRouterAsItWas(t *testing.T) {
	// RouterOS prints its refusals to stdout with a zero exit status (spike
	// S3), which is why the console's own words decide. Nothing was cleared,
	// so the recovery is "try again" and nothing else.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			// RouterOS's own shape for a refusal, printed to stdout with a
			// zero exit status (spike S3).
			return "bad parameter run-after-reset\n", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateFailed)
	job := lastJob(t, j)
	if Step(job.Step) != StepReset || job.Classification != string(ClassNothingChanged) {
		t.Errorf("job = step %s, classification %q; want the reset step and nothing-changed", job.Step, job.Classification)
	}
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); ok {
		t.Error("a take-over that never reset the router must not record a version")
	}
	// All but the backup's password (launch-safety spec T12): the copy it
	// locks is still on the router, and "Try again" uses that copy.
	creds := lastJob(t, j).Creds
	if creds.BackupPassword == "" {
		t.Error("a refused reset must keep the password of the backup a retry uses")
	}
	creds.BackupPassword = ""
	if !creds.Empty() {
		t.Error("a finished job must not keep the credentials it generated")
	}
	waitUntil(t, 5*time.Second, "the apply lock is released after a failure",
		func() bool { return !j.cfg.Manager.ApplyState().Running })
}

func TestADroppedConnectionIsHowAResetSucceeds(t *testing.T) {
	// The router reboots out from under the session, so the transport dying is
	// the signal the command was taken. Only the console answering back — a
	// refusal, which RouterOS prints with exit status 0 or 1 — means it was
	// not.
	//
	// RouterOS 7.24.1 ends the same console error with exit status 1 on some
	// runs (measured on the CHR rig, M5c Task 25), so one refusal here comes
	// through the real SSH.Exec from a router that ended it with 1.
	srv, _ := routerConsole(t)
	srv.Exec = func(string) (string, int) { return "bad parameter run-after-reset\r\n", 1 }
	_, refusedWithStatus1 := dialJobSSH(t, srv).Exec(context.Background(), ResetCommand)
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"the command returned", nil, true},
		{"the connection ended", io.EOF, true},
		{"the socket was closed", errors.New("use of closed network connection"), true},
		{"the peer reset it", errors.New("read: connection reset by peer"), true},
		{"no exit status arrived", errors.New("wait: remote command exited without exit status or exit signal"), true},
		{"the console refused it", &routeros.ScriptError{Cmd: ResetCommand,
			Output: "bad parameter run-after-reset", Marker: "bad parameter"}, false},
		{"the console refused it, and exited 1", refusedWithStatus1, false},
	} {
		if got := resetIssued(tc.err); got != tc.want {
			t.Errorf("%s: resetIssued = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestARouterThatNeverComesBackIsUnreachable(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down atomic.Bool
	var resumed atomic.Int64
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.Resume = func() { resumed.Add(1) }
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if down.Load() {
				return nil, errors.New("dial tcp: connect: no route to host")
			}
			return dial(ctx, sc)
		}
		c.RESTFingerprint = func(context.Context, string) (string, error) {
			if down.Load() {
				return "", errors.New("dial tcp: connect: no route to host")
			}
			return testRESTFingerprint, nil
		}
	})
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			down.Store(true) // the router goes away, exactly as a reset makes it
			return "", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, j, StateFailed, 10*time.Second)
	if st.Step != StepWait || st.Classification != ClassUnreachable {
		t.Errorf("job = step %s, classification %q; want the wait step and unreachable", st.Step, st.Classification)
	}
	if st.Error == "" {
		t.Error("the wizard needs something to show for a router that never came back")
	}
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); ok {
		t.Error("a take-over that never reached the router must not record a version")
	}
	if resumed.Load() != 1 {
		t.Errorf("resumed = %d, want the collectors resumed exactly once even though the take-over failed", resumed.Load())
	}
	// The reset went out, so the router may well be sitting there running the
	// new configuration with nobody watching. The sealed credentials are the
	// only ones that could still sign in to it.
	if lastJob(t, j).Creds.Empty() {
		t.Error("a take-over whose router never came back threw away the credentials a recovery needs")
	}
	waitUntil(t, 5*time.Second, "the apply lock is released after a failure",
		func() bool { return !j.cfg.Manager.ApplyState().Running })
}

// TestARenumberedRouterThatNeverComesBackSaysToUnplugTheCable is the cable's
// sentence where a household meets it: the settings move the computer's
// network off its address (customLAN's computer, the main network moved to
// 192.168.88.0/24), the computer keeps its old address, and step 5 waits out
// the whole window without hearing from the router. The failure says how the
// computer gets a new address, not how long Amberwall waited.
func TestARenumberedRouterThatNeverComesBackSaysToUnplugTheCable(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down atomic.Bool
	srv, _, _ := hostSideConsole(t, customLAN)
	j, _ := testJobWith(t, ax3Fake(), srv, func(c *Config) {
		hostAt("10.10.0.50")(c)
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if down.Load() {
				return nil, errors.New("dial tcp: connect: no route to host")
			}
			return dial(ctx, sc)
		}
		c.RESTFingerprint = func(context.Context, string) (string, error) {
			if down.Load() {
				return "", errors.New("dial tcp: connect: no route to host")
			}
			return testRESTFingerprint, nil
		}
	})
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	putEdited(t, j, started, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			down.Store(true)
			return "", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, j, StateFailed, 10*time.Second)
	const want = "The router may be fine: the computer running Amberwall still has its old address, 10.10.0.50, " +
		"which isn't on the router's new network. Unplug that computer's network cable for ten seconds, then plug " +
		"it back in, so that it gets a new address. Put the new address in .env as AW_BIND_ADDR, run docker compose " +
		"up -d, and open Amberwall at the new address. Then press Check again. If it still can't find the router, " +
		`the guide's "If the wizard stops" section has the next steps.`
	if st.Step != StepWait || st.Classification != ClassUnreachable || st.Error != want {
		t.Errorf("job = step %s, classification %q, error %q; want the wait step, unreachable, %q",
			st.Step, st.Classification, st.Error, want)
	}
}

// otherRouterAtSignIn is the shared fixture for P7's other router on the
// internet cable: the computer at 192.168.88.20 behind ether2 of a bridge, the
// router's internet configured on ether1 with no lease yet, and the main
// network on 192.168.88.0/24. The returned lease func puts the given address
// table on the router. The down flag makes both dial seams fail when set.
func otherRouterAtSignIn(t *testing.T, c routeros.Client, down *atomic.Bool) (*Job, *sshtest.Server, func() []string, func(string)) {
	t.Helper()
	srv, facts, ran := hostSideConsole(t, hostReads{addresses: lanOnlyAddresses,
		arp: hostARPRow("192.168.88.20", "02:AA:00:00:00:10", "bridge")})
	facts.setInterfaces(bridgedInterfaces)
	facts.setPrint(bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"),
		"0 D  mac-address=02:AA:00:00:00:10 interface=ether2 bridge=bridge on-interface=ether2\n")
	wanDownAtSignIn(facts)
	lease := swapAddresses(srv, lanOnlyAddresses)
	j, _ := testJobWith(t, c, srv, func(cfg *Config) {
		hostAt("192.168.88.20")(cfg)
		dial := cfg.DialSSH
		cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if down.Load() {
				return nil, errors.New("dial tcp: connect: no route to host")
			}
			return dial(ctx, sc)
		}
		cfg.RESTFingerprint = func(context.Context, string) (string, error) {
			if down.Load() {
				return "", errors.New("dial tcp: connect: no route to host")
			}
			return testRESTFingerprint, nil
		}
	})
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if host := hostOf(t, started); host.UpstreamSubnet != "" || host.Side != "lan" {
		t.Fatalf("host at Start = %+v, want side lan and no upstream at sign-in", host)
	}
	if started.Facts == nil || started.Facts.Internet.State == "connected" {
		t.Fatalf("internet at Start = %+v, want not connected", started.Facts)
	}
	putEdited(t, j, started, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
	return j, srv, ran, lease
}

// TestConfirmRefusesTheRangeTheOtherRouterTookAfterTheReview is P7, bench 2:
// the review passed with no upstream, and a lease that arrived since uses the
// main network's range. Confirm looks at the internet side again before the
// reset and refuses: the review's script comes off, the job stands down to
// configured, and the reset never goes out.
func TestConfirmRefusesTheRangeTheOtherRouterTookAfterTheReview(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down atomic.Bool
	j, _, ran, lease := otherRouterAtSignIn(t, ax3Fake(), &down)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("Review = %v, want the review to pass with no lease yet", err)
	}
	before := 0
	for _, cmd := range ran() {
		if cmd == removeFileCommand(ScriptName) {
			before++
		}
	}
	lease(clashingLease)
	err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false)
	refusedWith(t, "Confirm", err, intent.Problem{Path: "networks[main].subnet",
		Rule:    "network-overlaps-upstream",
		Message: "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too. Choose a different range."})
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateConfigured || st.Classification != ClassNothingChanged {
		t.Errorf("job = state %s, classification %q; want configured, nothing-changed", st.State, st.Classification)
	}
	after := 0
	for _, cmd := range ran() {
		if strings.Contains(cmd, "reset-configuration") {
			t.Errorf("the reset went out: %q", cmd)
		}
		if cmd == removeFileCommand(ScriptName) {
			after++
		}
	}
	if after != before+1 {
		t.Errorf("removing the set-up file ran %d times, want once more than before (%d)", after, before)
	}
}

// TestConfirmWithAKnownUpstreamReadsTheRouterNoFurther is P7's limit: when
// sign-in already saw the upstream, the review's check stands and Confirm
// does not dial the router to read its internet side again.
func TestConfirmWithAKnownUpstreamReadsTheRouterNoFurther(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down atomic.Bool
	srv, facts, _ := hostSideConsole(t, hostReads{addresses: bridgeLeaseAddresses,
		arp: hostARPRow("192.168.1.197", "02:AA:00:00:00:10", "bridge")})
	bridgeLeaseInternet(facts)
	facts.setPrint(bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"),
		"0 D  mac-address=02:AA:00:00:00:10 interface=ether2 bridge=bridge on-interface=ether2\n")
	j, _ := testJobWith(t, ax3Fake(), srv, func(c *Config) {
		hostAt("192.168.1.197")(c)
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if down.Load() {
				return nil, errors.New("dial tcp: connect: no route to host")
			}
			return dial(ctx, sc)
		}
		c.RESTFingerprint = func(context.Context, string) (string, error) {
			if down.Load() {
				return "", errors.New("dial tcp: connect: no route to host")
			}
			return testRESTFingerprint, nil
		}
	})
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if host := hostOf(t, started); host.UpstreamSubnet != "192.168.1.0/24" {
		t.Fatalf("host at Start = %+v, want the upstream 192.168.1.0/24", host)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	inner := srv.Exec
	var mu sync.Mutex
	var recorded []string
	recording := true
	srv.Exec = func(cmd string) (string, int) {
		mu.Lock()
		if recording {
			recorded = append(recorded, cmd)
			if strings.Contains(cmd, "reset-configuration") {
				recording = false
			}
		}
		mu.Unlock()
		if strings.Contains(cmd, "reset-configuration") {
			down.Store(true)
			return "", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateFailed, 10*time.Second)
	mu.Lock()
	cmds := append([]string(nil), recorded...)
	mu.Unlock()
	sawReset := false
	for _, cmd := range cmds {
		if strings.Contains(cmd, "reset-configuration") {
			sawReset = true
			continue
		}
		if strings.HasPrefix(cmd, "/ip/address ") {
			t.Errorf("Confirm read the router's addresses with a known upstream: %q", cmd)
		}
	}
	if !sawReset {
		t.Fatal("the reset never went out, so there was no window to read")
	}
}

// TestAConfirmAfterAReviewThatCouldNotLookLooksAgain is G1: when Review's
// look at Amberwall's computer failed in any read, the facts say so, and
// Confirm looks again before the reset even when sign-in knew the upstream.
// A review that kept what it had, or what it read without the port (B2),
// then cannot confirm settings the fresh look refuses.
func TestAConfirmAfterAReviewThatCouldNotLookLooksAgain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		failed    func(cmd string) bool
		atStart   bool
		addresses string
		want      intent.Problem
	}{
		{
			name:    "the port read failed at sign-in and at the review",
			failed:  func(cmd string) bool { return cmd == bridgeHostCommand+routeros.Quote("AA:BB:CC:DD:EE:30") },
			atStart: true,
			want:    amberwallsPort("ether3"),
		},
		{
			name:   "the address read failed at the review",
			failed: func(cmd string) bool { return cmd == addressCommand },
			addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n" +
				"1 D address=192.168.88.57/24 network=192.168.88.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
			want: intent.Problem{Path: "networks[main].subnet",
				Rule:    "network-overlaps-upstream",
				Message: "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too. Choose a different range."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
			var down, reset, failing atomic.Bool
			var addresses atomic.Value
			srv, _ := rereadConsole(t)
			inner := srv.Exec
			srv.Exec = func(cmd string) (string, int) {
				if failing.Load() && tc.failed(cmd) {
					return "", 1
				}
				if cmd == addressCommand {
					if a := addresses.Load(); a != nil {
						return a.(string), 0
					}
				}
				if strings.Contains(cmd, "reset-configuration") {
					reset.Store(true)
					down.Store(true)
					return "", 0
				}
				return inner(cmd)
			}
			j, _ := testJobWith(t, ax3Fake(), srv, func(c *Config) {
				hostAt("192.168.88.30")(c)
				dial := c.DialSSH
				c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
					if down.Load() {
						return nil, errors.New("dial tcp: connect: no route to host")
					}
					return dial(ctx, sc)
				}
				c.RESTFingerprint = func(context.Context, string) (string, error) {
					if down.Load() {
						return "", errors.New("dial tcp: connect: no route to host")
					}
					return testRESTFingerprint, nil
				}
			})
			if tc.atStart {
				failing.Store(true)
			}
			started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if tc.atStart {
				if host := hostOf(t, started); host.Side != "lan" ||
					host.UpstreamSubnet != "198.51.100.0/24" || host.Port != "" {
					t.Fatalf("host at Start = %+v, want side lan, upstream 198.51.100.0/24 and no port", host)
				}
				if err := moveInternetTo(t, j, "ether3"); err != nil {
					t.Fatalf("moveInternetTo(ether3) = %v, want it saved with no port known", err)
				}
			} else {
				putEdited(t, j, started, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
				failing.Store(true)
			}
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatal(err)
			}
			failing.Store(false)
			if tc.addresses != "" {
				addresses.Store(tc.addresses)
			}
			err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false)
			if err == nil {
				waitForState(t, j, StateFailed, 10*time.Second)
				t.Fatal("Confirm = nil, want the settings refused")
			}
			refusedWith(t, "Confirm", err, tc.want)
			st, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.State != StateConfigured {
				t.Errorf("state after Confirm = %s, want configured", st.State)
			}
			if reset.Load() {
				t.Error("the reset went out")
			}
		})
	}
}

// TestAWholeLookClearsTheMarkSoConfirmReadsNoFurther is G1's other half: a
// failed look at Review marks the facts, so Confirm looks again even when
// sign-in already knew the upstream. A Confirm whose own look fails leaves
// the job reviewed; when the read answers and a whole Review clears the mark,
// Confirm reads nothing further before the reset.
func TestAWholeLookClearsTheMarkSoConfirmReadsNoFurther(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down, failAddress atomic.Bool
	srv, facts, _ := hostSideConsole(t, hostReads{addresses: bridgeLeaseAddresses,
		arp: hostARPRow("192.168.1.197", "02:AA:00:00:00:10", "bridge")})
	bridgeLeaseInternet(facts)
	facts.setPrint(bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"),
		"0 D  mac-address=02:AA:00:00:00:10 interface=ether2 bridge=bridge on-interface=ether2\n")
	j, _ := testJobWith(t, ax3Fake(), srv, func(c *Config) {
		hostAt("192.168.1.197")(c)
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if down.Load() {
				return nil, errors.New("dial tcp: connect: no route to host")
			}
			return dial(ctx, sc)
		}
		c.RESTFingerprint = func(context.Context, string) (string, error) {
			if down.Load() {
				return "", errors.New("dial tcp: connect: no route to host")
			}
			return testRESTFingerprint, nil
		}
	})
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if host := hostOf(t, started); host.UpstreamSubnet != "192.168.1.0/24" {
		t.Fatalf("host at Start = %+v, want the upstream 192.168.1.0/24", host)
	}
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if failAddress.Load() && cmd == addressCommand {
			return "", 1
		}
		return inner(cmd)
	}
	// Review's look fails: the mark is set while the facts stay as they were.
	failAddress.Store(true)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("Review = %v, want the review to pass with the failed look recorded", err)
	}
	// Confirm's own look fails the same way: it stops and the job stays reviewed.
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err == nil {
		t.Fatal("Confirm = nil, want the failed look's error")
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateReviewed {
		t.Errorf("state after the failed Confirm look = %s, want reviewed", st.State)
	}
	// The read answers again, and a whole Review clears the mark.
	failAddress.Store(false)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("Review with the read answering = %v, want it to pass", err)
	}
	var mu sync.Mutex
	var recorded []string
	recording := true
	outer := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		mu.Lock()
		if recording {
			recorded = append(recorded, cmd)
			if strings.Contains(cmd, "reset-configuration") {
				recording = false
			}
		}
		mu.Unlock()
		if strings.Contains(cmd, "reset-configuration") {
			down.Store(true)
			return "", 0
		}
		return outer(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateFailed, 10*time.Second)
	mu.Lock()
	cmds := append([]string(nil), recorded...)
	mu.Unlock()
	sawReset := false
	for _, cmd := range cmds {
		if strings.Contains(cmd, "reset-configuration") {
			sawReset = true
			continue
		}
		if strings.HasPrefix(cmd, "/ip/address ") {
			t.Errorf("Confirm read the router's addresses after a whole Review cleared the mark: %q", cmd)
		}
	}
	if !sawReset {
		t.Fatal("the reset never went out, so there was no window to read")
	}
}

// TestAConfirmThatCannotReachTheRouterChangesNothing is P7's dial: Confirm's
// look at the internet side is a dial, and a router that cannot be reached
// leaves the job reviewed with nothing sent to the router.
func TestAConfirmThatCannotReachTheRouterChangesNothing(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down atomic.Bool
	j, _, ran, _ := otherRouterAtSignIn(t, ax3Fake(), &down)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false)
	if err == nil || errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("Confirm = %v, want a dial error rather than a refusal", err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateReviewed {
		t.Errorf("state after the failed dial = %s, want reviewed", st.State)
	}
	for _, cmd := range ran() {
		if strings.Contains(cmd, "reset-configuration") {
			t.Errorf("the reset went out: %q", cmd)
		}
	}
}

// TestAConfirmWhoseSecondLookFailsChangesNothing is C7: Confirm's second
// look at the router is its interface list, its addresses, its ARP table and
// its bridge host table, and a read that fails stops it before the reset: the
// reset never goes out and the job stays reviewed, so pressing Set up my
// router again works once the router answers.
func TestAConfirmWhoseSecondLookFailsChangesNothing(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		failed     func(cmd string) bool
		portUnread bool
	}{
		{"the interface read fails", func(cmd string) bool { return cmd == interfacePrintCmd }, false},
		{"the address read fails", func(cmd string) bool { return cmd == addressCommand }, false},
		{"the neighbour read fails", func(cmd string) bool { return strings.HasPrefix(cmd, arpCommand) }, false},
		{"the bridge port read fails", func(cmd string) bool { return strings.HasPrefix(cmd, bridgeHostCommand) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
			var down atomic.Bool
			j, srv, ran, lease := otherRouterAtSignIn(t, ax3Fake(), &down)
			if _, err := j.Review(ctx, "ajay", ""); err != nil {
				t.Fatalf("Review = %v, want the review to pass with no lease yet", err)
			}
			lease(clashingLease)
			inner := srv.Exec
			srv.Exec = func(cmd string) (string, int) {
				if tc.failed(cmd) {
					return "", 1
				}
				return inner(cmd)
			}
			err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false)
			if err == nil || errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("Confirm = %v, want the failed read rather than a refusal", err)
			}
			if tc.portUnread {
				if !errors.Is(err, errPortUnread) {
					t.Errorf("Confirm = %v, want it wrapped around errPortUnread", err)
				}
				var exit *routeros.ExitStatusError
				if !errors.As(err, &exit) {
					t.Errorf("Confirm = %v, want the router's exit status error preserved", err)
				}
			}
			st, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.State != StateReviewed {
				t.Errorf("state after the failed read = %s, want reviewed", st.State)
			}
			for _, cmd := range ran() {
				if strings.Contains(cmd, "reset-configuration") {
					t.Errorf("the reset went out: %q", cmd)
				}
			}
			srv.Exec = inner
			err = j.Confirm(ctx, "ajay", ConfirmPhrase, "", false)
			refusedWith(t, "Confirm", err, intent.Problem{Path: "networks[main].subnet",
				Rule:    "network-overlaps-upstream",
				Message: "Your other router already uses 192.168.88.0/24, so this router's networks can't use it too. Choose a different range."})
		})
	}
}

// TestAConfirmWhoseLookFindsTheComputerOnTheWifiAsksForTheTick is G2: Review
// read a wired computer, and Confirm's own look finds it on the router's
// Wi-Fi. The refusal comes after that look, with what the look read already
// on the row and the review's UpdatedAt kept, so the wizard can show the box
// and the review still expires on time. A second press with the tick starts
// the set-up.
func TestAConfirmWhoseLookFindsTheComputerOnTheWifiAsksForTheTick(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down, reset atomic.Bool
	j, srv, _, _ := otherRouterAtSignIn(t, ax3Fake(), &down)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("Review = %v, want the review to pass", err)
	}
	reviewedAt := mustActive(t, j).UpdatedAt
	j.cfg.Now = func() time.Time { return reviewedAt.Add(10 * time.Minute) }
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		switch {
		case strings.HasPrefix(cmd, wifiClientCommand):
			return "0 interface=wifi1 ssid=Attic mac-address=02:AA:00:00:00:10 uptime=5m signal=-60\r\n\r\n", 0
		case cmd == bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"):
			return "0 D  mac-address=02:AA:00:00:00:10 interface=wifi1 bridge=bridge on-interface=wifi1\n", 0
		case strings.Contains(cmd, "reset-configuration"):
			reset.Store(true)
			down.Store(true)
			return "", 0
		}
		return inner(cmd)
	}
	err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false)
	if !errors.Is(err, ErrWifiNotAcknowledged) {
		if err == nil {
			waitForState(t, j, StateFailed, 10*time.Second)
		}
		t.Fatalf("Confirm = %v, want ErrWifiNotAcknowledged", err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateReviewed {
		t.Errorf("state after the refusal = %s, want reviewed", st.State)
	}
	want := hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
		MAC: "02:AA:00:00:00:10", OnWifi: true, SSID: "Attic"}
	if host := hostOf(t, st); host != want {
		t.Errorf("host after the refusal = %+v, want %+v", host, want)
	}
	if warnings := factWarningsOf(t, st); !slices.Contains(warnings, privateWifiWarningOn("Attic")) {
		t.Errorf("warnings = %q, want %q", warnings, privateWifiWarningOn("Attic"))
	}
	if after := mustActive(t, j); !after.UpdatedAt.Equal(reviewedAt) {
		t.Errorf("UpdatedAt after the refusal = %v, want the review's %v", after.UpdatedAt, reviewedAt)
	}
	if reset.Load() {
		t.Error("the reset went out for a Confirm refused for the Wi-Fi tick")
	}
	if j.cfg.Manager.ApplyState().Running {
		t.Error("a refused Confirm must not leave the apply lock held")
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", true); err != nil {
		t.Fatalf("Confirm with the tick = %v, want the set-up to start", err)
	}
	waitForState(t, j, StateFailed, 10*time.Second)
	if !reset.Load() {
		t.Error("the reset never went out after the tick")
	}
	if !down.Load() {
		t.Error("the router should have stayed down")
	}
}

// TestAClashThatCutsTheRouterOffSaysToUnplugItsInternetCable is P7's ending:
// the router had no internet address at sign-in, another router on the cable
// uses the main network's range, and the reset leaves the router unreachable.
// The ending names the cable, and Check again still does while the router is
// down.
func TestAClashThatCutsTheRouterOffSaysToUnplugItsInternetCable(t *testing.T) {
	ctx := context.Background()
	shrinkReconnect(t, 100*time.Millisecond, 5*time.Millisecond)
	var down atomic.Bool
	j, srv, _, _ := otherRouterAtSignIn(t, ax3Fake(), &down)
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("Review = %v, want the review to pass with no lease yet", err)
	}
	inner := srv.Exec
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			down.Store(true)
			return "", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatalf("Confirm = %v, want the set-up to start", err)
	}
	const want = "The router may be fine: its internet cable may go to another router that uses the same addresses, " +
		"192.168.88.0/24, which cuts it off from the computer running Amberwall. A reset won't help while that " +
		"cable is in: the router's factory settings use the same addresses. Unplug the router's internet cable, " +
		"wait ten seconds, then press Check again. The guide's \"If the wizard stops\" section says how to choose " +
		"another range before you plug the cable back in."
	st := waitForState(t, j, StateFailed, 10*time.Second)
	if st.Step != StepWait || st.Classification != ClassUnreachable || !st.CutOff || st.Error != want {
		t.Errorf("job = step %s, classification %q, cutOff %v, error %q; want the wait step, unreachable, cut off, %q",
			st.Step, st.Classification, st.CutOff, st.Error, want)
	}
	got, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Error != want || !got.CutOff || got.Classification != ClassUnreachable {
		t.Errorf("Check again = classification %q, cutOff %v, error %q; want unreachable, cut off, %q",
			got.Classification, got.CutOff, got.Error, want)
	}
}

func TestASlowFirstProbeDoesNotEatTheWholeWait(t *testing.T) {
	// A router that accepts TCP before it speaks SSH or TLS — observed booting
	// CHR under QEMU — stalls a probe. Each probe is bounded on its own, so
	// the router that comes back at 62 s is still found; sharing one deadline
	// would spend the whole window on the first stall.
	ctx := context.Background()
	shrinkReconnect(t, 2*time.Second, 10*time.Millisecond)
	shrinkProbeTimeout(t, 50*time.Millisecond)
	var stalled atomic.Bool
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if sc.User == serviceUser && stalled.CompareAndSwap(false, true) {
				<-ctx.Done() // answers the connection, never the handshake
				return nil, ctx.Err()
			}
			return dial(ctx, sc)
		}
	})
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	if !stalled.Load() {
		t.Fatal("the stall never happened, so this proves nothing")
	}
}

func TestAFailedVerificationRecordsNothingAndKeepsTheCredentials(t *testing.T) {
	// A router that came back but is not healthy is "partial": the wizard
	// offers "Put back what you had" and "Try again". The set-up file goes,
	// because a retry uploads its own (launch-safety spec T3).
	ctx := context.Background()
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		f := takenOverFake()
		f.Tables["ip/dhcp-server"] = []routeros.Object{}
		c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) { return f, nil }
	})
	srv.Exec = afterResetConsole(srv)
	sealed := mustActive(t, j).Creds
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, j, StateFailed, 10*time.Second)
	if st.Step != StepVerify || st.Classification != ClassPartial {
		t.Errorf("job = step %s, classification %q; want the verify step and partial", st.Step, st.Classification)
	}
	if !strings.Contains(st.Error, "addresses are being handed out") {
		t.Errorf("error = %q, want the check that failed", st.Error)
	}
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); ok {
		t.Error("an unverified take-over must not become version 1")
	}
	if _, ok := srv.File(ScriptName); ok {
		t.Error("the set-up file must not stay on the router: a retry uploads its own")
	}
	// The router answered as amberwall with the generated password moments
	// ago, and the script set the generated admin password on the way past:
	// after a failure here the job row holds the only copy of either, and
	// "Put back what you had" and "Try again" both need one to sign in
	// (spec §4, Persistence, as amended).
	if got := lastJob(t, j).Creds; got.ServicePassword != sealed.ServicePassword ||
		got.SSHPrivateKeyPEM != sealed.SSHPrivateKeyPEM || got.AdminPassword != sealed.AdminPassword {
		t.Error("a take-over that failed after the reset threw away the only credentials that can still sign in")
	}
}

// TestALateRefusedLineEndsPartialAndNamesTheLine is a line the router refused
// at run time in the script's last stretch, after the line that switches its
// web service on. The router comes back, answers over the web and to
// Amberwall's key, and passes every check it used to, but its admin user is
// still on and its log names line 97. The take-over ends partial with that
// line, as an earlier refusal does, and the set-up file comes off the router.
func TestALateRefusedLineEndsPartialAndNamesTheLine(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	adminWasOn(t, j.cfg.Store)
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		switch cmd {
		case adminCommand:
			return adminStillOn, 0
		case criticalLogCommand:
			return stoppedAtLine97, 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassPartial || st.Step != StepVerify {
		t.Fatalf("the take-over ended %q at %s (%q), want partial at verify", st.Classification, st.Step, st.Error)
	}
	if !strings.HasPrefix(st.Error, "The router stopped part-way through: ") || !strings.HasSuffix(st.Error, refusedAt97) {
		t.Errorf("error = %q, want the line the router refused", st.Error)
	}
	if _, ok := srv.File(ScriptName); ok {
		t.Error("the set-up file must come off the router once its log has been read")
	}
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); ok {
		t.Error("a take-over whose router stopped part-way must not become version 1")
	}
}

func TestTheAuditRunsLastAndCannotFailTheTakeOver(t *testing.T) {
	// The router is set up and recorded by the time the audit runs; a
	// hardening check that cannot read the router is worth saying so about and
	// nothing more.
	ctx := context.Background()
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.Audit = func(context.Context) (string, error) { return "", errors.New("the router did not answer") }
	})
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone) // the audit's event follows the done row
	steps := stepsSeen(drain(j))
	if steps[StepRecord] != "ok" || steps[StepAudit] != "failed" {
		t.Errorf("record = %q, audit = %q; want a recorded take-over and a failed audit", steps[StepRecord], steps[StepAudit])
	}
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); !ok {
		t.Error("the version is recorded before the audit runs, so it survives one that fails")
	}
}

func TestTheAuditStepIsSkippedWhenThereIsNoAudit(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJobWith(t, func(c *Config) { c.Audit = nil })
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone) // the audit's event follows the done row
	if got := stepsSeen(drain(j))[StepAudit]; got != "skipped" {
		t.Errorf("audit = %q, want skipped", got)
	}
}

func TestAbandonRefusesWhileTheSetUpIsRunning(t *testing.T) {
	// Past the reset there is nothing to abandon: the router has been cleared,
	// and closing the record here would leave a configured router with no
	// version and no way back. "Put back what you had" is the recovery, and it
	// is offered from the finished job.
	ctx := context.Background()
	j, _, _ := reviewedJob(t)
	// The row as the reset left it, without racing a job that finishes in
	// microseconds: what Abandon reads is the row, and this is what it says
	// from the reset onwards.
	job := mustActive(t, j)
	job.State, job.Step = string(StateRunning), string(StepWait)
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := j.Abandon(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Fatalf("Abandon while running = %v, want ErrWrongState", err)
	}
	if State(lastJob(t, j).State) != StateRunning {
		t.Error("a refused Abandon must leave the set-up running")
	}
}

func TestAbandonDropsTheCredentialsNothingWillEverUse(t *testing.T) {
	// The other side of the rule a failed take-over relies on: a set-up
	// stopped before the reset leaves credentials the router never heard, so
	// they are kept nowhere.
	ctx := context.Background()
	j, _, _ := reviewedJob(t)
	if mustActive(t, j).Creds.Empty() {
		t.Fatal("a reviewed job should be holding the credentials it generated")
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	if !lastJob(t, j).Creds.Empty() {
		t.Error("an abandoned set-up kept a password for a router that never heard it")
	}
}

func TestCredentialsAreKeptOnlyWhileTheyAreTheLastWayIn(t *testing.T) {
	// Spec §4's Persistence rule, whole. The sealed set is kept exactly where
	// it is still the only thing that can sign in to the router, and dropped
	// everywhere else — including the row the classification alone cannot see:
	// a job that recorded its version and then failed has already handed those
	// credentials to settings, so the copy on the job row is a second place a
	// live router password lives for no reason at all.
	for _, tc := range []struct {
		name string
		job  store.TakeoverJob
		want bool
	}{
		{"a take-over that worked", store.TakeoverJob{State: string(StateDone)}, false},
		{"a set-up the user stopped", store.TakeoverJob{State: string(StateAbandoned)}, false},
		{"a router put back", store.TakeoverJob{State: string(StateRestored)}, false},
		{"a reset that never went out", store.TakeoverJob{
			State: string(StateFailed), Classification: string(ClassNothingChanged)}, false},
		{"a take-over that failed after the reset", store.TakeoverJob{
			State: string(StateFailed), Classification: string(ClassPartial)}, true},
		{"a failure after the version was recorded", store.TakeoverJob{
			State: string(StateFailed), Classification: string(ClassPartial), VersionID: 7}, false},
	} {
		if got := keepsCredentials(&tc.job); got != tc.want {
			t.Errorf("%s: keepsCredentials = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestTheBackupsPasswordIsKeptUntilSettingsHoldIt is launch-safety spec T12's
// half of the same rule. The password that locks the copy left on the router
// stays on a job that failed before step 8, whatever the classification:
// "Try again" reuses the copy, and that attempt's step 8 keeps the password
// the job carried over. From step 8 on, settings hold it, and a restored
// job's copy has been put back.
func TestTheBackupsPasswordIsKeptUntilSettingsHoldIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		job  store.TakeoverJob
		want bool
	}{
		{"a take-over that worked", store.TakeoverJob{State: string(StateDone), VersionID: 7}, false},
		{"a router put back", store.TakeoverJob{State: string(StateRestored)}, false},
		{"a reset that never went out", store.TakeoverJob{
			State: string(StateFailed), Classification: string(ClassNothingChanged)}, true},
		{"a take-over that failed after the reset", store.TakeoverJob{
			State: string(StateFailed), Classification: string(ClassPartial)}, true},
		{"a failure after the version was recorded", store.TakeoverJob{
			State: string(StateFailed), Classification: string(ClassPartial), VersionID: 7}, false},
	} {
		if got := keepsBackupPassword(&tc.job); got != tc.want {
			t.Errorf("%s: keepsBackupPassword = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAbandonTakesTheSetUpScriptOffTheRouter(t *testing.T) {
	// Review uploads the script to dry-run it, and the file holds the
	// generated admin password, the service user's password, every Wi-Fi
	// passphrase and the WireGuard private key in clear text. A user who
	// stops here goes on using this router, and step 7 — the only other place
	// the file is removed — is never going to run for this job.
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	if _, ok := srv.File(ScriptName); !ok {
		t.Fatal("review should have uploaded the set-up script")
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.File(ScriptName); ok {
		t.Error("stopping a set-up must not leave the script and its secrets on the router")
	}
}

func TestAbandonStillEndsTheSetUpWhenTheScriptCannotBeRemoved(t *testing.T) {
	// The tidy-up is best effort and nothing more: a router that has gone
	// quiet must not be able to keep a set-up the user has stopped open, nor
	// hold the request that stopped it for longer than one probe.
	ctx := context.Background()
	shrinkProbeTimeout(t, 50*time.Millisecond)
	j, srv, _ := reviewedJob(t)
	srv.Exec = blackholeConsole(t, routerConsoleExec(srv), func(cmd string) bool {
		return strings.HasPrefix(cmd, fileRemovePrefix)
	})
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	if got := lastJob(t, j).State; State(got) != StateAbandoned {
		t.Fatalf("state = %q, want abandoned: the tidy-up must never block the state change", got)
	}
}

// TestAbandonRefusesOnceAnEarlierAttemptClearedTheRouter is A1. "Try again"
// on a take-over that failed after the reset stands the job back up as
// reviewed, on a router that attempt already cleared. Stopping it then would
// throw away the sign-in the retry armed, the credentials Review sealed and
// the password that locks the copy of the old settings, and with them every
// way back. So Abandon refuses, Status says why, and a process that
// restarted in between reads the same answer from the row.
func TestAbandonRefusesOnceAnEarlierAttemptClearedTheRouter(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := failedTakeover(t)
	srv.Exec = routerConsoleExec(srv) // the console answers normally again
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", ""); err != nil {
		t.Fatal(err)
	}
	before := mustActive(t, j)
	if State(before.State) != StateReviewed {
		t.Fatalf("state = %q, want reviewed after the retry", before.State)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.RouterCleared {
		t.Fatal("Status must say the router was cleared, so the wizard offers no Stop this set-up")
	}
	if err := j.Abandon(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Fatalf("Abandon = %v, want ErrWrongState", err)
	}
	after := mustActive(t, j)
	if State(after.State) != StateReviewed {
		t.Errorf("state = %q, want the retried set-up still reviewed", after.State)
	}
	// Compared, never printed.
	if after.Creds.Empty() || after.Creds != before.Creds {
		t.Error("a refused Abandon must keep the sealed credentials as they were")
	}
	if len(messagesOf(&after)) != len(messagesOf(&before)) {
		t.Error("a refused Abandon must write nothing to the progress list")
	}
	if _, ok := srv.File(ScriptName); !ok {
		t.Error("a refused Abandon must leave the set-up file the next reset runs")
	}
	if _, held := j.signIn(); !held {
		t.Error("a refused Abandon must keep the sign-in the retry armed")
	}
	// Amberwall restarted between Try again and Set up my router: the new
	// process holds nothing in memory, and reads the same answer from the row.
	j2, _ := testJobOn(t, j.cfg.Store, takenOverFake(), srv, nil)
	st2, err := j2.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.RouterCleared {
		t.Error("after a restart, Status must still say the router was cleared")
	}
	if err := j2.Abandon(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Errorf("Abandon after a restart = %v, want ErrWrongState", err)
	}
	if State(mustActive(t, j2).State) != StateReviewed {
		t.Error("a refused Abandon after a restart must leave the set-up reviewed")
	}
}

// TestAbandonStillStopsARetryWhoseResetWasRefused is A1's other side. A
// reset the router refused cleared nothing, so "Try again" after it is a
// set-up whose router is exactly as the household left it, and Stop this
// set-up still ends it.
func TestAbandonStillStopsARetryWhoseResetWasRefused(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	inner := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			// RouterOS's own shape for a refusal, printed to stdout with a
			// zero exit status (spike S3).
			return "bad parameter run-after-reset\n", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	if was := waitForFinish(t, j, StateFailed); was.Classification != ClassNothingChanged {
		t.Fatalf("classification = %q, want nothing-changed", was.Classification)
	}
	srv.Exec = routerConsoleExec(srv)
	// finish dropped the password the user typed, so the retry is given it.
	if _, err := j.Recover(ctx, "ajay", currentID(t, j), "retry", "pw"); err != nil {
		t.Fatal(err)
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateReviewed || st.RouterCleared {
		t.Fatalf("status = %s, routerCleared %v; want reviewed, and not cleared", st.State, st.RouterCleared)
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatalf("Abandon = %v, want the set-up stopped", err)
	}
	if got := lastJob(t, j); State(got.State) != StateAbandoned || !got.Creds.Empty() {
		t.Errorf("state = %q, credentials kept %v; want abandoned, with none kept", got.State, !got.Creds.Empty())
	}
}

func TestRecordRefusesWithoutTheSealedCredentials(t *testing.T) {
	// Nothing can be handed to settings that the job does not have, and
	// recording an empty password would lock Amberwall out of the router it
	// just set up.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, takenOverFake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	job := mustActive(t, j)
	job.Rendered = []byte("{}")
	c := &conn{client: takenOverFake(), ssh: dialJobSSH(t, srv), host: srv.Addr}
	if err := j.record(ctx, "ajay", c, &job, reconcile.ProbeResult{OK: true}); err == nil {
		t.Fatal("record with no sealed credentials = nil, want an error")
	}
	if _, ok, _ := j.cfg.Store.Versions.Current(ctx); ok {
		t.Error("nothing may be recorded without the credentials the router was given")
	}
}

func TestDefaultRESTFingerprintLearnsTheRoutersCertificate(t *testing.T) {
	// The reset regenerates the certificate, so there is nothing left to
	// compare against and the job learns it fresh (trust on first use) and
	// pins it. This is the one test that really speaks TLS; everywhere else
	// the seam is stubbed.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	fp, err := DefaultRESTFingerprint(context.Background(), strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	if want := routeros.Fingerprint(srv.Certificate()); fp != want {
		t.Errorf("fingerprint = %q, want the certificate the router presented (%q)", fp, want)
	}
}

func TestTargetsFollowTheSide(t *testing.T) {
	// Where the router is looked for after the reset follows the side of the
	// router Amberwall's computer is on (launch-safety spec T1): on its own
	// network, at the gateway the settings give it, whatever the computer's
	// address; beside or beyond it, at the address the wizard signed in to,
	// even when the computer's address is inside the networks the defaults
	// build. A side preflight could not read tries both, the gateway first.
	// Both addresses come off the job row, not off this process's own wizard
	// session: the session goes when the job ends and goes with the process on
	// a restart, while the router stays where the user typed.
	j := &Job{}
	for _, tc := range []struct {
		name, side, hostIP, routerHost, gateway string
		want                                    []string
		wantRestore                             string
	}{
		{"the LAN side, the main network moved", sideLAN, "10.10.0.50", "10.10.0.1", "192.168.88.1",
			[]string{"192.168.88.1"}, "10.10.0.1"},
		{"the LAN side, the range kept", sideLAN, "10.10.0.50", "10.10.0.1", "10.10.0.1",
			[]string{"10.10.0.1"}, "10.10.0.1"},
		{"the WAN side, behind an upstream on 192.168.88.0/24", sideWAN, "192.168.88.20", "192.168.88.30", "192.168.88.1",
			[]string{"192.168.88.30"}, "192.168.88.30"},
		{"beyond another router", sideRouted, "203.0.113.7", "198.51.100.2", "192.168.88.1",
			[]string{"198.51.100.2"}, "198.51.100.2"},
		{"a side never read", "", "10.73.31.204", "10.73.31.114", "192.168.88.1",
			[]string{"192.168.88.1", "10.73.31.114"}, "10.73.31.114"},
		{"a side never read, inside the default networks", "", "192.168.88.10", "10.73.31.114", "192.168.88.1",
			[]string{"192.168.88.1", "10.73.31.114"}, "10.73.31.114"},
		{"a side never read, one address twice", "", "192.168.88.10", "192.168.88.1", "192.168.88.1",
			[]string{"192.168.88.1"}, "192.168.88.1"},
		{"a side never read, a row with no address of its own", "", "10.73.31.204", "", "192.168.88.1",
			[]string{"192.168.88.1"}, "192.168.88.1"},
	} {
		job := store.TakeoverJob{HostIP: tc.hostIP, RouterHost: tc.routerHost, Gateway: tc.gateway,
			Facts: sideFacts(t, tc.side)}
		if got := j.targets(&job); !slices.Equal(got, tc.want) {
			t.Errorf("%s: targets = %q, want %q", tc.name, got, tc.want)
		}
		// A restore is the other way round wherever the two differ: the
		// gateway is where the *new* configuration would have put the router,
		// and a restore has just replaced that configuration. The side does
		// not change that.
		if got := restoreTarget(&job); got != tc.wantRestore {
			t.Errorf("%s: restore target = %q, want %q", tc.name, got, tc.wantRestore)
		}
	}
}

func TestAJobStillFinishesWhenTheRouterStopsAnsweringAfterTheReset(t *testing.T) {
	// A router that goes quiet without closing the connection is the failure
	// that strands a goroutine: SSH.ExecRaw comes back only when the session
	// ends or its context is done, and steps 7 and 8 read the router over SSH.
	// A read with no bound on it would leave the job's own goroutine parked
	// there for ever — the apply lock never let go, the row still "running",
	// and serve's shutdown waiting on a wait group that can never fall to
	// zero.
	ctx := context.Background()
	shrinkProbeTimeout(t, 100*time.Millisecond)
	j, srv, _ := reviewedJob(t)
	srv.Exec = blackholeConsole(t, afterResetConsole(srv), func(cmd string) bool {
		return strings.HasPrefix(cmd, fileRemovePrefix) ||
			(strings.HasPrefix(cmd, exportCommand) && !strings.Contains(cmd, "file="))
	})
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	// The take-over itself worked: every step that decides that ran before
	// these two, and neither a file that would not go nor an export that never
	// arrived fails a take-over. What matters here is that the job ends at
	// all, and that finish let the apply lock go.
	st := waitForFinish(t, j, StateDone)
	if steps := stepsSeen(st.Messages); steps[StepCleanup] != "failed" {
		t.Errorf("step %s = %q, want failed: the file could not be removed", StepCleanup, steps[StepCleanup])
	}
}

// TestTheTakeOverLogsNoExportOutput is S5 of the launch-safety spec. Step 8's
// export read logged ExecRaw's error, masked, and that error holds whatever
// the router printed before the failure: here half an export, cut off inside
// a quoted passphrase, which the masker left half in clear. The line names
// the kind of failure only.
func TestTheTakeOverLogsNoExportOutput(t *testing.T) {
	ctx := context.Background()
	log := captureLog(t)
	j, srv, _ := reviewedJob(t)
	console := afterResetConsole(srv)
	srv.Exec = func(cmd string) (string, int) {
		if cmd == exportCommand {
			return "/interface wifi security\nadd name=aw-home passphrase=\"two words", 1
		}
		return console(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	var lines []string
	for _, l := range strings.Split(log.String(), "\n") {
		if strings.Contains(l, `msg="could not read the router's own configuration after the take-over"`) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("%d lines about the export, want one: %q", len(lines), log.String())
	}
	if want := `reason="the router ended the export with status 1"`; !strings.Contains(lines[0], want) {
		t.Errorf("the line is %q, want %s in it", lines[0], want)
	}
	for _, part := range []string{"two words", "words", `"two`, "passphrase", "aw-home", "/interface"} {
		if strings.Contains(lines[0], part) {
			t.Errorf("the line holds %q, from what the router printed: %q", part, lines[0])
		}
	}
}

// internetOnEther2 is a router the take-over configured whose internet
// address is on ether2 as well, so verify's check of the internet port passes
// for settings that moved the internet there.
func internetOnEther2() *routeros.Fake {
	f := takenOverFake()
	f.Tables["ip/address"] = append(f.Tables["ip/address"],
		routeros.Object{".id": "*a2", "interface": "ether2", "address": "203.0.113.20/24"})
	return f
}

// cableIn records in the latest job's preflight facts that the finder found
// the internet cable in port, with Amberwall's computer on the router's own
// side, and keeps every other fact.
func cableIn(t *testing.T, st *store.Store, port string) {
	t.Helper()
	job := jobIn(t, st)
	pf, _ := preflightOf(&job)
	pf.Internet.Port, pf.Host.Side = port, sideLAN
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

// movedTakeover is a reviewed take-over whose household picked pick for the
// internet while the cable was found in ether1: the settings as the wizard
// sends them, with pick and ether1 on no network. edit, when set, changes
// them further. Both go into the store after Review, as saveUnchecked writes.
func movedTakeover(t *testing.T, pick string, edit func(*intent.Document)) *Job {
	t.Helper()
	srv, _ := routerConsole(t)
	// The computer is on the router's own side, inside the main network, so
	// Confirm's second look keeps the side lan and the move to pick is allowed.
	j, st := testJobWith(t, internetOnEther2(), srv, hostAt("192.168.88.20"))
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if _, err := j.Review(context.Background(), "ajay", ""); err != nil {
		t.Fatal(err)
	}
	saveUnchecked(t, j, func(d *intent.Document) {
		d.WAN.Interface = pick
		for i := range d.Networks {
			d.Networks[i].Ports = slices.DeleteFunc(d.Networks[i].Ports,
				func(p string) bool { return p == pick || p == "ether1" })
		}
		if edit != nil {
			edit(d)
		}
	})
	cableIn(t, st, "ether1")
	srv.Exec = afterResetConsole(srv)
	return j
}

// offeredPorts is the main network's ports in the change the take-over
// parked, read through the manager as the review reads it; nil when it
// parked none.
func offeredPorts(t *testing.T, j *Job) []string {
	t.Helper()
	d, ok, err := j.cfg.Manager.Draft(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return nil
	}
	doc, err := intent.Load([]byte(d.Intent))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range doc.Networks {
		if n.Kind == "main" {
			return n.Ports
		}
	}
	t.Fatalf("the parked change has no main network: %s", d.Intent)
	return nil
}

// TestATakeoverThatMovedTheInternetOffersTheOldPortBack: the household picked
// ether2 for the internet while the cable was in ether1, so ether1 joined no
// network during the set-up. Once the set-up sees the internet on ether2, it
// parks a change that adds ether1 to the main network, for the household to
// review and apply. The internet left in ether1 parks nothing.
func TestATakeoverThatMovedTheInternetOffersTheOldPortBack(t *testing.T) {
	for _, c := range []struct {
		name string
		pick string
		want []string // the main network's ports in the parked change; nil for none
	}{
		{"the internet moved to ether2", "ether2", []string{"ether3", "ether4", "ether5", "ether1"}},
		{"the internet left in ether1", "ether1", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			j := movedTakeover(t, c.pick, nil)
			if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
				t.Fatal(err)
			}
			waitForFinish(t, j, StateDone)
			if got := offeredPorts(t, j); !slices.Equal(got, c.want) {
				t.Errorf("the parked change's main ports = %q, want %q", got, c.want)
			}
		})
	}
}

// TestAResumedTakeoverStillOffersTheOldPort: a job resumed after step 8
// recorded its version skips the record, and still parks the change that
// adds the cable's old port back, since the process may have stopped before
// it did.
func TestAResumedTakeoverStillOffersTheOldPort(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepAudit, StateRunning)
	job := jobIn(t, st)
	doc, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	// storeWithJob's router has two ports: with the internet moved to ether2,
	// ether2 leaves 'Home', and ether1 waits on no network.
	doc.WAN.Interface, doc.Networks[0].Ports = "ether2", []string{}
	if job.Intent, err = doc.CanonicalJSON(); err != nil {
		t.Fatal(err)
	}
	v, err := st.Versions.Create(ctx, store.NewVersion{At: time.Now(), User: "ajay",
		Source: "takeover", State: "applied", Guard: "reset", Summary: []string{"Set up from scratch"},
		Intent: job.Intent, Rendered: job.Rendered, Ops: []byte("[]"), Probe: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	job.VersionID = v.ID
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	cableIn(t, st, "ether1")
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j, _ := testJobOn(t, st, internetOnEther2(), srv, nil)
	j.Resume(ctx)
	got := waitForFinish(t, j, StateDone)
	if !slices.ContainsFunc(got.Messages, func(m Progress) bool {
		return m.Step == StepRecord && m.Status == "ok" && strings.HasPrefix(m.Message, "already saved")
	}) {
		t.Errorf("messages = %+v, want the record step to say the change was already saved", got.Messages)
	}
	if ports := offeredPorts(t, j); !slices.Equal(ports, []string{"ether1"}) {
		t.Errorf("the parked change's main ports = %q, want [ether1]", ports)
	}
}

// TestTheOldPortOfferNeverFailsTheTakeover: an offer the manager refuses,
// here because the recorded settings already break a rule, is logged, and the
// take-over still ends done, recorded and audited, with nothing parked.
func TestTheOldPortOfferNeverFailsTheTakeover(t *testing.T) {
	ctx := context.Background()
	logs := captureLog(t)
	j := movedTakeover(t, "ether2", func(d *intent.Document) { d.Networks[1].DHCP.LeaseTime = "" })
	// Sign-in saw the router's upstream, so Confirm's internet-side look does
	// not run, and the invalid settings meet the rules only at the offer.
	job := mustActive(t, j)
	pf, _ := preflightOf(&job)
	pf.Host.UpstreamSubnet = "192.168.1.0/24"
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := j.cfg.Store.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	steps := stepsSeen(waitForFinish(t, j, StateDone).Messages)
	if steps[StepRecord] != "ok" || steps[StepAudit] != "ok" {
		t.Errorf("record = %q, audit = %q; want both ok", steps[StepRecord], steps[StepAudit])
	}
	if ports := offeredPorts(t, j); ports != nil {
		t.Errorf("a refused offer parked a change, main ports %q", ports)
	}
	var lines []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, `msg="could not offer the old internet port back"`) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("%d lines about the offer, want one: %q", len(lines), logs.String())
	}
	for _, want := range []string{"level=WARN", "port=ether1", "err="} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("the line is %q, want %s in it", lines[0], want)
		}
	}
}

// homeLAN is a router whose own network is 192.168.88.0/24, at 192.168.88.1,
// with its internet port on 198.51.100.0/24.
const homeLAN = "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
	"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"

// arpFor is the router's ARP answer for a computer at ip by mac, on its own
// network's bridge.
func arpFor(ip, mac string) string {
	return "0 DC address=" + ip + " mac-address=" + mac + " interface=bridge published=no status=reachable vrf=main\r\n\r\n"
}

// sessionAt is a router that reports the service user's session from ip.
func sessionAt(ip string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return ip, nil }
}

// relearnedTakeover runs a take-over to the end on a router whose own
// network holds Amberwall's computer at 192.168.88.20 by the MAC address mac,
// on the router's Wi-Fi when wifi is a registration-table answer for it. The
// finder found the internet cable in ether1. Once the router is back, it
// reports the service user's session as session does, and answers the ARP
// read from back. edit, when set, changes the settings after Review, as
// saveUnchecked writes.
func relearnedTakeover(t *testing.T, mac, wifi string, session func(context.Context) (string, error), back hostReads,
	edit func(*intent.Document)) (*Job, Status) {
	t.Helper()
	ctx := context.Background()
	srv, _, _ := hostSideConsole(t, hostReads{addresses: homeLAN, arp: arpFor("192.168.88.20", mac), wifi: wifi})
	j, st := testJobWith(t, internetOnEther2(), srv, func(c *Config) {
		c.HostIP = func(ctx context.Context, _ *routeros.SSH, user string) (string, error) {
			if user == serviceUser {
				return session(ctx)
			}
			return "192.168.88.20", nil
		}
	})
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		saveUnchecked(t, j, edit)
	}
	cableIn(t, st, "ether1")
	srv.Exec = withHostReads(afterResetConsole(srv), back)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", wifi != ""); err != nil {
		t.Fatal(err)
	}
	return j, waitForFinish(t, j, StateDone)
}

// offeredDevice is the device "amberwall" in the change the take-over
// parked, read through the manager as the review reads it, and whether it
// parked one.
func offeredDevice(t *testing.T, j *Job) (intent.Device, bool) {
	t.Helper()
	d, ok, err := j.cfg.Manager.Draft(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return intent.Device{}, false
	}
	doc, err := intent.Load([]byte(d.Intent))
	if err != nil {
		t.Fatal(err)
	}
	dev := doc.Device(intent.AmberwallDevice)
	if dev == nil {
		t.Fatalf("the parked change has no device %q: %s", intent.AmberwallDevice, d.Intent)
	}
	return *dev, true
}

// TestTheTakeOverOffersToFollowAmberwallsComputer: once the take-over has
// recorded its version, it reads Amberwall's computer again over the new
// settings, and when its address or its MAC address is not what the
// take-over recorded, it parks the change that moves the device "amberwall"
// with it, for the household to review and apply. A computer on the router's
// Wi-Fi by a private address had no device, because its address changes on
// the new Wi-Fi network; it is reserved by its new one, which stays the same
// on this network unless the computer is set to rotate it.
func TestTheTakeOverOffersToFollowAmberwallsComputer(t *testing.T) {
	private := "0 interface=wifi1 ssid=MyHome mac-address=02:00:5E:00:53:20 uptime=1h2m3s signal=-52\r\n\r\n"
	for _, c := range []struct {
		name       string
		mac, wifi  string // the computer when the wizard read it
		ip, newMAC string // the computer once the router is back
		want       *intent.Device
	}{
		{"a new address", "AA:BB:CC:DD:EE:20", "", "192.168.88.21", "AA:BB:CC:DD:EE:20",
			&intent.Device{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:20", ReservedIP: "192.168.88.21"}},
		{"a new MAC address", "AA:BB:CC:DD:EE:20", "", "192.168.88.20", "AA:BB:CC:DD:EE:21",
			&intent.Device{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:21", ReservedIP: "192.168.88.20"}},
		{"both", "AA:BB:CC:DD:EE:20", "", "192.168.88.21", "AA:BB:CC:DD:EE:21",
			&intent.Device{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:21", ReservedIP: "192.168.88.21"}},
		{"neither", "AA:BB:CC:DD:EE:20", "", "192.168.88.20", "AA:BB:CC:DD:EE:20", nil},
		{"a private Wi-Fi address, new on the new Wi-Fi", "02:00:5E:00:53:20", private, "192.168.88.21", "02:00:5E:00:53:21",
			&intent.Device{Key: "amberwall", Name: "Amberwall", MAC: "02:00:5E:00:53:21", ReservedIP: "192.168.88.21"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			j, _ := relearnedTakeover(t, c.mac, c.wifi, sessionAt(c.ip), hostReads{arp: arpFor(c.ip, c.newMAC)}, nil)
			got, parked := offeredDevice(t, j)
			switch {
			case c.want == nil && parked:
				t.Errorf("the take-over parked a change with %+v, want none", got)
			case c.want != nil && (!parked || got != *c.want):
				t.Errorf("the parked change's device = %+v (parked %v), want %+v", got, parked, *c.want)
			}
		})
	}
}

// TestTheOfferForAmberwallsComputerNeverFailsTheTakeover: a read that fails,
// a router that stops answering it, an address that is not one, and an offer
// the manager refuses (here because the recorded settings already break a
// rule) are each logged, and the take-over still ends done, recorded and
// audited, with nothing parked.
func TestTheOfferForAmberwallsComputerNeverFailsTheTakeover(t *testing.T) {
	const unread, refused = "could not read Amberwall's own address again after the set-up",
		"could not offer the change for Amberwall's own address"
	moved := hostReads{arp: arpFor("192.168.88.21", "AA:BB:CC:DD:EE:21")}
	for _, c := range []struct {
		name    string
		session func(context.Context) (string, error)
		back    hostReads
		edit    func(*intent.Document)
		msg     string
		attrs   []string
	}{
		{"the address can't be read", func(context.Context) (string, error) {
			return "", errors.New("the router lists no ssh session")
		}, moved, nil, unread, []string{`err="the router lists no ssh session"`}},
		{"the router stops answering", func(ctx context.Context) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		}, moved, nil, unread, []string{"err="}},
		{"the ARP read fails", sessionAt("192.168.88.21"),
			hostReads{arp: moved.arp, failing: true}, nil, unread, []string{"err="}},
		{"an address that is not one", sessionAt("not-an-address"), moved, nil, unread, []string{"err="}},
		{"a change the manager refuses", sessionAt("192.168.88.21"), moved,
			func(d *intent.Document) { d.Networks[1].DHCP.LeaseTime = "" }, refused,
			[]string{"address=192.168.88.21", "mac=AA:BB:CC:DD:EE:21", "err="}},
	} {
		t.Run(c.name, func(t *testing.T) {
			shrinkProbeTimeout(t, 100*time.Millisecond)
			logs := captureLog(t)
			j, st := relearnedTakeover(t, "AA:BB:CC:DD:EE:20", "", c.session, c.back, c.edit)
			steps := stepsSeen(st.Messages)
			if steps[StepRecord] != "ok" || steps[StepAudit] != "ok" {
				t.Errorf("record = %q, audit = %q; want both ok", steps[StepRecord], steps[StepAudit])
			}
			if got, parked := offeredDevice(t, j); parked {
				t.Errorf("the take-over parked a change with %+v, want none", got)
			}
			var lines []string
			for _, l := range strings.Split(logs.String(), "\n") {
				if strings.Contains(l, `msg="`+c.msg+`"`) {
					lines = append(lines, l)
				}
			}
			if len(lines) != 1 {
				t.Fatalf("%d lines saying %q, want one: %q", len(lines), c.msg, logs.String())
			}
			for _, want := range append([]string{"level=WARN"}, c.attrs...) {
				if !strings.Contains(lines[0], want) {
					t.Errorf("the line is %q, want %s in it", lines[0], want)
				}
			}
		})
	}
}

// TestAComputerTheARPTableDoesNotNameLosesOnlyItsReservation: when the
// router's ARP table has no row for Amberwall's new address, the computer's
// MAC address is unknown, and an address can't be reserved without one: the
// parked change keeps the device "amberwall" and clears only its
// reservation, as an address the main network can't reserve does.
func TestAComputerTheARPTableDoesNotNameLosesOnlyItsReservation(t *testing.T) {
	j, _ := relearnedTakeover(t, "AA:BB:CC:DD:EE:20", "", sessionAt("192.168.88.21"),
		hostReads{arp: arpFor("192.168.88.99", "AA:BB:CC:DD:EE:21")}, nil)
	want := intent.Device{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:20"}
	if got, parked := offeredDevice(t, j); !parked || got != want {
		t.Errorf("the parked change's device = %+v (parked %v), want %+v", got, parked, want)
	}
}

// TestTheTwoOffersLandInOneChange: a take-over that moved the internet off
// the cable's port, and whose computer came back at another address, parks
// one change that holds both: the old port on the main network, and the
// device "amberwall" at the computer's new address.
func TestTheTwoOffersLandInOneChange(t *testing.T) {
	j, _ := relearnedTakeover(t, "AA:BB:CC:DD:EE:20", "", sessionAt("192.168.88.21"),
		hostReads{arp: arpFor("192.168.88.21", "AA:BB:CC:DD:EE:20")}, func(d *intent.Document) {
			d.WAN.Interface = "ether2"
			for i := range d.Networks {
				d.Networks[i].Ports = slices.DeleteFunc(d.Networks[i].Ports,
					func(p string) bool { return p == "ether2" || p == "ether1" })
			}
		})
	if got, want := offeredPorts(t, j), []string{"ether3", "ether4", "ether5", "ether1"}; !slices.Equal(got, want) {
		t.Errorf("the parked change's main ports = %q, want %q", got, want)
	}
	want := intent.Device{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:20", ReservedIP: "192.168.88.21"}
	if got, parked := offeredDevice(t, j); !parked || got != want {
		t.Errorf("the parked change's device = %+v (parked %v), want %+v", got, parked, want)
	}
}
