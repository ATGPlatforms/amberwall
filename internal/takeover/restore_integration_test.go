//go:build integration

// Reset and restore, on freshly booted CHRs (M5c spec §3.9, §6.4): the
// settings Amberwall keeps when it disconnects come back on a router that
// has been reset to its factory settings.
//
// It is make integration-restore's, in two halves, because the reset between
// them is the rig's own. The target runs the first half on a freshly booted
// CHR, boots a fresh CHR in its place (make chr-stop, then make chr-start),
// and runs the second half on that. Neither half runs a reset command; the
// only resets on the router are the ones the take-over job itself runs. The
// halves share one store, which the first half makes at
// $AW_CHR_RESTORE_STORE and the second takes away.
//
// Disconnect is routerManager.Disconnect, in cmd/amberwalld, which this
// package cannot call. What it leaves in the store is two writes, and the
// first half makes those two itself, in the same order:
// reconcile.KeepRestoreVersion, then deleting every router.* setting. The
// rest of Disconnect stops the pollers and ends the trust episodes, and none
// of that outlives the process.

package takeover

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The change the first half applies after its take-over, and the second half
// reads back from the router the restore set up: one local name.
const (
	restoreProbeName    = "restore-probe.lab"
	restoreProbeAddress = "192.168.88.60"
)

// restoreCHR is the CHR under each half. It is freshCHR without the skip:
// make integration-restore runs nothing but these two, and a half that
// skipped would let the target pass with nothing restored. Each half checks
// for itself that the CHR serves no REST, as only a freshly booted one does.
func restoreCHR() *chrRig {
	return &chrRig{
		ssh:      chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
		rest:     chrEnv("AW_CHR_HOST", "127.0.0.1:8443"),
		password: chrEnv("AW_CHR_PASSWORD", "chr-ci-password"),
	}
}

// restoreStore is the directory the two halves keep their store in, between
// two go test runs and two CHRs.
func restoreStore() string { return chrEnv("AW_CHR_RESTORE_STORE", "/tmp/aw-chr-restore") }

// openRestoreStore opens the halves' store, with emptyStore's key.
func openRestoreStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), restoreStore(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// takeOver reviews and confirms the job's take-over, with the settings it
// holds, and waits for it to finish.
func takeOver(ctx context.Context, t *testing.T, j *Job) {
	t.Helper()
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
	if err := j.Confirm(ctx, "ci", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForJobState(t, j, StateDone, 8*time.Minute)
}

// TestRestoreIntegrationBeforeTheReset is the first half. It takes over a
// freshly booted CHR with chr-ci.yaml, applies one change, and disconnects,
// which keeps the version the router runs for a restore.
func TestRestoreIntegrationBeforeTheReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	rig := restoreCHR()
	if restFingerprintOf(t, rig) != "" {
		t.Fatal("the CHR serves REST, so it is not a freshly booted one")
	}
	if err := os.RemoveAll(restoreStore()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(restoreStore(), 0o700); err != nil {
		t.Fatal(err)
	}
	st := openRestoreStore(t)
	j, m := chrJobIn(st, rig)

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
	if status.Restore != nil {
		t.Fatalf("a store with no saved settings offers a restore: %+v", status.Restore)
	}
	if _, err := j.PutIntent(ctx, "ci", string(mustRead(t, chrIntent))); err != nil {
		t.Fatal(err)
	}
	takeOver(ctx, t, j)
	// The first pin (M5c spec §3.8): the job asked the router's shell which
	// certificate its web service serves before the service password went
	// out, and pinned that one.
	if pin, presented := settingFrom(t, st, "router.rest_fingerprint"), restFingerprintOf(t, rig); pin == "" || pin != presented {
		t.Fatalf("the take-over pinned %q, and the router presents %q", pin, presented)
	}
	takenOver, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}

	doc, _, err := m.CurrentDocForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc.DNS.LocalRecords = append(doc.DNS.LocalRecords,
		intent.LocalRecord{Name: restoreProbeName, Address: restoreProbeAddress})
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ci", string(y)); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	// Five minutes: the apply's safe-mode session is the service user's first
	// console session, which RouterOS greets with its licence prompt (see
	// TestTakeoverIntegrationRebootMidApply).
	deadline := time.Now().Add(5 * time.Minute)
	for m.ApplyState().Running || m.ApplyState().Result == nil {
		if time.Now().After(deadline) {
			t.Fatal("the change was still being applied after 5m0s")
		}
		time.Sleep(time.Second)
	}
	if res := m.ApplyState().Result; !res.OK {
		t.Fatalf("applying the change failed: %s", res.Error)
	}
	applied, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if applied.ID == takenOver.ID {
		t.Fatalf("the change recorded no version of its own: %s", describeVersion(applied))
	}

	if err := reconcile.KeepRestoreVersion(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.DeletePrefix(ctx, "router."); err != nil {
		t.Fatal(err)
	}
	if got, want := settingFrom(t, st, reconcile.SettingRestoreVersion), strconv.FormatInt(applied.ID, 10); got != want {
		t.Fatalf("%s = %q after the disconnect, want %s", reconcile.SettingRestoreVersion, got, want)
	}
	t.Logf("kept version %d for the second half in %s", applied.ID, restoreStore())
}

// TestRestoreIntegrationAfterTheReset is the second half, on the CHR booted
// fresh since the first. The take-over's first screen offers the settings
// the first half kept, "Restore your saved settings" makes them the job's,
// and the take-over sets the router up with them: the first half's change is
// on the router, the offer is gone, and this computer's management address
// is the preflight's, not the saved one.
func TestRestoreIntegrationAfterTheReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if _, err := os.Stat(restoreStore()); err != nil {
		t.Fatalf("no store from the first half (%v): make integration-restore runs both halves, "+
			"with a freshly booted CHR under each", err)
	}
	rig := restoreCHR()
	t.Cleanup(func() { _ = os.RemoveAll(restoreStore()) })
	st := openRestoreStore(t)
	kept := settingFrom(t, st, reconcile.SettingRestoreVersion)
	if kept == "" {
		t.Fatalf("the first half kept no version in %s", restoreStore())
	}
	// A factory-fresh RouterOS serves no REST (Task 14b). One that does is
	// still the router the first half took over.
	if restFingerprintOf(t, rig) != "" {
		t.Fatal("the CHR serves REST, so it was not booted fresh after the first half")
	}
	j, _ := chrJobIn(st, rig)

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
	if status.Restore == nil || strconv.FormatInt(status.Restore.Version, 10) != kept {
		t.Fatalf("the first screen offers %+v; want version %s", status.Restore, kept)
	}
	restored, err := j.RestoreSaved(ctx, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if restored.State != StateConfigured || len(restored.Problems) != 0 {
		t.Fatalf("restoring the saved settings = %q with problems %+v; want configured, with none",
			restored.State, restored.Problems)
	}
	takeOver(ctx, t, j)

	c := chrClientAs(t, rig, serviceUser, secretFrom(t, st, "router.password"))
	rows, err := c.Print(ctx, "ip/dns/static", &routeros.PrintOptions{
		PropList: []string{"name", "address", "comment"}, Query: []string{"name=" + restoreProbeName}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["address"] != restoreProbeAddress || !strings.HasPrefix(rows[0]["comment"], "aw:dns:local:") {
		t.Fatalf("the router's %s = %v; want the first half's change, %s", restoreProbeName, rows, restoreProbeAddress)
	}
	if v, ok, err := st.Settings.Get(ctx, reconcile.SettingRestoreVersion); err != nil || ok {
		t.Errorf("%s = %q after the take-over (%v); a completed take-over withdraws the offer",
			reconcile.SettingRestoreVersion, v, err)
	}

	// The restore takes this computer's management settings from the
	// preflight. The computer is beside the router on 10.0.2.0/24, a private
	// network that holds the router's internet address too, so the router
	// lets in the whole of it (launch-safety spec T4). chr-ci.yaml, which the
	// first half took the router over with, says 10.0.2.0/24 as well, so
	// TestRestoreTakesTheManagementSettingsFromTheSide is what tells the two
	// apart.
	v, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"10.0.2.0/24"}; !slices.Equal(doc.Security.ManagementSources, want) {
		t.Errorf("the restored settings' management sources = %v, want %v", doc.Security.ManagementSources, want)
	}
	rows, err = c.Print(ctx, "ip/service", &routeros.PrintOptions{Query: []string{"name=www-ssl"}})
	if err != nil {
		t.Fatalf("reading www-ssl: %v", err)
	}
	// With reverse-proxy off, as the take-over leaves it, RouterOS 7.24.1
	// lists each open connection to www-ssl as a dynamic row of the same name
	// (measured on this rig). The service is the one row that is not dynamic,
	// the row the live reader keeps (render.Menu.SkipFlags).
	var svc []routeros.Object
	for _, row := range rows {
		if row["dynamic"] != "true" {
			svc = append(svc, row)
		}
	}
	if len(svc) != 1 {
		t.Fatalf("www-ssl reads as %d rows that are not dynamic, want 1: %v", len(svc), rows)
	}
	// RouterOS 7.24.1 prints the address list as available-from
	// (render.Menu.RESTAlias); address is its older name.
	from, ok := svc[0]["available-from"]
	if !ok {
		from = svc[0]["address"]
	}
	// The main network, then the upstream network, which holds the computer,
	// so its own address isn't listed again (render's managementAddresses).
	if want := "192.168.88.0/24,10.0.2.0/24"; from != want {
		t.Errorf("www-ssl answers %q, want %q", from, want)
	}
}
