package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestAdoptConvergedRouterRecordsVersionOne(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	res, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Managed || res.Version == 0 {
		t.Fatalf("adopt = %+v (a converged router adopts straight to version 1)", res)
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current = %v %v", ok, err)
	}
	if v.ID != res.Version || v.Source != "adopt" || v.State != "applied" {
		t.Fatalf("version = %+v", v)
	}
	if string(v.Ops) != "[]" {
		t.Errorf("an adoption has no op log, got %s", v.Ops)
	}
	if v.LiveHash == "" {
		t.Error("a version must record the live hash it was taken at")
	}
	managed, _, _ := st.Settings.Get(ctx, "router.managed")
	current, _, _ := st.Settings.Get(ctx, "router.current_version")
	if managed != "1" || current == "" {
		t.Errorf("settings: managed=%q current=%q", managed, current)
	}
	// the ARP poller's WAN-side fallback (M1 carry-forward, spec §12) tracks
	// whatever the current version's intent says the WAN interface is.
	if wan, _, _ := st.Settings.Get(ctx, "router.wan_interface"); wan != "ether1" {
		t.Errorf("router.wan_interface = %q, want ether1 (the fixture's wan.interface)", wan)
	}
	// the adopt request's render parameters are persisted for later renders
	host, _, _ := st.Settings.Get(ctx, "render.host_ip")
	if host != "192.168.88.10" {
		t.Errorf("render.host_ip = %q", host)
	}
	if _, ok, _ := st.Settings.GetSecret(ctx, "render.admin_password"); !ok {
		t.Error("adoption must generate and store an admin password it will never send")
	}
	// a versions event reaches the SSE layer
	select {
	case ev := <-m.Events():
		if ev.Name != "versions" {
			t.Errorf("event = %+v", ev)
		}
	default:
		t.Error("adoption must publish a versions event")
	}
}

func TestRecordTakeoverWritesVersionOneAndEverythingTheRouterNeeds(t *testing.T) {
	// internal/takeover's step 8. It cannot go through recordVersion: that one
	// reads the live export through this Manager's own client, which is still
	// pointed at credentials the reset has just thrown away.
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	v, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{
		Doc: doc, Set: set, Export: "/system identity set name=amberwall-router",
		Host: "10.73.31.114", HostIP: "10.73.31.204", WANInterface: doc.WAN.Interface,
		CertName: "aw-rest", SSHKeyFile: "amberwall.pub",
		ServicePassword: "service-password", AdminPassword: "admin-password",
		SSHPrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n",
		RESTFingerprint:  "aa11", SSHFingerprint: "bb22",
		Probe: ProbeResult{OK: true, Checks: []ProbeCheck{{Name: "Wi-Fi is switched on", OK: true}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Source != "takeover" || v.State != "applied" || v.Guard != "reset" {
		t.Fatalf("version = source %q state %q guard %q (spec §4 step 8, deviation 5)", v.Source, v.State, v.Guard)
	}
	if len(v.Summary) == 0 {
		t.Error("the version needs a summary the history can show")
	}
	current, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok || current.ID != v.ID {
		t.Fatalf("current = %v %v %d", ok, err, current.ID)
	}
	if current.Export == "" {
		t.Error("the version records the configuration the router ended up with")
	}
	if !strings.Contains(string(current.Probe), "Wi-Fi") {
		t.Errorf("probe = %s, want the verification that passed", current.Probe)
	}
	for k, want := range map[string]string{
		SettingManaged: "1", SettingWANInterface: "ether1", SettingHostIP: "10.73.31.204",
		SettingCertName: "aw-rest", SettingSSHKeyFile: "amberwall.pub",
		"router.host": "10.73.31.114", "router.user": "amberwall",
		"router.rest_fingerprint": "aa11", "router.ssh_fingerprint": "bb22",
	} {
		if got, _, _ := st.Settings.Get(ctx, k); got != want {
			t.Errorf("setting %s = %q, want %q", k, got, want)
		}
	}
	if got, _, _ := st.Settings.Get(ctx, SettingCurrentVersion); got != strconv.FormatInt(v.ID, 10) {
		t.Errorf("%s = %q, want %d", SettingCurrentVersion, got, v.ID)
	}
	// The three secrets, sealed. router.ssh_key is the one cmd/amberwalld's
	// dialSSH reads: without it the safe-mode guard can never open, so every
	// later apply would be unguardable.
	for _, k := range []string{SettingRouterPassword, SettingAdminPassword, "router.ssh_key"} {
		got, ok, err := st.Settings.GetSecret(ctx, k)
		if err != nil || !ok || got == "" {
			t.Errorf("secret %s was not stored (%v %v)", k, ok, err)
		}
		if raw, _, _ := st.Settings.Get(ctx, k); raw == got {
			t.Errorf("secret %s is readable without the key", k)
		}
	}
	select {
	case ev := <-m.Events():
		if ev.Name != "versions" {
			t.Errorf("event = %+v", ev)
		}
	default:
		t.Error("a take-over must publish the same versions event every other commit publishes")
	}
}

// TestRecordTakeoverKeepsTheBackupsPasswordSealed is launch-safety spec T12:
// the password the take-over locked the before-Amberwall backup with is kept
// sealed, as render.backup_password. A record with none is a retry whose
// first run kept it already, for the copy still on the router, so the one
// kept stays.
func TestRecordTakeoverKeepsTheBackupsPasswordSealed(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc), BackupPassword: "the-backup-one"}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Settings.GetSecret(ctx, "render.backup_password")
	if err != nil || !ok || got != "the-backup-one" {
		t.Fatalf("render.backup_password = %q (%v %v), want the record's", got, ok, err)
	}
	if raw, _, _ := st.Settings.Get(ctx, "render.backup_password"); strings.Contains(raw, "the-backup-one") {
		t.Error("render.backup_password is readable without the key")
	}
	if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc)}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.Settings.GetSecret(ctx, "render.backup_password"); got != "the-backup-one" {
		t.Errorf("render.backup_password = %q after a record with none, want the one kept", got)
	}
}

// TestRecordTakeoverForgetsThePreviousCertificate is the Router screen's
// "Previously …" once a take-over pins the router afresh (M5c §3.6): the
// certificate the last confirmed change replaced is no longer the one
// before the take-over's pins, and both settings go.
func TestRecordTakeoverForgetsThePreviousCertificate(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	for k, val := range map[string]string{
		"router.previous_rest_fingerprint":   "aa00",
		"router.rest_fingerprint_changed_at": "2026-09-01T10:00:00Z",
	} {
		if err := st.Settings.Set(ctx, k, val); err != nil {
			t.Fatal(err)
		}
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc), RESTFingerprint: "aa11"}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"router.previous_rest_fingerprint", "router.rest_fingerprint_changed_at"} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || ok {
			t.Errorf("%s = %q ok=%v err=%v after the take-over, want it gone", k, v, ok, err)
		}
	}
}

func TestAdoptDivergedRouterReturnsAConvergePlanAndParksADraft(t *testing.T) {
	ctx := context.Background()
	// the router runs the fixture; the operator adopts with a longer lease time
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Networks[0].DHCP.LeaseTime = "12h"
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	m, st := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	req := adoptRequest(t, "hap-ax3-home.yaml")
	req.Intent = string(yaml)
	res, err := m.Adopt(ctx, "ajay", req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Managed || res.Version != 0 {
		t.Fatalf("a diverged router must not become managed until an apply: %+v", res)
	}
	if res.Preview == nil || res.Preview.OpCount == 0 || res.Preview.LiveHash == "" {
		t.Fatalf("preview = %+v", res.Preview)
	}
	if len(res.Preview.Lines) != len(res.Preview.Ops) {
		t.Errorf("every op needs a plain-language line: %d lines for %d ops", len(res.Preview.Lines), len(res.Preview.Ops))
	}
	if managed, _, _ := st.Settings.Get(ctx, "router.managed"); managed == "1" {
		t.Error("router.managed must stay unset until a version exists")
	}
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok || d.Source != "adopt-converge" {
		t.Fatalf("draft = %+v %v %v", d, ok, err)
	}
}

// TestAdoptWhenAlreadyManagedReturnsErrAlreadyManaged is I4 (whole-branch
// review): re-posting adopt against an already-managed router used to
// re-run render → read → diff with Previous = nil — and because a write-only
// property is never compared without a previous rendered set (changedProps),
// an intent that differs only in a passphrase/WireGuard key/PPPoE password
// produces an empty plan, so the re-post could install a new current version
// claiming values the router was never actually given, with no preview and
// no apply. Adopt must refuse outright once the router is already managed.
func TestAdoptWhenAlreadyManagedReturnsErrAlreadyManaged(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	res, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml"))
	if err != nil || !res.Managed {
		t.Fatalf("first adopt = %+v %v, want it to become managed", res, err)
	}
	before, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml")); !errors.Is(err, ErrAlreadyManaged) {
		t.Fatalf("second adopt = %v, want ErrAlreadyManaged", err)
	}
	// no second version, no side effects from the refused attempt
	after, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != before.ID {
		t.Fatalf("a refused re-adopt must not change the current version: before=%d after=%d", before.ID, after.ID)
	}
	list, err := st.Versions.List(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("a refused re-adopt must not record a spurious history row: %d versions", len(list))
	}
}

// TestAVersionThatBecomesCurrentNamesTheWAN: recordVersion is the one place
// a version becomes current — Adopt's straight-to-applied path and
// finishApply's success path both funnel through it — so it is also the one
// place the live runner can learn the WAN's name: the runner the Connect or
// start launched is already polling when Adopt records the first version
// (ManagerConfig.WANInterfaceSet, which cmd/amberwalld wires to the runner).
func TestAVersionThatBecomesCurrentNamesTheWAN(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	var named []string
	m.cfg.WANInterfaceSet = func(name string) { named = append(named, name) }
	if _, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml")); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(named, []string{"ether1"}) {
		t.Fatalf("WANInterfaceSet = %v, want [ether1]", named)
	}
	got, _, err := st.Settings.Get(ctx, SettingWANInterface)
	if err != nil || got != "ether1" {
		t.Fatalf("router.wan_interface = %q %v, want ether1", got, err)
	}
}

// TestAVersionThatDoesNotApplyNamesNothing: the hook rides the write of
// router.wan_interface, which only a version that became current performs —
// an aborted version must neither write the setting nor call the hook.
func TestAVersionThatDoesNotApplyNamesNothing(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	var named []string
	m.cfg.WANInterfaceSet = func(name string) { named = append(named, name) }
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, err := m.recordVersion(ctx, versionInput{user: "ajay", source: "network",
		state: "aborted", doc: doc, set: mustRender(t, doc),
		summary: []string{"never applied"}}); err != nil {
		t.Fatal(err)
	}
	if len(named) != 0 {
		t.Fatalf("WANInterfaceSet = %v, want nothing: an aborted version names no WAN", named)
	}
	if v, ok, err := st.Settings.Get(ctx, SettingWANInterface); err != nil || ok {
		t.Fatalf("router.wan_interface = %q %v %v, want it unset", v, ok, err)
	}
}

func TestAdoptRejectsAnInvalidIntent(t *testing.T) {
	m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	req := adoptRequest(t, "hap-ax3-home.yaml")
	req.Intent = strings.Replace(req.Intent, "passphrase: ", "passphrase: x # ", 1)
	_, err := m.Adopt(context.Background(), "ajay", req)
	if err == nil {
		t.Fatal("an invalid intent must be refused before anything is written")
	}
	// The API maps ErrInvalidIntent to 400 (Task 7 fix round 1); Adopt must
	// hand that sentinel through untouched, not just any error.
	if !errors.Is(err, ErrInvalidIntent) {
		t.Errorf("error = %v, want it to wrap ErrInvalidIntent", err)
	}
}

// TestLoadIntentWrapsErrInvalidIntent covers the doors' parse failure: text
// that never parses as YAML must satisfy errors.Is(err, ErrInvalidIntent)
// (the API's reconcileError needs the sentinel, not just a non-nil error).
// Text that parses but breaks the rules is Adopt's to refuse, with every
// problem (TestAdoptRefusesEveryProblemCheckFinds, whose last row is the
// too-short passphrase this test used to hold).
func TestLoadIntentWrapsErrInvalidIntent(t *testing.T) {
	t.Run("unparseable YAML", func(t *testing.T) {
		m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
		_, err := m.Adopt(context.Background(), "ajay", AdoptRequest{Intent: "schemaVersion: 1\nwan: [unterminated\n", HostIP: "192.168.88.10"})
		if err == nil {
			t.Fatal("garbage YAML must be refused")
		}
		if !errors.Is(err, ErrInvalidIntent) {
			t.Errorf("error = %v, want it to wrap ErrInvalidIntent", err)
		}
	})
}

func TestDraftLifecycleRedactsSecrets(t *testing.T) {
	ctx := context.Background()
	set := renderFixture(t, "hap-ax3-home.yaml")
	m, st := testManager(t, fakeFromSet(t, set))
	if _, ok, err := m.Draft(ctx); ok || err != nil {
		t.Fatalf("empty draft = %v %v", ok, err)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Wifi.SSIDs[0].Passphrase = "a-secret-passphrase"
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	info, err := m.PutDraft(ctx, "ajay", string(yaml))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(info.Intent, "a-secret-passphrase") {
		t.Fatal("the draft view must never echo a passphrase back")
	}
	if !strings.Contains(info.Intent, "ssids") {
		t.Errorf("the draft view must still be the document: %q", info.Intent)
	}
	// but what is stored round-trips exactly
	stored, _, err := st.Drafts.Get(ctx)
	if err != nil || !strings.Contains(string(stored.Intent), "a-secret-passphrase") {
		t.Fatal("the stored draft must keep the real passphrase")
	}
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := m.Draft(ctx); ok {
		t.Error("draft survived deletion")
	}
}

// TestPutDraftAndDeleteDraftAreBlockedWhileAnApplyIsRunning is I3
// (whole-branch review): StartApply snapshots the draft at build time, so
// anything written to — or discarded from — the draft while that apply is
// still running is unrelated to it. Before this fix a second tab or another
// household member's phone could silently overwrite (or throw away) an edit
// that finishApply's success branch was about to delete anyway; gating every
// draft-mutating entry point on ApplyState().Running makes "the draft is
// frozen while an apply runs" the actual, enforced rule rather than a race.
func TestPutDraftAndDeleteDraftAreBlockedWhileAnApplyIsRunning(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	m.newGuard = func(GuardKind, int64) Guard { return &blockingGuard{release: release} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !m.ApplyState().Running && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !m.ApplyState().Running {
		t.Fatal("the apply never started")
	}

	if _, err := m.PutDraft(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml").Intent); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("PutDraft during an apply = %v, want ErrApplyInProgress", err)
	}
	if err := m.DeleteDraft(ctx); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("DeleteDraft during an apply = %v, want ErrApplyInProgress", err)
	}

	close(release)
	waitForApply(t, m)
	// once the apply has finished, both are ordinary again
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatalf("DeleteDraft after the apply finished = %v, want nil", err)
	}
}

func TestShowRouterOSAndExportAreMasked(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	if _, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml")); err != nil {
		t.Fatal(err)
	}
	script, err := m.Rendered(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "/interface/wifi/security") {
		t.Fatalf("rendered script looks wrong: %.200q", script)
	}
	for _, secret := range []string{"aw-test-password", "admin-test-password", "wifi-test-pass"} {
		if strings.Contains(script, secret) {
			t.Errorf("Show RouterOS leaked %q", secret)
		}
	}
	if !strings.Contains(script, "passphrase=••••••••") {
		t.Error("masked values must be visibly masked, not removed")
	}
	// The export a version stores is masked by default and revealed on
	// demand. Adopt's own version carries no export (testManager configures
	// no SSH, so liveExport short-circuits to ""), so seed a second version
	// directly through the store with a distinctive secret in its export and
	// make it current — this is what actually exercises the masking, unlike
	// asserting an empty string never contains "hunter2".
	doc := loadDoc(t, "hap-ax3-home.yaml")
	intentJSON, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	const rawExport = "/interface/wifi/security set [find] passphrase=hunter2-export\n"
	ev, err := st.Versions.Create(ctx, store.NewVersion{
		At: time.Now(), User: "ajay", Source: "network", State: "applied", Guard: "none",
		LiveHash: "hash-export-test", Summary: []string{"test export"},
		Intent: intentJSON, Rendered: []byte("{}"), Ops: []byte("[]"), Probe: []byte("{}"),
		Export: rawExport,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, ev.ID); err != nil {
		t.Fatal(err)
	}
	masked, err := m.Export(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(masked, "hunter2-export") {
		t.Error("the export must be masked by default")
	}
	if !strings.Contains(masked, "passphrase=••••••••") {
		t.Error("masked values must be visibly masked, not removed")
	}
	revealed, err := m.Export(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if revealed != rawExport {
		t.Errorf("Export(reveal=true) = %q, want the export unmasked", revealed)
	}
}

// TestParamsForErrorsOnAMissingRouterPassword is fix round 1, minor 2: a
// missing router.password must refuse rather than silently render an empty
// /user amberwall password into the take-over script and the audit trail.
func TestParamsForErrorsOnAMissingRouterPassword(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Settings.Set(ctx, SettingHostIP, "192.168.88.10"); err != nil {
		t.Fatal(err)
	}
	m := NewManager(ManagerConfig{Store: st})
	// router.password (SettingRouterPassword) is deliberately left unset.
	if _, err := m.paramsFor(ctx, nil); err == nil || !strings.Contains(err.Error(), "router password") {
		t.Fatalf("paramsFor with no stored router password = %v, want an error naming the missing setting", err)
	}
}

// ownSessionCmd is the review's read of Amberwall's own address: the service
// user's SSH sessions.
const ownSessionCmd = `/user/active print terse where name="amberwall" via="ssh"`

// ownSession is a router, reached over SSH (wireSSH), that answers
// ownSessionCmd as RouterOS does. /user/active lists sessions oldest first,
// so an older session from the address Amberwall had comes first, and the
// review's own session, from addr, comes last. Any other command prints
// nothing. A test changes addr between reviews while the server reads it on
// its own goroutine, so it is atomic.
type ownSession struct {
	srv  *sshtest.Server
	addr atomic.Value // string
}

func answerOwnSession(t *testing.T, m *Manager, addr string) *ownSession {
	t.Helper()
	o := &ownSession{srv: wireSSH(t, m)}
	o.addr.Store(addr)
	o.srv.Exec = func(cmd string) (string, int) {
		if cmd != ownSessionCmd {
			return "", 0
		}
		return ` 0 when=oct/02/2026 09:00:00 name="amberwall" address=192.168.88.10 via=ssh` + "\n" +
			` 1 when=oct/02/2026 10:15:00 name="amberwall" address=` + o.addr.Load().(string) + ` via=ssh` + "\n", 0
	}
	return o
}

// asked is how many times the router was asked for Amberwall's address.
func (o *ownSession) asked() int {
	n := 0
	for _, cmd := range o.srv.Commands() {
		if cmd == ownSessionCmd {
			n++
		}
	}
	return n
}

// putUnchangedDraft makes the pending change the adopted document itself, so
// a review of it changes nothing but what the router's answer changes.
func putUnchangedDraft(t *testing.T, m *Manager) {
	t.Helper()
	yaml, err := loadDoc(t, "hap-ax3-home.yaml").YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(context.Background(), "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
}

// mgmtHostOp is the operation that gives the management list Amberwall's
// address addr.
func mgmtHostOp(addr string) string {
	return "/ip/firewall/address-list set aw:fw:mgmt:host address=" + addr
}

// hasOp reports whether ops holds the operation line want.
func hasOp(ops []string, want string) bool {
	for _, op := range ops {
		if op == want {
			return true
		}
	}
	return false
}

// recordedHostIP fails the test unless render.host_ip is want.
func recordedHostIP(t *testing.T, st *store.Store, want string) {
	t.Helper()
	if got, _, err := st.Settings.Get(context.Background(), SettingHostIP); err != nil || got != want {
		t.Errorf("render.host_ip = %q %v, want %q", got, err, want)
	}
}

// TestAReviewAfterTheAddressChangedCarriesTheAwMgmtChange is launch-safety
// spec T4's failing-first test. render.host_ip was written at take-over and
// at Adopt and never again, so a computer whose address changed went on being
// rendered at the old one: the management list named an address nobody held,
// and on the router's WAN side the next apply locked Amberwall out. A review
// now asks the router where Amberwall's own session comes from: the plan
// carries the new address, and the review says so. It writes nothing.
func TestAReviewAfterTheAddressChangedCarriesTheAwMgmtChange(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t) // adopted with Amberwall at 192.168.88.10
	answerOwnSession(t, m, "192.168.88.61")
	putUnchangedDraft(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := mgmtHostOp("192.168.88.61"); !hasOp(p.Ops, want) {
		t.Errorf("ops = %q, want %q: the review must carry Amberwall's new address", p.Ops, want)
	}
	want := "risky: Amberwall's own address changed from 192.168.88.10 to 192.168.88.61. This change updates the router's records of it."
	if got := ruleFindings(p.Findings, "host-address-changed"); len(got) != 1 || got[0] != want {
		t.Errorf("host-address-changed = %q, want %q", got, want)
	}
	recordedHostIP(t, st, "192.168.88.10")
}

// TestAFailedAddressReadKeepsTheStoredOneAndSaysSo: a review that cannot read
// Amberwall's address renders with the one it knew, and says so. One row for
// each way the read fails. A failed read is not kept: the next review asks
// again, and says so again while the read still fails.
func TestAFailedAddressReadKeepsTheStoredOneAndSaysSo(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire func(t *testing.T, m *Manager)
	}{
		{"no connection to the router's console is configured", func(*testing.T, *Manager) {}},
		{"the router lists no session", func(t *testing.T, m *Manager) {
			wireSSH(t, m).Exec = func(string) (string, int) { return "", 0 }
		}},
		{"the read fails", func(t *testing.T, m *Manager) {
			wireSSH(t, m).Exec = func(string) (string, int) { return "", 1 }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			tc.wire(t, m)
			putUnchangedDraft(t, m)
			for _, review := range []string{"first", "second"} {
				p, err := m.Preview(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(p.Ops) != 0 {
					t.Errorf("%s review: ops = %q, want none: the router already has the address Amberwall knew", review, p.Ops)
				}
				want := "risky: Amberwall couldn't check its own address this time, so it used the one it knew: 192.168.88.10."
				if got := ruleFindings(p.Findings, "host-address-unread"); len(got) != 1 || got[0] != want {
					t.Errorf("%s review: host-address-unread = %q, want %q", review, got, want)
				}
				if got := ruleFindings(p.Findings, "host-address-changed"); len(got) != 0 {
					t.Errorf("%s review: host-address-changed = %q, want none", review, got)
				}
			}
			recordedHostIP(t, st, "192.168.88.10")
		})
	}
}

// TestTheAddressReadIsTrustedForTenMinutes: a review within ten minutes of
// the last read, on cfg.Now's clock, uses its answer and asks the router
// nothing; at ten minutes it asks again.
func TestTheAddressReadIsTrustedForTenMinutes(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	o := answerOwnSession(t, m, "192.168.88.61")
	start := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	now := start
	m.cfg.Now = func() time.Time { return now }
	putUnchangedDraft(t, m)
	review := func(at time.Duration, wantAddr string, wantAsked int) {
		t.Helper()
		now = start.Add(at)
		p, err := m.Preview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := mgmtHostOp(wantAddr); !hasOp(p.Ops, want) {
			t.Errorf("at %v: ops = %q, want %q", at, p.Ops, want)
		}
		if n := o.asked(); n != wantAsked {
			t.Errorf("at %v: the router was asked %d times, want %d", at, n, wantAsked)
		}
	}
	review(0, "192.168.88.61", 1)
	o.addr.Store("192.168.88.62")
	review(10*time.Minute-time.Second, "192.168.88.61", 1)
	review(10*time.Minute, "192.168.88.62", 2)
}

// TestANewlyRecordedAddressIsAskedAboutAfresh: an answer is trusted only
// while render.host_ip stays the address it was read against. A take-over or
// an adoption that records another address within the ten minutes is asked
// about afresh, or the review would put back the address read before it.
func TestANewlyRecordedAddressIsAskedAboutAfresh(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	o := answerOwnSession(t, m, "192.168.88.61")
	putUnchangedDraft(t, m)
	if _, err := m.Preview(ctx); err != nil {
		t.Fatal(err)
	}
	// What a take-over records (RecordTakeover): the address it read itself,
	// which the router reports from then on.
	if err := st.Settings.Set(ctx, SettingHostIP, "192.168.88.70"); err != nil {
		t.Fatal(err)
	}
	o.addr.Store("192.168.88.70")
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := mgmtHostOp("192.168.88.70"); !hasOp(p.Ops, want) {
		t.Errorf("ops = %q, want %q: the address just recorded", p.Ops, want)
	}
	if got := ruleFindings(p.Findings, "host-address-changed"); len(got) != 0 {
		t.Errorf("host-address-changed = %q, want none: the router reports the address just recorded", got)
	}
	if n := o.asked(); n != 2 {
		t.Errorf("the router was asked %d times, want 2", n)
	}
}

// TestARefusedOrFailedApplyLeavesTheRecordedAddressAlone is the spec's ⚑:
// render.host_ip changes only when an apply that carried the new address
// succeeds. An apply the review refuses never starts, and one that fails
// puts the router back as it was, so neither may change it.
func TestARefusedOrFailedApplyLeavesTheRecordedAddressAlone(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		ctx := context.Background()
		m, st, _ := managedManager(t)
		// An address on none of the router's networks, which host-network
		// refuses.
		answerOwnSession(t, m, "10.73.31.61")
		if err := m.StartApply(ctx, "ajay", "", false); !errors.Is(err, ErrFatalFinding) || !strings.Contains(err.Error(), "10.73.31.61") {
			t.Fatalf("StartApply = %v, want ErrFatalFinding about 10.73.31.61", err)
		}
		recordedHostIP(t, st, "192.168.88.10")
	})
	t.Run("failed", func(t *testing.T) {
		ctx := context.Background()
		m, st, _ := managedManager(t)
		answerOwnSession(t, m, "192.168.88.61")
		m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
		m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
			return func(context.Context) ProbeResult {
				return ProbeResult{OK: false, Failed: "addresses are being handed out"}
			}, nil
		}
		if err := m.StartApply(ctx, "ajay", "", false); err != nil {
			t.Fatal(err)
		}
		if state := waitForApply(t, m); state.Result.OK {
			t.Fatal("a failed probe must fail the apply")
		}
		recordedHostIP(t, st, "192.168.88.10")
	})
}

// TestHostIPOverrideWinsOverTheRoutersAnswer: AW_HOST_IP is Amberwall's own
// address as the operator gives it. A review renders with it and asks the
// router nothing.
func TestHostIPOverrideWinsOverTheRoutersAnswer(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	o := answerOwnSession(t, m, "192.168.88.61")
	m.cfg.HostIPOverride = "192.168.88.70"
	putUnchangedDraft(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := mgmtHostOp("192.168.88.70"); !hasOp(p.Ops, want) {
		t.Errorf("ops = %q, want %q: AW_HOST_IP wins", p.Ops, want)
	}
	if n := o.asked(); n != 0 {
		t.Errorf("the router was asked for Amberwall's address %d times, want none", n)
	}
}

// TestAStalledAddressReadDoesNotHoldTheReview: a router that answers the
// handshake and then says nothing costs the review hostAddressReadBound,
// after which it goes on with the address Amberwall knew.
func TestAStalledAddressReadDoesNotHoldTheReview(t *testing.T) {
	m, _, _ := managedManager(t)
	stall := make(chan struct{})
	wireSSH(t, m).Exec = func(string) (string, int) { <-stall; return "", 0 }
	t.Cleanup(func() { close(stall) })
	bound := hostAddressReadBound
	hostAddressReadBound = 50 * time.Millisecond
	t.Cleanup(func() { hostAddressReadBound = bound })
	putUnchangedDraft(t, m)
	done := make(chan []Finding, 1)
	go func() {
		p, err := m.Preview(context.Background())
		if err != nil {
			t.Error(err)
		}
		done <- p.Findings
	}()
	select {
	case findings := <-done:
		if got := ruleFindings(findings, "host-address-unread"); len(got) != 1 {
			t.Errorf("host-address-unread = %q, want it once", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the review is still waiting for the router to answer")
	}
}

// TestBuildPreviewNeverSerialisesFindingsOrDriftAsNull is fix round 1, minor
// 3: Findings is always empty until Task 9's Predict, and Drift is commonly
// empty (a plan can have ops with no foreign changes); neither may reach the
// API as JSON null.
func TestBuildPreviewNeverSerialisesFindingsOrDriftAsNull(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	p := buildPreview(Plan{}, doc, "livehash123", nil)
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatal(err)
	}
	if string(generic["findings"]) != "[]" {
		t.Errorf("findings = %s, want []", generic["findings"])
	}
	if string(generic["drift"]) != "[]" {
		t.Errorf("drift = %s, want []", generic["drift"])
	}
}

func TestVersionIntentRoundTripsWithItsSecrets(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	res, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	yaml, err := m.VersionIntent(ctx, res.Version, true)
	if err != nil {
		t.Fatal(err)
	}
	// This is the user's own backup copy: it must re-import, so it keeps its
	// secrets (the handler audits every export — see Task 7).
	doc2, err := loadYAML(yaml)
	if err != nil {
		t.Fatalf("exported intent does not re-import: %v", err)
	}
	if doc2.Wifi.SSIDs[0].Passphrase == "" {
		t.Error("an intent export must round-trip its passphrases")
	}
}

// TestVersionIntentMasksItsSecretsUnlessAskedToReveal (ruling R57): this route
// returned every passphrase, every PPPoE password and the WireGuard private
// key to any signed-in caller, with an audit row but no ?reveal=1 — the one
// route in the API that handed out secrets without the door the four beside it
// use. Masked by default now; the full copy is still there for the caller who
// asks for it by name, because it is the household's own backup and has to
// re-import.
func TestVersionIntentMasksItsSecretsUnlessAskedToReveal(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	res, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	yaml, err := m.VersionIntent(ctx, res.Version, false)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := loadYAML(yaml)
	if err != nil {
		t.Fatalf("a masked intent export must still parse: %v", err)
	}
	for _, s := range doc.Wifi.SSIDs {
		if s.Passphrase != "" {
			t.Errorf("SSID %q carried its passphrase into an export nobody asked to reveal", s.Key)
		}
	}
	if doc.VPN.WireGuard.PrivateKey != "" {
		t.Error("the WireGuard private key was exported without a reveal")
	}
	// And revealed, it is the backup copy it has always been.
	revealed, err := m.VersionIntent(ctx, res.Version, true)
	if err != nil {
		t.Fatal(err)
	}
	full, err := loadYAML(revealed)
	if err != nil {
		t.Fatal(err)
	}
	if full.Wifi.SSIDs[0].Passphrase == "" {
		t.Error("a revealed intent export must round-trip its passphrases")
	}
}

// TestVersionIntentUnknownVersionReturnsErrVersionNotFound is Task 7 fix
// round 1, item 2: GET /versions/{id}/intent on an unknown id used to reach
// the API's reconcileError default (502) because the manager returned a
// plain, unwrapped error. It must wrap ErrVersionNotFound so the API can map
// it to 404.
func TestVersionIntentUnknownVersionReturnsErrVersionNotFound(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	m, _ := testManager(t, fakeFromSet(t, set))
	_, err := m.VersionIntent(context.Background(), 99999, false)
	if err == nil {
		t.Fatal("an unknown version must be refused")
	}
	if !errors.Is(err, ErrVersionNotFound) {
		t.Errorf("error = %v, want it to wrap ErrVersionNotFound", err)
	}
}

// TestBuildPreviewNeverSerialisesLinesAsNull: a draft with nothing to change
// (the M2a bench run produced one from a Network-screen Save with no edits)
// rendered as "lines": null, which the Maintain screen's pending-change card
// mapped over and crashed on — a blank page for every client. Lines (and
// Ops) are fully-shaped API output exactly like Findings and Drift.
func TestBuildPreviewNeverSerialisesLinesAsNull(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	data, err := json.Marshal(buildPreview(Plan{}, doc, "livehash123", nil))
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"lines", "ops"} {
		if string(generic[k]) != "[]" {
			t.Errorf("%s = %s, want []", k, generic[k])
		}
	}
}

// TestBuildPreviewNeverSerialisesChangesAsNull: Changes (spec §5.2, the
// before/after rows Task 7 renders) is fully-shaped API output exactly like
// Findings, Drift, Lines and Ops — an empty plan must render as [], never
// JSON null.
func TestBuildPreviewNeverSerialisesChangesAsNull(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	data, err := json.Marshal(buildPreview(Plan{}, doc, "livehash123", nil))
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatal(err)
	}
	if string(generic["changes"]) != "[]" {
		t.Errorf("changes = %s, want []", generic["changes"])
	}
}

// TestLogHitsFollowsTheCurrentVersion is the seam M5b spec §4.3 adds for the
// engine: whether the household has "Tell me about hits" on, as the current
// version says. It follows every path that makes a version current, and it
// never reads the router: the first two managers here have none.
func TestLogHitsFollowsTheCurrentVersion(t *testing.T) {
	ctx := context.Background()

	// Nothing applied yet: there is no choice to honour, so hits raise as
	// they did before M5b.
	m, _ := testManager(t, nil)
	if on, err := m.LogHits(ctx); err != nil || !on {
		t.Fatalf("with nothing applied: %v, %v; want on", on, err)
	}

	// A version already current when the daemon starts, read from the store.
	m, st := testManager(t, nil)
	off := loadDoc(t, "hap-ax3-home.yaml")
	off.Protect.LogHits = false
	if err := st.Versions.SetCurrent(ctx, storeVersionFromDoc(ctx, t, m, st, "network", off)); err != nil {
		t.Fatal(err)
	}
	if on, err := m.LogHits(ctx); err != nil || on {
		t.Fatalf("a stored version with hits off: %v, %v; want off", on, err)
	}

	// A take-over makes its version current.
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc)}); err != nil {
		t.Fatal(err)
	}
	if on, err := m.LogHits(ctx); err != nil || !on {
		t.Fatalf("after a take-over with hits on: %v, %v; want on", on, err)
	}
	// And it answers from its cache now, without the store: even a context
	// that is already cancelled gets the answer.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if on, err := m.LogHits(gone); err != nil || !on {
		t.Fatalf("with the answer cached: %v, %v; want on without reading the store", on, err)
	}

	// An apply makes its version current: the household switches hit
	// logging off and applies it.
	m, _, _ = managedManager(t)
	if on, err := m.LogHits(ctx); err != nil || !on {
		t.Fatalf("adopted with hits on: %v, %v; want on", on, err)
	}
	yaml, err := off.YAML()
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
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if on, err := m.LogHits(ctx); err != nil || on {
		t.Fatalf("after hits were switched off and applied: %v, %v; want off", on, err)
	}
}

// TestAVersionThatBecomesCurrentMidReadKeepsItsAnswer: LogHits reads the store
// on its first call, and a version can become current while it does. That
// version's answer is the newer one, and the read must not overwrite it, or
// the engine would honour the old switch until the next apply.
func TestAVersionThatBecomesCurrentMidReadKeepsItsAnswer(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, nil)
	off := loadDoc(t, "hap-ax3-home.yaml")
	off.Protect.LogHits = false
	if err := st.Versions.SetCurrent(ctx, storeVersionFromDoc(ctx, t, m, st, "network", off)); err != nil {
		t.Fatal(err)
	}
	on := loadDoc(t, "hap-ax3-home.yaml")
	m.logHitsReadBlock = func() {
		m.logHitsReadBlock = nil
		if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: on, Set: mustRender(t, on)}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if got, err := m.LogHits(ctx); err != nil || !got {
			t.Fatalf("LogHits = %v, %v; want on, as the version that became current mid-read says", got, err)
		}
	}
}

// TestAdoptingARouterAsItIsHandsTheDocumentToTheLists is M5c spec §5.4's B9
// on Adopt's operation-free path. No apply runs there, and an apply's finish
// is what gives the lists service the applied document. So the adoption
// gives it: the query log credits the lists the document switches on, and a
// list never fetched is fetched now, not after the next apply or restart.
func TestAdoptingARouterAsItIsHandsTheDocumentToTheLists(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	// One entry keeps the DNS cache at its floor, the size renderFixture's
	// parameters render, so the adoption stays operation-free.
	lists := &stubFeeds{rows: []store.Feed{{Key: "hagezi-pro", Kind: "adlist", Entries: 1}}}
	m.cfg.Feeds = lists
	res, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Managed {
		t.Fatalf("adopt = %+v, want the operation-free adoption this test is about", res)
	}
	checkListsGiven(t, lists)
}

// TestRecordTakeoverHandsTheDocumentToTheLists is B9 on the take-over's
// version 1, which is recorded without an apply too.
func TestRecordTakeoverHandsTheDocumentToTheLists(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, routeros.NewFake())
	lists := &stubFeeds{}
	m.cfg.Feeds = lists
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc),
		HostIP: "10.73.31.204", WANInterface: doc.WAN.Interface}); err != nil {
		t.Fatal(err)
	}
	checkListsGiven(t, lists)
}

// checkListsGiven fails unless the lists service was given the document and
// asked for the fixture's block list, which it has never fetched: the query
// log credits the lists the document switches on, and the list is fetched now.
func checkListsGiven(t *testing.T, lists *stubFeeds) {
	t.Helper()
	if lists.doc == nil {
		t.Fatal("the lists service was never given the document")
	}
	asked := false
	for _, k := range lists.asked {
		asked = asked || k == "hagezi-pro"
	}
	if !asked {
		t.Errorf("asked for %v, want the block list that has never been fetched (hagezi-pro)", lists.asked)
	}
}
