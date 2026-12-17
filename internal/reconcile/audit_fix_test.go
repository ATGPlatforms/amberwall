package reconcile

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// seedFailingAudit stores an audit report in which exactly one item fails, so
// AuditFix has something to act on without a router that is actually broken.
// It writes the stored report directly: AuditFix reads what the screen showed
// the user, never a fresh check, which is the property being tested.
func seedFailingAudit(t *testing.T, m *Manager, id string) {
	t.Helper()
	items := AuditChecks(hardenedInput(t), loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10")
	rows := make([]store.AuditRow, len(items))
	found := false
	for i, it := range items {
		if it.ID == id {
			// A real audit stores the item's own fix kind the moment it
			// fails; hardenedInput passes every check, so the seeded row has
			// to say what a failing one would.
			it.Level, it.Reason, it.FixKind = "fail", "seeded by the test", auditFixKinds[it.ID]
			found = true
		}
		rows[i] = store.AuditRow{ID: it.ID, Title: it.Title, Level: it.Level,
			Reason: it.Reason, FixKind: it.FixKind, Instruction: it.Instruction}
	}
	if !found {
		t.Fatalf("no audit item %q", id)
	}
	if err := m.cfg.Store.Hardening.Replace(context.Background(), time.Now(), rows); err != nil {
		t.Fatal(err)
	}
}

// wireSSH gives a Manager an SSH connection to an in-process server, for the
// one maintenance fix that needs to put a file on the router before it can
// import it (the CA bundle, plan decision P3).
func wireSSH(t *testing.T, m *Manager) *sshtest.Server {
	t.Helper()
	srv := sshtest.Start(t, "aw-test-password")
	m.cfg.SSH = func(ctx context.Context) (*routeros.SSH, error) {
		return routeros.DialSSH(ctx, routeros.SSHConfig{Host: srv.Addr, User: "amberwall",
			Password: "aw-test-password", HostKeyFingerprint: srv.HostKeyFingerprint})
	}
	return srv
}

// putWorkingDoc parks a document as the pending change, which is the working
// document an apply-kind fix edits. It is how a test breaks the thing the fix
// is meant to put right.
func putWorkingDoc(t *testing.T, m *Manager, breakIt func(*intent.Document)) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	breakIt(doc)
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(context.Background(), "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
}

func TestAuditFixApplyKindBuildsADraft(t *testing.T) {
	for _, tc := range []struct {
		id       string
		breakIt  func(*intent.Document)
		wantYAML string
	}{
		{"service-user-restricted", func(d *intent.Document) {
			delete(d.Security.Services, "wwwSsl")
		}, "wwwSsl: lan"},
		{"services-restricted", func(d *intent.Document) {
			delete(d.Security.Services, "ftp")
			// off is a YAML 1.1 boolean, so the encoder quotes it.
		}, `ftp: "off"`},
		{"neighbour-discovery-lan", func(d *intent.Document) {
			d.Security.NeighborDiscovery = "off"
		}, "neighborDiscovery: lan"},
		{"wifi-security", func(d *intent.Document) {
			d.Wifi.SSIDs[0].Security = "wpa2"
		}, "security: wpa2-wpa3"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			ctx := context.Background()
			m, _, f := managedManager(t)
			putWorkingDoc(t, m, tc.breakIt)
			seedFailingAudit(t, m, tc.id)
			before := len(f.Calls)
			res, err := m.AuditFix(ctx, "ajay", tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Kind != "apply" || res.Draft == nil {
				t.Fatalf("result = %+v", res)
			}
			if res.Draft.Source != "network" {
				t.Errorf("source = %q — an audit fix is an ordinary pending change", res.Draft.Source)
			}
			if !strings.Contains(res.Draft.Intent, tc.wantYAML) {
				t.Errorf("draft does not contain %q", tc.wantYAML)
			}
			// It is a draft, not an apply: nothing has reached the router.
			if m.ApplyState().Running {
				t.Error("an apply-kind fix is reviewed before it is applied")
			}
			if len(f.Calls) != before {
				t.Error("an apply-kind fix must not touch the router at all")
			}
		})
	}
}

// TestAuditFixApplyKindPointsAtTheDriftCardWhenTheDocumentAlreadySaysIt is
// D23 (afternoon finding 6): "Fix this" on an apply-kind item whose document
// already says what the fix would write used to answer "the configuration
// already says what this would change" and stop — while the item was still
// failing, which means the *router* has moved away from the document. The
// repair is the drift card's re-assert, so the fix explains that and hands
// back its own words, exactly as items one, five and six do (ruling R44).
// Nothing is parked: there is no change to read (ruling R43).
func TestAuditFixApplyKindPointsAtTheDriftCardWhenTheDocumentAlreadySaysIt(t *testing.T) {
	for _, id := range []string{"neighbour-discovery-lan", "wifi-security", "services-restricted"} {
		t.Run(id, func(t *testing.T) {
			ctx := context.Background()
			m, _, f := managedManager(t)
			_ = m.DeleteDraft(ctx)
			seedFailingAudit(t, m, id)
			before := len(f.Calls)
			res, err := m.AuditFix(ctx, "ajay", id)
			if err != nil {
				t.Fatalf("a fix whose document is already right points at the repair, it does not dead-end: %v", err)
			}
			if res.Kind != "instruction" || !strings.HasSuffix(res.Text, driftCardInstruction) {
				t.Fatalf("result = %+v, want an instruction ending in the drift card's own words", res)
			}
			if res.Text != alreadyRightInstruction {
				t.Errorf("text = %q, want %q", res.Text, alreadyRightInstruction)
			}
			if res.Draft != nil || res.Started {
				t.Errorf("result = %+v — nothing was changed", res)
			}
			if _, ok, err := m.Draft(ctx); err != nil || ok {
				t.Error("a fix that changes nothing must not park an empty pending change")
			}
			if len(f.Calls) != before {
				t.Error("an instruction-kind answer must not touch the router")
			}
			if m.ApplyState().Running {
				t.Error("an instruction-kind answer starts no apply")
			}
		})
	}
}

// TestAuditFixApplyKindRepairsTheDocument is the other half: the fix has to
// move the fields the item names, and only those. It edits the working
// document (the pending draft, exactly as the Network screen's own edits do)
// so there is something real to repair.
func TestAuditFixApplyKindRepairsTheDocument(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Wifi.SSIDs[0].Security = "wpa2"       // main network, no WPA3
		d.Wifi.SSIDs[1].ClientIsolation = false // guest network, guests can reach each other
		d.Security.NeighborDiscovery = "off"    // untouched by item ten's fix
		d.Security.Services["winbox"] = "off"   // the household's own choice
		delete(d.Security.Services, "ftp")      // what item four's fix has to put back
	})
	seedFailingAudit(t, m, "wifi-security")
	if _, err := m.AuditFix(ctx, "ajay", "wifi-security"); err != nil {
		t.Fatal(err)
	}
	fixed, _, _, err := m.workingDoc(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Wifi.SSIDs[0].Security != "wpa2-wpa3" {
		t.Errorf("main SSID security = %q, want wpa2-wpa3", fixed.Wifi.SSIDs[0].Security)
	}
	if !fixed.Wifi.SSIDs[1].ClientIsolation {
		t.Error("the guest SSID must have client isolation switched on")
	}
	if fixed.Security.NeighborDiscovery != "off" {
		t.Error("item ten's fix must not touch a setting item seven owns")
	}

	// Item four's fix re-asserts what the renderer already promises, and never
	// switches a service on that the household switched off.
	seedFailingAudit(t, m, "services-restricted")
	if _, err := m.AuditFix(ctx, "ajay", "services-restricted"); err != nil {
		t.Fatal(err)
	}
	fixed, _, _, err = m.workingDoc(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Security.Services["winbox"] != "off" {
		t.Errorf("winbox = %q — a fix must never switch a service back on", fixed.Security.Services["winbox"])
	}
	for _, s := range []string{"www", "api", "apiSsl", "ftp", "telnet"} {
		if fixed.Security.Services[s] != "off" {
			t.Errorf("%s = %q, want off", s, fixed.Security.Services[s])
		}
	}
	if fixed.Security.Services["ssh"] != "lan" {
		t.Errorf("ssh = %q, want lan", fixed.Security.Services["ssh"])
	}
}

// TestAuditFixWifiLeavesASwitchedOffSSIDAlone: auditWifi only looks at the
// SSIDs that are on the air, so the fix must move only those — a switched-off
// guest network is not what the item found, and putting it in the draft would
// show the household a change the card never mentioned.
func TestAuditFixWifiLeavesASwitchedOffSSIDAlone(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	off := false
	putWorkingDoc(t, m, func(d *intent.Document) {
		d.Wifi.SSIDs[0].Security = "wpa2" // enabled, main: the fix moves this one
		d.Wifi.SSIDs[1].Enabled = &off
		d.Wifi.SSIDs[1].ClientIsolation = false // switched off: left alone
	})
	seedFailingAudit(t, m, "wifi-security")
	if _, err := m.AuditFix(ctx, "ajay", "wifi-security"); err != nil {
		t.Fatal(err)
	}
	fixed, _, _, err := m.workingDoc(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Wifi.SSIDs[0].Security != "wpa2-wpa3" {
		t.Errorf("main SSID security = %q, want wpa2-wpa3", fixed.Wifi.SSIDs[0].Security)
	}
	if fixed.Wifi.SSIDs[1].ClientIsolation {
		t.Error("a switched-off Wi-Fi network is not what item ten found, so the fix must not touch it")
	}
}

func TestAuditFixMaintenanceKindStartsAGuardedApply(t *testing.T) {
	for _, id := range []string{"syslog-arriving", "rest-certificate", "ca-bundle"} {
		t.Run(id, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := managedManager(t)
			_ = m.DeleteDraft(ctx)
			srv := wireSSH(t, m)
			// What a real router answers /certificate import with: counters,
			// not a status. The fix reads them rather than the status code.
			f.Tables["certificate/import"] = []routeros.Object{
				{"certificates-imported": "122", "files-imported": "1", "decryption-failures": "0"}}
			guard := &recordingGuard{}
			m.newGuard = func(GuardKind, int64) Guard { return guard }
			m.cfg.RepinREST = func(context.Context, string, string) error { return nil }
			before, _, err := m.currentDoc(ctx)
			if err != nil {
				t.Fatal(err)
			}
			seedFailingAudit(t, m, id)
			res, err := m.AuditFix(ctx, "ajay", id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Kind != "maintenance" || !res.Started {
				t.Fatalf("result = %+v", res)
			}
			state := waitForApply(t, m)
			if !state.Result.OK {
				t.Fatalf("apply = %+v", state.Result)
			}
			if !slices.Contains(guard.calls, "open") || !slices.Contains(guard.calls, "commit") {
				t.Fatalf("guard calls = %v — a maintenance fix is guarded like everything else", guard.calls)
			}
			v, _, _ := st.Versions.Current(ctx)
			if v.Source != "audit-fix" {
				t.Fatalf("source = %q", v.Source)
			}
			if len(v.Summary) == 0 || v.Summary[0] == "" {
				t.Errorf("summary = %v, want the fix's own words", v.Summary)
			}
			// A maintenance fix never writes a draft of its own, and the
			// intent it records is the current one, byte for byte: it touches
			// menus the document does not model, so it has nothing to say.
			if _, ok, err := m.Draft(ctx); err != nil || ok {
				t.Error("a maintenance fix must not leave a pending change behind")
			}
			if got, want := v.Intent, mustJSON(t, before); !bytes.Equal(got, want) {
				t.Errorf("recorded intent = %s, want the document unchanged: %s", got, want)
			}

			switch id {
			case "syslog-arriving":
				if got := f.Tables["system/logging/action"]; len(got) == 0 || got[0]["remote"] != "192.168.88.10" {
					t.Errorf("logging action = %v, want it pointed back at Amberwall", got)
				}
			case "rest-certificate":
				if len(f.Tables["certificate"]) == 0 {
					t.Error("the fix must add a certificate")
				}
				if !slices.Contains(f.Calls, "command certificate/sign") {
					t.Errorf("calls = %v, want the new certificate signed", f.Calls)
				}
				row := rowNamed(f.Tables["ip/service"], "www-ssl")
				if row["certificate"] == "" {
					t.Errorf("www-ssl = %v, want it pointed at the new certificate", row)
				}
			case "ca-bundle":
				got, ok := srv.File(cacerts.FileName)
				if !ok || len(got) != len(cacerts.Bundle()) {
					t.Errorf("the bundle was not uploaded (%d bytes, present=%v)", len(got), ok)
				}
				if !slices.Contains(f.Calls, "command certificate/import") {
					t.Errorf("calls = %v, want the bundle imported", f.Calls)
				}
			}
		})
	}
}

// TestAuditFixCaBundleFailedUploadIsNotASilentPass: an upload that the router
// refuses must be reported, never swallowed into a fix that then claims to
// have worked.
func TestAuditFixCaBundleFailedUploadIsNotASilentPass(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	srv := wireSSH(t, m)
	srv.SCPError = "failure: not enough disk space"
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	seedFailingAudit(t, m, "ca-bundle")
	if _, err := m.AuditFix(ctx, "ajay", "ca-bundle"); err == nil {
		t.Fatal("a failed upload must surface, not pass")
	}
	if m.ApplyState().Running {
		t.Error("no apply may start when the file never reached the router")
	}
	v, _, _ := st.Versions.Current(ctx)
	if v.Source == "audit-fix" {
		t.Error("nothing may be recorded as a fix that never ran")
	}
}

// TestAuditFixCaBundleImportThatTookNothingFailsTheApply: RouterOS answers
// /certificate import with HTTP 200 and a body of counters even when it
// imported nothing at all, so the counters are what the fix believes.
func TestAuditFixCaBundleImportThatTookNothingFailsTheApply(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	wireSSH(t, m)
	f.Tables["certificate/import"] = []routeros.Object{
		{"certificates-imported": "0", "files-imported": "0", "decryption-failures": "0"}}
	guard := &recordingGuard{}
	m.newGuard = func(GuardKind, int64) Guard { return guard }
	seedFailingAudit(t, m, "ca-bundle")
	if _, err := m.AuditFix(ctx, "ajay", "ca-bundle"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK {
		t.Fatal("an import that took nothing in must not report success")
	}
	if !slices.Contains(guard.calls, "abort") {
		t.Errorf("guard calls = %v, want the change put back", guard.calls)
	}
	v, _, _ := st.Versions.Current(ctx)
	if v.Source == "audit-fix" {
		t.Error("a failed fix must not become the current version")
	}
}

// TestAuditFixRestCertificateRepins: replacing the certificate www-ssl serves
// invalidates the fingerprint Amberwall's own REST session is pinned to, so
// the pipeline has to re-learn it between the last operation and the probe.
func TestAuditFixRestCertificateRepins(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	wireSSH(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	repinned := ""
	m.cfg.RepinREST = func(context.Context, string, string) error {
		repinned = m.ApplyState().Progress.Phase
		return nil
	}
	seedFailingAudit(t, m, "rest-certificate")
	if _, err := m.AuditFix(ctx, "ajay", "rest-certificate"); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if repinned != "probe" {
		t.Errorf("re-pin ran at phase %q, want it between the last operation and the probe", repinned)
	}
	name, _, err := m.cfg.Store.Settings.Get(ctx, SettingCertName)
	if err != nil {
		t.Fatal(err)
	}
	if name == "" {
		t.Error("the certificate the router now serves must be the one the next render points at")
	}
}

// TestAuditFixRestCertificateRemembersTheSupersededOne: the old certificate
// stays on the router by design, so the audit has to be told it is still
// Amberwall's own — otherwise item thirteen counts it as a certificate
// authority and a household with no bundle at all reads as a pass (fix round
// 1, important 2).
func TestAuditFixRestCertificateRemembersTheSupersededOne(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	wireSSH(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	m.cfg.RepinREST = func(context.Context, string, string) error { return nil }
	// The router already holds the certificate it was adopted under, which is
	// item twelve's "expires soon" shape: the name is taken, so the fix has
	// to date the new one and remember what it replaced.
	f.Tables["certificate"] = []routeros.Object{{".id": "*1", "name": "aw-rest", "expires-after": "4w2d"}}
	seedFailingAudit(t, m, "rest-certificate")
	if _, err := m.AuditFix(ctx, "ajay", "rest-certificate"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	name, _, err := m.cfg.Store.Settings.Get(ctx, SettingCertName)
	if err != nil {
		t.Fatal(err)
	}
	if name != "aw-rest-20260903" {
		t.Errorf("cert name = %q, want the base name dated, not a suffix on a suffix", name)
	}
	prev, _, err := m.cfg.Store.Settings.Get(ctx, SettingPrevCertName)
	if err != nil {
		t.Fatal(err)
	}
	if prev != "aw-rest" {
		t.Errorf("superseded name = %q, want aw-rest", prev)
	}
	// The old one is still there: removing the certificate www-ssl is serving
	// in the same apply that replaces it is how you lose REST mid-apply.
	if rowNamed(f.Tables["certificate"], "aw-rest") == nil {
		t.Error("the superseded certificate must be left in place")
	}
	// And the audit now knows both are Amberwall's own.
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := itemOf(rep.Items, "ca-bundle"); got.Level != "warn" {
		t.Errorf("ca-bundle = %s (%s), want a warning: neither certificate is a certificate authority",
			got.Level, got.Reason)
	}
}

// TestAuditFixSyslogSendsTodaysAddress is ruling R41: item eleven fires
// exactly when Amberwall's own address has moved, and nothing else refreshes
// a menu the differ cannot see. Replaying the current version's stored render
// would rewrite the address that is already wrong and call it a fix.
func TestAuditFixSyslogSendsTodaysAddress(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	if err := m.cfg.Store.Settings.Set(ctx, SettingHostIP, "192.168.88.77"); err != nil {
		t.Fatal(err)
	}
	// What the take-over left behind, pointed at where Amberwall used to be.
	f.Tables["system/logging/action"] = []routeros.Object{
		{".id": "*1", "name": "awremote", "target": "remote", "remote": "192.168.88.10"}}
	f.Tables["system/logging"] = []routeros.Object{
		{".id": "*2", "topics": "firewall", "action": "awremote"}}
	seedFailingAudit(t, m, "syslog-arriving")
	if _, err := m.AuditFix(ctx, "ajay", "syslog-arriving"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	action := rowNamed(f.Tables["system/logging/action"], "awremote")
	if action == nil {
		t.Fatalf("no logging action left: %v", f.Tables["system/logging/action"])
	}
	if action["remote"] != "192.168.88.77" {
		t.Errorf("remote = %q, want where Amberwall is today", action["remote"])
	}
	if action["remote-port"] != "514" || action["remote-log-format"] != "syslog" {
		t.Errorf("action = %v, want the whole row rendered fresh, not just the address", action)
	}
	// The stale rows were replaced, not duplicated: RouterOS refuses a second
	// logging action under the same name.
	if n := len(f.Tables["system/logging/action"]); n != 1 {
		t.Errorf("%d logging actions, want exactly one", n)
	}
	for _, want := range []string{"remove system/logging *2", "remove system/logging/action *1"} {
		if !slices.Contains(f.Calls, want) {
			t.Errorf("calls = %v, want %q — the stale rows are removed before they are rewritten", f.Calls, want)
		}
	}
	// The binding removal comes first: RouterOS will not let an action go
	// while a logging rule still names it.
	if slices.Index(f.Calls, "remove system/logging *2") > slices.Index(f.Calls, "remove system/logging/action *1") {
		t.Error("the action was removed while a rule still named it")
	}
}

// TestAuditFixRestCertificateRefusesWithoutARepinSeam: REST pinning is per
// connection, so once the last operation lands every new connection fails the
// pin while a probe served over one that happened to still be open passes —
// the guard would commit a change that leaves Amberwall unable to reach the
// router ever again. With no way to re-learn the certificate the fix must not
// start at all (fix round 1, critical 1).
func TestAuditFixRestCertificateRefusesWithoutARepinSeam(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	wireSSH(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	seedFailingAudit(t, m, "rest-certificate")
	before := len(f.Calls)
	_, err := m.AuditFix(ctx, "ajay", "rest-certificate")
	if err == nil {
		t.Fatal("the fix must refuse when Amberwall cannot re-learn the certificate")
	}
	if !strings.Contains(err.Error(), "re-learn") {
		t.Errorf("error = %v, want it to say why", err)
	}
	if m.ApplyState().Running {
		t.Error("no apply may start")
	}
	for _, call := range f.Calls[before:] {
		if !strings.HasPrefix(call, "print ") {
			t.Errorf("the refused fix wrote to the router: %s", call)
		}
	}
	v, _, _ := st.Versions.Current(ctx)
	if v.Source == "audit-fix" {
		t.Error("nothing may be recorded for a fix that never ran")
	}
}

// TestRepinBeforeProbeFailsClosedWithoutASeam is the belt to that refusal's
// braces: should the pipeline ever be handed a certificate plan with nothing
// wired to re-pin, the probe fails rather than the guard committing.
func TestRepinBeforeProbeFailsClosedWithoutASeam(t *testing.T) {
	m, _, _ := managedManager(t)
	m.cfg.RepinREST = nil
	probe, after := m.repinBeforeProbe(context.Background(), "aw-rest-20260903",
		func(context.Context) ProbeResult { return ProbeResult{OK: true} })
	if res := probe(context.Background()); res.OK || res.Failed == "" {
		t.Fatalf("probe = %+v, want a failure", res)
	}
	if w := after(false); len(w) != 0 {
		t.Errorf("warnings = %v, want none: nothing was pinned, so nothing needs putting back", w)
	}
	name, _, err := m.cfg.Store.Settings.Get(context.Background(), SettingCertName)
	if err != nil || name != "aw-rest" {
		t.Errorf("cert name = %q (%v), want the adopted one untouched", name, err)
	}
}

// TestARepinThatCannotReadTheStoredNameWritesNothingAndSaysSo: the stored
// certificate name is read once, up front, and a read that failed says nothing
// about what the name was. Writing the new one anyway would record a
// certificate the guard is about to revert — with the rollback then skipped,
// because it too knows the old name is unknown — and the next apply would
// render a certificate= that is no longer on the router and fail. So nothing
// is written at all, and the household is told.
func TestARepinThatCannotReadTheStoredNameWritesNothingAndSaysSo(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	m.cfg.RepinREST = func(context.Context, string, string) error { return nil }
	// A cancelled context is a Settings.Get that failed for a reason having
	// nothing to do with what is stored — which is exactly the case being
	// modelled. The probe itself then runs on a live context, so a
	// storeCertNames call would succeed if one were made.
	dead, cancel := context.WithCancel(ctx)
	cancel()
	probe, after := m.repinBeforeProbe(dead, "aw-rest-20260903",
		func(context.Context) ProbeResult { return ProbeResult{OK: true} })
	if res := probe(ctx); !res.OK {
		t.Fatalf("probe = %+v, want the probe itself to have run", res)
	}
	name, _, err := m.cfg.Store.Settings.Get(ctx, SettingCertName)
	if err != nil {
		t.Fatal(err)
	}
	if name != "aw-rest" {
		t.Errorf("cert name = %q, want the stored one left exactly as it was", name)
	}
	want := []Warning{{Words: "Amberwall could not read which certificate your router was using, so it has not " +
		"recorded the new one, and the next change will put the old one back.", Detail: "context canceled"}}
	if warnings := after(false); !slices.Equal(warnings, want) {
		t.Errorf("warnings = %+v, want %+v: a certificate whose name could not be recorded has to be said out loud",
			warnings, want)
	}
}

// TestTheCertificateFixsRepinsExpectTheirCertificates is M5c §3.7 from
// reconcile's side. RepinREST is the verified check, and it needs the name the
// router must answer: the fix's re-pin expects the certificate the fix made,
// and the rollback's, once the guard has put the change back, the one it
// replaced. The rollback's is also handed the fingerprint pinned when the fix
// began, read before the fix's own re-pin wrote the new certificate's over
// it, so that a rollback that confirms it stays quiet (ruling PW-67); the
// fix's own is handed "". A change that commits needs no rollback. A refusal
// fails the probe, or after the rollback is a warning, in the check's own
// words.
func TestTheCertificateFixsRepinsExpectTheirCertificates(t *testing.T) {
	const refusal = "the router says it is using a different certificate from the one Amberwall was shown"
	type repinCall struct{ name, pinnedBefore string }
	pinOld, pinNew := strings.Repeat("a", 64), strings.Repeat("b", 64)
	fix, back := repinCall{"aw-rest-20260903", ""}, repinCall{"aw-rest", pinOld}
	for _, tc := range []struct {
		name      string
		refuse    int // the call RepinREST refuses: 1 the fix's, 2 the rollback's, 0 neither
		committed bool
		asked     []repinCall
		failed    string // the probe's detail, when it fails
		warnings  []Warning
	}{
		{"the change commits", 0, true, []repinCall{fix}, "", nil},
		{"the guard puts the change back", 0, false, []repinCall{fix, back}, "", nil},
		{"the router refuses the fix's certificate", 1, false, []repinCall{fix, back},
			"could not re-learn the router's new certificate: " + refusal, nil},
		{"the router refuses the old certificate back", 2, false, []repinCall{fix, back}, "",
			[]Warning{{Words: "Amberwall could not re-learn your router's certificate after the change was put back.",
				Detail: refusal}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, _, _ := managedManager(t)
			if err := m.cfg.Store.Settings.Set(ctx, "router.rest_fingerprint", pinOld); err != nil {
				t.Fatal(err)
			}
			var asked []repinCall
			m.cfg.RepinREST = func(_ context.Context, name, pinnedBefore string) error {
				asked = append(asked, repinCall{name, pinnedBefore})
				if len(asked) == tc.refuse {
					return errors.New(refusal)
				}
				if len(asked) == 1 {
					// The fix's re-pin went through: the stored pin is the new
					// certificate's now.
					if err := m.cfg.Store.Settings.Set(ctx, "router.rest_fingerprint", pinNew); err != nil {
						t.Error(err)
					}
				}
				return nil
			}
			probe, after := m.repinBeforeProbe(ctx, "aw-rest-20260903",
				func(context.Context) ProbeResult { return ProbeResult{OK: true} })
			res := probe(ctx)
			if tc.failed == "" && !res.OK {
				t.Fatalf("probe = %+v, want it to pass", res)
			}
			if tc.failed != "" && (res.OK || len(res.Checks) != 1 || res.Checks[0].Detail != tc.failed) {
				t.Fatalf("probe = %+v, want it failed with %q", res, tc.failed)
			}
			if w := after(tc.committed); !slices.Equal(w, tc.warnings) {
				t.Errorf("warnings = %+v, want %+v", w, tc.warnings)
			}
			if !slices.Equal(asked, tc.asked) {
				t.Errorf("RepinREST was asked for %+v, want %+v", asked, tc.asked)
			}
		})
	}
}
func TestAuditFixInstructionKindChangesNothing(t *testing.T) {
	// device-mode-guard needs somebody at the router; ssh-strong-crypto is one
	// of ruling R44's three, whose repair is the drift card's re-assert.
	for _, id := range []string{"device-mode-guard", "ssh-strong-crypto"} {
		t.Run(id, func(t *testing.T) {
			ctx := context.Background()
			m, _, f := managedManager(t) // managedManager leaves a pending change behind
			seedFailingAudit(t, m, id)
			before := len(f.Calls)
			draftBefore, hadDraft, err := m.Draft(ctx)
			if err != nil || !hadDraft {
				t.Fatal("expected a pending change to exist")
			}
			res, err := m.AuditFix(ctx, "ajay", id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Kind != "instruction" || res.Text == "" {
				t.Fatalf("result = %+v", res)
			}
			if res.Draft != nil || res.Started {
				t.Errorf("result = %+v — an instruction changes nothing", res)
			}
			if len(f.Calls) != before {
				t.Error("an instruction-kind fix touches nothing")
			}
			draftAfter, ok, err := m.Draft(ctx)
			if err != nil || !ok || draftAfter.Intent != draftBefore.Intent {
				t.Error("an instruction-kind fix must leave the pending change exactly as it was")
			}
		})
	}
}

// TestAuditFixReAssertOnlyItemsPointAtTheDriftCard is ruling R44: items one,
// five and six read menus the differ owns and properties it compares, and the
// renderer writes all of them unconditionally — so the router having moved is
// what the finding means, and "Put the router back" is the repair. They must
// say exactly that, in the same words items eight and nine use.
func TestAuditFixReAssertOnlyItemsPointAtTheDriftCard(t *testing.T) {
	ctx := context.Background()
	for _, id := range []string{"admin-disabled", "ssh-strong-crypto", "discovery-services-off"} {
		t.Run(id, func(t *testing.T) {
			m, _, _ := managedManager(t)
			seedFailingAudit(t, m, id)
			res, err := m.AuditFix(ctx, "ajay", id)
			if err != nil {
				t.Fatal(err)
			}
			if res.Kind != "instruction" {
				t.Fatalf("kind = %q, want instruction", res.Kind)
			}
			if res.Text != driftCardInstruction {
				t.Errorf("text = %q, want the same words items eight and nine use", res.Text)
			}
			if applyFixes[id] != nil {
				t.Error("an instruction-kind item must not also carry an intent edit")
			}
		})
	}
}

// TestDriftCardReallyShowsWhatTheseItemsRead is ruling R44's premise, pinned:
// pointing an item at "Put the router back" is only honest while the property
// it read is one the differ actually compares. A property missing from its
// menu's proplist is never read; one that is NeverSet or WriteOnly is read but
// not compared. Either would leave the card empty and the instruction a dead
// end.
func TestDriftCardReallyShowsWhatTheseItemsRead(t *testing.T) {
	for _, c := range []struct{ item, script, prop string }{
		{"admin-disabled", "/user", "disabled"},
		{"ssh-strong-crypto", "/ip/ssh", "strong-crypto"},
		{"discovery-services-off", "/tool/bandwidth-server", "enabled"},
		{"discovery-services-off", "/ip/upnp", "enabled"},
		{"discovery-services-off", "/tool/mac-server", "allowed-interface-list"},
		{"discovery-services-off", "/tool/mac-server/mac-winbox", "allowed-interface-list"},
		// The two that have pointed at the card since Task 18.
		{"firewall-matches", "/ip/firewall/filter", "action"},
		{"no-untagged-wan-accept", "/ip/firewall/filter", "action"},
	} {
		t.Run(c.item+" "+c.script, func(t *testing.T) {
			if instructionFixes[c.item] != driftCardInstruction {
				t.Fatalf("%s does not point at the drift card", c.item)
			}
			m, ok := render.MenuFor(c.script)
			if !ok {
				t.Fatalf("%s is not a menu the differ owns, so nothing puts it back", c.script)
			}
			if !slices.Contains(proplist(m), c.prop) {
				t.Fatalf("%s %s is never read, so the drift card cannot show it", c.script, c.prop)
			}
			if m.IsNeverSet(c.prop) || m.IsWriteOnly(c.prop) {
				t.Errorf("%s %s is read but not compared, so drift on it is invisible", c.script, c.prop)
			}
		})
	}
}

// TestAuditFixInstructionPrefersTheStoredWording: the stored row is what the
// screen showed, so its own instruction is the one to hand back; the table
// here is the fallback for a row that carries none.
func TestAuditFixInstructionPrefersTheStoredWording(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if err := m.cfg.Store.Hardening.Replace(ctx, time.Now(), []store.AuditRow{{
		ID: "routeros-update", Title: "t", Level: "warn", Reason: "r",
		FixKind: "instruction", Instruction: "Do the thing the card said."}}); err != nil {
		t.Fatal(err)
	}
	res, err := m.AuditFix(ctx, "ajay", "routeros-update")
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != "Do the thing the card said." {
		t.Errorf("text = %q", res.Text)
	}
}

// TestAuditFixEveryItemHasAFix pairs the nineteen ids with the nineteen
// fixes, so an audit item added or renamed cannot quietly lose its fix. It
// runs over the all-pass fixture, which is what proves the *set* of ids; the
// other half — that each failing branch names the kind the fix table carries
// — rides along in TestAuditFindsEachProblem's own break-one-thing table,
// which is where the failing branches already are.
func TestAuditFixEveryItemHasAFix(t *testing.T) {
	items := AuditChecks(hardenedInput(t), loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10")
	if len(items) != len(auditFixKinds) {
		t.Fatalf("%d audit items but %d fixes", len(items), len(auditFixKinds))
	}
	for _, it := range items {
		kind, ok := auditFixKinds[it.ID]
		if !ok {
			t.Errorf("audit item %q has no fix", it.ID)
			continue
		}
		switch kind {
		case fixApply:
			if applyFixes[it.ID] == nil {
				t.Errorf("%s is apply-kind with no intent edit", it.ID)
			}
		case fixMaintenance:
			if !maintenanceIDs[it.ID] {
				t.Errorf("%s is maintenance-kind with no op list", it.ID)
			}
		case fixInstruction:
			if instructionFixes[it.ID] == "" {
				t.Errorf("%s is instruction-kind with no text", it.ID)
			}
		default:
			t.Errorf("%s has fix kind %q", it.ID, kind)
		}
	}
}

func TestAuditFixRefusesAPassingItemAndAnUnknownOne(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if _, err := m.Audit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AuditFix(ctx, "ajay", "does-not-exist"); !errors.Is(err, ErrNoSuchAuditItem) {
		t.Fatalf("= %v", err)
	}
	if _, err := m.AuditFix(ctx, "ajay", "admin-disabled"); !errors.Is(err, ErrNothingToFix) {
		t.Fatalf("fixing a passing item = %v, want ErrNothingToFix", err)
	}
}

// TestAuditFixRefusesWhenNoAuditHasRun: the fix acts on what the screen
// showed. With no stored report there is nothing it could be acting on.
func TestAuditFixRefusesWhenNoAuditHasRun(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if _, err := m.AuditFix(ctx, "ajay", "ssh-strong-crypto"); !errors.Is(err, ErrNothingToFix) {
		t.Fatalf("= %v", err)
	}
}

// TestAuditFixRefusesARowThatNamesNoFix covers the two stored rows that carry
// no fix but are not passes: a check that could not read what it needed, and
// a row from an older Amberwall naming a fix this build does not have.
func TestAuditFixRefusesARowThatNamesNoFix(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if err := m.cfg.Store.Hardening.Replace(ctx, time.Now(), []store.AuditRow{
		{ID: "rest-certificate", Title: "t", Level: "warn",
			Reason: "Amberwall could not check this: the router did not report its certificates.", FixKind: "none"},
		{ID: "ssh-strong-crypto", Title: "t", Level: "fail", Reason: "r", FixKind: "maintenance"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AuditFix(ctx, "ajay", "rest-certificate"); !errors.Is(err, ErrNothingToFix) {
		t.Errorf("a check that could not read anything = %v, want ErrNothingToFix", err)
	}
	if _, err := m.AuditFix(ctx, "ajay", "ssh-strong-crypto"); !errors.Is(err, ErrNoSuchAuditItem) {
		t.Errorf("a row naming the wrong fix = %v, want ErrNoSuchAuditItem", err)
	}
	if m.ApplyState().Running {
		t.Error("neither refusal may start an apply")
	}
}

// TestOpCommandRunsThroughTheClientsCommandMethod: the executor's fifth kind,
// which exists only for the take-over-only menus a maintenance fix writes.
func TestOpCommandRunsThroughTheClientsCommandMethod(t *testing.T) {
	f := routeros.NewFake()
	ids := map[string]string{}
	op := Op{Kind: OpCommand, Menu: "/certificate/sign", Path: "certificate/sign",
		Props: map[string]string{"number": "aw-rest"}}
	if err := execOp(context.Background(), f, op, ids, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 1 || f.Calls[0] != "command certificate/sign" {
		t.Fatalf("calls = %v", f.Calls)
	}
	// It describes and prints without a Ref, and never panics.
	if line := op.Line(); !strings.Contains(line, "/certificate/sign command") {
		t.Errorf("line = %q", line)
	}
	lines := Describe(Plan{Ops: []Op{op}}, &intent.Document{})
	if len(lines) != 1 || lines[0].Text == "" {
		t.Fatalf("describe = %+v", lines)
	}
}

// TestOpCommandFailureFailsTheOp: a command RouterOS refuses must fail the
// apply like any other operation, never pass silently.
func TestOpCommandFailureFailsTheOp(t *testing.T) {
	f := &commandFailingClient{Client: routeros.NewFake()}
	op := Op{Kind: OpCommand, Menu: "/certificate/import", Path: "certificate/import",
		Props: map[string]string{"file-name": "aw-cacerts.pem"}}
	if err := execOp(context.Background(), f, op, map[string]string{}, nil); err == nil {
		t.Fatal("a refused command must fail the operation")
	}
}

// TestDiffNeverEmitsACommand: OpCommand is take-over/maintenance-only. The
// differ has no identity to attach one to and must never produce one.
func TestDiffNeverEmitsACommand(t *testing.T) {
	set := renderFixture(t, "hap-ax3-home.yaml")
	plan := Diff(Live{}, set, Options{})
	for _, o := range plan.Ops {
		if o.Kind == OpCommand {
			t.Fatalf("the differ emitted a command op: %s", o.Line())
		}
	}
	plan = Diff(liveOf(t, set), set, Options{Previous: set, RemoveUntagged: true})
	for _, o := range plan.Ops {
		if o.Kind == OpCommand {
			t.Fatalf("the differ emitted a command op: %s", o.Line())
		}
	}
}

type commandFailingClient struct {
	routeros.Client
}

func (c *commandFailingClient) Command(context.Context, string, map[string]string) ([]routeros.Object, error) {
	return nil, &routeros.Error{Status: 400, Message: "Bad Request", Detail: "failure: no such file"}
}

func rowNamed(rows []routeros.Object, name string) routeros.Object {
	for _, r := range rows {
		if r["name"] == name {
			return r
		}
	}
	return nil
}

// TestAuditFixRestCertificateAfterAHandRename: after a hand rename the audit
// stores a failing item twelve, so the certificate fix is accepted rather
// than answered with "nothing to fix". aw-rest is free again, so the fix
// makes a fresh aw-rest and points www-ssl at it, the name every render and
// the drift check want.
func TestAuditFixRestCertificateAfterAHandRename(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	wireSSH(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	m.cfg.RepinREST = func(context.Context, string, string) error { return nil }
	setSetting(t, st, SettingCertName, "aw-rest")
	f.Tables["certificate"] = []routeros.Object{
		{".id": "*1", "name": "renamed-by-hand", "expires-after": "520w1d", "common-name": "home-router"}}
	www := rowNamed(f.Tables["ip/service"], "www-ssl")
	www["certificate"] = "renamed-by-hand"

	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	item := itemOf(rep.Items, "rest-certificate")
	const gone = "The certificate Amberwall uses to recognise your router is not on the router any more."
	if item.Level != levelFail || item.Reason != gone || item.FixKind != fixMaintenance {
		t.Errorf("rest-certificate = %s (%q, %s), want %s (%q, %s)",
			item.Level, item.Reason, item.FixKind, levelFail, gone, fixMaintenance)
	}

	before := len(f.Calls)
	res, err := m.AuditFix(ctx, "ajay", "rest-certificate")
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "maintenance" || !res.Started {
		t.Fatalf("AuditFix = %+v, want the maintenance fix started", res)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}

	want := []string{"add certificate", "command certificate/sign", "set ip/service " + www[".id"]}
	if got := writesOf(f.Calls[before:]); !slices.Equal(got, want) {
		t.Errorf("writes = %q, want %q", got, want)
	}
	if got := rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"]; got != "aw-rest" {
		t.Errorf("www-ssl serves %q, want aw-rest", got)
	}
	for _, name := range []string{"aw-rest", "renamed-by-hand"} {
		if rowNamed(f.Tables["certificate"], name) == nil {
			t.Errorf("no %s certificate on the router: %v", name, f.Tables["certificate"])
		}
	}
	name, _, err := m.cfg.Store.Settings.Get(ctx, SettingCertName)
	if err != nil {
		t.Fatal(err)
	}
	if name != "aw-rest" {
		t.Errorf("cert name = %q, want aw-rest", name)
	}
}
