package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// otherRouterID is a second router's ID, for the tests of O1's gate.
const otherRouterID = "serial:OTHER0000001"

// setSetting writes one setting, or deletes it when v is "".
func setSetting(t *testing.T, st *store.Store, k, v string) {
	t.Helper()
	ctx := context.Background()
	var err error
	if v == "" {
		err = st.Settings.Delete(ctx, k)
	} else {
		err = st.Settings.Set(ctx, k, v)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// adoptConverging is the state Adopt leaves on a router that does not run
// the document yet: the ID bound, router.managed unset, and the pending
// change an adopt-converge draft. The draft is the pending change already
// there, or the current version's document when there is none.
func adoptConverging(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		cur, _, err := st.Versions.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		d = store.Draft{At: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC), User: "ajay",
			BaseVersion: cur.ID, Intent: cur.Intent}
	}
	d.Source = "adopt-converge"
	if err := st.Drafts.Put(ctx, d); err != nil {
		t.Fatal(err)
	}
	setSetting(t, st, SettingManaged, "")
}

// gateRun is one write entry point, set up on a managed router bound to
// testRouterID (bindTestRouter) and ready to call.
type gateRun struct {
	m    *Manager
	st   *store.Store
	f    *routeros.Fake
	call func() error
	// kept checks what a refused call leaves as it was beside the router:
	// the pause row a resume would end, the file a fix would upload.
	kept func(t *testing.T)
}

// gateEntry is one of the write entry points O1's gate stands in front of.
type gateEntry struct {
	name  string
	start func(t *testing.T) gateRun
	// pending is set for StartApply, the one entry point that sends the
	// pending change and so the one O1's adopt-converge exception lets run.
	pending bool
	// waits is set for ResumeDue, which answers nil on a router Amberwall
	// does not manage, and keeps every row.
	waits bool
}

// pausedRouter is a managed router with Kids iPad paused until 12:30, in the
// current version, the pause row and the pending change.
func pausedRouter(t *testing.T) (*Manager, *store.Store, *routeros.Fake) {
	t.Helper()
	m, st, f := managedManager(t)
	instantApply(t, m)
	ends := applyEnds(m)
	if err := pauseKidsIPad(m)(); err != nil {
		t.Fatal(err)
	}
	<-ends
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("the pause = %+v", state.Result)
	}
	return m, st, f
}

// pauseRowKept checks that Kids iPad's pause row is still there.
func pauseRowKept(st *store.Store) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		if _, ok, err := st.Pauses.Get(context.Background(), "device", "kids-ipad"); err != nil || !ok {
			t.Errorf("Kids iPad's pause row: ok=%v err=%v, want it kept", ok, err)
		}
	}
}

// gateEntries is every write entry point the spec's table names (launch-safety
// spec O1, Tests): StartApply, startInstant through a pause and a resume,
// ResumeDue, AddPeer, RemovePeer, AuditFix, startMaintenance and SyncLists.
func gateEntries() []gateEntry {
	ctx := context.Background()
	return []gateEntry{
		{name: "StartApply", pending: true, start: func(t *testing.T) gateRun {
			m, st, f := managedManager(t) // with a pending change
			instantApply(t, m)
			return gateRun{m: m, st: st, f: f, call: func() error { return m.StartApply(ctx, "ajay", "", false) }}
		}},
		{name: "a pause", start: func(t *testing.T) gateRun {
			m, st, f := managedManager(t)
			instantApply(t, m)
			return gateRun{m: m, st: st, f: f, call: pauseKidsIPad(m), kept: func(t *testing.T) {
				if _, ok, err := st.Pauses.Get(ctx, "device", "kids-ipad"); err != nil || ok {
					t.Errorf("Kids iPad's pause row: ok=%v err=%v, want none left behind", ok, err)
				}
			}}
		}},
		{name: "a resume", start: func(t *testing.T) gateRun {
			m, st, f := pausedRouter(t)
			return gateRun{m: m, st: st, f: f, kept: pauseRowKept(st),
				call: func() error { return m.ClearPause(ctx, "ajay", "device", "kids-ipad") }}
		}},
		{name: "ResumeDue", waits: true, start: func(t *testing.T) gateRun {
			m, st, f := pausedRouter(t)
			return gateRun{m: m, st: st, f: f, kept: pauseRowKept(st),
				call: func() error { return m.ResumeDue(ctx, time.Date(2026, 9, 3, 12, 31, 0, 0, time.UTC)) }}
		}},
		{name: "AddPeer", start: func(t *testing.T) gateRun {
			m, st, f := vpnManager(t, nil, nil)
			instantApply(t, m)
			return gateRun{m: m, st: st, f: f, call: func() error {
				_, err := m.AddPeer(ctx, "ajay", "Gate phone", false)
				return err
			}}
		}},
		{name: "RemovePeer", start: func(t *testing.T) gateRun {
			m, st, f := vpnManager(t, nil, nil)
			instantApply(t, m)
			return gateRun{m: m, st: st, f: f, call: func() error { return m.RemovePeer(ctx, "ajay", "ajay-phone") }}
		}},
		{name: "AuditFix", start: func(t *testing.T) gateRun {
			m, st, f := managedManager(t)
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			srv := wireSSH(t, m)
			f.Tables["certificate/import"] = []routeros.Object{
				{"certificates-imported": "122", "files-imported": "1", "decryption-failures": "0"}}
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
			m.cfg.RepinREST = func(context.Context, string, string) error { return nil }
			seedFailingAudit(t, m, "ca-bundle")
			return gateRun{m: m, st: st, f: f,
				call: func() error {
					_, err := m.AuditFix(ctx, "ajay", "ca-bundle")
					return err
				},
				kept: func(t *testing.T) {
					if _, uploaded := srv.File(cacerts.FileName); uploaded {
						t.Error("the CA bundle was uploaded: the gate comes before the fix's upload")
					}
				}}
		}},
		{name: "StartMaintenance", start: func(t *testing.T) gateRun {
			m, st, f := managedManager(t)
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			f.Tables["system/logging/action"] = []routeros.Object{
				{".id": "*99", "name": "awremote", "remote": "10.0.0.1"}}
			m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
			ops := []Op{{Kind: OpSet, Menu: "/system/logging/action", Path: "system/logging/action",
				Ref: "name:awremote", ID: "*99", Props: map[string]string{"remote": "192.168.88.10"}}}
			return gateRun{m: m, st: st, f: f, call: func() error {
				return m.StartMaintenance(ctx, "ajay", ops, []string{"Told the router where to send its log again"})
			}}
		}},
		{name: "SyncLists", start: func(t *testing.T) gateRun {
			m, st, f := managedManager(t)
			m.cfg.Feeds = &stubFeeds{assembly: oneList("203.0.113.9/32")}
			return gateRun{m: m, st: st, f: f, call: func() error { return m.SyncLists(ctx) }}
		}},
	}
}

// TestTheGateGuardsEveryWriteEntryPoint is the spec's one table over every
// write entry point (launch-safety spec O1). The axes are the bound ID
// (render.router_id), the connected ID (router.id) and router.managed, and
// one case pins each term of the gate: it passes when router.id equals
// render.router_id, both are set, and router.managed is "1", or, for
// StartApply alone, when the pending change is Adopt's adopt-converge draft.
// A refused call makes no router call at all, not even a read, and starts
// nothing.
func TestTheGateGuardsEveryWriteEntryPoint(t *testing.T) {
	cases := []struct {
		name string
		set  func(t *testing.T, st *store.Store)
		// want is what an entry point answers; nil means it runs.
		want error
		// pendingRuns: StartApply runs here, where the others answer want.
		pendingRuns bool
	}{
		{name: "the same router, managed"},
		{name: "a different router", want: ErrDifferentRouter,
			set: func(t *testing.T, st *store.Store) { setSetting(t, st, SettingRouterID, otherRouterID) }},
		{name: "no router connected", want: ErrNotManaged,
			set: func(t *testing.T, st *store.Store) { setSetting(t, st, SettingRouterID, "") }},
		{name: "no router bound", want: ErrNotManaged,
			set: func(t *testing.T, st *store.Store) { setSetting(t, st, SettingBoundRouterID, "") }},
		{name: "the same router, not managed", want: ErrNotManaged,
			set: func(t *testing.T, st *store.Store) { setSetting(t, st, SettingManaged, "") }},
		{name: "an adopt-converge draft on the same router, not managed", want: ErrNotManaged, pendingRuns: true,
			set: adoptConverging},
	}
	visited := 0
	for _, e := range gateEntries() {
		for _, c := range cases {
			t.Run(e.name+"/"+c.name, func(t *testing.T) {
				r := e.start(t)
				if c.set != nil {
					c.set(t, r.st)
				}
				want := c.want
				if e.pending && c.pendingRuns {
					want = nil
				}
				offset := len(r.f.Calls)
				err := r.call()
				if want == nil {
					if err != nil {
						t.Fatalf("%s = %v, want it to run", e.name, err)
					}
					if r.m.ApplyState().Running {
						if state := waitForApply(t, r.m); !state.Result.OK {
							t.Fatalf("the apply = %+v", state.Result)
						}
					}
					if len(writesOf(r.f.Calls[offset:])) == 0 {
						t.Errorf("%s ran and wrote nothing to the router", e.name)
					}
					return
				}
				switch {
				case e.waits && err != nil:
					t.Errorf("%s = %v, want nil: the resume waits for the router Amberwall manages", e.name, err)
				case !e.waits && !errors.Is(err, want):
					t.Errorf("%s = %v, want %v", e.name, err, want)
				}
				if calls := r.f.Calls[offset:]; len(calls) > 0 {
					t.Errorf("%s made router calls %v: the gate comes before any router read", e.name, calls)
				}
				if r.m.ApplyState().Running {
					t.Errorf("%s started an apply", e.name)
				}
				if r.kept != nil {
					r.kept(t)
				}
			})
			visited++
		}
	}
	if visited < 9*6 {
		t.Fatalf("visited %d cases, want 54: nine entry points by six cases", visited)
	}
}

// TestTheComparedReadsRefuseARouterAmberwallDoesNotManage: the reads that
// compare the router with the current version refuse a router Amberwall does
// not manage, before any router read (launch-safety spec O1). To all of them
// but Preview a different router is one Amberwall does not manage. Preview
// says it is a different router, as StartApply does: the pending change is
// kept, frozen, for the router it was made for.
func TestTheComparedReadsRefuseARouterAmberwallDoesNotManage(t *testing.T) {
	ctx := context.Background()
	reads := []struct {
		name      string
		call      func(m *Manager) error
		different error
	}{
		{"Preview", func(m *Manager) error { _, err := m.Preview(ctx); return err }, ErrDifferentRouter},
		{"the drift check", func(m *Manager) error { _, err := m.CheckDrift(ctx); return err }, ErrNotManaged},
		{"the audit", func(m *Manager) error { _, err := m.Audit(ctx); return err }, ErrNotManaged},
		{"Reassert", func(m *Manager) error { _, err := m.Reassert(ctx, "ajay", true); return err }, ErrNotManaged},
		{"the leftovers card's Finish", func(m *Manager) error { _, err := m.Finish(ctx, "ajay"); return err }, ErrNotManaged},
	}
	cases := []struct {
		name string
		set  func(t *testing.T, st *store.Store)
		// different: the read answers its own error for a different router.
		different bool
	}{
		{"a different router", func(t *testing.T, st *store.Store) { setSetting(t, st, SettingRouterID, otherRouterID) }, true},
		{"no router connected", func(t *testing.T, st *store.Store) { setSetting(t, st, SettingRouterID, "") }, false},
		{"the same router, not managed", func(t *testing.T, st *store.Store) { setSetting(t, st, SettingManaged, "") }, false},
	}
	visited := 0
	for _, rd := range reads {
		for _, c := range cases {
			t.Run(rd.name+"/"+c.name, func(t *testing.T) {
				m, st, f := managedManager(t) // with a pending change
				before, _, err := st.Drafts.Get(ctx)
				if err != nil {
					t.Fatal(err)
				}
				c.set(t, st)
				want := ErrNotManaged
				if c.different {
					want = rd.different
				}
				offset := len(f.Calls)
				if err := rd.call(m); !errors.Is(err, want) {
					t.Errorf("%s = %v, want %v", rd.name, err, want)
				}
				if calls := f.Calls[offset:]; len(calls) > 0 {
					t.Errorf("%s made router calls %v", rd.name, calls)
				}
				if after, _, err := st.Drafts.Get(ctx); err != nil || after.Source != before.Source || !after.At.Equal(before.At) {
					t.Errorf("the pending change is now %+v (err %v), want it kept as it was", after, err)
				}
			})
			visited++
		}
	}
	if visited < 5*3 {
		t.Fatalf("visited %d cases, want 15", visited)
	}
}

// TestTheFirstCheckOnADataDirectoryFromBeforeO1BindsBoth: a data directory
// from before O1 has router.managed = "1" and neither ID. The first ownership
// check reads the router's ID through the pinned client, the serial from the
// router and the host key from its stored pin, writes both settings and says
// so once. A router with neither has no ID, and nothing is written.
func TestTheFirstCheckOnADataDirectoryFromBeforeO1BindsBoth(t *testing.T) {
	for _, tc := range []struct {
		name        string
		routerboard []routeros.Object // nil: no routerboard menu, as on a CHR
		hostKey     string            // router.ssh_fingerprint
		want        string
	}{
		{"a router with a serial", []routeros.Object{{"model": "C53UiG+5HPaxD2HPaxD",
			"serial-number": "TESTSERIAL013"}}, "SHA256:ax3-host-key", "serial:TESTSERIAL013"},
		{"a router with no serial", nil, "SHA256:chr-host-key", "hostkey:SHA256:chr-host-key"},
		{"a router with neither", nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, f := managedManager(t)
			setSetting(t, st, SettingRouterID, "")
			setSetting(t, st, SettingBoundRouterID, "")
			setSetting(t, st, "router.ssh_fingerprint", tc.hostKey)
			if tc.routerboard != nil {
				f.Tables["system/routerboard"] = tc.routerboard
			}
			buf := captureSlog(t)
			for range 2 {
				err := m.ownsRouter(ctx)
				if tc.want == "" && !errors.Is(err, ErrNotManaged) {
					t.Fatalf("ownsRouter = %v, want ErrNotManaged: a router with no ID cannot be bound", err)
				}
				if tc.want != "" && err != nil {
					t.Fatalf("ownsRouter = %v, want it to bind %s and pass", err, tc.want)
				}
			}
			for _, k := range []string{SettingRouterID, SettingBoundRouterID} {
				if got, _, _ := st.Settings.Get(ctx, k); got != tc.want {
					t.Errorf("%s = %q, want %q", k, got, tc.want)
				}
			}
			want := 0
			if tc.want != "" {
				want = 1
			}
			if n := strings.Count(buf.String(), `msg="recorded which router Amberwall manages" router=`+tc.want); n != want {
				t.Errorf("the binding was logged %d times, want %d:\n%s", n, want, buf.String())
			}
		})
	}
}

// TestResumeDueSaysOncePerEpisodeThatResumesWait: while the router connected
// is not the one Amberwall manages, a due timed resume waits, and ResumeDue
// says so once, not on every tick (launch-safety spec O1). Nothing due, nothing
// said. A tick with the router Amberwall manages ends the episode, and the
// next one is said again.
func TestResumeDueSaysOncePerEpisodeThatResumesWait(t *testing.T) {
	ctx := context.Background()
	m, st, f := pausedRouter(t) // Kids iPad, until 12:30
	buf := captureSlog(t)
	const waiting = "timed resumes are waiting: the router connected is not the one Amberwall manages"
	before, after := time.Date(2026, 9, 3, 12, 29, 0, 0, time.UTC), time.Date(2026, 9, 3, 12, 31, 0, 0, time.UTC)
	tick := func(at time.Time) {
		t.Helper()
		if err := m.ResumeDue(ctx, at); err != nil {
			t.Fatalf("ResumeDue at %s = %v, want nil", at.Format("15:04"), err)
		}
	}
	said := func() int { return strings.Count(buf.String(), waiting) }
	offset := len(f.Calls)

	setSetting(t, st, SettingRouterID, otherRouterID)
	tick(before)
	if n := said(); n != 0 {
		t.Fatalf("said %d times with nothing due, want 0", n)
	}
	for range 3 {
		tick(after)
	}
	if n := said(); n != 1 {
		t.Fatalf("said %d times over three ticks of one episode, want 1", n)
	}
	setSetting(t, st, SettingRouterID, testRouterID)
	tick(before) // the router Amberwall manages is back; nothing is due yet
	setSetting(t, st, SettingRouterID, otherRouterID)
	tick(after)
	if n := said(); n != 2 {
		t.Fatalf("said %d times over two episodes, want 2", n)
	}
	if w := writesOf(f.Calls[offset:]); len(w) > 0 {
		t.Errorf("the router got %v while the resume waited", w)
	}
	pauseRowKept(st)(t)
}

// certStore is a store whose router.managed is managed ("" leaves it unset).
func certStore(t *testing.T, managed string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	setSetting(t, st, SettingManaged, managed)
	return st
}

// TestAdoptCertNameStoresTheNameAndThePrevious: on the router Amberwall
// manages, the certificate www-ssl now serves becomes the one the router is
// rendered with, and the one it replaced, still on the router, stays
// Amberwall's (render.prev_cert_name).
func TestAdoptCertNameStoresTheNameAndThePrevious(t *testing.T) {
	st := certStore(t, "1")
	changed, err := AdoptCertName(context.Background(), st, "home-cert")
	if err != nil || !changed {
		t.Fatalf("AdoptCertName = %v, %v; want true, nil", changed, err)
	}
	if got := settingOf(t, st, SettingCertName); got != "home-cert" {
		t.Errorf("render.cert_name = %q, want home-cert", got)
	}
	if got := settingOf(t, st, SettingPrevCertName); got != "aw-rest" {
		t.Errorf("render.prev_cert_name = %q, want aw-rest, the default the router was rendered with", got)
	}
}

// TestAdoptCertNameLeavesARouterItDoesNotManageAlone: render.* belongs to the
// bound router, so a read-only router's certificate is never adopted.
func TestAdoptCertNameLeavesARouterItDoesNotManageAlone(t *testing.T) {
	st := certStore(t, "0")
	setSetting(t, st, SettingCertName, "aw-rest-20261025")
	if changed, err := AdoptCertName(context.Background(), st, "home-cert"); err != nil || changed {
		t.Fatalf("AdoptCertName = %v, %v; want false, nil", changed, err)
	}
	if got := settingOf(t, st, SettingCertName); got != "aw-rest-20261025" {
		t.Errorf("render.cert_name = %q, want aw-rest-20261025 kept", got)
	}
	if got := settingOf(t, st, SettingPrevCertName); got != "" {
		t.Errorf("render.prev_cert_name = %q, want it left unset", got)
	}
}

// TestAdoptCertNameWritesNothingForTheSameName: the stored name, read through
// the one default, is compared with the router's answer. When they are equal
// nothing is written and render.prev_cert_name stays, as on the certificate
// fix's own re-pin, which stores both names before the pin is swapped.
func TestAdoptCertNameWritesNothingForTheSameName(t *testing.T) {
	t.Run("a stored name", func(t *testing.T) {
		st := certStore(t, "1")
		setSetting(t, st, SettingCertName, "aw-rest-20261025")
		setSetting(t, st, SettingPrevCertName, "aw-rest")
		if changed, err := AdoptCertName(context.Background(), st, "aw-rest-20261025"); err != nil || changed {
			t.Fatalf("AdoptCertName = %v, %v; want false, nil", changed, err)
		}
		if got := settingOf(t, st, SettingPrevCertName); got != "aw-rest" {
			t.Errorf("render.prev_cert_name = %q, want aw-rest kept", got)
		}
	})
	t.Run("the default, never stored", func(t *testing.T) {
		st := certStore(t, "1")
		if changed, err := AdoptCertName(context.Background(), st, "aw-rest"); err != nil || changed {
			t.Fatalf("AdoptCertName = %v, %v; want false, nil", changed, err)
		}
		for _, k := range []string{SettingCertName, SettingPrevCertName} {
			if got := settingOf(t, st, k); got != "" {
				t.Errorf("%s = %q, want it left unset", k, got)
			}
		}
	})
}

// TestAdoptCertNameIgnoresAnEmptyName: a router that names no certificate
// gives nothing to adopt.
func TestAdoptCertNameIgnoresAnEmptyName(t *testing.T) {
	st := certStore(t, "1")
	if changed, err := AdoptCertName(context.Background(), st, ""); err != nil || changed {
		t.Fatalf("AdoptCertName = %v, %v; want false, nil", changed, err)
	}
	if got := settingOf(t, st, SettingCertName); got != "" {
		t.Errorf("render.cert_name = %q, want it left unset", got)
	}
}

// TestAdoptCertNameReportsAStoreItCannotRead: a store that can't be read
// answers its error, and nothing is adopted.
func TestAdoptCertNameReportsAStoreItCannotRead(t *testing.T) {
	st := certStore(t, "1")
	_ = st.Close()
	if changed, err := AdoptCertName(context.Background(), st, "home-cert"); err == nil || changed {
		t.Errorf("AdoptCertName on a closed store = %v, %v; want false and an error", changed, err)
	}
}
