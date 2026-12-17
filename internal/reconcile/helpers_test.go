package reconcile

import (
	"context"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

var testParams = render.Params{HostIP: "192.168.88.10", SyslogPort: 514,
	AmberwallPassword: "aw-test-password", AdminPassword: "admin-test-password"}

func loadDoc(t *testing.T, name string) *intent.Document {
	t.Helper()
	data, err := os.ReadFile("../intent/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func mustRender(t *testing.T, doc *intent.Document) *render.ResourceSet {
	t.Helper()
	return mustRenderWith(t, doc, testParams)
}

func mustRenderWith(t *testing.T, doc *intent.Document, p render.Params) *render.ResourceSet {
	t.Helper()
	set, err := render.Render(doc, p)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func renderFixture(t *testing.T, name string) *render.ResourceSet {
	t.Helper()
	return mustRender(t, loadDoc(t, name))
}

func mustMenu(t *testing.T, live *Live, script string) MenuState {
	t.Helper()
	st, ok := live.Menu(script)
	if !ok {
		t.Fatalf("menu %s missing from live", script)
	}
	return st
}

func setLiveMenu(live *Live, st MenuState) {
	for i := range live.Menus {
		if live.Menus[i].Menu.Script == st.Menu.Script {
			for j := range st.Rows {
				st.Rows[j].Index = j
			}
			live.Menus[i] = st
			return
		}
	}
	live.Menus = append(live.Menus, st)
}

// fakeFromSet seeds a routeros.Fake with exactly the rows a router would hold
// after applying set — the "already in the rendered state" starting point the
// bench and the CHR rig both reach before adoption.
//
// A row identified by name rather than an aw: comment (RefKind "name": e.g.
// /ip/service's built-in rows, /user's "admin" — see live.go's Ref doc
// comment) is set only, by render.Object.Target; the renderer never restates
// that name as a property on a plain "set" (RouterOS already knows which row
// it means), so liveOf's projection never carries the menu's NameProp either.
// A real router's own GET always reports it regardless of what Amberwall set
// — this is purely a limitation of projecting live rows without a router in
// the room — so it is patched in here from Row.Ref, the one place that
// identity still exists before it is flattened into a routeros.Object's plain
// map[string]string. Without this, Diff's live-side matching (which, unlike
// this projection, has only raw properties to reconstruct an identity from)
// cannot find these rows by name, and reports every one of them as though it
// had been deleted.
func fakeFromSet(t *testing.T, set *render.ResourceSet) *routeros.Fake {
	t.Helper()
	f := routeros.NewFake()
	live := liveOf(t, set)
	for _, st := range live.Menus {
		rows := []routeros.Object{}
		for _, r := range st.Rows {
			row := routeros.Object{".id": r.ID}
			for k, v := range r.Props {
				// A real router's REST API reports a Menu.RESTAlias property
				// under its own REST name, never the console name the
				// renderer uses (see live.go's normalizeRow/proplist) — e.g.
				// /ip/service's "address" comes back as "available-from".
				// This projection has no router in the room either, so it
				// must translate the same way fakeFromSet already patches in
				// a name-identified row's NameProp below.
				if rest, ok := st.Menu.RESTAlias[k]; ok {
					k = rest
				}
				row[k] = v
			}
			if r.Ref.Kind == RefName && st.Menu.NameProp != "" {
				if _, ok := row[st.Menu.NameProp]; !ok {
					row[st.Menu.NameProp] = r.Ref.Value
				}
			}
			rows = append(rows, row)
		}
		f.Tables[st.Menu.Path] = rows
	}
	return f
}

// fakeFromDoc is fakeFromSet over doc's own render, plus the facts menus
// Adopt reads (Any MikroTik spec D1): the fake answers the router the
// document describes, so an adoption against it fits. Callers that want a
// different router overwrite the tables.
func fakeFromDoc(t *testing.T, doc *intent.Document) *routeros.Fake {
	t.Helper()
	f := fakeFromSet(t, mustRender(t, doc))
	seedFacts(t, f, doc)
	return f
}

// seedFacts writes the menus routeros.GetFacts reads — system/resource,
// system/device-mode, system/package, interface, and, when the document's
// part has radios, interface/wifi/radio with each radio's bands spelled
// "<band>:20mhz" — as a router whose hardware is that part.
func seedFacts(t *testing.T, f *routeros.Fake, doc *intent.Document) {
	t.Helper()
	hw := doc.Router.Hardware
	f.Tables["system/resource"] = []routeros.Object{{
		"board-name": hw.Board, "version": "7.24.1 (stable)", "architecture-name": "arm64",
		"cpu-count": "4", "total-memory": "1073741824", "free-memory": "700000000", "uptime": "1m2s"}}
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "advanced", "flagged": "false"}}
	pkgs := []routeros.Object{{"name": "routeros"}}
	ifaces := []routeros.Object{}
	for _, p := range hw.Ports {
		ifaces = append(ifaces, routeros.Object{"name": p, "type": "ether", "running": "true",
			"disabled": "false", "mac-address": "AA:BB:CC:00:00:01", "default-name": p})
	}
	if len(hw.Radios) > 0 {
		pkgs = append(pkgs, routeros.Object{"name": "wifi-qcom"})
		for _, key := range slices.Sorted(maps.Keys(hw.Radios)) {
			r := hw.Radios[key]
			ifaces = append(ifaces, routeros.Object{"name": r.Interface, "type": "wifi", "running": "true",
				"disabled": "false", "mac-address": "AA:BB:CC:00:00:07", "default-name": r.Interface})
			f.Tables["interface/wifi/radio"] = append(f.Tables["interface/wifi/radio"],
				routeros.Object{"name": r.Interface, "interface": r.Interface, "bands": r.Band + ":20mhz"})
		}
	}
	f.Tables["system/package"] = pkgs
	f.Tables["interface"] = append(f.Tables["interface"], ifaces...)
}

// testRouterID is the router the shared rigs bind (bindTestRouter).
const testRouterID = "serial:TESTSERIAL013"

// bindTestRouter sets router.id and render.router_id both to testRouterID:
// the router connected is the one Amberwall manages (launch-safety spec O1).
// O1's gate (ownsRouter) then passes as soon as an Adopt, a take-over or an
// apply sets router.managed, as every test written before O1 expects.
// testManager and ensureManagedCHR call it; a test of the gate itself
// rewrites or deletes either setting after it.
func bindTestRouter(t *testing.T, st *store.Store) {
	t.Helper()
	for _, k := range []string{SettingRouterID, SettingBoundRouterID} {
		if err := st.Settings.Set(context.Background(), k, testRouterID); err != nil {
			t.Fatal(err)
		}
	}
}

// testManager is a manager over c with a store of its own, which holds the
// service password and is bound to testRouterID (bindTestRouter).
func testManager(t *testing.T, c routeros.Client) (*Manager, *store.Store) {
	t.Helper()
	return testManagerIn(t, c, t.TempDir())
}

// testManagerIn is testManager with its store in dir, for a test that opens
// the store's database itself (breakStore).
func testManagerIn(t *testing.T, c routeros.Client, dir string) (*Manager, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Settings.SetSecret(context.Background(), "router.password", "aw-test-password"); err != nil {
		t.Fatal(err)
	}
	bindTestRouter(t, st)
	m := NewManager(ManagerConfig{
		Store:  st,
		Client: func() (routeros.Client, error) { return c, nil },
		Now:    func() time.Time { return time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC) },
	})
	return m, st
}

func adoptRequest(t *testing.T, name string) AdoptRequest {
	t.Helper()
	data, err := os.ReadFile("../intent/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return AdoptRequest{Intent: string(data), HostIP: "192.168.88.10", CertName: "aw-rest", SSHKeyFile: "amberwall.pub"}
}

// adoptRequestOf is adoptRequest over intent text already in hand (a
// fixture the test has edited), rather than over a fixture's file.
func adoptRequestOf(t *testing.T, intentYAML string) AdoptRequest {
	t.Helper()
	return AdoptRequest{Intent: intentYAML, HostIP: "192.168.88.10", CertName: "aw-rest", SSHKeyFile: "amberwall.pub"}
}

func loadYAML(s string) (*intent.Document, error) { return intent.Load([]byte(s)) }

// storeNewFailedVersion is a version that never applied: Rollback must refuse
// it outright (there is no live state it ever produced to go back to). The
// intent is the real fixture, valid end to end, so this stays a meaningful
// row rather than a row that merely happens to satisfy the store's own
// (much narrower) state/source CHECK constraints.
func storeNewFailedVersion() store.NewVersion {
	data, err := os.ReadFile("../intent/testdata/hap-ax3-home.yaml")
	if err != nil {
		panic(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		panic(err)
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		panic(err)
	}
	return store.NewVersion{At: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC), User: "ajay", Source: "import",
		State: "aborted", Intent: raw}
}
