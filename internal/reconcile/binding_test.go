package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// settingOf is one setting's value, "" when it is not set.
func settingOf(t *testing.T, st *store.Store, k string) string {
	t.Helper()
	v, _, err := st.Settings.Get(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// parkStaleDraft parks a pending change made for the router bound before:
// Put back's, with its "remove additions" flag.
func parkStaleDraft(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	raw, err := loadDoc(t, "hap-ax3-home.yaml").CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Drafts.Put(ctx, store.Draft{At: time.Date(2026, 9, 3, 9, 0, 0, 0, time.UTC),
		User: "ajay", Source: "reassert", Intent: raw}); err != nil {
		t.Fatal(err)
	}
	setSetting(t, st, SettingRemoveAdditions, "1")
}

// boundTo fails unless both of O1's settings name id.
func boundTo(t *testing.T, st *store.Store, id, why string) {
	t.Helper()
	for _, k := range []string{SettingRouterID, SettingBoundRouterID} {
		if got := settingOf(t, st, k); got != id {
			t.Errorf("%s = %q, want %q: %s", k, got, id, why)
		}
	}
}

// TestAdoptBindsTheRouterConnectedAndDropsAStaleDraft is O1's binding by
// Adopt. After a Disconnect, a Connect of another router records it as
// router.id while render.router_id still names the first. Adopting the
// router connected makes it the one Amberwall manages, whichever way the
// adoption goes, and the pending change made for the first router goes with
// its flag: nothing checks a draft's base version, so it would be applied
// over the new router's settings. A converge draft takes its place, and the
// gate lets it through.
func TestAdoptBindsTheRouterConnectedAndDropsAStaleDraft(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lease string // the first network's lease time in the document adopted; "" adopts the router as it is
	}{
		{"adopted as it is", ""},
		{"adopted with a change to converge", "6h"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
			setSetting(t, st, SettingRouterID, otherRouterID)
			parkStaleDraft(t, st)
			req := adoptRequest(t, "hap-ax3-home.yaml")
			if tc.lease != "" {
				doc := loadDoc(t, "hap-ax3-home.yaml")
				doc.Networks[0].DHCP.LeaseTime = tc.lease
				y, err := doc.YAML()
				if err != nil {
					t.Fatal(err)
				}
				req.Intent = string(y)
			}
			res, err := m.Adopt(ctx, "ajay", req)
			if err != nil {
				t.Fatal(err)
			}
			boundTo(t, st, otherRouterID, "the router adopted is the one Amberwall manages now")
			if v := settingOf(t, st, SettingRemoveAdditions); v != "" {
				t.Errorf("%s = %q after the adoption, want the stale change's flag gone", SettingRemoveAdditions, v)
			}
			d, ok, err := st.Drafts.Get(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if tc.lease == "" {
				if !res.Managed {
					t.Fatalf("adopt = %+v, want the router adopted as it is", res)
				}
				if ok {
					t.Errorf("the pending change made for the first router is still there (source %q)", d.Source)
				}
				return
			}
			if res.Managed || !ok || d.Source != "adopt-converge" {
				t.Fatalf("adopt = %+v, pending change %q (%v), want the converge draft parked", res, d.Source, ok)
			}
			if _, err := m.Preview(ctx); err != nil {
				t.Errorf("Preview of the converge draft = %v, want the gate to let it through", err)
			}
		})
	}
}

// TestAdoptReadsTheIDOfARouterConnectedBeforeO1 is Adopt on a connection
// with no router.id: one made before O1, or a router set from
// AW_ROUTER_HOST. Its ID is read through the pins, the serial through the
// pinned client and the host key from its stored pin, and recorded as both.
// Without it the converge draft would wait for ever: the gate has no
// connected router, and only a managed router is bound on its first check.
func TestAdoptReadsTheIDOfARouterConnectedBeforeO1(t *testing.T) {
	for _, tc := range []struct {
		name        string
		routerboard []routeros.Object
		want        string
	}{
		{"a router with a serial", []routeros.Object{{"model": "C53UiG+5HPaxD2HPaxD", "serial-number": "TESTSERIAL013"}},
			"serial:TESTSERIAL013"},
		{"a router with no serial", nil, "hostkey:SHA256:ax3-host-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml"))
			if tc.routerboard != nil {
				f.Tables["system/routerboard"] = tc.routerboard
			}
			m, st := testManager(t, f)
			setSetting(t, st, SettingRouterID, "")
			setSetting(t, st, SettingBoundRouterID, otherRouterID)
			setSetting(t, st, "router.ssh_fingerprint", "SHA256:ax3-host-key")
			doc := loadDoc(t, "hap-ax3-home.yaml")
			doc.Networks[0].DHCP.LeaseTime = "6h"
			y, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			req := adoptRequest(t, "hap-ax3-home.yaml")
			req.Intent = string(y)
			if _, err := m.Adopt(ctx, "ajay", req); err != nil {
				t.Fatal(err)
			}
			boundTo(t, st, tc.want, "Adopt reads the ID of the router connected through the pins")
			if _, err := m.Preview(ctx); err != nil {
				t.Errorf("Preview of the converge draft = %v, want the gate to let it through", err)
			}
		})
	}
}

// gateAtRefresh is stubFeeds that asks O1's gate the moment it is asked for
// the lists, as the list sync that request starts will.
type gateAtRefresh struct {
	stubFeeds
	gate  func() error
	asked bool
	err   error
}

func (g *gateAtRefresh) RefreshKeys(ctx context.Context, keys []string) error {
	g.asked, g.err = true, g.gate()
	return g.stubFeeds.RefreshKeys(ctx, keys)
}

// TestRecordTakeoverBindsTheRouterItSetUpAndDropsAStaleDraft is O1's
// binding by the take-over. A take-over sets up a router from scratch, and
// it is the one Amberwall manages from then on, as the router connected and
// the one bound. The pending change was made for the router before the reset,
// or for another router, and goes with its flag. The settings are written
// before the lists are asked for, so the list sync that request starts
// passes the gate. A record with no ID, which no take-over makes, leaves the
// binding as it was.
func TestRecordTakeoverBindsTheRouterItSetUpAndDropsAStaleDraft(t *testing.T) {
	for _, tc := range []struct {
		name, id, want string
	}{
		{"a take-over", "hostkey:SHA256:after-the-reset", "hostkey:SHA256:after-the-reset"},
		{"a record with no ID", "", testRouterID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st := testManager(t, routeros.NewFake())
			lists := &gateAtRefresh{}
			lists.gate = func() error { return m.ownsRouter(ctx) }
			m.cfg.Feeds = lists
			parkStaleDraft(t, st)
			doc := loadDoc(t, "hap-ax3-home.yaml")
			if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc),
				HostIP: "10.73.31.204", WANInterface: doc.WAN.Interface, RouterID: tc.id}); err != nil {
				t.Fatal(err)
			}
			boundTo(t, st, tc.want, "the take-over binds the router it set up")
			if _, ok, err := st.Drafts.Get(ctx); err != nil || ok {
				t.Errorf("the pending change: ok=%v err=%v, want it gone", ok, err)
			}
			if v := settingOf(t, st, SettingRemoveAdditions); v != "" {
				t.Errorf("%s = %q after the take-over, want the stale change's flag gone", SettingRemoveAdditions, v)
			}
			if !lists.asked {
				t.Fatal("the lists were never asked for: the gate below was never tried")
			}
			if lists.err != nil {
				t.Errorf("O1's gate, when the lists were asked for = %v, want nil: the list sync that starts must pass it", lists.err)
			}
		})
	}
}
