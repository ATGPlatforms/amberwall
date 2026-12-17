package main

import (
	"context"
	"errors"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// setAll writes each setting, failing the test on the first that cannot be.
func setAll(t *testing.T, st *store.Store, settings map[string]string) {
	t.Helper()
	for k, v := range settings {
		if err := st.Settings.Set(context.Background(), k, v); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDisconnectKeepsTheVersionToRestore is M5c spec §3.9's ⚑2: Disconnect
// first copies router.current_version into render.restore_version, which it
// keeps, so a take-over after the router is reset can offer to restore that
// version. The copy comes before the delete, which takes
// router.current_version with the rest of router.*.
func TestDisconnectKeepsTheVersionToRestore(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	setAll(t, st, map[string]string{"router.host": "192.168.88.1", "router.current_version": "7"})
	m := newRouterManager(st, eng)
	if err := m.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := st.Settings.Get(ctx, "render.restore_version"); err != nil || !ok || v != "7" {
		t.Errorf("render.restore_version = %q ok=%v err=%v, want 7, the version that was current", v, ok, err)
	}
	if v, ok, err := st.Settings.Get(ctx, "router.current_version"); err != nil || ok {
		t.Errorf("router.current_version = %q ok=%v err=%v, want it forgotten with the router", v, ok, err)
	}
}

// TestDisconnectWithNoCurrentVersionKeepsTheEarlierOne: a router Amberwall
// connected to but never set up has no current version. Its Disconnect keeps
// nothing new, and the settings an earlier Disconnect kept stay on offer.
func TestDisconnectWithNoCurrentVersionKeepsTheEarlierOne(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestStore(t)
	setAll(t, st, map[string]string{"router.host": "192.168.88.1", "render.restore_version": "5"})
	m := newRouterManager(st, eng)
	if err := m.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := st.Settings.Get(ctx, "render.restore_version"); err != nil || !ok || v != "5" {
		t.Errorf("render.restore_version = %q ok=%v err=%v, want 5, the version kept before", v, ok, err)
	}
}

// TestARefusedDisconnectKeepsNothing: a Disconnect that refuses moves
// nothing, and keeps nothing either, for each of its two refusals.
func TestARefusedDisconnectKeepsNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *store.Store, *routerManager)
		want  error
	}{
		{"the router is busy", func(t *testing.T, st *store.Store, m *routerManager) {
			setAll(t, st, map[string]string{"router.host": "192.168.88.1"})
			m.busy = func(context.Context) error { return api.ErrRouterBusy }
		}, api.ErrRouterBusy},
		{"the router is set from the environment", func(t *testing.T, _ *store.Store, _ *routerManager) {
			t.Setenv("AW_ROUTER_HOST", "192.168.88.1")
			t.Setenv("AW_ROUTER_PASSWORD", "x")
		}, api.ErrRouterFromEnvironment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, eng := openTestStore(t)
			setAll(t, st, map[string]string{"router.current_version": "7"})
			m := newRouterManager(st, eng)
			tc.setup(t, st, m)
			if err := m.Disconnect(ctx); !errors.Is(err, tc.want) {
				t.Fatalf("Disconnect = %v, want %v", err, tc.want)
			}
			if v, ok, err := st.Settings.Get(ctx, "render.restore_version"); err != nil || ok {
				t.Errorf("render.restore_version = %q ok=%v err=%v after a refused Disconnect, want nothing kept", v, ok, err)
			}
		})
	}
}
