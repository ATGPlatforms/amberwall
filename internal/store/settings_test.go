package store

import (
	"context"
	"testing"
)

// TestSettingsDeletePrefix covers D21's disconnect erase. A secret is a plain
// row in the same table, so the sweep has to take the secret keys with the
// rest: forgetting a router that left router.password behind would leave the
// one credential the daemon ever holds a copy of sitting under a key the next
// Connect writes again. The prefix is matched literally, and the leading word
// alone is not enough — "routerish" is a different setting and stays.
func TestSettingsDeletePrefix(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	for k, v := range map[string]string{
		"router.host":            "192.168.88.1",
		"router.current_version": "7",
		"routerish":              "keep me",
		"render.admin_password":  "generated-not-here",
	} {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.SetSecret(ctx, "router.password", "the-admin-password"); err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.DeletePrefix(ctx, "router."); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"router.host", "router.current_version", "router.password"} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || ok {
			t.Errorf("%s survived DeletePrefix: %q ok=%v err=%v", k, v, ok, err)
		}
	}
	for k, want := range map[string]string{"routerish": "keep me", "render.admin_password": "generated-not-here"} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || !ok || v != want {
			t.Errorf("%s = %q ok=%v err=%v, want %q kept", k, v, ok, err, want)
		}
	}
	// Nothing left under the prefix: deleting again is a no-op, not an error.
	if err := st.Settings.DeletePrefix(ctx, "router."); err != nil {
		t.Fatal(err)
	}
}

// TestSettingsDeletePrefixEmptyIsANoOp is fix round 1, finding 3: the empty
// prefix is the only thing between a bad caller and every setting in the store
// (`escapeLike("")+"%"` is a bare wildcard), so it gets its own pin.
func TestSettingsDeletePrefixEmptyIsANoOp(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	seeded := map[string]string{"router.host": "192.168.88.1", "render.host_ip": "10.0.0.2"}
	for k, v := range seeded {
		if err := st.Settings.Set(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Settings.DeletePrefix(ctx, ""); err != nil {
		t.Fatal(err)
	}
	for k, want := range seeded {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || !ok || v != want {
			t.Errorf("%s = %q ok=%v err=%v, want %q surviving an empty-prefix delete", k, v, ok, err, want)
		}
	}
}

func TestSettingsDaysOr(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	if got := st.Settings.DaysOr(ctx, "usage.hours_retention_days", 365); got != 365 {
		t.Fatalf("missing = %d, want the fallback", got)
	}
	for raw, want := range map[string]int{"30": 30, "0": 0, "abc": 365, "-1": 365, "": 365} {
		if err := st.Settings.Set(ctx, "usage.hours_retention_days", raw); err != nil {
			t.Fatal(err)
		}
		if got := st.Settings.DaysOr(ctx, "usage.hours_retention_days", 365); got != want {
			t.Errorf("%q = %d, want %d", raw, got, want)
		}
	}
	if DefaultUsageMinutesRetentionDays != 30 || DefaultUsageHoursRetentionDays != 365 ||
		DefaultUsageDaysRetentionDays != 0 || DefaultUsageDestinationsRetentionDays != 90 {
		t.Fatal("the defaults are spec §8's")
	}
}
