package store

import (
	"context"
	"reflect"
	"testing"
)

// The leftovers are stored beside the drift report, in their own rows, and
// each check replaces them (M5b spec §6.3).
func TestLeftoversReplaceAndList(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if got, err := st.Leftovers.List(ctx); err != nil || len(got) != 0 {
		t.Fatalf("a new database lists %+v, %v; want nothing", got, err)
	}
	// In the order a check found them, which sorts by no column.
	rows := []LeftoverRow{
		{Menu: "/ip/firewall/filter", Ref: "aw:rule:no-tiktok-kids", Op: "set",
			Props: []byte(`{"time":"\u001faw:not-set"}`), Sentence: "Change rule 'No TikTok': at any time"},
		{Menu: "/interface/wireguard", Ref: "aw:vpn:wg", Op: "add",
			Props: []byte(`{"listen-port":"13231"}`), Sentence: "Add VPN"},
		{Menu: "/ip/firewall/filter", Ref: "aw:fw:in:drop", Op: "set",
			Props: []byte(`{"disabled":"no"}`), Sentence: "Change block unwanted Internet traffic rule: turn on"},
		// A remove has no properties, and stores none.
		{Menu: "/ip/dns/static", Ref: "aw:dns:block:old.example", Op: "remove", Sentence: "Remove blocked site"},
	}
	if err := st.Leftovers.Replace(ctx, rows); err != nil {
		t.Fatal(err)
	}
	want := append([]LeftoverRow(nil), rows...)
	want[3].Props = []byte(`{}`)
	got, err := st.Leftovers.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored leftovers:\ngot  %+v\nwant %+v", got, want)
	}
	// Replace is a replace, not an append.
	if err := st.Leftovers.Replace(ctx, rows[2:3]); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Leftovers.List(ctx); err != nil || !reflect.DeepEqual(got, rows[2:3]) {
		t.Fatalf("after a replace: %+v, %v; want only %+v", got, err, rows[2])
	}
	// And a check that finds none clears them.
	if err := st.Leftovers.Replace(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Leftovers.List(ctx); err != nil || len(got) != 0 {
		t.Fatalf("after an empty replace: %+v, %v; want nothing", got, err)
	}
}
