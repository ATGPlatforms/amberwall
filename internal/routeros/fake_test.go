package routeros

import (
	"context"
	"reflect"
	"testing"
)

// newMoveFake returns a Fake seeded with one ordered table "p" holding rows
// *1,*2,*3,*4 (identified only by .id — order is what these tests check).
func newMoveFake() *Fake {
	f := NewFake()
	f.Tables["p"] = []Object{{".id": "*1"}, {".id": "*2"}, {".id": "*3"}, {".id": "*4"}}
	return f
}

func idsOf(f *Fake, path string) []string {
	var out []string
	for _, row := range f.Tables[path] {
		out = append(out, row[".id"])
	}
	return out
}

func TestFakeMove(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		id, before string
		want       []string
	}{
		{"backward", "*4", "*2", []string{"*1", "*4", "*2", "*3"}},
		{"forward", "*1", "*4", []string{"*2", "*3", "*1", "*4"}},
		{"adjacent (already there)", "*2", "*3", []string{"*1", "*2", "*3", "*4"}},
		{"last-to-front", "*4", "*1", []string{"*4", "*1", "*2", "*3"}},
	}
	for _, tc := range cases {
		f := newMoveFake() // fresh table per case: each case is independent
		if err := f.Move(ctx, "p", tc.id, tc.before); err != nil {
			t.Fatalf("%s: Move(%s before %s): %v", tc.name, tc.id, tc.before, err)
		}
		if got := idsOf(f, "p"); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: order = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFakeMoveMissingIDs(t *testing.T) {
	ctx := context.Background()

	f := newMoveFake()
	err := f.Move(ctx, "p", "*9", "*1") // *9 does not exist
	if !isNotFound(err) {
		t.Errorf("missing id: err = %v, want a 404 *Error", err)
	}

	f = newMoveFake()
	err = f.Move(ctx, "p", "*1", "*9") // before *9 does not exist
	if !isNotFound(err) {
		t.Errorf("missing before: err = %v, want a 404 *Error", err)
	}
}

// TestPrintReportsTheDynamicFlagOnAddressListRows: a real router reports its
// read-only "dynamic" flag on every row of the two address-list menus —
// "false" on a row a person or the list sync left static (bench ax3,
// 2026-09-19: the D4 probe row read back `"dynamic":"false"`) — and only a row
// that carries the property can answer the reader's own "dynamic=false" query
// (render.Menu.ReadQuery). A table seeded without it is not a router state
// that can exist, so Print answers as the router would rather than letting
// every one of Amberwall's own rows vanish from the reader.
func TestPrintReportsTheDynamicFlagOnAddressListRows(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	f.Tables["ip/firewall/address-list"] = []Object{
		{".id": "*1", "list": "aw-mgmt", "address": "192.168.88.10"},
		{".id": "*2", "list": "aw-threat-feodo", "address": "203.0.113.9/32", "dynamic": "true"},
	}
	rows, err := f.Print(ctx, "ip/firewall/address-list", &PrintOptions{
		PropList: []string{".id", "address", "dynamic"}, Query: []string{"dynamic=false"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0][".id"] != "*1" || rows[0]["dynamic"] != "false" {
		t.Fatalf("rows = %+v, want the static row reported dynamic=false", rows)
	}
	// The flag is part of the projection like any other property: a proplist
	// that does not name it must not get it back.
	if _, ok := rows[0]["list"]; ok {
		t.Errorf("a property the proplist does not ask for came back: %+v", rows[0])
	}
	// The other address list the reader narrows, seen through the same query.
	f.Tables["ipv6/firewall/address-list"] = []Object{
		{".id": "*3", "list": "aw-bad-ipv6", "address": "2001:db8::1"}}
	rows, err = f.Print(ctx, "ipv6/firewall/address-list", &PrintOptions{Query: []string{"dynamic=false"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["dynamic"] != "false" {
		t.Fatalf("ipv6 rows = %+v, want the static row", rows)
	}
	// Scoped to those two menus, and deliberately: on a menu that has no
	// dynamic property a dynamic=false query matches no row at all, exactly as
	// on a real router — the hazard ReadQuery's own doc comment warns about,
	// which this fake must keep saying rather than paper over.
	f.Tables["ip/dns"] = []Object{{".id": "*4", "servers": "9.9.9.9"}}
	rows, err = f.Print(ctx, "ip/dns", &PrintOptions{Query: []string{"dynamic=false"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("ip/dns rows = %+v, want none — the menu has no dynamic property", rows)
	}
}

// TestTheFakeKeepsALeaseTimeAsRouterOSDoes is CHR 7.24.1's own behaviour:
// an add and a set each store a DHCP server's lease-time in RouterOS's form,
// 24h as 1d, and keep its other props as written, a name that reads like a
// lease time among them. RouterOS refuses the last three lease times, and
// none comes from Amberwall, whose rules refuse them first: the Fake keeps
// them as written.
func TestTheFakeKeepsALeaseTimeAsRouterOSDoes(t *testing.T) {
	ctx := context.Background()
	const path = "ip/dhcp-server"
	for _, c := range []struct{ written, kept string }{
		{"1d", "1d"}, {"4h", "4h"}, {"30m", "30m"}, {"12h", "12h"}, {"24h", "1d"}, {"48h", "2d"},
		{"72h", "3d"}, {"7d", "1w"}, {"14d", "2w"}, {"2w", "2w"}, {"60m", "1h"}, {"90m", "1h30m"},
		{"120m", "2h"}, {"3600s", "1h"}, {"86400s", "1d"}, {"1d24h", "2d"}, {"1h30m", "1h30m"},
		{"1d12h", "1d12h"}, {"52w", "52w"}, {"1w", "1w"},
		{"0s", "0s"}, {"4294967296s", "4294967296s"}, {"1D", "1D"},
	} {
		f := NewFake()
		id, err := f.Add(ctx, path, map[string]string{"name": "24h", "lease-time": c.written})
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Tables[path][0]["lease-time"]; got != c.kept {
			t.Errorf("add lease-time=%s: kept %q, want %q", c.written, got, c.kept)
		}
		if got := f.Tables[path][0]["name"]; got != "24h" {
			t.Errorf("add name=24h: kept %q", got)
		}
		f.Tables[path][0]["lease-time"] = "10m"
		f.Tables[path][0]["name"] = "probe"
		if err := f.Set(ctx, path, id, map[string]string{"name": "24h", "lease-time": c.written}); err != nil {
			t.Fatal(err)
		}
		if got := f.Tables[path][0]["lease-time"]; got != c.kept {
			t.Errorf("set lease-time=%s: kept %q, want %q", c.written, got, c.kept)
		}
		if got := f.Tables[path][0]["name"]; got != "24h" {
			t.Errorf("set name=24h: kept %q", got)
		}
	}
	// A lease-time on a menu that has none, which RouterOS refuses, is kept
	// as written too.
	f := NewFake()
	if _, err := f.Add(ctx, "ip/pool", map[string]string{"name": "aw-pool-main", "lease-time": "24h"}); err != nil {
		t.Fatal(err)
	}
	if got := f.Tables["ip/pool"][0]["lease-time"]; got != "24h" {
		t.Errorf("ip/pool add lease-time=24h: kept %q", got)
	}
}

// TestTheFakeKeepsAFilterScheduleAsRouterOSDoes is CHR 7.24.1's own
// behaviour (M5b probes 11 to 14): on both filter menus, an add and a set
// each store a time= matcher's days Sunday first, each day once. The probes
// read back every pair here, by an add and by a set, and read back the
// renderer's connection-state= as written.
func TestTheFakeKeepsAFilterScheduleAsRouterOSDoes(t *testing.T) {
	ctx := context.Background()
	// Only time= is kept differently: a filter row's other props, the
	// renderer's connection-state= among them, are kept as written.
	const state = "established,related,untracked"
	for _, path := range []string{"ip/firewall/filter", "ipv6/firewall/filter"} {
		for _, c := range []struct{ written, kept string }{
			{"9h-17h,mon,tue,wed,thu,fri", "9h-17h,mon,tue,wed,thu,fri"},
			{"0s-6h30m,sat,sun", "0s-6h30m,sun,sat"},
			{"0s-1d,mon,sun", "0s-1d,sun,mon"},
			{"8h-9h,sun,mon,tue", "8h-9h,sun,mon,tue"},
			{"8h-9h,fri,mon", "8h-9h,mon,fri"},
			{"8h-9h,sat", "8h-9h,sat"},
			{"8h-9h,sun", "8h-9h,sun"},
			{"0s-1d,mon,tue,wed,thu,fri,sat,sun", "0s-1d,sun,mon,tue,wed,thu,fri,sat"},
			{"22h-7h,mon,tue", "22h-7h,mon,tue"},
			{"8h-9h,sat,sat", "8h-9h,sat"},
			{"8h-9h,sun,sat,sun", "8h-9h,sun,sat"},
			{"8h-9h,mon,mon,sun", "8h-9h,sun,mon"},
		} {
			f := NewFake()
			id, err := f.Add(ctx, path, map[string]string{"chain": "forward", "connection-state": state, "time": c.written})
			if err != nil {
				t.Fatal(err)
			}
			if got := f.Tables[path][0]["time"]; got != c.kept {
				t.Errorf("%s add time=%s: kept %q, want %q", path, c.written, got, c.kept)
			}
			if got := f.Tables[path][0]["connection-state"]; got != state {
				t.Errorf("%s add connection-state=%s: kept %q", path, state, got)
			}
			f.Tables[path][0]["time"] = "0s-1d,mon"
			f.Tables[path][0]["connection-state"] = "invalid"
			if err := f.Set(ctx, path, id, map[string]string{"connection-state": state, "time": c.written}); err != nil {
				t.Fatal(err)
			}
			if got := f.Tables[path][0]["time"]; got != c.kept {
				t.Errorf("%s set time=%s: kept %q, want %q", path, c.written, got, c.kept)
			}
			if got := f.Tables[path][0]["connection-state"]; got != state {
				t.Errorf("%s set connection-state=%s: kept %q", path, state, got)
			}
		}
	}
}
