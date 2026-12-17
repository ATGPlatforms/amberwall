package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// leaseReadRecorder answers the lease print and remembers how the read asked
// for it, so the menu and the .proplist are pinned as part of the read's
// contract. A wrong menu path is silent on a real router (it 404s, which this
// read reads as "no leases") and would hand every device a band address.
type leaseReadRecorder struct {
	*routeros.Fake
	path string
	opts *routeros.PrintOptions
}

func (c *leaseReadRecorder) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	c.path, c.opts = path, opts
	return c.Fake.Print(ctx, path, opts)
}

// leaseReadFails answers the lease print with one caller-chosen error, so the
// failure branch is testable without a router.
type leaseReadFails struct {
	routeros.Client
	err error
}

func (c leaseReadFails) Print(context.Context, string, *routeros.PrintOptions) ([]routeros.Object, error) {
	return nil, c.err
}

// TestHeldLeasesKeepsOnlyBoundLeases: what the router holds is the address a
// scoped rule reserves (D2), and a row that is not bound is not held — a
// `waiting` static lease and an `offered` dynamic one are both rows the router
// is not serving that address with. The table's own spelling of the MAC is not
// the document's to choose, so the map is keyed upper-case, the way
// intent.Validate compares MACs.
func TestHeldLeasesKeepsOnlyBoundLeases(t *testing.T) {
	f := routeros.NewFake()
	f.Tables["ip/dhcp-server/lease"] = []routeros.Object{
		{".id": "*1", "mac-address": "aa:bb:cc:00:00:01", "address": "192.168.88.253",
			"status": "bound", "dynamic": "true", "server": "dhcp-main"},
		{".id": "*2", "mac-address": "AA:BB:CC:00:00:02", "address": "192.168.88.50",
			"status": "waiting", "dynamic": "false", "server": "dhcp-main"},
		{".id": "*3", "mac-address": "AA:BB:CC:00:00:03", "address": "192.168.88.51",
			"status": "offered", "dynamic": "true", "server": "dhcp-main"},
	}
	rec := &leaseReadRecorder{Fake: f}
	m, _ := testManager(t, rec)

	held, err := m.heldLeases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held["AA:BB:CC:00:00:01"] != "192.168.88.253" {
		t.Fatalf("held = %v, want just the bound lease, keyed AA:BB:CC:00:00:01", held)
	}
	if rec.path != "ip/dhcp-server/lease" {
		t.Errorf("read %q, want the lease menu on whichever DHCP server holds it", rec.path)
	}
	if rec.opts == nil || strings.Join(rec.opts.PropList, ",") != "mac-address,address,status" {
		t.Errorf("proplist = %+v, want mac-address,address,status", rec.opts)
	}
}

// TestHeldLeasesOfARouterWithNoLeaseMenuIsEmpty: the menu does not exist on a
// router running no DHCP server at all, and ReadLive reads an absent menu the
// same way — nothing there, not a failure. A 404 that failed the request would
// refuse every Save that needs an address on such a router.
func TestHeldLeasesOfARouterWithNoLeaseMenuIsEmpty(t *testing.T) {
	m, _ := testManager(t, routeros.NewFake())
	held, err := m.heldLeases(context.Background())
	if err != nil {
		t.Fatalf("a router with no lease menu = %v, want no leases", err)
	}
	if len(held) != 0 {
		t.Fatalf("held = %v, want an empty map", held)
	}
}

// TestHeldLeasesReportsAReadItCouldNotDo: every other failure is the request's
// failure. A rule that reaches a device cannot be saved correctly without the
// table — the alternative is the band address that finding 13 measured — so it
// is ErrLeasesUnreadable, never a quiet empty map.
func TestHeldLeasesReportsAReadItCouldNotDo(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"the router answered with an error",
			&routeros.Error{Status: 500, Message: "Internal Server Error", Detail: "boom"}},
		{"the router could not be reached at all", errors.New("connection reset")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := testManager(t, leaseReadFails{err: tc.err})
			held, err := m.heldLeases(context.Background())
			if !errors.Is(err, ErrLeasesUnreadable) {
				t.Fatalf("err = %v, want it to wrap ErrLeasesUnreadable", err)
			}
			if held != nil {
				t.Errorf("held = %v, want nothing: an unreadable table is not an empty one", held)
			}
			if !strings.Contains(err.Error(), tc.err.Error()) {
				t.Errorf("err = %v, want it to carry what went wrong", err)
			}
		})
	}
}
