package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestAttributionByAddressAndByMAC(t *testing.T) {
	ctx := context.Background()
	st := testStore(t) // engine_test.go:16
	at := time.Unix(1_757_000_000, 0).UTC()
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", at); err != nil {
		t.Fatal(err)
	}
	now := at
	a := NewAttribution(st, func() time.Time { return now })

	if got := a.DeviceFor(ctx, "192.168.88.20", at); got == nil || *got != dev.ID {
		t.Fatalf("DeviceFor = %v, want %d", got, dev.ID)
	}
	if got := a.DeviceForMAC(ctx, "AA:BB:CC:00:00:01"); got == nil || *got != dev.ID {
		t.Fatalf("DeviceForMAC = %v, want %d", got, dev.ID)
	}
	// A MAC in the shape RouterOS prints it and one in lower case are the
	// same device: the devices table stores the canonical, upper-case form.
	if got := a.DeviceForMAC(ctx, "aa:bb:cc:00:00:01"); got == nil || *got != dev.ID {
		t.Fatalf("DeviceForMAC(lower case) = %v", got)
	}
	// An address nobody owned, and a MAC nobody has seen: nil, and the row is
	// kept bare rather than dropped.
	if got := a.DeviceFor(ctx, "192.168.88.99", at); got != nil {
		t.Fatalf("DeviceFor(unknown) = %v", got)
	}
	if got := a.DeviceForMAC(ctx, "AA:BB:CC:00:00:FF"); got != nil {
		t.Fatalf("DeviceForMAC(unknown) = %v", got)
	}

	// The cache: the receiver admits fifty lines a second and a phone keeps
	// its lease for hours, so one address must not be fifty queries a second.
	before := a.lookupCount()
	for range 20 {
		a.DeviceFor(ctx, "192.168.88.20", at)
		a.DeviceForMAC(ctx, "AA:BB:CC:00:00:01")
	}
	if a.lookupCount() != before {
		t.Fatalf("%d lookups for twenty repeats, want none", a.lookupCount()-before)
	}
	now = now.Add(attrTTL + time.Second)
	a.DeviceFor(ctx, "192.168.88.20", at)
	if a.lookupCount() == before {
		t.Fatal("the cache never expires")
	}
	// The sweep is what bounds it: an IPv6 privacy address rotates about once
	// a day, so an install that runs for a year would otherwise hold
	// thousands of addresses nobody will ask about again.
	a.Sweep(now.Add(2 * attrTTL))
	if n := a.entryCount(); n != 0 {
		t.Fatalf("%d entries after the sweep, want none", n)
	}
}

func TestTheQueryLogAndTheHitsLogShareOneCache(t *testing.T) {
	// P8's whole point: it is the same phone. Two caches would issue twice
	// the queries and disagree for up to thirty seconds about who owns an
	// address, which would put one lookup and one blocked connection from the
	// same second on two different devices.
	ctx := context.Background()
	st := testStore(t)
	at := time.Unix(1_757_000_000, 0).UTC()
	dev, _, _ := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at})
	_ = st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", at)
	a := NewAttribution(st, func() time.Time { return at })
	dl := NewDNSLog(DNSLogConfig{Store: st, Attr: a, Now: func() time.Time { return at }, Enabled: true})
	hl := NewHitsLog(HitsLogConfig{Store: st, Attr: a, Now: func() time.Time { return at }})

	dl.Observe(ctx, collect.SyslogLine{At: at, Class: "dns",
		DNS: &collect.DNSObservation{Kind: collect.DNSKindQuery, ID: 1,
			ClientIP: "192.168.88.20", Name: "ads.example", QType: "A"}})
	before := a.lookupCount()
	hl.Observe(ctx, collect.SyslogLine{At: at, Class: "firewall",
		Firewall: &collect.FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
			Src: "192.168.88.20", Dst: "203.0.113.9"}})
	if a.lookupCount() != before {
		t.Fatal("the hits log asked the database again for an address the query log had just cached")
	}
}

// TestTheAttributionCacheForgetsAnAddressWhoseOwnerChanged pins P9 and closes
// m3a.md:430-432: the cache answers by address for thirty seconds and knows
// nothing about when the hit is for, so a lease that changed hands mid-window
// put up to thirty seconds of the new owner's lookups, blocked connections
// and bytes on the device that held the address before. The engine now
// forgets the address at the moment it records a different owner for it.
func TestTheAttributionCacheForgetsAnAddressWhoseOwnerChanged(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return at }
	first, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, first.ID, "192.168.88.20", at); err != nil {
		t.Fatal(err)
	}
	attr := e.Attribution()
	if got := attr.DeviceFor(ctx, "192.168.88.20", at); got == nil || *got != first.ID {
		t.Fatalf("the address's owner = %v, want %d", got, first.ID)
	}

	// Five seconds later — well inside the thirty-second window — the lease
	// moves to a second device. The engine records it through the same path
	// every lease, ARP and Wi-Fi observation takes.
	handover := at.Add(5 * time.Second)
	if err := e.Process(ctx, collect.Observation{Kind: collect.KindLeases, At: handover,
		Leases: []collect.Lease{{MAC: "AA:BB:CC:00:00:02", Address: "192.168.88.20",
			ActiveAddress: "192.168.88.20", Hostname: "tablet", Status: "bound",
			Server: "defconf", Dynamic: true, LastSeenOK: true}}}); err != nil {
		t.Fatal(err)
	}
	second, ok, err := st.Devices.GetByMAC(ctx, "AA:BB:CC:00:00:02")
	if err != nil || !ok {
		t.Fatalf("the new owner = %v %v", ok, err)
	}
	if got := attr.DeviceFor(ctx, "192.168.88.20", handover); got == nil || *got != second.ID {
		t.Fatalf("the owner right after the handover = %v, want %d: the cache kept the previous one", got, second.ID)
	}
	// Forgetting one address forgets nothing else: the other device's MAC
	// entry is still cached, so a handover costs one query and not a flush.
	if got := attr.DeviceForMAC(ctx, "AA:BB:CC:00:00:01"); got == nil || *got != first.ID {
		t.Fatalf("the first device's MAC entry = %v", got)
	}
	// Forget is safe to call for an address nobody cached, and for none.
	attr.Forget("192.168.88.99")
	attr.Forget("")
}
