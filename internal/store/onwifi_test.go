package store

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestOnWifiSinceNamesTheDevicesSeenLately: OnWifiSince joins each Wi-Fi row
// to its device and names the device as the Devices screen does: its name,
// else its hostname, else its MAC. It keeps a row seen at since and leaves out
// one seen a second before (wifi_state rows are never cleared), a merged
// device, and a device with no Wi-Fi row at all (M5c spec §4.4, §4.5).
func TestOnWifiSinceNamesTheDevicesSeenLately(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	t0 := time.Unix(1_756_000_000, 0).UTC()
	since := t0.Add(-time.Minute)
	// device is seen, named name when name is not empty, and on Wi-Fi at
	// iface, seen at seenAt, when iface is not empty.
	device := func(mac, hostname, name, iface string, seenAt time.Time) Device {
		t.Helper()
		d, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: mac, Hostname: hostname, At: t0})
		if err != nil {
			t.Fatal(err)
		}
		if name != "" {
			if err := s.Devices.Rename(ctx, d.ID, name); err != nil {
				t.Fatal(err)
			}
		}
		if iface != "" {
			if err := s.Devices.UpsertWifi(ctx, d.ID, WifiState{SSID: "MyHome", Iface: iface, Signal: -50, SeenAt: seenAt}); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	speaker := device("AA:BB:CC:DD:EE:71", "speaker-1", "Kitchen speaker", "wifi1", since)
	doorbell := device("AA:BB:CC:DD:EE:72", "ring-doorbell", "", "wifi2-guest", t0)
	bare := device("AA:BB:CC:DD:EE:73", "", "", "wifi2", t0)
	device("AA:BB:CC:DD:EE:74", "old-laptop", "", "wifi1", since.Add(-time.Second))
	alias := device("D2:00:00:00:00:75", "phone-alias", "", "wifi1", t0)
	if err := s.Devices.Merge(ctx, alias.ID, speaker.ID); err != nil {
		t.Fatal(err)
	}
	device("AA:BB:CC:DD:EE:76", "nas", "", "", t0)

	got, err := s.Devices.OnWifiSince(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID }) // in no set order
	want := []WifiStation{
		{ID: speaker.ID, Name: "Kitchen speaker", Iface: "wifi1"},
		{ID: doorbell.ID, Name: "ring-doorbell", Iface: "wifi2-guest"},
		{ID: bare.ID, Name: "AA:BB:CC:DD:EE:73", Iface: "wifi2"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("OnWifiSince (-want +got):\n%s", diff)
	}
}
