package collect

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestCloudPollCarriesTheDNSName: /ip/cloud's dns-name is the MikroTik DDNS
// name the VPN screen's card and every peer config's Endpoint line are built
// from (M4b spec §7). The poll is slow by design — 60 s — because the name
// moves once, when the router first asks MikroTik for it.
func TestCloudPollCarriesTheDNSName(t *testing.T) {
	p := NewCloudPoller()
	if p.Name() != "cloud" || p.Interval() != 60*time.Second {
		t.Fatalf("poller = %q every %s, want cloud every 60s", p.Name(), p.Interval())
	}
	f := routeros.NewFake()
	f.Tables["ip/cloud"] = []routeros.Object{
		{".id": "*1", "dns-name": "abc123.sn.mynetname.net", "ddns-enabled": "yes", "public-address": "203.0.113.4"},
	}
	obs, err := p.Poll(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindCloud || obs.Cloud == nil || obs.Cloud.DNSName != "abc123.sn.mynetname.net" {
		t.Fatalf("obs = %+v, want KindCloud with dns-name abc123.sn.mynetname.net", obs)
	}
}

// TestCloudPollOnAnAbsentMenuIsNotAnError: a router with no /ip/cloud menu
// is a normal thing (the menuAbsent convention), and the observation it
// yields carries no cloud data — silence, which the engine's retention must
// survive (see the engine's keeps-the-name-on-silence test).
func TestCloudPollOnAnAbsentMenuIsNotAnError(t *testing.T) {
	f := routeros.NewFake() // no ip/cloud table seeded → 404
	obs, err := NewCloudPoller().Poll(context.Background(), f)
	if err != nil {
		t.Fatalf("an absent cloud menu must not be an error: %v", err)
	}
	if obs.Kind != KindCloud || obs.Cloud != nil {
		t.Fatalf("obs = %+v, want KindCloud with no cloud data", obs)
	}
}

// TestCloudPollPropList pins the print to exactly the one property the
// product reads (M4b spec §7): the name. The serial and the public address
// are the router's business, not Amberwall's.
func TestCloudPollPropList(t *testing.T) {
	want := []string{"dns-name"}
	if !reflect.DeepEqual(cloudProps, want) {
		t.Fatalf("proplist = %v, want exactly %v", cloudProps, want)
	}
}
