package reconcile

import (
	"errors"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func takenSet(keys ...string) map[string]bool {
	out := map[string]bool{}
	for _, k := range keys {
		out[k] = true
	}
	return out
}

func TestMintKey(t *testing.T) {
	long := strings.Repeat("a", 40)
	cases := []struct {
		name     string
		from     string
		fallback string
		taken    []string
		want     string
	}{
		{name: "a plain name", from: "Kids", fallback: "group", want: "kids"},
		{name: "runs outside a-z0-9 collapse to one hyphen", from: "Tim's  laptop!!", fallback: "dev-0000ff", want: "tim-s-laptop"},
		{name: "a leading hyphen never survives", from: "-hi", fallback: "dev-0000ff", want: "hi"},
		{name: "digits are kept and lead", from: "5G speaker", fallback: "dev-0000ff", want: "5g-speaker"},
		{name: "nothing survives, so the fallback stands", from: "!!!", fallback: "dev-0000ff", want: "dev-0000ff"},
		{name: "an empty name and an empty fallback still mint a key", from: "", fallback: "", want: "item"},
		{name: "a collision takes -2", from: "Kids", fallback: "group", taken: []string{"kids"}, want: "kids-2"},
		{name: "two collisions take -3", from: "Kids", fallback: "group", taken: []string{"kids", "kids-2"}, want: "kids-3"},
		{name: "a long name is clipped to 32", from: long, fallback: "x", want: strings.Repeat("a", 32)},
		{name: "a clipped name leaves room for its suffix", from: long, fallback: "x",
			taken: []string{strings.Repeat("a", 32)}, want: strings.Repeat("a", 30) + "-2"},
		{name: "the clip never leaves a trailing hyphen", from: strings.Repeat("a", 31) + " b", fallback: "x",
			want: strings.Repeat("a", 31)},
		{name: "the fallback is normalised too", from: "", fallback: "Dev-00:00:FF", want: "dev-00-00-ff"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := MintKey(c.from, c.fallback, takenSet(c.taken...))
			if got != c.want {
				t.Errorf("MintKey(%q, %q, %v) = %q, want %q", c.from, c.fallback, c.taken, got, c.want)
			}
			// The whole point of the function: whatever it returns is a key
			// the document will accept, for ever.
			if !intent.KeyPattern.MatchString(got) {
				t.Errorf("MintKey(%q, ...) = %q, which does not match %s", c.from, got, intent.KeyPattern)
			}
		})
	}
}

// TestMintKeyAgreesWithSlugKey pins this function to internal/feeds' SlugKey,
// which mints adlist keys by the same master §5 rule. Two slug functions
// drifting apart would mean one name minting two different keys depending on
// which screen the household typed it into.
func TestMintKeyAgreesWithSlugKey(t *testing.T) {
	for _, name := range []string{"Kids", "Tim's laptop", "-hi", "5G speaker", strings.Repeat("a", 40), "HAGEZI Pro"} {
		taken := takenSet("kids", "tim-s-laptop")
		if got, want := MintKey(name, "unused", taken), feeds.SlugKey(name, taken); got != want {
			t.Errorf("MintKey(%q) = %q but feeds.SlugKey(%q) = %q", name, got, name, want)
		}
	}
}

func mainNetwork() intent.Network {
	return intent.Network{
		Key: "main", Name: "Home", Kind: "main", VLAN: 1,
		Subnet: "192.168.88.0/24", Gateway: "192.168.88.1",
		DHCP: intent.DHCP{RangeStart: "192.168.88.100", RangeEnd: "192.168.88.200", LeaseTime: "1d"},
	}
}

func guestNetwork() intent.Network {
	return intent.Network{
		Key: "guest", Name: "Guests", Kind: "guest", VLAN: 20,
		Subnet: "192.168.20.0/24", Gateway: "192.168.20.1",
		DHCP: intent.DHCP{RangeStart: "192.168.20.100", RangeEnd: "192.168.20.200", LeaseTime: "4h"},
	}
}

func TestAllocateAddress(t *testing.T) {
	tight := mainNetwork()
	tight.DHCP.RangeStart = "192.168.88.2" // nothing at all between .1 and .2
	late := mainNetwork()
	late.Gateway = "192.168.88.10" // a gateway that is not the first address

	cases := []struct {
		name       string
		networks   []intent.Network
		devices    []intent.Device
		devKey     string
		hostIP     string
		observedIP string
		want       string
		wantErr    error
	}{
		{
			name:     "the first address above the gateway",
			networks: []intent.Network{mainNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.10",
			want: "192.168.88.2",
		},
		{
			name:     "the host's own address is skipped",
			networks: []intent.Network{mainNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.2",
			want: "192.168.88.3",
		},
		{
			name:     "an address already reserved is skipped",
			networks: []intent.Network{mainNetwork()},
			devices: []intent.Device{
				{Key: "tablet", MAC: "AA:BB:CC:00:00:01"},
				{Key: "tv", MAC: "AA:BB:CC:00:00:02", ReservedIP: "192.168.88.2"},
			},
			devKey: "tablet", hostIP: "192.168.88.3",
			want: "192.168.88.4",
		},
		{
			name:     "a gateway that is not the first address",
			networks: []intent.Network{late},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.50",
			want: "192.168.88.11",
		},
		{
			name:     "a device with an address is allocated inside its own network",
			networks: []intent.Network{mainNetwork(), guestNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01", ReservedIP: "192.168.20.50"}},
			devKey:   "tablet", hostIP: "192.168.88.10",
			want: "192.168.20.2",
		},
		{
			name:     "a device already holding the first free address is moved past it",
			networks: []intent.Network{mainNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01", ReservedIP: "192.168.88.2"}},
			devKey:   "tablet", hostIP: "192.168.88.10",
			want: "192.168.88.3",
		},
		{
			name:     "a device with no address goes on the main network",
			networks: []intent.Network{guestNetwork(), mainNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.10",
			want: "192.168.88.2",
		},
		{
			name:     "an exhausted band",
			networks: []intent.Network{tight},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.10",
			wantErr: ErrNoFreeAddress,
		},
		{
			name:     "a device with no reservation is allocated on the network it is observed on",
			networks: []intent.Network{mainNetwork(), guestNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.10", observedIP: "192.168.20.77",
			want: "192.168.20.2",
		},
		{
			name:     "an observed address on no network this router serves falls back to the main one",
			networks: []intent.Network{mainNetwork(), guestNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01"}},
			devKey:   "tablet", hostIP: "192.168.88.10", observedIP: "10.9.9.9",
			want: "192.168.88.2",
		},
		{
			name:     "a reservation the device already holds outranks where it was last seen",
			networks: []intent.Network{mainNetwork(), guestNetwork()},
			devices:  []intent.Device{{Key: "tablet", MAC: "AA:BB:CC:00:00:01", ReservedIP: "192.168.20.50"}},
			devKey:   "tablet", hostIP: "192.168.88.10", observedIP: "192.168.88.77",
			want: "192.168.20.2",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := &intent.Document{Networks: c.networks, Devices: c.devices}
			got, err := AllocateAddress(doc, c.devKey, c.hostIP, c.observedIP)
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("AllocateAddress = %q, %v; want %v", got, err, c.wantErr)
				}
				// The API turns this into a sentence naming the network.
				if !strings.Contains(err.Error(), "Home") {
					t.Errorf("the refusal must name the network: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("AllocateAddress: %v", err)
			}
			if got != c.want {
				t.Errorf("AllocateAddress = %q, want %q", got, c.want)
			}
		})
	}
}

func TestAllocateAddressRefusesAnUnknownDevice(t *testing.T) {
	doc := &intent.Document{Networks: []intent.Network{mainNetwork()}}
	if _, err := AllocateAddress(doc, "nobody", "192.168.88.10", ""); err == nil {
		t.Fatal("a device that is not in the document must not be given an address")
	}
}

// TestReserveFor is D2's allocation rule (2026-09-19 bench round): a device a
// rule reaches keeps the address the router already leases it, and only a
// device with no usable lease falls back to the band. nextJoin reports that
// fallback, because such a device is not on its address yet — the rule scoped
// to it reaches it only when it next speaks DHCP.
//
// Each row pins one term of "usable": the address lies inside one of the
// document's networks, is neither that network's first or last address nor
// its gateway, is not Amberwall's own, and no other device in the document
// has already reserved it. The fixture is hap-ax3-home: the main network is
// 192.168.88.0/24 with its gateway on .1 and its fixed-address band .2–.99,
// Amberwall answers on .10, kids-ipad holds .50 and old-tv .51.
func TestReserveFor(t *testing.T) {
	cases := []struct {
		name         string
		mac          string
		held         HeldLeases
		want         string
		wantNextJoin bool
	}{
		{
			name: "the device holds a lease the pool gave it",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.253"},
			want: "192.168.88.253",
		},
		{
			name: "no lease at all falls back to the band",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{},
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "a lease whose address another device already reserves is unusable",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.50"}, // kids-ipad's
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "a lease on no network this router serves is unusable",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "10.9.9.9"},
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "a lease on the network's first address is unusable",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.0"},
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "a lease on the network's last address is unusable",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.255"},
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "a lease on the network's gateway is unusable",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.1"},
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "a lease on Amberwall's own address is unusable",
			mac:  "AA:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.10"},
			want: "192.168.88.2", wantNextJoin: true,
		},
		{
			name: "the document spells the MAC in lower case",
			mac:  "aa:00:00:00:00:01",
			held: HeldLeases{"AA:00:00:00:00:01": "192.168.88.253"},
			want: "192.168.88.253",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			doc.Devices = append(doc.Devices, intent.Device{Key: "new-tablet",
				MAC: c.mac, Name: "New tablet", Group: "kids"})
			got, nextJoin, err := reserveFor(doc, "new-tablet", "192.168.88.10", nil, c.held)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("reserveFor = %q, want %q", got, c.want)
			}
			if nextJoin != c.wantNextJoin {
				t.Errorf("nextJoin = %v, want %v", nextJoin, c.wantNextJoin)
			}
		})
	}
}

func TestReserveForRefusesAnUnknownDevice(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, _, err := reserveFor(doc, "nobody", "192.168.88.10", nil, HeldLeases{}); err == nil {
		t.Fatal("a device that is not in the document must not be given an address")
	}
}

func TestPromoteDevice(t *testing.T) {
	cases := []struct {
		name        string
		doc         *intent.Document
		device      store.Device
		groupKey    string
		wantKey     string
		wantChanged bool
		check       func(t *testing.T, doc *intent.Document)
	}{
		{
			name: "a MAC the intent already knows keeps its key, whatever case it is written in",
			doc: &intent.Document{Devices: []intent.Device{
				{Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad", Icon: "tablet"},
			}},
			device:      store.Device{ID: 1, MAC: "aa:bb:cc:dd:ee:ff", Name: "Kids iPad", Icon: "tablet"},
			wantKey:     "kids-ipad",
			wantChanged: false,
			check: func(t *testing.T, doc *intent.Document) {
				if len(doc.Devices) != 1 {
					t.Fatalf("the document grew to %d devices", len(doc.Devices))
				}
			},
		},
		{
			name:        "a new MAC mints and appends",
			doc:         &intent.Document{},
			device:      store.Device{ID: 2, MAC: "aa:bb:cc:00:00:09", Name: "Tim's laptop", Icon: "laptop", Notes: "work"},
			wantKey:     "tim-s-laptop",
			wantChanged: true,
			check: func(t *testing.T, doc *intent.Document) {
				if len(doc.Devices) != 1 {
					t.Fatalf("the document has %d devices, want one", len(doc.Devices))
				}
				d := doc.Devices[0]
				// Upper case, because that is what the renderer emits and
				// what the router reports back.
				if d.MAC != "AA:BB:CC:00:00:09" {
					t.Errorf("MAC = %q, want the upper-case form", d.MAC)
				}
				if d.Name != "Tim's laptop" || d.Icon != "laptop" || d.Notes != "work" {
					t.Errorf("the store row's labels were not copied: %+v", d)
				}
				// D10: promotion never allocates.
				if d.ReservedIP != "" {
					t.Errorf("promotion allocated %q; only a rule's scope does that", d.ReservedIP)
				}
			},
		},
		{
			name: "a name that collides gets -2",
			doc: &intent.Document{Devices: []intent.Device{
				{Key: "tim-s-laptop", MAC: "AA:BB:CC:00:00:01", Name: "Tim's laptop"},
			}},
			device:      store.Device{ID: 3, MAC: "AA:BB:CC:00:00:02", Name: "Tim's laptop"},
			wantKey:     "tim-s-laptop-2",
			wantChanged: true,
		},
		{
			name:        "no name and no hostname falls back to the MAC",
			doc:         &intent.Document{},
			device:      store.Device{ID: 4, MAC: "AA:BB:CC:00:00:0A"},
			wantKey:     "dev-00000a",
			wantChanged: true,
		},
		{
			name:        "a hostname stands in for a missing name",
			doc:         &intent.Document{},
			device:      store.Device{ID: 5, MAC: "AA:BB:CC:00:00:0B", Hostname: "living-room-tv"},
			wantKey:     "living-room-tv",
			wantChanged: true,
			check: func(t *testing.T, doc *intent.Document) {
				// The hostname names the key, never the household's label.
				if doc.Devices[0].Name != "" {
					t.Errorf("name = %q, want the empty store name", doc.Devices[0].Name)
				}
			},
		},
		{
			name: "a store rename follows, and the key does not move",
			doc: &intent.Document{Devices: []intent.Device{
				{Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
			}},
			device:      store.Device{ID: 6, MAC: "AA:BB:CC:DD:EE:FF", Name: "Ella's iPad"},
			wantKey:     "kids-ipad",
			wantChanged: true,
			check: func(t *testing.T, doc *intent.Document) {
				if doc.Devices[0].Name != "Ella's iPad" {
					t.Errorf("name = %q, want the store's", doc.Devices[0].Name)
				}
			},
		},
		{
			name: "an empty store label never wipes one the intent carries",
			doc: &intent.Document{Devices: []intent.Device{
				{Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad", Icon: "tablet", Notes: "hers"},
			}},
			device:      store.Device{ID: 7, MAC: "AA:BB:CC:DD:EE:FF"},
			wantKey:     "kids-ipad",
			wantChanged: false,
		},
		{
			name:        "a group is written when one is given",
			doc:         &intent.Document{},
			device:      store.Device{ID: 8, MAC: "AA:BB:CC:00:00:0C", Name: "Kids iPad"},
			groupKey:    "kids",
			wantKey:     "kids-ipad",
			wantChanged: true,
			check: func(t *testing.T, doc *intent.Document) {
				if doc.Devices[0].Group != "kids" {
					t.Errorf("group = %q, want kids", doc.Devices[0].Group)
				}
			},
		},
		{
			name: "a MAC the intent holds in the other case still matches",
			doc: &intent.Document{Devices: []intent.Device{
				{Key: "kids-ipad", MAC: "aa:bb:cc:dd:ee:ff", Name: "Kids iPad", Icon: "tablet"},
			}},
			device:      store.Device{ID: 9, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad", Icon: "tablet"},
			wantKey:     "kids-ipad",
			wantChanged: false,
			check: func(t *testing.T, doc *intent.Document) {
				if len(doc.Devices) != 1 {
					t.Fatalf("the same MAC in another case minted a second device: %+v", doc.Devices)
				}
				if doc.Devices[0].MAC != "aa:bb:cc:dd:ee:ff" {
					t.Errorf("MAC = %q; an entry the intent already carries is left alone", doc.Devices[0].MAC)
				}
			},
		},
		{
			name: "an empty group key never clears one the intent carries",
			doc: &intent.Document{Devices: []intent.Device{
				{Key: "kids-ipad", MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad", Group: "kids"},
			}},
			device:      store.Device{ID: 10, MAC: "AA:BB:CC:DD:EE:FF", Name: "Kids iPad"},
			wantKey:     "kids-ipad",
			wantChanged: false,
			check: func(t *testing.T, doc *intent.Document) {
				if doc.Devices[0].Group != "kids" {
					t.Errorf("group = %q; a group nobody named must not clear one", doc.Devices[0].Group)
				}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, changed := PromoteDevice(c.doc, c.device, c.groupKey)
			if key != c.wantKey || changed != c.wantChanged {
				t.Fatalf("PromoteDevice = %q, %v; want %q, %v", key, changed, c.wantKey, c.wantChanged)
			}
			if !intent.KeyPattern.MatchString(key) {
				t.Errorf("the minted key %q does not match %s", key, intent.KeyPattern)
			}
			if c.check != nil {
				c.check(t, c.doc)
			}
		})
	}
}

func TestPromoteGroup(t *testing.T) {
	cases := []struct {
		name        string
		doc         *intent.Document
		group       store.Group
		wantKey     string
		wantChanged bool
		check       func(t *testing.T, doc *intent.Document)
	}{
		{
			name:        "a group the intent already knows keeps its key",
			doc:         &intent.Document{Groups: []intent.Group{{Key: "kids", Name: "Kids"}}},
			group:       store.Group{ID: 1, Name: "Kids"},
			wantKey:     "kids",
			wantChanged: false,
		},
		{
			name:        "a new group mints and appends",
			doc:         &intent.Document{Groups: []intent.Group{{Key: "kids", Name: "Kids"}}},
			group:       store.Group{ID: 2, Name: "Grown-ups"},
			wantKey:     "grown-ups",
			wantChanged: true,
			check: func(t *testing.T, doc *intent.Document) {
				if len(doc.Groups) != 2 || doc.Groups[1].Name != "Grown-ups" {
					t.Fatalf("groups = %+v", doc.Groups)
				}
			},
		},
		{
			name:        "a name differing only in case keeps the key and takes the store's spelling",
			doc:         &intent.Document{Groups: []intent.Group{{Key: "kids", Name: "kids"}}},
			group:       store.Group{ID: 3, Name: "Kids"},
			wantKey:     "kids",
			wantChanged: true,
			check: func(t *testing.T, doc *intent.Document) {
				if doc.Groups[0].Name != "Kids" {
					t.Errorf("name = %q, want the store's", doc.Groups[0].Name)
				}
			},
		},
		{
			name:        "a new name whose key is taken gets -2",
			doc:         &intent.Document{Groups: []intent.Group{{Key: "kids", Name: "Kids"}}},
			group:       store.Group{ID: 4, Name: "Kids!"},
			wantKey:     "kids-2",
			wantChanged: true,
		},
		{
			name:        "a group named nothing a key can be made of falls back",
			doc:         &intent.Document{},
			group:       store.Group{ID: 5, Name: "!!!"},
			wantKey:     "group",
			wantChanged: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, changed := PromoteGroup(c.doc, c.group)
			if key != c.wantKey || changed != c.wantChanged {
				t.Fatalf("PromoteGroup = %q, %v; want %q, %v", key, changed, c.wantKey, c.wantChanged)
			}
			if !intent.KeyPattern.MatchString(key) {
				t.Errorf("the minted key %q does not match %s", key, intent.KeyPattern)
			}
			if c.check != nil {
				c.check(t, c.doc)
			}
		})
	}
}

// TestAllocateIfScopedUsesTheObservedNetwork is the whole defect in one
// function. A device a rule reaches has no fixed address yet — that is the
// only case either caller asks about — so its network can come from nowhere
// but where the store has seen it. Given the main network instead, the static
// lease is rendered against the wrong DHCP server, it never binds, the device
// never joins aw-dev-<key> or aw-grp-<group>, and the rule scoped to it
// silently does nothing.
func TestAllocateIfScopedUsesTheObservedNetwork(t *testing.T) {
	doc := &intent.Document{
		Networks: []intent.Network{mainNetwork(), guestNetwork()},
		Groups:   []intent.Group{{Key: "kids", Name: "Kids"}},
		Devices: []intent.Device{
			{Key: "ella-tablet", MAC: "AA:BB:CC:00:00:21", Group: "kids"},
			{Key: "spare-tv", MAC: "AA:BB:CC:00:00:22"},
		},
		Rules: []intent.Rule{{Key: "no-tiktok", Name: "No TikTok", Enabled: true,
			Action: "block", Direction: "outbound",
			Target: intent.Target{Type: "domain", Value: "tiktok.com"},
			Scope:  intent.Scope{Type: "group", Ref: "kids"}}},
	}
	obs := Observed{"AA:BB:CC:00:00:21": "192.168.20.61"}
	if _, err := allocateIfScoped(doc, "ella-tablet", "192.168.88.10", obs, nil); err != nil {
		t.Fatal(err)
	}
	if got := doc.Device("ella-tablet").ReservedIP; got != "192.168.20.2" {
		t.Errorf("reservedIp = %q, want 192.168.20.2 — this device lives on the guest network", got)
	}
	// No rule reaches this one, so it is still left without an address (D10) —
	// the observed map must not turn allocateIfScoped into "address everybody".
	if _, err := allocateIfScoped(doc, "spare-tv", "192.168.88.10", obs, nil); err != nil {
		t.Fatal(err)
	}
	if got := doc.Device("spare-tv").ReservedIP; got != "" {
		t.Errorf("reservedIp = %q, want none: no rule reaches this device", got)
	}
}
