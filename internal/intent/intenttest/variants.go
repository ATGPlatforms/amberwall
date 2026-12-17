package intenttest

import (
	"fmt"
	"net/netip"
	"sort"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// Variant is one systematic change to a document. Name says what changed, for
// a failure message.
type Variant struct {
	Name string
	Doc  *intent.Document
}

// Variants returns doc itself, named "base", then every systematic variant of
// it that the M5b variants guard renders (spec §7.3): switches flipped,
// optional values cleared and set, every rule target × scope × schedule ×
// action × on/off on one synthetic rule, and, when doc has radios, the Wi-Fi
// axes. The order is fixed. It fails t on the first variant that does not
// validate, naming it: a variant the renderer refuses tests nothing.
func Variants(t testing.TB, doc *intent.Document) []Variant {
	t.Helper()
	var out []Variant
	add := func(name string, change func(d *intent.Document)) {
		t.Helper()
		d := Clone(t, doc)
		change(d)
		if problems := intent.Validate(d); len(problems) > 0 {
			t.Fatalf("intenttest: variant %q does not validate: %v", name, problems)
		}
		out = append(out, Variant{Name: name, Doc: d})
	}
	add("base", func(*intent.Document) {})
	switchVariants(add)
	dnsVariants(add)
	deviceVariants(doc, add)
	ruleVariants(add)
	wifiVariants(doc, add)
	return out
}

type addFunc func(name string, change func(d *intent.Document))

func switchVariants(add addFunc) {
	for _, v6 := range []intent.IPv6{{}, {Enabled: true}, {Enabled: true, PrefixDelegation: true}} {
		add(fmt.Sprintf("ipv6 %+v", v6), func(d *intent.Document) { d.WAN.IPv6 = v6 })
	}
	for _, logHits := range []bool{false, true} {
		for _, bypass := range []bool{false, true} {
			add(fmt.Sprintf("logHits=%v blockDnsBypass=%v", logHits, bypass), func(d *intent.Document) {
				d.Protect.LogHits, d.DNS.BlockDNSBypass = logHits, bypass
				if len(d.Protect.ThreatFeeds) == 0 {
					d.Protect.ThreatFeeds = []intent.ThreatFeed{{Key: "feodo", Enabled: true}}
				}
			})
		}
	}
	add("portScanDetection flipped", func(d *intent.Document) { d.Protect.PortScanDetection = !d.Protect.PortScanDetection })
	add("forceLocalDns flipped", func(d *intent.Document) { d.DNS.ForceLocalDNS = !d.DNS.ForceLocalDNS })
	add("safeSearch flipped", func(d *intent.Document) { d.DNS.SafeSearch.Enabled = !d.DNS.SafeSearch.Enabled })
	for _, on := range []bool{false, true} {
		add(fmt.Sprintf("every threat feed enabled=%v", on), func(d *intent.Document) {
			for i := range d.Protect.ThreatFeeds {
				d.Protect.ThreatFeeds[i].Enabled = on
			}
		})
	}
	add("wireguard flipped", func(d *intent.Document) {
		wg := &d.VPN.WireGuard
		wg.Enabled = !wg.Enabled
		if wg.PrivateKey == "" {
			wg.PrivateKey = testWireGuardKey
		}
		if wg.Endpoint.Mode == "manual" && wg.Endpoint.Host == "" {
			wg.Endpoint.Host = "vpn.example.net"
		}
	})
	add("every peer's allowLan flipped", func(d *intent.Document) {
		for i := range d.VPN.WireGuard.Peers {
			d.VPN.WireGuard.Peers[i].AllowLAN = !d.VPN.WireGuard.Peers[i].AllowLAN
		}
	})
	add("wireguard endpoint manual", func(d *intent.Document) {
		d.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "manual", Host: "vpn.example.net"}
	})
	add("wireguard endpoint mikrotik-cloud", func(d *intent.Document) {
		d.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "mikrotik-cloud"}
	})
	add("managementFromWan flipped", func(d *intent.Document) { d.Security.ManagementFromWan = !d.Security.ManagementFromWan })
	for _, nd := range []string{"lan", "off"} {
		add("neighborDiscovery "+nd, func(d *intent.Document) { d.Security.NeighborDiscovery = nd })
	}
	for _, svc := range []string{"lan", "off"} {
		add("ssh and winbox "+svc, func(d *intent.Document) {
			d.Security.Services["ssh"], d.Security.Services["winbox"] = svc, svc
		})
	}
	add("managementSources none", func(d *intent.Document) { d.Security.ManagementSources = nil })
	add("managementSources one", func(d *intent.Document) { d.Security.ManagementSources = []string{"10.9.0.0/24"} })
	for _, on := range []bool{false, true} {
		add(fmt.Sprintf("every network mdnsRelay=%v", on), func(d *intent.Document) {
			for i := range d.Networks {
				d.Networks[i].MDNSRelay = on
			}
		})
	}
	add("pppoe wan", func(d *intent.Document) {
		d.WAN.Type, d.WAN.PPPoE, d.WAN.Static = "pppoe", &intent.PPPoE{Username: "m5b", Password: "m5b-secret"}, nil
	})
	add("static wan", func(d *intent.Document) {
		d.WAN.Type, d.WAN.PPPoE = "static", nil
		d.WAN.Static = &intent.StaticWAN{Address: "198.51.100.2/24", Gateway: "198.51.100.1"}
	})
	add("static wan with dns", func(d *intent.Document) {
		d.WAN.Type, d.WAN.PPPoE = "static", nil
		d.WAN.Static = &intent.StaticWAN{Address: "198.51.100.2/24", Gateway: "198.51.100.1", DNS: []string{"198.51.100.53"}}
	})
	add("dhcp wan", func(d *intent.Document) { d.WAN.Type, d.WAN.PPPoE, d.WAN.Static = "dhcp", nil, nil })
}

func dnsVariants(add addFunc) {
	upstreams := []intent.Upstream{
		{Mode: "doh", Provider: "quad9"},
		{Mode: "doh", Provider: "cloudflare"},
		{Mode: "doh", Provider: "mullvad"},
		{Mode: "doh", Provider: "custom", URL: "https://dns.example.net/dns-query", Servers: []string{"192.0.2.53"}},
		{Mode: "plain", Servers: []string{"9.9.9.9"}},
	}
	for _, u := range upstreams {
		add("upstream "+u.Mode+" "+u.Provider, func(d *intent.Document) { d.DNS.Upstream = u })
	}
	add("every adlist flipped", func(d *intent.Document) {
		for i := range d.DNS.Adlists {
			d.DNS.Adlists[i].Enabled = !d.DNS.Adlists[i].Enabled
		}
	})
	add("an adlist added", func(d *intent.Document) {
		d.DNS.Adlists = append(d.DNS.Adlists, intent.Adlist{Key: "m5b-adlist", URL: "https://example.com/m5b.txt", Enabled: true})
	})
	add("every blocked and allowed domain's subdomains flipped", func(d *intent.Document) {
		for i := range d.DNS.BlockedDomains {
			d.DNS.BlockedDomains[i].IncludeSubdomains = !d.DNS.BlockedDomains[i].IncludeSubdomains
		}
		for i := range d.DNS.AllowedDomains {
			d.DNS.AllowedDomains[i].IncludeSubdomains = !d.DNS.AllowedDomains[i].IncludeSubdomains
		}
	})
	for _, sub := range []bool{false, true} {
		add(fmt.Sprintf("a blocked and an allowed domain added, subdomains=%v", sub), func(d *intent.Document) {
			d.DNS.BlockedDomains = append(d.DNS.BlockedDomains, intent.DomainRef{Domain: "m5b-blocked.example", IncludeSubdomains: sub})
			d.DNS.AllowedDomains = append(d.DNS.AllowedDomains, intent.DomainRef{Domain: "m5b-allowed.example", IncludeSubdomains: sub})
		})
	}
	add("no blocked or allowed domains", func(d *intent.Document) { d.DNS.BlockedDomains, d.DNS.AllowedDomains = nil, nil })
	add("no local records", func(d *intent.Document) { d.DNS.LocalRecords = nil })
	add("two local records", func(d *intent.Document) {
		d.DNS.LocalRecords = []intent.LocalRecord{{Name: "m5b-a.home", Address: "192.168.88.11"}, {Name: "m5b-b.home", Address: "192.168.88.12"}}
	})
}

func deviceVariants(doc *intent.Document, add addFunc) {
	for i, dev := range doc.Devices {
		name := "device " + dev.Key + " "
		add(name+"paused flipped", func(d *intent.Document) { d.Devices[i].Paused = !d.Devices[i].Paused })
		add(name+"notifyPresence flipped", func(d *intent.Document) { d.Devices[i].NotifyPresence = !d.Devices[i].NotifyPresence })
		add(name+"no schedule", func(d *intent.Document) { d.Devices[i].Schedule = nil })
		add(name+"schedule switched off", func(d *intent.Document) {
			d.Devices[i].Schedule = &intent.Schedule{Enabled: false, Allow: map[string][]string{"mon-fri": {"07:00-20:00"}}}
		})
		add(name+"schedule on one day", func(d *intent.Document) {
			d.Devices[i].Schedule = &intent.Schedule{Enabled: true, Allow: map[string][]string{"mon": {"07:00-20:00"}}}
		})
		add(name+"schedule naming a day twice", func(d *intent.Document) {
			d.Devices[i].Schedule = &intent.Schedule{Enabled: true, Allow: map[string][]string{
				"mon-sun": {"08:00-20:00"}, "mon-fri": {"07:00-21:00"}, "sat": {"09:00-22:00"}}}
		})
		add(name+"in group kids", func(d *intent.Document) { d.Devices[i].Group = "kids" })
	}
	add("a device added", func(d *intent.Document) {
		d.Devices = append(d.Devices, intent.Device{Key: "m5b-device", MAC: "AA:BB:CC:00:99:01", Name: "M5b device", Icon: "phone"})
	})
	add("a reserved device added to kids", func(d *intent.Document) {
		scopeTargets(d)
		d.Devices = append(d.Devices, intent.Device{Key: "m5b-device", MAC: "AA:BB:CC:00:99:01", Name: "M5b device", Icon: "phone",
			Group: "kids", ReservedIP: "192.168.88.70"})
	})
}

// testWireGuardKey is hap-ax3-home.yaml's placeholder: 32 bytes, test-only.
const testWireGuardKey = "dGVzdC1vbmx5LTMyLWJ5dGUtcGxhY2Vob2xkZXIteHg="

// scopeTargets makes sure d has a group "kids" and a device with a reserved
// address, adding them when the fixture has none, and returns the device's key.
func scopeTargets(d *intent.Document) string {
	if d.Group("kids") == nil {
		d.Groups = append(d.Groups, intent.Group{Key: "kids", Name: "Kids"})
	}
	for _, dev := range d.Devices {
		if dev.ReservedIP != "" {
			return dev.Key
		}
	}
	for _, n := range d.Networks {
		if n.Kind != "main" {
			continue
		}
		addr := netip.MustParsePrefix(n.Subnet).Addr()
		for range 50 {
			addr = addr.Next()
		}
		d.Devices = append(d.Devices, intent.Device{Key: "m5b-scoped", MAC: "AA:BB:CC:00:99:02", Name: "M5b scoped",
			Icon: "laptop", ReservedIP: addr.String()})
	}
	return "m5b-scoped"
}

// ruleVariants appends one synthetic rule, key m5b-variant, in every
// combination of target, scope, schedule, action and on/off.
func ruleVariants(add addFunc) {
	targets := []intent.Target{
		{Type: "domain", Value: "m5b-variant.example", IncludeSubdomains: true},
		{Type: "domain", Value: "m5b-variant.example"},
		{Type: "ip", Value: "203.0.113.9"},
		{Type: "cidr", Value: "203.0.113.0/24"},
		{Type: "port", Value: "8443", Protocol: "tcp"},
		{Type: "port", Value: "5000-5100", Protocol: "udp"},
		{Type: "list", Value: "m5b-list"},
	}
	scopes := []intent.Scope{{Type: "all"}, {Type: "group", Ref: "kids"}, {Type: "device"}}
	schedules := []*intent.RuleSchedule{nil, {Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"}}
	for _, target := range targets {
		for _, scope := range scopes {
			for _, schedule := range schedules {
				for _, action := range []string{"block", "allow"} {
					for _, enabled := range []bool{true, false} {
						name := fmt.Sprintf("rule %s %s subdomains=%v protocol=%s, scope %s, scheduled=%v, %s, enabled=%v",
							target.Type, target.Value, target.IncludeSubdomains, target.Protocol, scope.Type, schedule != nil, action, enabled)
						add(name, func(d *intent.Document) {
							device := scopeTargets(d)
							r := intent.Rule{Key: "m5b-variant", Name: "M5b variant", Enabled: enabled, Action: action,
								Target: target, Scope: scope, Direction: "outbound"}
							if scope.Type == "device" {
								r.Scope.Ref = device
							}
							if schedule != nil {
								s := *schedule
								s.Days = append([]string(nil), schedule.Days...)
								r.Schedule = &s
							}
							d.Rules = append(d.Rules, r)
						})
					}
				}
			}
		}
	}
}

func wifiVariants(doc *intent.Document, add addFunc) {
	if len(doc.Wifi.Radios) == 0 {
		return
	}
	for _, hidden := range []bool{false, true} {
		add(fmt.Sprintf("every network hidden=%v", hidden), func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Hidden = hidden
			}
		})
	}
	add("every network's clientIsolation flipped", func(d *intent.Document) {
		for i := range d.Wifi.SSIDs {
			d.Wifi.SSIDs[i].ClientIsolation = !d.Wifi.SSIDs[i].ClientIsolation
		}
	})
	guest := ""
	for _, n := range doc.Networks {
		if n.Kind == "guest" {
			guest = n.Key
			break
		}
	}
	mainNet := ""
	for _, n := range doc.Networks {
		if n.Kind == "main" {
			mainNet = n.Key
		}
	}
	for i, s := range doc.Wifi.SSIDs {
		name := "wifi network " + s.Key + " "
		add(name+"switched off", func(d *intent.Document) { off := false; d.Wifi.SSIDs[i].Enabled = &off })
		add(name+"on 2g only", func(d *intent.Document) { d.Wifi.SSIDs[i].Bands = []string{"2g"} })
		add(name+"on 5g only", func(d *intent.Document) { d.Wifi.SSIDs[i].Bands = []string{"5g"} })
		add(name+"on the main network", func(d *intent.Document) { d.Wifi.SSIDs[i].Network = mainNet })
		if guest != "" {
			add(name+"on the guest network", func(d *intent.Document) { d.Wifi.SSIDs[i].Network = guest })
		}
		add(name+"wpa3", func(d *intent.Document) { d.Wifi.SSIDs[i].Security = "wpa3" })
	}
	bands := make([]string, 0, len(doc.Wifi.Radios))
	for band := range doc.Wifi.Radios {
		bands = append(bands, band)
	}
	sort.Strings(bands)
	fixed := map[string]string{"2g": "2437", "5g": "5180"}
	for _, band := range bands {
		radio := func(change func(r *intent.Radio)) func(d *intent.Document) {
			return func(d *intent.Document) {
				r := d.Wifi.Radios[band]
				change(&r)
				d.Wifi.Radios[band] = r
			}
		}
		add("radio "+band+" off", radio(func(r *intent.Radio) { r.Enabled = false }))
		add("radio "+band+" fixed channel", radio(func(r *intent.Radio) { r.Channel = fixed[band] }))
		add("radio "+band+" fixed power", radio(func(r *intent.Radio) { r.TxPower = "17" }))
		add("radio "+band+" in the United States", radio(func(r *intent.Radio) { r.Country = "United States" }))
		add("radio "+band+" 20 MHz", radio(func(r *intent.Radio) { r.ChannelWidth = "20mhz" }))
	}
	add("every radio off", func(d *intent.Document) {
		for band, r := range d.Wifi.Radios {
			r.Enabled = false
			d.Wifi.Radios[band] = r
		}
	})
	add("every network on 2g only", func(d *intent.Document) {
		for i := range d.Wifi.SSIDs {
			d.Wifi.SSIDs[i].Bands = []string{"2g"}
		}
	})
	add("every network on 5g only", func(d *intent.Document) {
		for i := range d.Wifi.SSIDs {
			d.Wifi.SSIDs[i].Bands = []string{"5g"}
		}
	})
	add("networks in reverse order", func(d *intent.Document) {
		s := d.Wifi.SSIDs
		for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
			s[i], s[j] = s[j], s[i]
		}
	})
}
