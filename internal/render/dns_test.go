package render

import (
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

func TestDNSSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.dns()
	assertLines(t, b, []string{
		"/ip/dns/forwarders add name=aw-upstream disabled=no dns-servers=9.9.9.9,149.112.112.112 doh-servers=https://dns.quad9.net/dns-query verify-doh-cert=yes comment=aw:dns:forwarder:upstream",
		`/ip/dns set address-list-extra-time=1d allow-remote-requests=yes cache-size=24576 mdns-repeat-ifaces="" servers=9.9.9.9,149.112.112.112 use-doh-server=https://dns.quad9.net/dns-query verify-doh-cert=yes`,
		"/ip/dns/adlist add disabled=no ssl-verify=yes url=https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/pro.txt comment=aw:dns:adlist:hagezi-pro",
		"/ip/dns/static add name=nas.home address=192.168.88.10 disabled=no comment=aw:dns:local:nas.home",
		"/ip/dns/static add name=www.google.com cname=forcesafesearch.google.com disabled=no type=CNAME comment=aw:dns:safesearch:google",
		"/ip/dns/static add name=www.youtube.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-1",
		"/ip/dns/static add name=m.youtube.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-2",
		"/ip/dns/static add name=youtubei.googleapis.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-3",
		"/ip/dns/static add name=youtube.googleapis.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-4",
		"/ip/dns/static add name=www.youtube-nocookie.com cname=restrictmoderate.youtube.com disabled=no type=CNAME comment=aw:dns:safesearch:youtube-5",
		"/ip/dns/static add name=www.bing.com cname=strict.bing.com disabled=no type=CNAME comment=aw:dns:safesearch:bing",
		"/ip/dns/static add name=duckduckgo.com cname=safe.duckduckgo.com disabled=no type=CNAME comment=aw:dns:safesearch:ddg",
		"/ip/dns/static add name=mask.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask.icloud.com",
		"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
		"/ip/dns/static add name=example.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:block:example.com",
		"/ip/dns/static add name=needed.example.net disabled=no forward-to=aw-upstream match-subdomain=no type=FWD comment=aw:dns:allow:needed.example.net",
	})
}

func TestDNSPlainCustomAndMDNS(t *testing.T) {
	b := fixtureBuilder(t)
	b.doc.DNS.Upstream.Mode, b.doc.DNS.Upstream.Provider = "plain", ""
	b.doc.DNS.Upstream.Servers = []string{"192.0.2.53"}
	b.doc.DNS.SafeSearch.Enabled = false
	b.doc.DNS.Adlists[0].Enabled = false
	b.doc.Networks[0].MDNSRelay, b.doc.Networks[1].MDNSRelay = true, true
	b.doc.DNS.AllowedDomains[0].IncludeSubdomains = true
	b.dns()
	lines := b.set.Lines()
	mustContain(t, lines,
		`/ip/dns/forwarders add name=aw-upstream disabled=no dns-servers=192.0.2.53 doh-servers="" verify-doh-cert=no comment=aw:dns:forwarder:upstream`,
		`/ip/dns set address-list-extra-time=1d allow-remote-requests=yes cache-size=24576 mdns-repeat-ifaces=bridge,vlan-guest servers=192.0.2.53 use-doh-server="" verify-doh-cert=no`,
		"/ip/dns/static add name=needed.example.net disabled=no forward-to=aw-upstream match-subdomain=yes type=FWD comment=aw:dns:allow:needed.example.net",
	)
	mustNotContain(t, lines,
		"/ip/dns/static add name=www.google.com cname=forcesafesearch.google.com disabled=no type=CNAME comment=aw:dns:safesearch:google",
		"/ip/dns/adlist add disabled=no ssl-verify=yes url=https://raw.githubusercontent.com/hagezi/dns-blocklists-legacy/main/hosts/pro.txt comment=aw:dns:adlist:hagezi-pro",
	)

	b = fixtureBuilder(t)
	b.doc.DNS.Upstream.Provider, b.doc.DNS.Upstream.URL = "custom", "https://doh.example/dns-query"
	b.doc.DNS.Upstream.Servers = []string{"198.51.100.1"}
	b.dns()
	mustContain(t, b.set.Lines(), "/ip/dns/forwarders add name=aw-upstream disabled=no dns-servers=198.51.100.1 doh-servers=https://doh.example/dns-query verify-doh-cert=yes comment=aw:dns:forwarder:upstream")
}

func TestDNSCacheSizeFallsBackToTheFloor(t *testing.T) {
	// Params with no size at all — a fresh install before the first fetch —
	// renders the floor rather than an empty or zero cache-size.
	b := newBuilder(loadDoc(t, "hap-ax3-home.yaml"), Params{HostIP: "192.168.88.10"})
	b.dns()
	mustContain(t, b.set.Lines(),
		`/ip/dns set address-list-extra-time=1d allow-remote-requests=yes cache-size=2048 mdns-repeat-ifaces="" servers=9.9.9.9,149.112.112.112 use-doh-server=https://dns.quad9.net/dns-query verify-doh-cert=yes`)
}

// D12: the router's cache size moves in 4 MB steps, so a list that refetched
// a few thousand names no longer rides along with an unrelated apply
// (evening finding 25: 23 289, then 24 372 after HaGeZi's own refetch — two
// applies for a change the household never made).
func TestDNSCacheSizeStepsUpFromTheFloor(t *testing.T) {
	cases := []struct {
		in, out int
		why     string
	}{
		{0, 2048, "no size at all is the floor"},
		{2048, 2048, "the floor is not rounded"},
		{2049, 4096, "rounding is up"},
		{4096, 4096, "a whole step stays"},
		{23289, 24576, "the evening's first size"},
		{24372, 24576, "the evening's second size: the same rendered value"},
		{24577, 28672, "up, not nearest"},
		{98304, 98304, "the ceiling is a whole step"},
	}
	for _, c := range cases {
		if got := DNSCacheSize(c.in); got != c.out {
			t.Errorf("DNSCacheSize(%d) = %d, want %d — %s", c.in, got, c.out, c.why)
		}
	}
}

// D17 (bench-2026-09-19 finding 29): an iPhone with iCloud Private Relay on
// sends Safari's lookups to Apple's relay, which resolves the names itself —
// round the safe-search rewrites, the adlists, the domain rules, the lookup
// log and threat blocking. Apple documents the network opt-out this renders:
// a network that answers NXDOMAIN for these two names gets Safari going
// direct again. A name the household has already ruled on keeps its own row:
// blocked, it already renders an NXDOMAIN entry of its own; allowed, an
// NXDOMAIN row beside their FWD row is a conflict whose winner on RouterOS
// was never measured.
func TestDNSPrivateRelayRows(t *testing.T) {
	cases := []struct {
		why     string
		force   bool
		blocked []intent.DomainRef
		allowed []intent.DomainRef
		want    []string
	}{
		{
			why:   "the switch is on: both names are refused, in Apple's order",
			force: true,
			want: []string{
				"/ip/dns/static add name=mask.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask.icloud.com",
				"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
			},
		},
		{
			why:   "the switch is off: neither is",
			force: false,
			want:  nil,
		},
		{
			// "Already holds exactly that domain" is the name, not the
			// subdomain flag: the household's own row refuses the name
			// either way, so the relay row has nothing left to add.
			why:     "mask.icloud.com is blocked by hand: only mask-h2 is refused",
			force:   true,
			blocked: []intent.DomainRef{{Domain: "mask.icloud.com"}},
			want: []string{
				"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
			},
		},
		{
			why:     "the same, with the household's entry covering subdomains too",
			force:   true,
			blocked: []intent.DomainRef{{Domain: "mask.icloud.com", IncludeSubdomains: true}},
			want: []string{
				"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
			},
		},
		{
			why:     "mask.icloud.com is allowed by hand: only mask-h2 is refused",
			force:   true,
			allowed: []intent.DomainRef{{Domain: "mask.icloud.com"}},
			want: []string{
				"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
			},
		},
		{
			why:     "the same, with the household's entry covering subdomains too",
			force:   true,
			allowed: []intent.DomainRef{{Domain: "mask.icloud.com", IncludeSubdomains: true}},
			want: []string{
				"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
			},
		},
	}
	for _, c := range cases {
		b := fixtureBuilder(t)
		b.doc.DNS.ForceLocalDNS = c.force
		b.doc.DNS.BlockedDomains = c.blocked
		b.doc.DNS.AllowedDomains = c.allowed
		b.dns()
		var got []string
		for _, l := range b.set.Lines() {
			if strings.Contains(l, "comment=aw:dns:relay:") {
				got = append(got, l)
			}
		}
		if diff := cmp.Diff(c.want, got); diff != "" {
			t.Errorf("relay rows (%s) mismatch (-want +got):\n%s", c.why, diff)
		}
	}
}

// The rows sit directly after the safe-search rewrites: both are static
// entries for the same resolver, and the relay refusal is part of the same
// block of names a household reads (D17).
func TestDNSPrivateRelayRowsFollowTheSafeSearchRows(t *testing.T) {
	b := fixtureBuilder(t)
	b.dns()
	lines := b.set.Lines()
	i := -1
	for j, l := range lines {
		if strings.HasPrefix(l, "/ip/dns/static add name=duckduckgo.com ") {
			i = j
		}
	}
	if i < 0 || i+3 > len(lines) {
		t.Fatalf("the fixture's render has no safe-search rows to follow: %d lines, index %d", len(lines), i)
	}
	want := []string{
		"/ip/dns/static add name=mask.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask.icloud.com",
		"/ip/dns/static add name=mask-h2.icloud.com disabled=no match-subdomain=yes type=NXDOMAIN comment=aw:dns:relay:mask-h2.icloud.com",
	}
	if diff := cmp.Diff(want, lines[i+1:i+3]); diff != "" {
		t.Errorf("the relay rows must follow the safe-search rows (-want +got):\n%s", diff)
	}
}
