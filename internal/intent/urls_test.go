package intent

import (
	"slices"
	"testing"
)

// customLookups sends the fixture's encrypted lookups to an address of the
// household's own, with a bootstrap server, as Validate asks.
func customLookups(url string) func(d *Document) {
	return func(d *Document) {
		d.DNS.Upstream = Upstream{Mode: "doh", Provider: "custom", URL: url, Servers: []string{"9.9.9.9"}}
	}
}

// ownBlocklist adds a blocklist of the household's own, my-list, at url.
func ownBlocklist(url string) func(d *Document) {
	return func(d *Document) {
		d.DNS.Adlists = append(d.DNS.Adlists, Adlist{Key: "my-list", URL: url, Enabled: true})
	}
}

// ownName reaches the fixture's remote access through a name of the
// household's own.
func ownName(host string) func(d *Document) {
	return func(d *Document) { d.VPN.WireGuard.Endpoint = Endpoint{Mode: "manual", Host: host} }
}

// TestCheckAcceptsTheWebAddressesAndNamesTheRouterTakes is the other side of
// the strict rows: a server named by an address, a port after the server's
// name (1 and 65535 at the ends, and a : with no port after it, which RFC 3986
// allows and the router keeps), capitals, and a blocklist's ? and &. It also
// holds the two settings
// the router is not given, which no rule checks: an address for encrypted
// lookups kept while they go elsewhere, and a name for remote access kept
// while it is not the way in.
func TestCheckAcceptsTheWebAddressesAndNamesTheRouterTakes(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(d *Document)
	}{
		{"an address for encrypted lookups with a port", customLookups("https://dns.example:8443/dns-query")},
		{"an address for encrypted lookups with port 443", customLookups("https://dns.example:443/dns-query")},
		{"an address for encrypted lookups with port 1", customLookups("https://dns.example:1/dns-query")},
		{"an address for encrypted lookups with port 65535", customLookups("https://dns.example:65535/dns-query")},
		{"an address for encrypted lookups with a : and no port", customLookups("https://dns.example:/dns-query")},
		{"an address for encrypted lookups at an IPv4 address", customLookups("https://203.0.113.5/dns-query")},
		{"an address for encrypted lookups at an IPv6 address", customLookups("https://[2001:db8::1]/dns-query")},
		{"an address for encrypted lookups in capitals", customLookups("https://DNS.Example/dns-query")},
		{"a blocklist address with a ? and an &", ownBlocklist("https://lists.example/hosts?format=adblock&v=2")},
		{"a blocklist address with port 443", ownBlocklist("https://lists.example:443/hosts.txt")},
		{"a blocklist address with a : and no port", ownBlocklist("https://lists.example:/hosts.txt")},
		{"a name for remote access", ownName("home.example.com")},
		{"a name for remote access in capitals", ownName("Home.Example.COM")},
		{"a name for remote access of one word", ownName("myrouter")},
		{"an IPv4 address for remote access", ownName("203.0.113.5")},
		{"an IPv6 address for remote access", ownName("2001:db8::1")},
		{"an address with a comma kept while lookups go to quad9", func(d *Document) {
			d.DNS.Upstream = Upstream{Mode: "doh", Provider: "quad9", URL: "https://a.example,https://b.example"}
		}},
		{"an address with a comma kept while lookups are plain", func(d *Document) {
			d.DNS.Upstream = Upstream{Mode: "plain", Provider: "custom", URL: "https://a.example,https://b.example", Servers: []string{"9.9.9.9"}}
		}},
		{"a name with a port kept while remote access uses MikroTik's name", func(d *Document) {
			d.VPN.WireGuard.Endpoint = Endpoint{Mode: "mikrotik-cloud", Host: "home.example.com:51820"}
		}},
		{"a name with a port kept while remote access is off", func(d *Document) {
			ownName("home.example.com:51820")(d)
			d.VPN.WireGuard.Enabled = false
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.mutate(d)
			if problems := Check(d); len(problems) > 0 {
				t.Errorf("Check refuses what the router takes:%s", describeQuoted(problems))
			}
		})
	}
}

// TestAWebAddressIsRefusedOnceForTheFirstThingWrongWithIt: an address is
// refused for the first thing wrong with it, in the rule's order (a space, a
// comma, a ? or an &, then https:// and a server's name, then the port), so
// it has one sentence. A comma where the server's name ends leaves no name, and the
// sentence is about the comma. What Validate refuses, the strict tier leaves
// to Validate's sentence.
func TestAWebAddressIsRefusedOnceForTheFirstThingWrongWithIt(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(d *Document)
		path   string
		want   []string
	}{
		{"a comma where the server's name ends", customLookups("https://dns.example,https://evil.example/q"),
			"dns.upstream.url", []string{"dns-custom-url-comma"}},
		{"a space and a comma", customLookups("https://dns.example/a b,c"),
			"dns.upstream.url", []string{"dns-custom-url-space"}},
		{"a comma and a ?", customLookups("https://dns.example/q?a=1,2"),
			"dns.upstream.url", []string{"dns-custom-url-comma"}},
		{"a ? and no server's name", customLookups("https://?x"),
			"dns.upstream.url", []string{"dns-custom-url-query"}},
		{"port 0 and no server's name", customLookups("https://:0/dns-query"),
			"dns.upstream.url", []string{"dns-custom-url-form"}},
		{"an address for encrypted lookups that does not start https://", customLookups("http://dns.example/a b"),
			"dns.upstream.url", []string{"dns-custom-url"}},
		{"a blocklist address that does not start https://", ownBlocklist("http://lists.example/my list.txt"),
			"dns.adlists[my-list].url", []string{"blocklist-url-https"}},
		{"no name for remote access", ownName(""),
			"vpn.wireguard.endpoint.host", []string{"remote-access-host-required"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.mutate(d)
			var got []string
			for _, p := range Check(d) {
				if p.Path == c.path {
					got = append(got, p.Rule)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("Check refuses %q at %s, want %q", got, c.path, c.want)
			}
		})
	}
}
