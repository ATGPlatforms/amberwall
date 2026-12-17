package intent

import (
	"slices"
	"testing"
)

// TestEffectiveServers is launch-safety spec S3's table. The renderer and the
// threat feeds both read an upstream's servers here, so a named provider's
// bootstrap addresses are the same in both, and a field left over from an
// earlier mode or provider changes neither.
func TestEffectiveServers(t *testing.T) {
	cases := []struct {
		name    string
		u       Upstream
		servers []string
		url     string
	}{
		{"plain", Upstream{Mode: "plain", Servers: []string{"192.0.2.53", "198.51.100.53"}},
			[]string{"192.0.2.53", "198.51.100.53"}, ""},
		{"plain, with a provider left over", Upstream{Mode: "plain", Provider: "quad9", Servers: []string{"192.0.2.53"}},
			[]string{"192.0.2.53"}, ""},
		{"a custom provider and its bootstrap servers",
			Upstream{Mode: "doh", Provider: "custom", URL: "https://dns.example/dns-query", Servers: []string{"203.0.113.53"}},
			[]string{"203.0.113.53"}, "https://dns.example/dns-query"},
		{"quad9", Upstream{Mode: "doh", Provider: "quad9"},
			[]string{"9.9.9.9", "149.112.112.112"}, "https://dns.quad9.net/dns-query"},
		{"cloudflare", Upstream{Mode: "doh", Provider: "cloudflare"},
			[]string{"1.1.1.1", "1.0.0.1"}, "https://cloudflare-dns.com/dns-query"},
		{"mullvad", Upstream{Mode: "doh", Provider: "mullvad"},
			[]string{"194.242.2.2"}, "https://dns.mullvad.net/dns-query"},
		{"a named provider, with servers and an address left over",
			Upstream{Mode: "doh", Provider: "quad9", URL: "https://dns.example/dns-query", Servers: []string{"192.0.2.53"}},
			[]string{"9.9.9.9", "149.112.112.112"}, "https://dns.quad9.net/dns-query"},
		{"a provider Amberwall does not know", Upstream{Mode: "doh", Provider: "nextdns"}, nil, ""},
	}
	for _, c := range cases {
		if got := c.u.EffectiveServers(); !slices.Equal(got, c.servers) {
			t.Errorf("%s: EffectiveServers = %v, want %v", c.name, got, c.servers)
		}
		if got := c.u.EffectiveURL(); got != c.url {
			t.Errorf("%s: EffectiveURL = %q, want %q", c.name, got, c.url)
		}
	}
	// Every named provider Validate accepts has a row in the table.
	named := 0
	for p := range providers {
		if p == "custom" {
			continue
		}
		named++
		u := Upstream{Mode: "doh", Provider: p}
		if len(u.EffectiveServers()) == 0 || u.EffectiveURL() == "" {
			t.Errorf("Validate accepts %q, but the provider table has no row for it", p)
		}
	}
	if named < 3 {
		t.Fatalf("%d named providers checked, want at least 3", named)
	}
	// A caller that changes the slice it was given does not change the table.
	quad9 := Upstream{Mode: "doh", Provider: "quad9"}
	quad9.EffectiveServers()[0] = "192.0.2.1"
	if got := quad9.EffectiveServers(); got[0] != "9.9.9.9" {
		t.Fatalf("EffectiveServers = %v after a caller changed its copy, want the table unchanged", got)
	}
}
