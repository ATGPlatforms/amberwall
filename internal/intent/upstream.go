package intent

import "slices"

// dohProvider is one DoH provider Amberwall knows by name: the address the
// router sends its encrypted lookups to, and its bootstrap, the plain DNS
// servers the router asks for that address.
type dohProvider struct {
	URL       string
	Bootstrap []string
}

// dohProviders is the one table of the named providers Validate accepts.
// "custom" is not in it: a custom provider's address and bootstrap are the
// household's own, in URL and Servers. The renderer writes the router's DNS
// settings from it, and the threat feeds keep its addresses out of their
// rows (launch-safety spec S3), both through the two methods below.
var dohProviders = map[string]dohProvider{
	"quad9":      {URL: "https://dns.quad9.net/dns-query", Bootstrap: []string{"9.9.9.9", "149.112.112.112"}},
	"cloudflare": {URL: "https://cloudflare-dns.com/dns-query", Bootstrap: []string{"1.1.1.1", "1.0.0.1"}},
	"mullvad":    {URL: "https://dns.mullvad.net/dns-query", Bootstrap: []string{"194.242.2.2"}},
}

// EffectiveServers is the plain DNS servers the router is given: Servers
// for a plain upstream and for a custom DoH provider (whose Servers are its
// bootstrap), and the provider's own bootstrap for a named DoH provider,
// whatever Servers holds. An unknown provider has none. For a named
// provider the slice is a copy, so no caller can change the table.
func (u Upstream) EffectiveServers() []string {
	if u.Mode == "plain" || u.Provider == "custom" {
		return u.Servers
	}
	return slices.Clone(dohProviders[u.Provider].Bootstrap)
}

// EffectiveURL is the address the router sends encrypted lookups to: none
// for a plain upstream, URL for a custom DoH provider, and the provider's
// own address for a named one. An unknown provider has none.
func (u Upstream) EffectiveURL() string {
	switch {
	case u.Mode == "plain":
		return ""
	case u.Provider == "custom":
		return u.URL
	}
	return dohProviders[u.Provider].URL
}
