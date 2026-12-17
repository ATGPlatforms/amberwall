package intent

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// urls holds spec §2.3's rule for the two kinds of web address the router is
// given: the address for encrypted lookups, when the household gives its own,
// and each blocklist's. Each is https:// and a server's name, with no space
// and no comma in it. The router takes the servers for encrypted lookups as a
// list with commas between them, so one address with a comma in it is two
// (the validation report's §1.3). Only a blocklist's address may carry ? and
// &. A port, if the address names one, is from 1 to 65535: this is
// Amberwall's rule, not the router's, which keeps any port as it is written,
// even :99999, where a lookup cannot work (plan Task 23). A : with no port
// after it, a user's name before the server's and a # part are allowed: RFC
// 3986 allows them, the router keeps them, and whether they work is not
// measured.
//
// An address is refused for the first thing wrong with it, so it has one
// sentence. An address that does not start https:// is Validate's problem,
// and no rule here repeats it. The address for encrypted lookups is not
// checked while the router is not given it: while lookups are plain, or go to
// a provider Amberwall knows. Every blocklist is checked, on or off, as
// Validate checks them, so an address is refused where it is typed.
func (v *validator) urls(d *Document) {
	u := d.DNS.Upstream
	if u.Mode == "doh" && u.Provider == "custom" && strings.HasPrefix(u.URL, "https://") {
		const p = "dns.upstream.url"
		switch faultIn(u.URL, false) {
		case urlSpace:
			v.addf(p, "dns-custom-url-space", u.URL, "The address for encrypted lookups must have no spaces in it, not '%s'.", u.URL)
		case urlComma:
			v.addf(p, "dns-custom-url-comma", u.URL, "The address for encrypted lookups must be one address, with no commas in it, not '%s'.", u.URL)
		case urlQuery:
			v.addf(p, "dns-custom-url-query", u.URL, "The address for encrypted lookups must have no ? or & in it, like https://dns.example/dns-query, not '%s'.", u.URL)
		case urlForm:
			v.addf(p, "dns-custom-url-form", u.URL, "The address for encrypted lookups must be https:// and a server's name, like https://dns.example/dns-query, not '%s'.", u.URL)
		case urlPort:
			v.addf(p, "dns-custom-url-port", u.URL, "The address for encrypted lookups can only have a port from 1 to 65535, like https://dns.example:8443/dns-query, not '%s'.", u.URL)
		}
	}
	for i, a := range d.DNS.Adlists {
		if !strings.HasPrefix(a.URL, "https://") {
			continue
		}
		p := item("dns.adlists", a.Key, i) + ".url"
		switch faultIn(a.URL, true) {
		case urlSpace:
			v.addf(p, "blocklist-url-space", a.URL, "The address of the blocklist '%s' must have no spaces in it, not '%s'.", a.Key, a.URL)
		case urlComma:
			v.addf(p, "blocklist-url-comma", a.URL, "The address of the blocklist '%s' must have no commas in it, not '%s'.", a.Key, a.URL)
		case urlForm:
			v.addf(p, "blocklist-url-form", a.URL, "The address of the blocklist '%s' must be https:// and a server's name, like https://lists.example/hosts.txt, not '%s'.", a.Key, a.URL)
		case urlPort:
			v.addf(p, "blocklist-url-port", a.URL, "The address of the blocklist '%s' can only have a port from 1 to 65535, like https://lists.example:8443/hosts.txt, not '%s'.", a.Key, a.URL)
		}
	}
}

// endpointHost holds spec §2.3's rule for the name remote access is reached
// through, when the household gives its own: a host name or an address, with
// no port and no zone. Amberwall adds the port itself when it writes a
// device's settings (reconcile's AddPeer, through net.JoinHostPort), so a name
// that carried one became [home.example.com:51820]:51820 (the validation
// report's §1.6). The name is checked only while it is the way in: remote
// access is on, through a name the household gives. An empty name is
// Validate's problem.
func (v *validator) endpointHost(d *Document) {
	wg := d.VPN.WireGuard
	if h := wg.Endpoint.Host; wg.Enabled && wg.Endpoint.Mode == "manual" && h != "" && !isHost(h) {
		v.addf("vpn.wireguard.endpoint.host", "remote-access-host-form", h, "Remote access through a name you own needs a name like home.example.com, or an address, with no port (Amberwall adds the port itself), not '%s'.", h)
	}
}

// urlFault is the first thing wrong with a web address the router is given.
type urlFault int

const (
	urlFine  urlFault = iota
	urlSpace          // a space, or any other white space
	urlComma          // a comma
	urlQuery          // a ? or an &, where the address may carry neither
	urlForm           // not https:// and a server's name
	urlPort           // a port that is not from 1 to 65535
)

// faultIn gives the first thing wrong with s, an address that starts
// https://. mayQuery says whether it may carry ? and &.
func faultIn(s string, mayQuery bool) urlFault {
	switch {
	case strings.ContainsFunc(s, unicode.IsSpace):
		return urlSpace
	case strings.Contains(s, ","):
		return urlComma
	case !mayQuery && strings.ContainsAny(s, "?&"):
		return urlQuery
	}
	u, err := url.Parse(s)
	if err != nil || !isHost(u.Hostname()) {
		return urlForm
	}
	if !portFits(u.Port()) {
		return urlPort
	}
	return urlFine
}

// portFits reports whether p, the port an address names after its server's
// name, is a number from 1 to 65535, or empty: no port, or a : with nothing
// after it. url.Parse lets only digits through. A port is 16 bits, so
// ParseUint refuses a number above 65535, however long.
func portFits(p string) bool {
	if p == "" {
		return true
	}
	n, err := strconv.ParseUint(p, 10, 16)
	return err == nil && n > 0
}

// hostName is a host name as a client looks it up: labels of letters, digits
// and hyphens, in either case, none starting or ending with a hyphen, with a
// dot between each two and none at either end.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// isHost reports whether h names a server: a host name, or an address with no
// zone, which only means something on one of the router's own links.
func isHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	return hostName.MatchString(h)
}
