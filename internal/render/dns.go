package render

import (
	"strconv"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

const (
	upstreamForwarder = "aw-upstream"
	// dnsCacheFloorKiB is what a router gets when the params carry no size:
	// a fresh install before the first list fetch. It is feeds.MinCacheKiB,
	// written out here rather than imported, because render is pure and
	// imports nothing of ours but intent. The twin is kept honest by
	// feeds.TestTheCacheFloorIsTheOneTheRendererWritesOut, which reads this
	// line; if this constant moves, that test moves with it.
	//
	// The value is rendered as a bare number, not "23289KiB": RouterOS's
	// console accepts either and treats them identically (confirmed against
	// a real CHR 7.24.1, M2a Task 22 — /ip/dns set cache-size=65536 prints
	// back as "65536KiB"), but its REST API always reports this property as
	// a bare number, so a "…KiB" desired value would never equal live's and
	// would show as permanent, phantom drift on every apply.
	dnsCacheFloorKiB = 2048
	addressListExtra = "1d" // keeps DNS-populated address lists alive beyond short TTLs
)

// dnsCacheStepKiB is the step the router's DNS cache size moves in (D12): an
// adlist that fetches a few thousand more or fewer names than last time no
// longer changes the rendered size, so an unrelated apply does not carry a
// cache change the household never made (evening finding 25).
const dnsCacheStepKiB = 4096

// DNSCacheSize is the cache-size the renderer writes for a computed size.
// At or below the floor it is the floor, unrounded: the floor is a constant,
// so it never drifts, and rounding it would move every router with no lists.
// Above the floor it is rounded UP to a whole number of steps.
func DNSCacheSize(kib int) int {
	if kib <= dnsCacheFloorKiB {
		return dnsCacheFloorKiB
	}
	return (kib + dnsCacheStepKiB - 1) / dnsCacheStepKiB * dnsCacheStepKiB
}

var safeSearchEntries = []struct{ Key, Name, CNAME string }{
	{"google", "www.google.com", "forcesafesearch.google.com"},
	{"youtube-1", "www.youtube.com", "restrictmoderate.youtube.com"},
	{"youtube-2", "m.youtube.com", "restrictmoderate.youtube.com"},
	{"youtube-3", "youtubei.googleapis.com", "restrictmoderate.youtube.com"},
	{"youtube-4", "youtube.googleapis.com", "restrictmoderate.youtube.com"},
	{"youtube-5", "www.youtube-nocookie.com", "restrictmoderate.youtube.com"},
	{"bing", "www.bing.com", "strict.bing.com"},
	{"ddg", "duckduckgo.com", "safe.duckduckgo.com"},
}

// upstream returns the DoH URL (empty for plain mode) and the plain/bootstrap
// servers. A named provider's are intent's (Upstream.EffectiveURL and
// EffectiveServers), which the threat feeds read too (launch-safety spec S3).
func (b *builder) upstream() (doh, servers string) {
	u := b.doc.DNS.Upstream
	return u.EffectiveURL(), join(u.EffectiveServers())
}

// dns renders the resolver settings, forwarders, adlists and static entries.
//
// The DoH server and the mDNS relay are stated both ways (M5b spec §4.4):
// plain DNS writes no DoH server and no certificate check, and no relaying
// network writes an empty relay list. A row that left them out would leave a
// router that used them still using them.
func (b *builder) dns() {
	doh, servers := b.upstream()
	verify := yesno(doh != "")
	fwd := map[string]string{"name": upstreamForwarder, "dns-servers": servers, "doh-servers": doh, "verify-doh-cert": verify}
	settings := map[string]string{
		"allow-remote-requests": "yes", "cache-size": strconv.Itoa(DNSCacheSize(b.params.DNSCacheKiB)),
		"address-list-extra-time": addressListExtra, "servers": servers,
		"use-doh-server": doh, "verify-doh-cert": verify,
	}
	var mdns []string
	for i := range b.doc.Networks {
		if b.doc.Networks[i].MDNSRelay {
			mdns = append(mdns, networkInterface(&b.doc.Networks[i]))
		}
	}
	settings["mdns-repeat-ifaces"] = join(mdns)
	b.add("/ip/dns/forwarders", "dns:forwarder:upstream", fwd)
	b.setp("/ip/dns", "", "", settings)
	for _, a := range b.doc.DNS.Adlists {
		if a.Enabled {
			b.add("/ip/dns/adlist", "dns:adlist:"+a.Key, map[string]string{"url": a.URL, "ssl-verify": "yes"})
		}
	}
	for _, r := range b.doc.DNS.LocalRecords {
		b.add("/ip/dns/static", "dns:local:"+r.Name, map[string]string{"name": r.Name, "address": r.Address})
	}
	if b.doc.DNS.SafeSearch.Enabled {
		for _, e := range safeSearchEntries {
			b.add("/ip/dns/static", "dns:safesearch:"+e.Key, map[string]string{"name": e.Name, "type": "CNAME", "cname": e.CNAME})
		}
	}
	// The rows, and why a listed name keeps its own, are intent's
	// (PrivateRelayRows): the lookup log classifies from the same answer.
	for _, name := range b.doc.DNS.PrivateRelayRows() {
		b.add("/ip/dns/static", "dns:relay:"+name, map[string]string{
			"name": name, "type": "NXDOMAIN", "match-subdomain": "yes",
		})
	}
	for _, d := range b.doc.DNS.BlockedDomains {
		b.add("/ip/dns/static", "dns:block:"+d.Domain, staticDomain(d, map[string]string{"type": "NXDOMAIN"}))
	}
	for _, d := range b.doc.DNS.AllowedDomains {
		b.add("/ip/dns/static", "dns:allow:"+d.Domain, staticDomain(d, map[string]string{"type": "FWD", "forward-to": upstreamForwarder}))
	}
}

// staticDomain builds a static entry for a domain reference.
func staticDomain(d intent.DomainRef, props map[string]string) map[string]string {
	props["name"] = d.Domain
	props["match-subdomain"] = yesno(d.IncludeSubdomains)
	return props
}
