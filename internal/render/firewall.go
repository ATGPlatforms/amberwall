package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

var badIPv6 = []string{"::/128", "::1/128", "fec0::/10", "::ffff:0.0.0.0/96", "::/96", "100::/64", "2001:db8::/32", "2001:10::/28", "3ffe::/16"}

// rosTime converts HH:MM into a RouterOS duration ("9h", "17h30m", "0s").
func rosTime(hhmm string) string {
	h, _ := strconv.Atoi(hhmm[:2])
	m, _ := strconv.Atoi(hhmm[3:])
	switch {
	case h == 0 && m == 0:
		return "0s"
	case m == 0:
		return fmt.Sprintf("%dh", h)
	case h == 0:
		return fmt.Sprintf("%dm", m)
	default:
		return fmt.Sprintf("%dh%dm", h, m)
	}
}

// ruleTime renders a rule schedule as the firewall time= matcher, its days
// as RouterOS keeps them, so the row reads back as it was written.
func ruleTime(s *intent.RuleSchedule) string {
	return CanonicalTime(rosTime(s.From) + "-" + rosTime(s.To) + "," + strings.Join(s.Days, ","))
}

// routerDays is the order RouterOS keeps a time= matcher's days in.
var routerDays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// CanonicalTime is a time= matcher as RouterOS keeps it: its days Sunday
// first, each day once, whatever order they were written in (CHR 7.24.1, M5b
// probes 11 to 14). Written any other way, a schedule reads back changed and
// never settles. reconcile reads a stored set through it, because an older
// Amberwall wrote the days in the week's order.
func CanonicalTime(v string) string {
	window, list, ok := strings.Cut(v, ",")
	if !ok {
		return v
	}
	written := strings.Split(list, ",")
	out := []string{window}
	for _, d := range routerDays {
		if slices.Contains(written, d) {
			out = append(out, d)
		}
	}
	return strings.Join(out, ",")
}

// kidControlDays expands mon-fri/sat-sun/mon-sun keys; unlisted days are allowed all day.
// Where two keys name a day, the narrower wins: mon-sun, then mon-fri or
// sat-sun, then the day itself. The keys are read in that order, never in the
// map's, which changes from one read to the next: a day two keys named would
// take either window at random, and the same choices would render two ways.
func kidControlDays(s *intent.Schedule) map[string]string {
	out := map[string]string{}
	for _, d := range weekdays {
		out[d] = "0s-1d"
	}
	expand := map[string][]string{"mon-fri": weekdays[:5], "sat-sun": weekdays[5:], "mon-sun": weekdays}
	apply := func(day, window string) {
		from, to, _ := strings.Cut(window, "-")
		out[day] = rosTime(from) + "-" + rosTime(to)
	}
	for _, key := range []string{"mon-sun", "mon-fri", "sat-sun"} {
		if windows := s.Allow[key]; len(windows) == 1 {
			for _, d := range expand[key] {
				apply(d, windows[0])
			}
		}
	}
	for _, d := range weekdays {
		if windows := s.Allow[d]; len(windows) == 1 {
			apply(d, windows[0])
		}
	}
	return out
}

// scopeMatcher returns the firewall matcher for a rule scope.
func scopeMatcher(s intent.Scope) (key, value string) {
	switch s.Type {
	case "device":
		return "src-address-list", "aw-dev-" + s.Ref
	case "group":
		return "src-address-list", "aw-grp-" + s.Ref
	default:
		return "in-interface-list", "!WAN"
	}
}

func (b *builder) hasGuest() bool {
	for _, n := range b.doc.Networks {
		if n.Kind == "guest" {
			return true
		}
	}
	return false
}

// logHits states a row's log while "Tell me about hits" is on and while it
// is off (M5b spec §4.3): the prefix it logs under, or no log at all. A row
// that left its log out when the switch was off would leave a router that
// already logs still logging.
func (b *builder) logHits(props map[string]string, prefix string) {
	if b.doc.Protect.LogHits {
		props["log"], props["log-prefix"] = "yes", prefix
		return
	}
	props["log"], props["log-prefix"] = "no", ""
}

func (b *builder) filter(key string, props map[string]string) {
	b.add("/ip/firewall/filter", key, props)
}

// managementSources adds each place the router may be managed from
// (security.managementSources) to aw-mgmt, beside Amberwall's own address,
// while managementFromWan is on (launch-safety spec T4). fw:in:mgmt-wan lets
// in only aw-mgmt, so without these rows a source opens the services' address
// limits (managementAddresses) and not the internet side. Each row's key is
// fw:mgmt:source:<cidr>, the source written from its first address, which is
// safe as a bare key. A single address is written bare, as Amberwall's own row
// is. RouterOS refuses a second entry for an address a list already holds, so
// Amberwall's own address and a network named twice add no row, and an IPv4
// list can't hold an IPv6 range, which only the strict tier refuses.
func (b *builder) managementSources() {
	if !b.doc.Security.ManagementFromWan {
		return
	}
	seen := map[netip.Prefix]bool{}
	if host, err := netip.ParseAddr(b.params.HostIP); err == nil {
		seen[netip.PrefixFrom(host, host.BitLen())] = true
	}
	for _, src := range b.doc.Security.ManagementSources {
		p, err := netip.ParsePrefix(src)
		if err != nil || !p.Addr().Is4() || seen[p.Masked()] {
			continue
		}
		p = p.Masked()
		seen[p] = true
		address := p.String()
		if p.IsSingleIP() {
			address = p.Addr().String()
		}
		b.add("/ip/firewall/address-list", "fw:mgmt:source:"+p.String(), map[string]string{"list": "aw-mgmt", "address": address})
	}
}

// firewall renders the devices' lists, raw drops, the forward chain, user
// rules, NAT and Kid-Control, in the order documented in spec §6.2. aw-mgmt,
// the input chain and the IPv6 firewall run earlier, in the early guard
// (launch-safety spec T2).
func (b *builder) firewall() {
	// A device's lists are rows of their own, not the lease's address-lists
	// (D2). Two bench findings put them here (2026-09-19, probes 1 and 2):
	// RouterOS fills a lease's lists only while the lease is bound, so a
	// static lease made for a device already on a dynamic one sits "waiting"
	// and fills neither list, and a static row added while a bound lease still
	// fills the same list is refused outright — "failure: already have such
	// entry". A row the renderer owns exists whatever the lease's state, and
	// network() renders the lease's own lists empty, so a bound lease's rows
	// are cleared by the set that reaches the router before these adds
	// (managed.go's catalogue order, pinned by
	// TestMembershipMovesOffTheLeaseInTheRightOrder). A rule's scope is
	// unchanged: src-address-list=aw-dev-<key> / aw-grp-<group> (scopeMatcher),
	// only who owns the row has changed.
	for i := range b.doc.Devices {
		d := &b.doc.Devices[i]
		if d.ReservedIP == "" {
			continue
		}
		if b.networkFor(d.ReservedIP) == nil {
			continue // validation rejects this; be defensive
		}
		b.add("/ip/firewall/address-list", "dev:"+d.Key+":member", map[string]string{"address": d.ReservedIP, "list": "aw-dev-" + d.Key})
		if d.Group != "" {
			b.add("/ip/firewall/address-list", "dev:"+d.Key+":group", map[string]string{"address": d.ReservedIP, "list": "aw-grp-" + d.Group})
		}
	}
	// aw-doh-resolvers carries no rendered rows any more: the list sync owns
	// the whole list and the renderer emits none of it (spec §5, §6). The
	// drop rules below still reference it — a rule against a list the sync
	// has not filled yet matches nothing, and DNS over TLS is dropped by its
	// own rule regardless (spec §12).
	for _, f := range b.doc.Protect.ThreatFeeds {
		if !f.Enabled {
			continue
		}
		list := "aw-threat-" + f.Key
		src := map[string]string{"chain": "prerouting", "action": "drop", "src-address-list": list, "in-interface-list": "WAN"}
		dst := map[string]string{"chain": "prerouting", "action": "drop", "dst-address-list": list, "in-interface-list": "!WAN"}
		// D11: the direction is carried in the prefix, not read off the
		// interface name. A PPPoE WAN's packets arrive on pppoe-wan rather
		// than on the intent's physical interface, and an inbound hit and an
		// outbound one mean completely different things — one is somebody
		// knocking and the other is a household device reaching out, which
		// is the one that raises an alarm (D7).
		b.logHits(src, "aw-threat:"+f.Key+":in:")
		b.logHits(dst, "aw-threat:"+f.Key+":out:")
		b.add("/ip/firewall/raw", "fw:raw:threat-src:"+f.Key, src)
		b.add("/ip/firewall/raw", "fw:raw:threat-dst:"+f.Key, dst)
	}
	// forward chain
	// A pause leads the chain, ahead of fasttrack and established-accept: a
	// row below them never sees a packet of a connection that is already
	// open, so a child mid-video keeps watching after Pause (bench finding
	// 12: a 40 KB/s download and a ping ran through two pauses untouched).
	// RouterOS puts its own Kid-Control jump at the top of forward for the
	// same reason.
	for i := range b.doc.Devices {
		if d := &b.doc.Devices[i]; d.Paused {
			b.filter("pause:"+d.Key, map[string]string{"chain": "forward", "action": "reject", "reject-with": "icmp-network-unreachable", "src-mac-address": upper(d.MAC)})
		}
	}
	b.filter("fw:fwd:fasttrack", map[string]string{"chain": "forward", "action": "fasttrack-connection", "connection-state": "established,related", "connection-mark": "no-mark"})
	b.filter("fw:fwd:established", map[string]string{"chain": "forward", "action": "accept", "connection-state": "established,related,untracked"})
	b.filter("fw:fwd:invalid", map[string]string{"chain": "forward", "action": "drop", "connection-state": "invalid"})
	b.filter("fw:fwd:wan-nodstnat", map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "WAN", "connection-nat-state": "!dstnat"})
	if b.doc.Protect.PortScanDetection {
		b.filter("fw:fwd:psd", map[string]string{
			"chain": "forward", "action": "add-src-to-address-list", "protocol": "tcp", "psd": "21,3s,3,1", "in-interface-list": "!WAN",
			"address-list": "aw-portscan", "address-list-timeout": "1d", "log": "yes", "log-prefix": "aw-portscan:",
		})
	}
	if b.doc.DNS.BlockDNSBypass {
		dot := map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "!WAN", "protocol": "tcp", "dst-port": "853"}
		doh := map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "!WAN", "dst-address-list": "aw-doh-resolvers"}
		// D8: "Log hits" is one switch, and it also puts a log on the
		// bypass-blocking drops. Those lines count as bypass attempts on the
		// device page, which is the whole reason a household can see that its
		// phone keeps trying its own DNS.
		b.logHits(dot, "aw-bypass:dot:")
		b.logHits(doh, "aw-bypass:doh:")
		b.filter("fw:fwd:block-dot", dot)
		b.filter("fw:fwd:block-doh", doh)
	}
	for _, action := range []string{"block", "allow"} {
		for i := range b.doc.Rules {
			if r := &b.doc.Rules[i]; r.Action == action {
				b.rule(r)
			}
		}
	}
	if b.hasGuest() {
		b.filter("fw:fwd:guest-isolation", map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "GUEST", "out-interface-list": "!WAN"})
	}
	// NAT
	b.add("/ip/firewall/nat", "fw:nat:masquerade", map[string]string{"chain": "srcnat", "action": "masquerade", "out-interface-list": "WAN", "ipsec-policy": "out,none"})
	if b.doc.DNS.ForceLocalDNS {
		for _, proto := range []string{"udp", "tcp"} {
			b.add("/ip/firewall/nat", "fw:nat:dns-"+proto, map[string]string{
				"chain": "dstnat", "action": "redirect", "protocol": proto, "dst-port": "53", "to-ports": "53", "in-interface-list": "!WAN", "dst-address-type": "!local",
			})
		}
	}
	// Kid-Control schedules
	for i := range b.doc.Devices {
		d := &b.doc.Devices[i]
		if d.Schedule == nil || !d.Schedule.Enabled {
			continue
		}
		props := kidControlDays(d.Schedule)
		props["name"] = "aw-kc-" + d.Key
		b.add("/ip/kid-control", "kc:"+d.Key, props)
		b.add("/ip/kid-control/device", "kc:dev:"+d.Key, map[string]string{"name": d.Key, "mac-address": upper(d.MAC), "user": "aw-kc-" + d.Key})
	}
}

// rule renders one user rule (spec §6.3).
func (b *builder) rule(r *intent.Rule) {
	action := "drop"
	if r.Action == "allow" {
		action = "accept"
	}
	// Every property the filter row ever writes is stated in every state
	// (M5b spec §4.1): disabled both ways, and the schedule, each matcher and
	// both scope matchers as a value or NotSet. An edit that drops one then
	// clears it on the router, instead of leaving it behind.
	props := map[string]string{
		"chain": "forward", "action": action, "disabled": yesno(!r.Enabled),
		"time": NotSet, "dst-address": NotSet, "dst-address-list": NotSet, "protocol": NotSet, "dst-port": NotSet,
		"src-address-list": NotSet, "in-interface-list": NotSet,
	}
	if r.Schedule != nil {
		props["time"] = ruleTime(r.Schedule)
	}
	sk, sv := scopeMatcher(r.Scope)
	switch r.Target.Type {
	case "domain":
		d := intent.DomainRef{Domain: r.Target.Value, IncludeSubdomains: r.Target.IncludeSubdomains}
		// A disabled rule renders no lookup row. The row is what makes the
		// name resolve past an adlist that was blocking it, and it carries no
		// disabled of its own — so leaving it behind on a paused block left
		// the name reachable while the drop that stopped it was off.
		if r.Action == "allow" {
			if r.Enabled {
				b.add("/ip/dns/static", "rule:"+r.Key+":dns", ruleLookup(d, true, ""))
			}
			return
		}
		// An unscheduled block for everyone is the refusal alone: the name
		// stops resolving for every device, over both address families. A
		// lookup row has no time, so a scheduled one takes the group form
		// below with the everyone scope, and firewall6 gives it an IPv6 twin
		// (M5b spec §4.2). Before M5b the schedule was dropped here and the
		// name was blocked all day.
		// The condition is intent's (Rule.LookupRow), which the lookup log
		// reads too: a refused lookup is logged as the rule's (finding 33).
		if r.LookupRow() == intent.LookupRefuse {
			if r.Enabled {
				b.add("/ip/dns/static", "rule:"+r.Key+":dns", ruleLookup(d, false, ""))
			}
			return
		}
		list := "aw-dom-" + r.Key
		if r.Enabled {
			b.add("/ip/dns/static", "rule:"+r.Key+":dns", ruleLookup(d, true, list))
		}
		props["dst-address-list"] = list
	case "ip", "cidr":
		props["dst-address"] = r.Target.Value
	case "port":
		props["protocol"], props["dst-port"] = r.Target.Protocol, r.Target.Value
	case "list":
		props["dst-address-list"] = "aw-list-" + r.Target.Value
	}
	props[sk] = sv
	b.filter("rule:"+r.Key, props)
}

// ruleLookup is a rule's DNS row (M5b spec §4.1, §4.2). It states type,
// forward-to, address-list and match-subdomain in every form: a forward to
// the upstream forwarder, filling list when one is named, or a refusal
// (NXDOMAIN) that forwards nowhere and fills nothing.
func ruleLookup(d intent.DomainRef, forward bool, list string) map[string]string {
	props := map[string]string{"type": "NXDOMAIN", "forward-to": NotSet, "address-list": list}
	if forward {
		props["type"], props["forward-to"] = "FWD", upstreamForwarder
	}
	return staticDomain(d, props)
}

// RuleHasFilterRow reports whether the renderer gives r a filter row,
// "rule:<key>" on /ip/firewall/filter (builder.rule): the only row the router
// counts a rule's hits on. A rule on a website name has none when it is an
// allow (its lookup row alone) or an unscheduled block for every device (the
// refusal alone), and the Rules screen says so instead of a count that can
// only stay at nothing (bench 2026-09-27 finding 40i). It stands beside the
// builder rather than being read from it, and
// TestRuleHasFilterRowIsWhatTheBuilderRenders holds the two together.
func RuleHasFilterRow(r *intent.Rule) bool {
	if r.Target.Type != "domain" {
		return true
	}
	return r.Action != "allow" && (r.Scope.Type != "all" || r.Schedule != nil)
}

func (b *builder) firewall6() {
	for i, a := range badIPv6 {
		b.add("/ipv6/firewall/address-list", fmt.Sprintf("fw6:bad:%d", i+1), map[string]string{"list": "aw-bad-ipv6", "address": a})
	}
	f := func(key string, props map[string]string) { b.add("/ipv6/firewall/filter", key, props) }
	f("fw6:in:established", map[string]string{"chain": "input", "action": "accept", "connection-state": "established,related,untracked"})
	f("fw6:in:invalid", map[string]string{"chain": "input", "action": "drop", "connection-state": "invalid"})
	f("fw6:in:icmpv6", map[string]string{"chain": "input", "action": "accept", "protocol": "icmpv6"})
	f("fw6:in:traceroute", map[string]string{"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "33434-33534"})
	f("fw6:in:dhcpv6", map[string]string{"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "546", "src-address": "fe80::/10"})
	f("fw6:in:lan", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "LAN"})
	if b.hasGuest() {
		f("fw6:in:guest-dns-udp", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "GUEST", "protocol": "udp", "dst-port": "53"})
		f("fw6:in:guest-dns-tcp", map[string]string{"chain": "input", "action": "accept", "in-interface-list": "GUEST", "protocol": "tcp", "dst-port": "53"})
	}
	f("fw6:in:drop", map[string]string{"chain": "input", "action": "drop"})
	f("fw6:fwd:established", map[string]string{"chain": "forward", "action": "accept", "connection-state": "established,related,untracked"})
	f("fw6:fwd:invalid", map[string]string{"chain": "forward", "action": "drop", "connection-state": "invalid"})
	f("fw6:fwd:bad-src", map[string]string{"chain": "forward", "action": "drop", "src-address-list": "aw-bad-ipv6"})
	f("fw6:fwd:bad-dst", map[string]string{"chain": "forward", "action": "drop", "dst-address-list": "aw-bad-ipv6"})
	if b.doc.DNS.BlockDNSBypass {
		// Both IPv4 twins have been rendered since M1; without these, a device
		// with IPv6 reached every resolver on the list unimpeded, and a phone
		// whose private DNS resolves to a AAAA connected on tcp/853 over IPv6
		// under Happy Eyeballs. Spec §12 says "DoT is still dropped" and §14
		// step 3 expects that to fail on a dual-stack network (ruling R28).
		//
		// Both carry the log too (decision P29): logging three of the four
		// bypass drops would leave a device page's bypass count silently
		// missing the IPv6 half.
		dot := map[string]string{"chain": "forward", "action": "drop",
			"in-interface-list": "!WAN", "protocol": "tcp", "dst-port": "853"}
		doh := map[string]string{"chain": "forward", "action": "drop",
			"in-interface-list": "!WAN", "dst-address-list": "aw-doh-resolvers"}
		b.logHits(dot, "aw-bypass:dot:")
		b.logHits(doh, "aw-bypass:doh:")
		f("fw6:fwd:block-dot", dot)
		f("fw6:fwd:block-doh", doh)
	}
	// A scheduled domain block for everyone (M5b spec §4.2, ⚑1). Its lookup
	// row fills aw-dom-<key> for IPv6 too (spike 7), but only the IPv4 rule
	// drops on it: without this twin the block would stop IPv4 alone, and
	// devices prefer IPv6. It mirrors the IPv4 rule, disabled with it.
	for i := range b.doc.Rules {
		r := &b.doc.Rules[i]
		if r.Action != "block" || r.Target.Type != "domain" || r.Scope.Type != "all" || r.Schedule == nil {
			continue
		}
		f("rule:"+r.Key+":v6", map[string]string{"chain": "forward", "action": "drop", "disabled": yesno(!r.Enabled),
			"in-interface-list": "!WAN", "dst-address-list": "aw-dom-" + r.Key, "time": ruleTime(r.Schedule)})
	}
	f("fw6:fwd:bad-hop", map[string]string{"chain": "forward", "action": "drop", "protocol": "icmpv6", "hop-limit": "equal:1"})
	f("fw6:fwd:icmpv6", map[string]string{"chain": "forward", "action": "accept", "protocol": "icmpv6"})
	f("fw6:fwd:traceroute", map[string]string{"chain": "forward", "action": "accept", "protocol": "udp", "dst-port": "33434-33534"})
	if b.hasGuest() {
		f("fw6:fwd:guest-isolation", map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "GUEST", "out-interface-list": "!WAN"})
	}
	f("fw6:fwd:wan-drop", map[string]string{"chain": "forward", "action": "drop", "in-interface-list": "WAN"})
}
