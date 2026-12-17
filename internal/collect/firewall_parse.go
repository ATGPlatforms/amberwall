package collect

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// firewallLog reads a threat, port-scan or bypass hit the router's own
// firewall logged. It is spike S7's FirewallLog (internal/spike/syslog.go),
// copied here with its captured lines as this package's test table, and with
// two deliberate changes:
//
//   - it is anchored: the prefix is the first thing in the message once the
//     syslog header has been stripped, and an unanchored pattern would read a
//     line that merely quoted one;
//   - the address pair is captured whole and split in Go (splitHostPort
//     below). The spike's own capture, ([0-9a-fA-F.:]+?)(?::(\d+))?, reads an
//     IPv4 host:port correctly and mis-splits every IPv6 one — and the bypass
//     drops are rendered on BOTH families, so an IPv6 bypass attempt would
//     otherwise be silently unreadable.
//
// The groups are: 1 the log prefix, 2 the chain, 3 the in-interface, 4 the
// out-interface, 5 the connection state and 6 the source MAC (present
// together for a LAN-originated hit and absent together for a WAN-originated
// one, spike S7), 7 the protocol, 8 its flags, 9 the source, 10 the
// destination, 11 the length.
var firewallLog = regexp.MustCompile(
	`^(aw-[a-z]+:[^ ]*) (\w+): in:(\S+) out:([^,]+)` +
		`(?:, connection-state:(\S+) src-mac ([0-9a-fA-F:]+))?` +
		`, proto (\w+)(?: \((\w+)\))?, ([^ ,]+?)->([^ ,]+?), len (\d+)`)

// The three kinds of line the rules log.
const (
	FirewallKindThreat   = "threat"
	FirewallKindPortScan = "portscan"
	FirewallKindBypass   = "bypass"
)

// FirewallObservation is one parsed firewall line (spec §7).
type FirewallObservation struct {
	Kind      string // "threat" | "portscan" | "bypass"
	Feed      string // catalogue key for a threat; "dot"/"doh" for a bypass; "" for a scan
	Direction string // "in" | "out": from the prefix for a threat, "out" otherwise (P25)
	SrcMAC    string // "" when the line has none, upper case when it has one
	Src, Dst  string
	SrcPort   int
	DstPort   int
	Proto     string
}

// splitHostPort separates an address from an optional port, and reads exactly
// three forms:
//
//   - "[2001:db8::20]:44100" — bracketed, which is unambiguous by
//     construction;
//   - a bare address of either family, which is read as an address with port
//     0 — INCLUDING one whose last group is port-shaped, so
//     "2606:4700:4700::1111:443" is the address 2606:4700:4700::1111:443 on
//     no port, and never the address 2606:4700:4700::1111 on port 443;
//   - "1.2.3.4:80" — an IPv4 address with exactly one colon, so the part
//     after it can only be a port.
//
// Anything else refuses the whole line, which then goes to the raw ring.
//
// The bare reading wins the ambiguous case because no rule reads both
// meanings correctly — taking that trailing ":443" as a port records the
// wrong destination for a genuine address that happens to end in a small
// group — and because what is risked by getting it wrong is bounded: every
// shipped threat feed is IPv4-only, so a misread IPv6 destination can never
// fabricate a threat hit, and a port of 0 on a bypass or port-scan row is
// display only (fix round 1, item 1).
//
// RouterOS's IPv6 firewall-log form is UNMEASURED — spike S7 captured IPv4
// lines only, where every address carries a port — so whether a real IPv6
// address arrives bare or bracketed, and whether a port ever follows one, is
// what the bench day settles. If IPv6 lines turn out to
// carry ports, the tightening belongs here, with a captured line to justify
// it; until then this rule is what the tests pin.
func splitHostPort(tok string) (host string, port int, ok bool) {
	if strings.HasPrefix(tok, "[") {
		rest, after, found := strings.Cut(tok[1:], "]:")
		if !found {
			return "", 0, false
		}
		n, err := strconv.Atoi(after)
		if err != nil || n < 0 || n > 65535 || !isIP(rest) {
			return "", 0, false
		}
		return rest, n, true
	}
	if isIP(tok) {
		return tok, 0, true
	}
	h, p, found := strings.Cut(tok, ":")
	if !found || strings.Contains(p, ":") || !isIP(h) {
		return "", 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 0 || n > 65535 {
		return "", 0, false
	}
	return h, n, true
}

func isIP(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

// ParseFirewallLine reads one firewall-topic message. Anything else returns
// false and goes to the raw ring exactly as it does today (spec §7).
func ParseFirewallLine(msg string) (FirewallObservation, bool) {
	m := firewallLog.FindStringSubmatch(msg)
	if m == nil {
		return FirewallObservation{}, false
	}
	obs := FirewallObservation{
		// Canonical, upper case: store.DevicesRepo.GetByMAC takes the
		// canonical form, and RouterOS was captured reporting one — but a
		// build that reported lower case would silently attribute every hit
		// to nobody, which is the kind of failure that never gets noticed.
		SrcMAC: strings.ToUpper(m[6]),
		Proto:  m[7],
	}
	src, srcPort, ok := splitHostPort(m[9])
	if !ok {
		return FirewallObservation{}, false
	}
	dst, dstPort, ok := splitHostPort(m[10])
	if !ok {
		return FirewallObservation{}, false
	}
	obs.Src, obs.SrcPort, obs.Dst, obs.DstPort = src, srcPort, dst, dstPort

	// The prefix decides everything else. "aw-threat:<key>:<dir>:" carries
	// the direction (D11: read from the prefix, not from the interface name,
	// so a PPPoE WAN whose packets arrive on pppoe-wan is not a special
	// case); the other two are always a household device reaching out.
	parts := strings.Split(strings.TrimSuffix(m[1], ":"), ":")
	switch parts[0] {
	case "aw-threat":
		// Decision P43: no direction, no reading. Between upgrading and the
		// first apply an M3a-era router still logs "aw-threat:<key>:", and
		// guessing "out" would raise an alarm about somebody else knocking on
		// the household's WAN — which D7 says never notifies.
		if len(parts) != 3 || (parts[2] != "in" && parts[2] != "out") {
			return FirewallObservation{}, false
		}
		obs.Kind, obs.Feed, obs.Direction = FirewallKindThreat, parts[1], parts[2]
	case "aw-portscan":
		obs.Kind, obs.Direction = FirewallKindPortScan, "out"
	case "aw-bypass":
		if len(parts) != 2 || (parts[1] != "dot" && parts[1] != "doh") {
			return FirewallObservation{}, false
		}
		obs.Kind, obs.Feed, obs.Direction = FirewallKindBypass, parts[1], "out"
	default:
		return FirewallObservation{}, false
	}
	return obs, true
}
