package feeds

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// ErrNotABlocklist is what a body that parsed to fewer than ten names, or
// that looks like a web page, comes back as (spec §4). Such a body is
// recorded as an error, excluded from sizing and matching, and the previous
// good copy on disk is kept.
var ErrNotABlocklist = errors.New("that address does not answer with a blocklist")

// minNames is spec §4's threshold. A real list has tens of thousands of
// names; ten is low enough that a deliberately tiny custom list still works
// and high enough that an error page never passes.
const minNames = 10

// entryLines yields a body's meaningful lines: comments (whole-line and
// trailing) and blanks removed, whitespace trimmed. A '#' can appear in
// neither a DNS name nor an IP address, so cutting at the first one is safe
// for all three formats — and dibdot's resolver files need it, because every
// line there is "<address>   # <the names it serves>" (Task 1).
func entryLines(body []byte) []string {
	raw := strings.Split(string(body), "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// isAddress reports whether tok is an IP address (a zone like %lo0 counts —
// StevenBlack's preamble has one) or a CIDR prefix.
func isAddress(tok string) bool {
	if _, err := netip.ParseAddr(tok); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(tok)
	return err == nil
}

// ParseHosts reads a hosts file: on a line whose first field is an address,
// every field after it is a name — including "localhost" on a 127.0.0.1
// line, which RouterOS 7.24.1 was measured to count and to match (spec §4).
// A line with no leading address contributes its first field, so a hosts
// file with a stray plain domain in it does not silently lose that name.
func ParseHosts(body []byte) []string {
	var out []string
	for _, line := range entryLines(body) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && isAddress(fields[0]) {
			out = append(out, fields[1:]...)
			continue
		}
		out = append(out, fields[0])
	}
	return out
}

// ParseDomains reads one name per line. Nothing is stripped: an adblock-style
// "||name^" line is kept verbatim, because that is exactly what the router
// imports and counts, and pretending otherwise would make the matcher claim a
// block the router will never make (D9).
func ParseDomains(body []byte) []string {
	var out []string
	for _, line := range entryLines(body) {
		out = append(out, strings.Fields(line)[0])
	}
	return out
}

// looksLikeAWebPage is the one definition of "this body is a web page, not a
// list" (spec §4): the check is on the first 4 KiB, and a captive portal, a
// 404 page or a rate-limit page is not a list — letting one through would
// empty a household's blocklist, or its threat lists, on the strength of an
// HTML document. ParseList refuses such a body with ErrNotABlocklist, the two
// IP parsers with ErrNotAnAddressList.
func looksLikeAWebPage(body []byte) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	return bytes.Contains(bytes.ToLower(head), []byte("<html"))
}

// ParseList picks the format, reads the names and normalises them: one
// trailing dot removed, sorted, and exact repeats dropped (spec §4). It does
// NOT lower-case them (decision P6): the router imports a list's names as
// written and compares a query against them byte for byte, so folding here
// would make the matcher claim a block the router will not make. The format
// is decided by the file, not by the line: a body is a hosts file if any of
// its first fifty entry lines starts with an address, which no plain-domain
// list ever does.
func ParseList(body []byte) (names []string, format string, err error) {
	if looksLikeAWebPage(body) {
		return nil, "", ErrNotABlocklist
	}
	lines := entryLines(body)
	format = "domains"
	for i, line := range lines {
		if i == 50 {
			break
		}
		if fields := strings.Fields(line); len(fields) >= 2 && isAddress(fields[0]) {
			format = "hosts"
			break
		}
	}
	raw := ParseDomains(body)
	if format == "hosts" {
		raw = ParseHosts(body)
	}
	seen := make(map[string]bool, len(raw))
	names = make([]string, 0, len(raw))
	for _, n := range raw {
		n = strings.TrimSuffix(n, ".")
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	slices.Sort(names)
	if len(names) < minNames {
		return nil, format, ErrNotABlocklist
	}
	return names, format, nil
}

// wellKnownResolvers are the provider names a phone, a browser or a router
// actually offers, as they appear in dibdot's own inline comments. Every one
// of them was confirmed to match at least one address in the two files on
// 2026-09-07 (plan decision P4); the point is that the render budget can
// never drop AdGuard or Mullvad in favour of a hobby resolver that merely
// happens to sort earlier. This is 27 short strings, not a list: decision D8
// is about the megabytes M2b spent, and this costs about 600 bytes.
var wellKnownResolvers = []string{
	"cloudflare-dns", "one.one.one.one", "dns.google", "quad9", "adguard", "nextdns",
	"opendns", "umbrella", "mullvad", "dns.sb", "controld", "cleanbrowsing", "dnswarden",
	"libredns", "doh.pub", "alidns", "yandex", "dns.he.net", "ffmuc", "digitale-gesellschaft",
	"njal.la", "applied-privacy", "blahdns", "dnsforge", "rethinkdns", "dns0.eu", "dns.switch.ch",
}

func isWellKnown(comment string) bool {
	c := strings.ToLower(comment)
	for _, frag := range wellKnownResolvers {
		if strings.Contains(c, frag) {
			return true
		}
	}
	return false
}

// ParseAddresses reads a resolver file: one IPv4 or IPv6 address (or CIDR)
// per line, with dibdot's trailing "# name, name" comment stripped. The
// well-known providers come first and the rest keep the file's own order, so
// a caller that takes only the first `limit` of them (decision P4) keeps the
// resolvers a device would really be pointed at. limit <= 0 means all of them.
func ParseAddresses(body []byte, limit int) []string {
	var known, rest []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		text, comment := line, ""
		if i := strings.IndexByte(line, '#'); i >= 0 {
			text, comment = line[:i], line[i+1:]
		}
		fields := strings.Fields(text)
		if len(fields) == 0 || !isAddress(fields[0]) || seen[fields[0]] {
			continue
		}
		seen[fields[0]] = true
		if isWellKnown(comment) {
			known = append(known, fields[0])
			continue
		}
		rest = append(rest, fields[0])
	}
	known = append(known, rest...)
	if limit > 0 && len(known) > limit {
		known = known[:limit]
	}
	return known
}

// resolverRow reads one resolver row as the router's list will hold it, and
// reports whether it is a single public address (launch-safety spec S3): a
// bare address or a prefix of exactly /32 or /128, with no zone, and nothing
// Reserved (private, loopback, link-local, multicast, CGNAT, unspecified).
// The rule that reads the list has no port and no protocol, so one row of
// 0.0.0.0/0 would drop every new connection the LAN makes.
func resolverRow(tok string) (netip.Prefix, bool) {
	p, ok := parseAnyPrefix(tok)
	if !ok || p.Bits() != p.Addr().BitLen() || Reserved(p.Addr()) {
		return netip.Prefix{}, false
	}
	return p, true
}

// resolverRows keeps the rows resolverRow accepts, in order and exactly as
// written, so the file and the router's list hold what they hold today, and
// counts the rows it left out.
func resolverRows(rows []string) (kept []string, dropped int) {
	kept = make([]string, 0, len(rows))
	for _, r := range rows {
		if _, ok := resolverRow(r); !ok {
			dropped++
			continue
		}
		kept = append(kept, r)
	}
	return kept, dropped
}
