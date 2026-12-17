package feeds

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// prefixLines yields a body's meaningful lines: comments — whole-line and
// trailing, in both styles — and blanks removed, whitespace trimmed. Both
// comment characters are cut because four of the five shipped threat feeds
// comment with '#' and Spamhaus DROP comments with ';', which it also uses as
// the separator before its SBL id. Neither character can appear in an IPv4
// address or a CIDR prefix, so cutting at the first one is always safe.
//
// TrimSpace is what removes the CR from a CRLF file. Feodo is the one shipped
// source that sends CRLF (decision P20), and a parser that did not trim would
// refuse every one of its lines.
func prefixLines(body []byte) []string {
	raw := strings.Split(string(body), "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parsePrefix reads one token as an IPv4 prefix, canonicalised. A bare
// address becomes a /32; an IPv6 line, or anything that is not an address at
// all, reports false and is skipped (spec §4; §15.3 makes this milestone
// IPv4-only).
func parsePrefix(tok string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(tok); err == nil {
		if !p.Addr().Is4() || p.Addr().Zone() != "" {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(tok)
	if err != nil || !a.Is4() || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, 32), true
}

// ParsePrefixes reads one IPv4 address or CIDR per line. It covers four of
// the five shipped formats: Feodo (bare addresses, CRLF), Spamhaus DROP
// ("prefix ; SBL-id"), CINS Army (bare addresses, no header at all) and
// FireHOL level 1 (addresses and CIDRs). A body that is a web page, or that
// yields no address at all, is ErrNotAnAddressList (D10).
func ParsePrefixes(body []byte) ([]netip.Prefix, error) {
	if looksLikeAWebPage(body) {
		return nil, ErrNotAnAddressList
	}
	var out []netip.Prefix
	for _, line := range prefixLines(body) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if p, ok := parsePrefix(fields[0]); ok {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, ErrNotAnAddressList
	}
	return out, nil
}

// ParseDShield reads DShield's tab-separated table. Its own header describes
// the columns: (1) start of netblock, (2) end of netblock, (3) subnet mask
// bits, then the number of targets, the network name, the country and a
// contact address. A line whose range and mask disagree is skipped rather
// than guessed at: taking the mask would silently widen the block, and
// taking the range would need a range the address list cannot express.
func ParseDShield(body []byte) ([]netip.Prefix, error) {
	if looksLikeAWebPage(body) {
		return nil, ErrNotAnAddressList
	}
	var out []netip.Prefix
	for _, line := range prefixLines(body) {
		cols := strings.Split(line, "\t")
		if len(cols) < 3 {
			continue
		}
		bits, err := strconv.Atoi(strings.TrimSpace(cols[2]))
		if err != nil || bits < 0 || bits > 32 {
			continue
		}
		start, err := netip.ParseAddr(strings.TrimSpace(cols[0]))
		if err != nil || !start.Is4() {
			continue
		}
		end, err := netip.ParseAddr(strings.TrimSpace(cols[1]))
		if err != nil || !end.Is4() {
			continue
		}
		p := netip.PrefixFrom(start, bits).Masked()
		if p.Addr() != start || LastAddrOf(p) != end {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, ErrNotAnAddressList
	}
	return out, nil
}

// ParseThreatList picks the parser for a catalogue key. The catalogue is
// fixed in code and not user-editable (D2), so the switch is total: there is
// exactly one source whose format is not "one address or CIDR a line", and
// adding a second would be a catalogue change with its own test.
func ParseThreatList(key string, body []byte) ([]netip.Prefix, error) {
	if key == "dshield" {
		return ParseDShield(body)
	}
	return ParsePrefixes(body)
}

// setBit returns a with the bit at index i (from the left) set.
func setBit(a netip.Addr, i int) netip.Addr {
	if a.Is4() {
		b := a.As4()
		b[i/8] |= 1 << (7 - uint(i%8))
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	b[i/8] |= 1 << (7 - uint(i%8))
	return netip.AddrFrom16(b)
}

// LastAddrOf is the highest address inside p. It is the inverse of a mask —
// PrefixFrom(addr, bits).Masked() walks the address down to the prefix's own
// network address, and this walks it back up to the other end — which is what
// reads RouterOS's start-end range form back into the single prefix it names
// (internal/reconcile's canonicalAddress, decision P22).
func LastAddrOf(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	for i := p.Bits(); i < a.BitLen(); i++ {
		a = setBit(a, i)
	}
	return a
}

// covers reports whether outer contains inner entirely.
func covers(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

// halves splits p into its two children. p.Bits() must be below the address
// family's own bit length.
func halves(p netip.Prefix) (lo, hi netip.Prefix) {
	bits := p.Bits() + 1
	return netip.PrefixFrom(p.Addr(), bits), netip.PrefixFrom(setBit(p.Addr(), p.Bits()), bits)
}

// stripRanges is spec §4's D5 list, exactly: the space no feed may ever put
// in front of a household. FireHOL level 1 ships every one of these on
// purpose, for firewalls that only face the internet — Amberwall's
// dst-address-list drop faces the LAN, so a 192.168.0.0/16 row would drop LAN
// traffic in the raw chain, and a 100.64.0.0/10 row on the WAN-side rule
// would drop a carrier-NAT gateway's DHCP renewals.
//
// The three documentation ranges (192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24) are deliberately absent: they are unroutable, harmless, and
// a listed one makes a safe bench demo of a hit (spec §4, §14 step 2).
var stripRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Reserved reports whether a lies in the space no usage row should ever name
// as a far end (M3c decision D5): the strip list's ranges for IPv4, and the
// private, loopback, link-local, multicast and unspecified space for IPv6. A
// 4-in-6 address is judged as its IPv4 self. The three documentation ranges
// are not reserved, for the same reason they are not stripped: a bench demo
// against 192.0.2.1 must show up as internet traffic.
func Reserved(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is4() {
		for _, p := range stripRanges {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified()
}

// minPrefixBits is D5's "any prefix shorter than /8". A row shorter than this
// is refused outright rather than cut down (decision P21): cutting 0.0.0.0/7
// around 0.0.0.0/8 leaves 1.0.0.0/8, sixteen million addresses of live,
// routed space that no feed meant to name at that granularity, dropped in the
// raw chain before any rule could save it. FireHOL level 1 ships exactly one
// such row, 224.0.0.0/3, which lies entirely inside the stripped multicast
// and reserved ranges anyway.
const minPrefixBits = 8

// StripPrefix returns what remains of p once the strip list is taken out of
// it: p itself when it overlaps nothing, nothing at all when it is shorter
// than /8 or lies wholly inside a stripped range, and the covering prefixes
// of what is left otherwise.
func StripPrefix(p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	if !p.IsValid() || p.Bits() < minPrefixBits {
		return nil
	}
	return subtract(p, stripRanges)
}

// subtract removes cut from p by splitting p in half and recursing. The
// recursion is bounded by the address family's bit length, and by
// minPrefixBits at the top: from a /8 down to a /32 is twenty-four levels.
func subtract(p netip.Prefix, cut []netip.Prefix) []netip.Prefix {
	overlaps := false
	for _, c := range cut {
		if covers(c, p) {
			return nil
		}
		if c.Overlaps(p) {
			overlaps = true
		}
	}
	if !overlaps {
		return []netip.Prefix{p}
	}
	if p.Bits() >= p.Addr().BitLen() {
		// A single address that overlaps a range it is not inside cannot
		// happen; this is the recursion's floor, kept explicit.
		return nil
	}
	lo, hi := halves(p)
	return append(subtract(lo, cut), subtract(hi, cut)...)
}

// StripAll applies StripPrefix to every row, keeping the input's order.
func StripAll(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		out = append(out, StripPrefix(p)...)
	}
	return out
}

// Aggregate is spec §4's assembly step 1: sort by address and length, drop a
// prefix another in the same set contains, and merge adjacent siblings into
// their parent until nothing merges. The result is the smallest set of
// prefixes covering exactly the same addresses — which is what the router's
// row count, and therefore the budget, is actually spent on.
//
// Two families never merge: a merge requires both children to be the same
// family, so a mixed slice (the resolver lists are not, but nothing stops a
// caller) is aggregated within each family and left alone across them.
func Aggregate(in []netip.Prefix) []netip.Prefix {
	list := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			list = append(list, p.Masked())
		}
	}
	sortPrefixes(list)
	list = absorb(list)
	for {
		merged := mergeSiblings(list)
		if len(merged) == len(list) {
			return list
		}
		sortPrefixes(merged)
		list = absorb(merged)
	}
}

func sortPrefixes(list []netip.Prefix) {
	sort.Slice(list, func(i, j int) bool {
		if c := list[i].Addr().Compare(list[j].Addr()); c != 0 {
			return c < 0
		}
		return list[i].Bits() < list[j].Bits()
	})
}

// absorb drops every prefix a previous one in the sorted list contains. The
// sort puts a container immediately before everything it contains, so one
// pass with one carried prefix is enough.
func absorb(list []netip.Prefix) []netip.Prefix {
	out := list[:0:0]
	for _, p := range list {
		if n := len(out); n > 0 && covers(out[n-1], p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// mergeSiblings folds each adjacent pair that are the two halves of one
// parent. One pass; Aggregate repeats until a pass changes nothing.
func mergeSiblings(list []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for i := 0; i < len(list); {
		p := list[i]
		if i+1 < len(list) && p.Bits() > 0 && p.Bits() == list[i+1].Bits() &&
			p.Addr().Is4() == list[i+1].Addr().Is4() {
			parent := netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
			// p must be the LOW half of parent, and the next row the high one.
			if parent.Addr() == p.Addr() && parent.Contains(list[i+1].Addr()) {
				out = append(out, parent)
				i += 2
				continue
			}
		}
		out = append(out, p)
		i++
	}
	return out
}
