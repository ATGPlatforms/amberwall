package reconcile

import (
	"net/netip"
	"testing"
)

// TestWANIsCarrierNAT is the three kinds of WAN address (launch-safety spec
// O6). Only 100.64.0.0/10 is carrier-grade NAT, which nothing on the
// household's side can open. An RFC 1918 address is another router or modem
// in front of this one, which a port forward or bridge mode opens: the bench
// router's WAN was 10.73.31.114, behind the home router, and a phone reached
// its tunnel (bench 2026-09-27). Anything else is a public address, the empty
// kind.
func TestWANIsCarrierNAT(t *testing.T) {
	for _, tt := range []struct {
		name, addr, kind string
	}{
		{"100.64.0.1 is carrier NAT", "100.64.0.1", "carrier"},
		{"100.127.255.254, the top of the range, is carrier NAT", "100.127.255.254", "carrier"},
		{"100.128.0.1, just outside it, is public: the row a mistake of all of 100.x fails", "100.128.0.1", ""},
		{"10.73.31.114 is private", "10.73.31.114", "private"},
		{"10.0.0.1 is private", "10.0.0.1", "private"},
		{"172.16.0.1 is private", "172.16.0.1", "private"},
		{"172.31.255.254, the top of 172.16 to 172.31, is private", "172.31.255.254", "private"},
		{"172.32.0.1, just outside them, is public", "172.32.0.1", ""},
		{"192.168.1.1 is private", "192.168.1.1", "private"},
		{"81.2.69.142, an ordinary address, is public", "81.2.69.142", ""},
		{"169.254.1.1, link-local, is no address at all and no kind: the verdict skips it (M5c spec §5.2)", "169.254.1.1", ""},
		{"0.0.0.1, this network, is no kind either", "0.0.0.1", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.addr)
			if got := WANIsCarrierNAT(addr); got != (tt.kind == "carrier") {
				t.Errorf("WANIsCarrierNAT(%s) = %v, want %v", tt.addr, got, tt.kind == "carrier")
			}
			if got := wanNATKind(addr); got != tt.kind {
				t.Errorf("wanNATKind(%s) = %q, want %q", tt.addr, got, tt.kind)
			}
		})
	}
}

// TestNATVerdictSkipsALinkLocalAddress is M5c spec §5.2's A12: an address in
// 169.254.0.0/16 is what a client gives itself when no DHCP server answers.
// It is no address, so the verdict skips it as it skips an empty one: it
// falls back to the document's address or stays unknown, and never answers
// "known, and public". The address it answers with is the one it used,
// without its prefix.
func TestNATVerdictSkipsALinkLocalAddress(t *testing.T) {
	for _, c := range []struct {
		live, configured string
		kind, address    string
		known            bool
		why              string
	}{
		{"169.254.10.20/16", "100.64.0.5/24", "carrier", "100.64.0.5", true, "a live link-local address falls back to the document's"},
		{"169.254.10.20/16", "", "", "", false, "with nothing behind it, the verdict stays unknown"},
		{"", "169.254.1.1", "", "", false, "a configured link-local address is no address either"},
		{"169.255.0.1/16", "", "", "169.255.0.1", true, "just outside 169.254.0.0/16: an address, and a verdict"},
	} {
		kind, address, known := natVerdict(c.live, c.configured)
		if kind != c.kind || address != c.address || known != c.known {
			t.Errorf("natVerdict(%q, %q) = %q, %q, %v; want %q, %q, %v (%s)", c.live, c.configured, kind, address, known, c.kind, c.address, c.known, c.why)
		}
	}
}

// TestNATVerdictSkipsAThisNetworkAddress is A12's other range: 0.0.0.0/8 is
// "this network", never a host's own address. The unspecified 0.0.0.0 is one
// row, and 0.1.2.3 pins the whole /8.
func TestNATVerdictSkipsAThisNetworkAddress(t *testing.T) {
	for _, c := range []struct {
		live, configured string
		kind, address    string
		known            bool
		why              string
	}{
		{"0.1.2.3/8", "100.64.0.5/24", "carrier", "100.64.0.5", true, "a live address in 0.0.0.0/8 falls back to the document's"},
		{"0.0.0.0", "", "", "", false, "with nothing behind it, the verdict stays unknown"},
		{"", "0.1.2.3/8", "", "", false, "a configured address in 0.0.0.0/8 is no address either"},
		{"1.0.0.1/24", "", "", "1.0.0.1", true, "just outside 0.0.0.0/8: an address, and a verdict"},
	} {
		kind, address, known := natVerdict(c.live, c.configured)
		if kind != c.kind || address != c.address || known != c.known {
			t.Errorf("natVerdict(%q, %q) = %q, %q, %v; want %q, %q, %v (%s)", c.live, c.configured, kind, address, known, c.kind, c.address, c.known, c.why)
		}
	}
}
