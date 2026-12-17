package feeds

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// pfx is the table's shorthand; a bad literal in a test is a bug in the test.
func pfx(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("bad test prefix %q: %v", s, err)
	}
	return p
}

func strs(in []netip.Prefix) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, p.String())
	}
	return out
}

func TestParsePrefixes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
		err  error
	}{
		{"one address a line becomes /32s",
			"1.2.3.4\n5.6.7.8\n", []string{"1.2.3.4/32", "5.6.7.8/32"}, nil},
		{"CRLF, which is exactly what Feodo sends (P20)",
			"162.243.103.246\r\n178.62.3.223\r\n", []string{"162.243.103.246/32", "178.62.3.223/32"}, nil},
		{"hash comments, whole-line and trailing",
			"# a header\n1.2.3.0/24  # why\n\n   \n5.6.7.8\n", []string{"1.2.3.0/24", "5.6.7.8/32"}, nil},
		{"semicolon comments, which is how Spamhaus writes both",
			"; Spamhaus DROP List\n1.10.16.0/20 ; SBL256894\n", []string{"1.10.16.0/20"}, nil},
		{"a non-canonical prefix is canonicalised",
			"1.2.3.4/24\n", []string{"1.2.3.0/24"}, nil},
		{"an IPv6 line is dropped, not an error (spec §15.3: IPv4 only this milestone)",
			"1.2.3.4\n2001:db8::1\n2001:db8::/32\n5.6.7.8\n", []string{"1.2.3.4/32", "5.6.7.8/32"}, nil},
		{"junk on a line is skipped and the rest still parses",
			"1.2.3.4\nnot-an-address\n999.1.1.1\n5.6.7.8\n", []string{"1.2.3.4/32", "5.6.7.8/32"}, nil},
		{"a body of HTML is not a list at all",
			"<!DOCTYPE html>\n<html><body>404</body></html>\n", nil, ErrNotAnAddressList},
		{"an empty parse is refused (D10)", "# nothing but a header\n", nil, ErrNotAnAddressList},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParsePrefixes([]byte(c.body))
			if !errors.Is(err, c.err) {
				t.Fatalf("err = %v, want %v", err, c.err)
			}
			if c.err != nil {
				return
			}
			if strings.Join(strs(got), ",") != strings.Join(c.want, ",") {
				t.Fatalf("ParsePrefixes = %v, want %v", strs(got), c.want)
			}
		})
	}
}

func TestParseDShield(t *testing.T) {
	// Real column layout: start, end, mask bits, targets, network, country,
	// contact — tab delimited, as the file's own header describes it.
	body := "#\theader\n" +
		"45.33.41.0\t45.33.41.255\t24\t889\tAKAMAI-LINODE-AP\tSG\ttasaro@linode.com\n" +
		"16.5.0.0\t16.5.0.255\t24\t352\t-\t-\t-\n" +
		// The range and the mask disagree (a /24's last address is .255):
		// skipped, because guessing which of the two is right is how a
		// household loses a /16.
		"10.73.30.0\t10.73.30.127\t24\t9\t-\t-\t-\n" +
		// Three columns is the minimum; anything shorter is skipped.
		"1.2.3.0\t1.2.3.255\n" +
		"203.0.113.0\t203.0.113.255\t24\t7\t-\t-\t-\n"
	got, err := ParseDShield([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"45.33.41.0/24", "16.5.0.0/24", "203.0.113.0/24"}
	if strings.Join(strs(got), ",") != strings.Join(want, ",") {
		t.Fatalf("ParseDShield = %v, want %v", strs(got), want)
	}
	if _, err := ParseDShield([]byte("#\tonly a header\n")); !errors.Is(err, ErrNotAnAddressList) {
		t.Fatalf("an empty DShield parse = %v, want ErrNotAnAddressList", err)
	}
}

func TestTheCapturedFixturesParse(t *testing.T) {
	// The fixtures are the real first lines of the real sources (Task 1), so
	// this is the one test that fails when a source changes format.
	cases := []struct {
		key  string
		want int // entry lines the capture took
	}{
		{"feodo", 5}, {"spamhaus-drop", 20}, {"dshield", 20},
		{"cins-army", 20}, {"firehol-level1", 20},
	}
	for _, c := range cases {
		t.Run(c.key, func(t *testing.T) {
			body, err := os.ReadFile("testdata/" + c.key + ".txt")
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseThreatList(c.key, body)
			if err != nil {
				t.Fatalf("ParseThreatList: %v", err)
			}
			if len(got) != c.want {
				t.Fatalf("parsed %d prefixes, want the %d entry lines the fixture holds: %v",
					len(got), c.want, strs(got))
			}
			for _, p := range got {
				if !p.Addr().Is4() {
					t.Errorf("%s is not IPv4", p)
				}
				if p != p.Masked() {
					t.Errorf("%s is not canonical", p)
				}
			}
		})
	}
	// FireHOL's first entry line is 0.0.0.0/8 — a stripped range — and its
	// list carries 224.0.0.0/3, shorter than /8. Both survive parsing and
	// are the strip list's business, not the parser's.
	body, err := os.ReadFile("testdata/firehol-level1.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := ParseThreatList("firehol-level1", body)
	if got[0].String() != "0.0.0.0/8" {
		t.Fatalf("FireHOL's first row = %s, want 0.0.0.0/8 — the fixture or the source changed", got[0])
	}
}

func TestStripPrefix(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"ordinary space is untouched", "203.0.113.0/24", []string{"203.0.113.0/24"}},
		{"the documentation ranges stay (spec §4): they are unroutable and make a safe bench demo",
			"192.0.2.0/24", []string{"192.0.2.0/24"}},
		{"198.51.100.0/24 stays too", "198.51.100.0/24", []string{"198.51.100.0/24"}},
		{"a stripped range itself is dropped whole", "10.0.0.0/8", nil},
		{"inside a stripped range is dropped whole", "192.168.7.0/24", nil},
		{"carrier NAT is dropped: a /10 row on the WAN-side rule would drop a carrier gateway's DHCP renewals",
			"100.64.0.0/10", nil},
		{"multicast and reserved", "224.0.0.0/4", nil},
		{"240.0.0.0/4", "240.0.0.0/4", nil},
		// The cut-down case: 192.0.0.0/16 contains the stripped 192.0.0.0/24
		// and nothing else, so what is left is the other 255 /24s expressed as
		// the eight prefixes that cover them.
		{"a row around a stripped range is cut down, never dropped whole", "192.0.0.0/16",
			[]string{"192.0.1.0/24", "192.0.2.0/23", "192.0.4.0/22", "192.0.8.0/21",
				"192.0.16.0/20", "192.0.32.0/19", "192.0.64.0/18", "192.0.128.0/17"}},
		// P21: shorter than /8 is refused outright. Cutting 0.0.0.0/7 down
		// would leave 1.0.0.0/8 — sixteen million addresses of live space no
		// feed meant to name at that granularity.
		{"a /7 is dropped whole (P21)", "0.0.0.0/7", nil},
		{"FireHOL's own 224.0.0.0/3 is dropped whole (P21)", "224.0.0.0/3", nil},
		{"a /8 is kept when it is not a stripped range", "45.0.0.0/8", []string{"45.0.0.0/8"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := strs(StripPrefix(pfx(t, c.in)))
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("StripPrefix(%s) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestAggregate(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"a contained prefix is absorbed",
			[]string{"10.0.0.0/8", "10.1.2.0/24"}, []string{"10.0.0.0/8"}},
		{"adjacent siblings merge into their parent",
			[]string{"1.2.3.0/25", "1.2.3.128/25"}, []string{"1.2.3.0/24"}},
		{"a chain of merges runs all the way up",
			[]string{"1.2.0.0/18", "1.2.64.0/18", "1.2.128.0/18", "1.2.192.0/18"},
			[]string{"1.2.0.0/16"}},
		{"adjacent but not siblings do not merge: .0/24 and .1.0/24 share no parent at /23 unless aligned",
			[]string{"1.2.1.0/24", "1.2.2.0/24"}, []string{"1.2.1.0/24", "1.2.2.0/24"}},
		{"exact duplicates collapse", []string{"1.2.3.4/32", "1.2.3.4/32"}, []string{"1.2.3.4/32"}},
		{"input order does not matter", []string{"1.2.3.128/25", "1.2.3.0/25"}, []string{"1.2.3.0/24"}},
		{"a merge that then absorbs a later prefix",
			[]string{"1.2.0.0/17", "1.2.128.0/17", "1.2.200.0/24"}, []string{"1.2.0.0/16"}},
		{"the empty case", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := make([]netip.Prefix, 0, len(c.in))
			for _, s := range c.in {
				in = append(in, pfx(t, s))
			}
			got := strs(Aggregate(in))
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("Aggregate(%v) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestReserved(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"192.168.88.20", true}, {"10.0.2.2", true}, {"100.64.1.1", true}, {"127.0.0.1", true},
		{"169.254.1.1", true}, {"172.16.0.1", true}, {"192.0.0.9", true}, {"224.0.0.251", true},
		{"240.0.0.1", true}, {"0.0.0.0", true},
		// The internet, and the three documentation ranges the strip list
		// deliberately leaves alone.
		{"203.0.113.9", false}, {"192.0.2.1", false}, {"198.51.100.7", false}, {"9.9.9.9", false},
		// IPv6 is judged by net/netip's own predicates (D14: nothing polls it,
		// but a predicate that panics on a family is a predicate with a bug).
		{"::1", true}, {"fe80::1", true}, {"fd00::1", true}, {"ff02::1", true}, {"::", true},
		{"2606:4700:4700::1111", false},
		// A 4-in-6 address is its IPv4 self.
		{"::ffff:192.168.88.20", true}, {"::ffff:203.0.113.9", false},
	}
	for _, c := range cases {
		if got := Reserved(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("Reserved(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
}
