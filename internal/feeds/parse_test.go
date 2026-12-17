package feeds

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T, key string) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/" + key + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The three shipped lists, read as the router reads them. The counts are the
// fixture's own (Task 1 captured 20 entry lines each), not the live list's,
// so this test never depends on somebody else's release.
func TestParseListOnTheShippedFixtures(t *testing.T) {
	cases := []struct {
		key, format string
		wantSome    []string
	}{
		{"hagezi-light", "hosts", []string{"0-0-0checkmate.com", "backlink.000.pe"}},
		{"oisd-small", "domains", []string{"0-02.net", "000webhostapp.com"}},
		// The loopback preamble is not skipped: RouterOS counted and matched
		// "localhost" off a 127.0.0.1 line on the CHR (spec §4), so the host
		// must count it too or the two name-counts disagree.
		{"stevenblack", "hosts", []string{"localhost", "ip6-loopback", "ad-assets.futurecdn.net"}},
	}
	for _, c := range cases {
		t.Run(c.key, func(t *testing.T) {
			names, format, err := ParseList(fixture(t, c.key))
			if err != nil {
				t.Fatalf("ParseList: %v", err)
			}
			if format != c.format {
				t.Errorf("format = %q, want %q", format, c.format)
			}
			if len(names) < 10 {
				t.Fatalf("%d names, want at least 10", len(names))
			}
			if !slices.IsSorted(names) {
				t.Error("names must come back sorted, so the file on disk is stable between fetches")
			}
			for _, want := range c.wantSome {
				if !slices.Contains(names, want) {
					t.Errorf("%q is missing from %v…", want, names[:5])
				}
			}
		})
	}
}

func TestParseHostsCountsEveryNameToken(t *testing.T) {
	body := []byte(strings.Join([]string{
		"# a comment",
		"",
		"   ",
		"0.0.0.0 ads.example",
		"127.0.0.1 localhost localhost.localdomain", // two names on one line
		"::1 ip6-localhost",                         // IPv6 address
		"fe80::1%lo0 zoned.example",                 // a zone is still an address
		"0.0.0.0 trailing.example # why it is here", // inline comment
		"plain.example",                             // a bare domain inside a hosts file still counts
	}, "\n"))
	got := ParseHosts(body)
	want := []string{"ads.example", "localhost", "localhost.localdomain", "ip6-localhost",
		"zoned.example", "trailing.example", "plain.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseHosts = %v, want %v", got, want)
	}
}

func TestParseDomainsKeepsAdblockLinesVerbatim(t *testing.T) {
	body := []byte(strings.Join([]string{
		"# header",
		"plain.example",
		"||adblock.example^", // D9: the router imports this literally; so do we
		"@@||allow.example^",
		"trailing.example.", // one trailing dot, stripped by ParseList not here
		"",
	}, "\n"))
	got := ParseDomains(body)
	want := []string{"plain.example", "||adblock.example^", "@@||allow.example^", "trailing.example."}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseDomains = %v, want %v", got, want)
	}
}

func TestParseListKeepsNamesVerbatim(t *testing.T) {
	body := []byte(strings.Join([]string{
		"B.example.", "a.example", "A.EXAMPLE", "a.example.", "c.example", "d.example",
		"e.example", "f.example", "g.example", "h.example", "i.example", "j.example",
	}, "\n"))
	names, format, err := ParseList(body)
	if err != nil {
		t.Fatal(err)
	}
	if format != "domains" {
		t.Fatalf("format = %q", format)
	}
	// One trailing dot removed, sorted, and an EXACT repeat dropped —
	// "a.example." is the same name as "a.example". Nothing is case-folded
	// (decision P6): "A.EXAMPLE" and "a.example" are two names, because the
	// router imports both and matches each only against a query spelled the
	// same way. Sorted is byte order, so the capitals lead.
	want := []string{"A.EXAMPLE", "B.example", "a.example", "c.example", "d.example",
		"e.example", "f.example", "g.example", "h.example", "i.example", "j.example"}
	if !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

func TestParseListRefusesWhatIsNotABlocklist(t *testing.T) {
	// A captive portal, a login page, a moved repository: all of them answer
	// 200 with HTML, and importing one would render a router full of nonsense.
	html := []byte("<!DOCTYPE html>\n<html lang=\"en\"><head><title>Sign in</title></head>\n")
	if _, _, err := ParseList(html); !errors.Is(err, ErrNotABlocklist) {
		t.Errorf("an HTML body = %v, want ErrNotABlocklist", err)
	}
	// Upper case too: the check is on the lower-cased first 4 KiB.
	if _, _, err := ParseList([]byte("<HTML>\n<BODY>nope</BODY>\n")); !errors.Is(err, ErrNotABlocklist) {
		t.Errorf("an upper-cased HTML body = %v, want ErrNotABlocklist", err)
	}
	// Nine names is not a blocklist; ten is (spec §4's own threshold).
	nine := []byte("a.example\nb.example\nc.example\nd.example\ne.example\nf.example\ng.example\nh.example\ni.example\n")
	if _, _, err := ParseList(nine); !errors.Is(err, ErrNotABlocklist) {
		t.Errorf("nine names = %v, want ErrNotABlocklist", err)
	}
	if _, _, err := ParseList(append(nine, []byte("j.example\n")...)); err != nil {
		t.Errorf("ten names = %v, want no error", err)
	}
}

func TestParseAddressesStripsCommentsAndPrefersWellKnownResolvers(t *testing.T) {
	v4 := ParseAddresses(fixture(t, "doh-resolvers-v4"), 0)
	if len(v4) < 10 {
		t.Fatalf("%d addresses, want at least 10", len(v4))
	}
	for _, a := range v4 {
		if strings.ContainsAny(a, "# ") {
			t.Fatalf("address %q still carries the file's inline comment", a)
		}
	}
	// dibdot's file is sorted numerically, so Cloudflare's 1.0.0.1 leads it
	// anyway; what this pins is that a well-known resolver is never LOST to
	// the budget, which numeric order alone would do to AdGuard and Mullvad
	// (decision P4).
	if v4[0] != "1.0.0.1" {
		t.Errorf("first address = %q, want the first well-known one", v4[0])
	}
	if got := ParseAddresses(fixture(t, "doh-resolvers-v4"), 3); len(got) != 3 {
		t.Errorf("limit 3 gave %d addresses", len(got))
	}
	v6 := ParseAddresses(fixture(t, "doh-resolvers-v6"), 0)
	if len(v6) < 10 || !strings.Contains(v6[0], ":") {
		t.Fatalf("v6 = %v…", v6[:min(3, len(v6))])
	}
}

func TestParseAddressesPutsWellKnownResolversFirst(t *testing.T) {
	body := []byte(strings.Join([]string{
		"# header",
		"203.0.113.1        # dns.someone-nobody-has-heard-of.example",
		"203.0.113.2        # nothing.example",
		"94.140.14.14       # dns.adguard-dns.com",
		"194.242.2.2        # dns.mullvad.net",
		"203.0.113.1        # a duplicate, dropped",
		"not-an-address     # skipped entirely",
		"192.0.2.0/24       # a CIDR is allowed too",
	}, "\n"))
	got := ParseAddresses(body, 0)
	want := []string{"94.140.14.14", "194.242.2.2", "203.0.113.1", "203.0.113.2", "192.0.2.0/24"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseAddresses = %v, want %v", got, want)
	}
	// The budget keeps the well-known ones and drops the rest.
	if got := ParseAddresses(body, 2); !slices.Equal(got, []string{"94.140.14.14", "194.242.2.2"}) {
		t.Fatalf("budgeted = %v", got)
	}
}

// TestResolverRowKeepsOnlySinglePublicAddresses is launch-safety spec S3's
// filter, one term at a time: a row is kept only when it parses, carries no
// zone, is exactly one address wide, and is not Reserved.
func TestResolverRowKeepsOnlySinglePublicAddresses(t *testing.T) {
	cases := []struct {
		row  string
		want string // the prefix kept, or "" for a row left out
	}{
		// Kept: a bare address, or an exact /32 or /128, in either family.
		// The documentation ranges are not Reserved.
		{"1.1.1.1", "1.1.1.1/32"},
		{"1.1.1.1/32", "1.1.1.1/32"},
		{"2606:4700:4700::1111", "2606:4700:4700::1111/128"},
		{"2606:4700:4700::1111/128", "2606:4700:4700::1111/128"},
		{"192.0.2.1", "192.0.2.1/32"},
		// Not an address.
		{"dns.example", ""},
		// A zone, on an address that is otherwise public.
		{"2606:4700:4700::1111%eth0", ""},
		// Wider than one address.
		{"0.0.0.0/0", ""}, {"1.1.1.0/24", ""}, {"1.1.1.1/31", ""},
		{"::/0", ""}, {"2606:4700::/32", ""}, {"2606:4700:4700::1111/127", ""},
		// Reserved: private, CGNAT, loopback, link-local, multicast and
		// unspecified, in both families, and a private address written as IPv6.
		{"192.168.1.1", ""}, {"192.168.1.1/32", ""}, {"10.1.2.3", ""}, {"172.16.0.53", ""},
		{"100.64.0.1", ""}, {"127.0.0.1", ""}, {"169.254.1.1", ""}, {"224.0.0.251", ""},
		{"0.0.0.0", ""}, {"::1", ""}, {"fd00::53", ""}, {"fe80::1", ""}, {"ff02::fb", ""},
		{"::", ""}, {"::ffff:10.0.0.1", ""},
	}
	kept, left := 0, 0
	for _, c := range cases {
		got := ""
		if p, ok := resolverRow(c.row); ok {
			got = p.String()
			kept++
		} else {
			left++
		}
		if got != c.want {
			t.Errorf("resolverRow(%q) = %q, want %q", c.row, got, c.want)
		}
	}
	if kept < 5 || left < 23 {
		t.Fatalf("%d rows kept and %d left out, want at least 5 and 23", kept, left)
	}
}
