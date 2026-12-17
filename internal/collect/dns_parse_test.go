package collect

import (
	"testing"
	"time"
)

func TestParseDNSLineOnTheCapturedShapes(t *testing.T) {
	cases := []struct {
		msg  string
		want DNSObservation
	}{
		{"query from 192.168.88.254: #1657 versioncheck-bg.addons.mozilla.org. A",
			DNSObservation{Kind: DNSKindQuery, ID: 1657, ClientIP: "192.168.88.254",
				Name: "versioncheck-bg.addons.mozilla.org", QType: "A"}},
		// UNKNOWN (65) is how RouterOS renders a type it does not name (HTTPS).
		{"query from 192.168.20.254: #677 studio.workspace.google.com. UNKNOWN (65)",
			DNSObservation{Kind: DNSKindQuery, ID: 677, ClientIP: "192.168.20.254",
				Name: "studio.workspace.google.com", QType: "UNKNOWN (65)"}},
		// A client on IPv6.
		{"query from 2001:db8::20: #12 ads.example. AAAA",
			DNSObservation{Kind: DNSKindQuery, ID: 12, ClientIP: "2001:db8::20",
				Name: "ads.example", QType: "AAAA"}},
		// A link-local client carries the interface it arrived on. The zone is
		// the router's, not the address's: device_ips stores the address alone,
		// so the row and the attribution both use the address alone.
		{"query from fe80::1%bridge: #13 ads.example. AAAA",
			DNSObservation{Kind: DNSKindQuery, ID: 13, ClientIP: "fe80::1",
				Name: "ads.example", QType: "AAAA"}},
		// A client that asked in capitals. The name comes through verbatim
		// (decision P6), which is what lets Task 12's table prove that an
		// adlist does not match it — the router's own rule, and the reason
		// this row exists at all rather than a lower-cased convenience.
		{"query from 192.168.88.20: #77 ADS.EXAMPLE. A",
			DNSObservation{Kind: DNSKindQuery, ID: 77, ClientIP: "192.168.88.20",
				Name: "ADS.EXAMPLE", QType: "A"}},
		// The router's own lookup: no "from" clause, and no client to blame.
		{"local query: #1676 dns.quad9.net. A",
			DNSObservation{Kind: DNSKindLocal, ID: 1676, Name: "dns.quad9.net", QType: "A"}},
		{"done query: #1659 aus5.mozilla.org. 151.101.193.91",
			DNSObservation{Kind: DNSKindDone, ID: 1659, Name: "aus5.mozilla.org",
				Address: "151.101.193.91", Outcome: "resolved"}},
		// A response to a local query carries no trailing dot; both forms count.
		{"done query: #1676 dns.quad9.net 149.112.112.112",
			DNSObservation{Kind: DNSKindDone, ID: 1676, Name: "dns.quad9.net",
				Address: "149.112.112.112", Outcome: "resolved"}},
		{"done query: #677 dns name exists, but no appropriate record",
			DNSObservation{Kind: DNSKindDone, ID: 677, Outcome: "no-record"}},
		{"done query: #1666 dns server failure",
			DNSObservation{Kind: DNSKindDone, ID: 1666, Outcome: "failed"}},
	}
	for _, c := range cases {
		got, ok := ParseDNSLine(c.msg)
		if !ok {
			t.Errorf("ParseDNSLine(%q) did not match", c.msg)
			continue
		}
		if got != c.want {
			t.Errorf("ParseDNSLine(%q) = %+v, want %+v", c.msg, got, c.want)
		}
	}
}

func TestParseDNSLineLeavesEverythingElseAlone(t *testing.T) {
	// Real lines from the same capture that are NOT the three shapes. Each
	// must go to the raw ring untouched (spec §6), not be half-parsed.
	for _, msg := range []string{
		"DoH server response not OK: 0:  [ignoring repeated messages]",
		"user amberwall logged in from 10.73.31.204 via ssh",
		"AA:BB:CC:00:00:01@wifi1(MyHome) connected, signal strength -71",
		"query from 192.168.88.254 #1657 no-colon.example. A",
		"done query: #notanumber name.example 1.2.3.4",
		"",
	} {
		if obs, ok := ParseDNSLine(msg); ok {
			t.Errorf("ParseDNSLine(%q) matched as %+v", msg, obs)
		}
	}
}

func TestClassifyRoutesTheDNSTopic(t *testing.T) {
	class, event := Classify("query from 192.168.88.254: #1657 versioncheck-bg.addons.mozilla.org. A")
	// No event: a lookup is not a timeline entry, it is a log row of its own
	// (spec §6). The class is what stops processSyslog storing it raw.
	if class != "dns" || event != "" {
		t.Fatalf("Classify = %q/%q", class, event)
	}
	line, ok := ParseSyslog("<30>Aug 31 19:41:09 home-router query from 192.168.88.254: #1657 ads.example. A",
		testNow())
	if !ok || line.Class != "dns" || line.DNS == nil {
		t.Fatalf("ParseSyslog = %+v %v", line, ok)
	}
	if line.DNS.Name != "ads.example" || line.DNS.ClientIP != "192.168.88.254" || line.DNS.ID != 1657 {
		t.Fatalf("parsed lookup = %+v", line.DNS)
	}
	// An account line still parses the way it always did, and carries no
	// lookup.
	line, _ = ParseSyslog("<30>Aug 31 19:41:09 home-router user amberwall logged in from 10.73.31.204 via ssh", testNow())
	if line.Class != "account" || line.DNS != nil {
		t.Fatalf("account line = %+v", line)
	}
}

func testNow() time.Time { return time.Date(2026, 8, 31, 19, 41, 9, 0, time.UTC) }
