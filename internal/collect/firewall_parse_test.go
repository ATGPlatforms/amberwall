package collect

import "testing"

func TestParseFirewallLineOnTheCapturedShapes(t *testing.T) {
	// The first two rows are spike S7's captured line BODIES, verbatim from
	// internal/spike/syslog_test.go:23-27 — but the spike's captures carry the
	// M3a prefix, which has no direction segment ("aw-threat:dshield:"). The
	// direction segment in these two rows is the M3b render's, spliced in so
	// the row reads the line as the parser will see it after the first apply;
	// no capture of a rendered prefix exists until the bench day,
	// which is also what settles what it looks like on the
	// wire (fix round 1, item 2).
	cases := []struct {
		name string
		msg  string
		want FirewallObservation
	}{
		{"a LAN-originated threat hit (S7's captured body, M3b's direction segment)",
			"aw-threat:dshield:out: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64",
			FirewallObservation{Kind: "threat", Feed: "dshield", Direction: "out",
				SrcMAC: "AA:BB:CC:00:00:01", Src: "192.168.88.254", SrcPort: 59007,
				Dst: "198.51.100.7", DstPort: 80, Proto: "TCP"}},
		{"a WAN-originated hit has neither connection-state nor src-mac (S7's captured body, M3b's direction segment)",
			"aw-threat:feodo:in: prerouting: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:44512->192.168.88.1:443, len 60",
			FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "in",
				Src: "203.0.113.9", SrcPort: 44512, Dst: "192.168.88.1", DstPort: 443, Proto: "TCP"}},
		{"a port scan: no feed, and always outbound (P25)",
			"aw-portscan: forward: in:bridge out:bridge, connection-state:new src-mac AA:BB:CC:00:00:02, proto TCP (SYN), 192.168.88.30:51234->192.168.88.40:22, len 60",
			FirewallObservation{Kind: "portscan", Direction: "out", SrcMAC: "AA:BB:CC:00:00:02",
				Src: "192.168.88.30", SrcPort: 51234, Dst: "192.168.88.40", DstPort: 22, Proto: "TCP"}},
		{"a DNS-over-TLS bypass attempt",
			"aw-bypass:dot: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:03, proto TCP (SYN), 192.168.88.31:44100->1.1.1.1:853, len 60",
			FirewallObservation{Kind: "bypass", Feed: "dot", Direction: "out", SrcMAC: "AA:BB:CC:00:00:03",
				Src: "192.168.88.31", SrcPort: 44100, Dst: "1.1.1.1", DstPort: 853, Proto: "TCP"}},
		{"a DNS-over-HTTPS bypass attempt",
			"aw-bypass:doh: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:03, proto TCP (SYN), 192.168.88.31:44102->9.9.9.9:443, len 60",
			FirewallObservation{Kind: "bypass", Feed: "doh", Direction: "out", SrcMAC: "AA:BB:CC:00:00:03",
				Src: "192.168.88.31", SrcPort: 44102, Dst: "9.9.9.9", DstPort: 443, Proto: "TCP"}},
		{"a protocol with no ports at all",
			"aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto ICMP, 192.168.88.20->203.0.113.9, len 84",
			FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
				SrcMAC: "AA:BB:CC:00:00:01", Src: "192.168.88.20", Dst: "203.0.113.9", Proto: "ICMP"}},
		{"a UDP line, which has no flags clause",
			"aw-threat:cins-army:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto UDP, 192.168.88.20:5353->203.0.113.9:5353, len 90",
			FirewallObservation{Kind: "threat", Feed: "cins-army", Direction: "out",
				SrcMAC: "AA:BB:CC:00:00:01", Src: "192.168.88.20", SrcPort: 5353,
				Dst: "203.0.113.9", DstPort: 5353, Proto: "UDP"}},
		// The IPv6 bypass drops are rendered on both families (fw6:fwd:block-dot,
		// fw6:fwd:block-doh), so an IPv6 line has to be readable. RouterOS's
		// exact form here is UNMEASURED — the spike captured IPv4 only — so an
		// IPv6 token is read in the two shapes below: bracketed, and bare.
		// What the bare form does with a port-shaped last group, and what it
		// refuses outright, is pinned by the two tests after this one.
		{"an IPv6 bypass attempt, bracketed form",
			"aw-bypass:dot: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:03, proto TCP (SYN), [2001:db8::20]:44100->[2606:4700:4700::1111]:853, len 80",
			FirewallObservation{Kind: "bypass", Feed: "dot", Direction: "out", SrcMAC: "AA:BB:CC:00:00:03",
				Src: "2001:db8::20", SrcPort: 44100, Dst: "2606:4700:4700::1111", DstPort: 853, Proto: "TCP"}},
		{"an IPv6 line with no ports at all",
			"aw-threat:feodo:in: prerouting: in:ether1 out:(unknown 0), proto ICMPV6, 2001:db8::9->2001:db8::1, len 80",
			FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "in",
				Src: "2001:db8::9", Dst: "2001:db8::1", Proto: "ICMPV6"}},
		{"a lower-case MAC is canonicalised, because that is how the devices table stores one",
			"aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac aa:bb:cc:00:00:01, proto TCP (SYN), 192.168.88.20:1->203.0.113.9:2, len 60",
			FirewallObservation{Kind: "threat", Feed: "feodo", Direction: "out",
				SrcMAC: "AA:BB:CC:00:00:01", Src: "192.168.88.20", SrcPort: 1,
				Dst: "203.0.113.9", DstPort: 2, Proto: "TCP"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ParseFirewallLine(c.msg)
			if !ok {
				t.Fatalf("ParseFirewallLine(%q) did not match", c.msg)
			}
			if got != c.want {
				t.Fatalf("ParseFirewallLine = %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestANonAddressTokenRefusesTheLine pins the refusal half of splitHostPort:
// "2001:db8::20:44102" is not a valid IPv6 address — its last group is five
// hex digits — and it is not an IPv4 host:port either, so the token is read as
// neither and the whole line goes to the raw ring rather than being guessed at
// (fix round 1, item 1).
func TestANonAddressTokenRefusesTheLine(t *testing.T) {
	msg := "aw-bypass:doh: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:03, proto TCP (SYN), 2001:db8::20:44102->2606:4700:4700::1111:443, len 80"
	if obs, ok := ParseFirewallLine(msg); ok {
		t.Fatalf("ParseFirewallLine read an unbracketed IPv6 address with a port appended as %+v", obs)
	}
}

// TestABareIPv6DestinationKeepsItsPortShapedTail pins the reading half, which
// is the deliberate other side of the same ambiguity:
// "2606:4700:4700::1111:443" is a perfectly valid IPv6 address whose last
// group is also port-shaped, and it is read as that whole address with
// DstPort 0 — never as "2606:4700:4700::1111" on port 443. The bare reading
// wins because no rule reads both meanings correctly, and because the risk is
// bounded: every shipped threat feed is IPv4-only, so a misread IPv6
// destination can never fabricate a threat hit, and a port of 0 on a bypass or
// port-scan row is display only. RouterOS's real IPv6 form is unmeasured
// until the bench day, so this test exists to make the rule
// impossible to change by accident.
func TestABareIPv6DestinationKeepsItsPortShapedTail(t *testing.T) {
	msg := "aw-bypass:doh: forward: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:03, proto TCP (SYN), 192.168.88.31:44102->2606:4700:4700::1111:443, len 80"
	got, ok := ParseFirewallLine(msg)
	if !ok {
		t.Fatalf("ParseFirewallLine(%q) did not match", msg)
	}
	want := FirewallObservation{Kind: "bypass", Feed: "doh", Direction: "out", SrcMAC: "AA:BB:CC:00:00:03",
		Src: "192.168.88.31", SrcPort: 44102, Dst: "2606:4700:4700::1111:443", Proto: "TCP"}
	if got != want {
		t.Fatalf("ParseFirewallLine = %+v, want %+v", got, want)
	}
}

func TestParseFirewallLineLeavesEverythingElseAlone(t *testing.T) {
	for _, msg := range []string{
		// Decision P43: an M3a-era prefix carries no direction, and guessing
		// one would notify a household about somebody else knocking on its
		// WAN. It goes to the raw ring until the first apply after upgrading
		// re-renders the rules.
		"aw-threat:dshield: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64",
		"aw-threat:feodo:sideways: prerouting: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:1->192.168.88.1:2, len 60",
		// Somebody else's log prefix.
		"someone-else: forward: in:bridge out:ether1, proto TCP (SYN), 1.2.3.4:1->5.6.7.8:2, len 60",
		// A firewall line with no address pair at all.
		"aw-threat:feodo:out: prerouting: in:bridge out:ether1, len 64",
		"user amberwall logged in from 10.73.31.204 via ssh",
		"query from 192.168.88.254: #1657 ads.example. A",
		"",
	} {
		if obs, ok := ParseFirewallLine(msg); ok {
			t.Errorf("ParseFirewallLine(%q) matched as %+v", msg, obs)
		}
	}
}

func TestClassifyRoutesTheFirewallTopic(t *testing.T) {
	class, event := Classify("aw-threat:feodo:out: prerouting: in:bridge out:ether1, connection-state:new src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.20:1->203.0.113.9:443, len 60")
	// No event: a blocked connection is a row in its own table, not a
	// timeline entry. The class is what stops processSyslog storing it raw.
	if class != "firewall" || event != "" {
		t.Fatalf("Classify = %q/%q", class, event)
	}
	line, ok := ParseSyslog("<30>Aug 31 19:47:51 home-router aw-threat:dshield:out: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64",
		testNow())
	if !ok || line.Class != "firewall" || line.Firewall == nil {
		t.Fatalf("ParseSyslog = %+v %v", line, ok)
	}
	if line.Firewall.Feed != "dshield" || line.Firewall.Dst != "198.51.100.7" {
		t.Fatalf("parsed hit = %+v", line.Firewall)
	}
	// A dns line still carries no firewall observation, and the reverse.
	line, _ = ParseSyslog("<30>Aug 31 19:41:09 home-router query from 192.168.88.254: #1657 ads.example. A", testNow())
	if line.Class != "dns" || line.Firewall != nil {
		t.Fatalf("dns line = %+v", line)
	}
}
