package spike

import "testing"

func TestClassify(t *testing.T) {
	cases := map[string]string{
		// DNS: real RouterOS 7.24.1 format (sanitised from the bench capture, see
		// the bench capture's S7 samples) - there is no
		// "dns" prefix in the payload, unlike the format this parser previously assumed.
		"<30>Aug 31 19:41:09 home-router query from 192.168.88.254: #1657 versioncheck-bg.addons.mozilla.org. A":    "dns",
		"<30>Aug 31 19:32:27 home-router query from 192.168.20.254: #677 studio.workspace.google.com. UNKNOWN (65)": "dns",
		"<30>Aug 31 19:41:09 home-router done query: #1659 aus5.mozilla.org. 151.101.193.91":                        "dns",
		"<30>Aug 31 19:32:27 home-router done query: #677 dns name exists, but no appropriate record":               "dns",
		"<30>Aug 31 19:41:11 home-router done query: #1666 dns server failure":                                      "dns",
		// Router-own DoH bootstrap queries: "local query", no "from <ip>" clause. The
		// paired "done query" response for these carries no trailing dot on the name
		// (client-relayed responses do carry one) - both forms are accepted.
		"<30>Aug 31 19:41:17 home-router local query: #1676 dns.quad9.net. A":             "dns",
		"<30>Aug 31 19:41:17 home-router done query: #1676 dns.quad9.net 149.112.112.112": "dns",
		// DoH transport errors are a different message shape entirely and stay unclassified.
		"<28>Aug 31 19:41:11 home-router DoH server response not OK: 0:  [ignoring repeated messages]": "",

		// Firewall: real threat-list hit, LAN-originated (in:bridge), carrying the
		// connection-state field the old regex didn't know about. MAC sanitised.
		"<30>Aug 31 19:47:51 home-router aw-threat:dshield: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64": "firewall",
		// A WAN-originated hit has no LAN src-mac/connection-state to report - still matches.
		"aw-threat:feodo: prerouting: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:44512->192.168.88.1:443, len 60": "firewall",

		// DHCP: "assigned"/"deassigned" one-liners (fresh lease / expiry) are unchanged.
		"aw-dhcp-main assigned 192.168.88.120 for AA:BB:CC:DD:EE:FF iphone": "dhcp",
		"aw-dhcp-main deassigned 192.168.88.120 from AA:BB:CC:DD:EE:FF":     "dhcp",
		// A real renew/rebind logs neither "assigned" nor "deassigned" - confirmed on the
		// bench (S7): these real (sanitised) lines from a lease renewal classify as
		// unclassified, not "dhcp". M1 cannot rely on syslog alone for lease refresh.
		"<31>Aug 31 19:46:46 home-router lease bound, init-reboot, extending": "",
		"<31>Aug 31 19:46:46 home-router aw-dhcp-main on bridge sending ack with id 495082941 from 192.168.88.1:67 (AA:BB:CC:00:00:02) to 192.168.88.254:68 (AA:BB:CC:00:00:01) (network only)": "",

		// Wi-Fi: real format carries the SSID in parens and "signal strength" (not
		// "signal"); disconnected carries a reason clause before it, connected usually
		// doesn't. MAC sanitised.
		"<30>Aug 31 19:46:20 home-router AA:BB:CC:00:00:01@wifi1(MyHome) disconnected, connection lost, signal strength -69": "wifi",
		"<30>Aug 31 19:46:46 home-router AA:BB:CC:00:00:01@wifi1(MyHome) connected, signal strength -71":                     "wifi",
		// associated/disassociated are real, lower-level 802.11 events distinct from
		// connected/disconnected and are deliberately out of scope for this classifier
		// (M1 can add them separately if the collector needs finer-grained association
		// events; the S7 captures show them).
		"<31>Aug 31 19:46:20 home-router AA:BB:CC:00:00:01@wifi1(MyHome) disassociated, connection lost, signal strength -69": "",

		"system,info,account user amberwall logged in from 192.168.88.10 via ssh": "",
	}
	for msg, want := range cases {
		if got := Classify(msg); got != want {
			t.Errorf("Classify(%q) = %q, want %q", msg, got, want)
		}
	}

	// query-from form: source IP present, name and type captured, trailing dot on the
	// name stripped.
	m := DNSQuery.FindStringSubmatch("query from 192.168.88.197: #5194 edge.microsoft.com. A")
	if m == nil || m[1] != "192.168.88.197" || m[2] != "edge.microsoft.com" || m[3] != "A" {
		t.Errorf("DNSQuery query-from groups = %v", m)
	}
	// UNKNOWN (65): how RouterOS renders a query type it doesn't name (e.g. HTTPS/65).
	m = DNSQuery.FindStringSubmatch("query from 192.168.20.254: #677 studio.workspace.google.com. UNKNOWN (65)")
	if m == nil || m[3] != "UNKNOWN (65)" {
		t.Errorf("DNSQuery UNKNOWN(65) groups = %v", m)
	}
	// local-query form: no source IP - group 1 participates but is empty, not absent.
	m = DNSQuery.FindStringSubmatch("local query: #1676 dns.quad9.net. A")
	if m == nil || m[1] != "" || m[2] != "dns.quad9.net" || m[3] != "A" {
		t.Errorf("DNSQuery local-query groups = %v", m)
	}

	// done query, resolved: id, name (trailing dot stripped) and address.
	m = DNSDone.FindStringSubmatch("done query: #1659 aus5.mozilla.org. 151.101.193.91")
	if m == nil || m[1] != "1659" || m[2] != "aus5.mozilla.org" || m[3] != "151.101.193.91" {
		t.Errorf("DNSDone resolved groups = %v", m)
	}
	// done query for a local query: no trailing dot to strip.
	m = DNSDone.FindStringSubmatch("done query: #1676 dns.quad9.net 149.112.112.112")
	if m == nil || m[2] != "dns.quad9.net" || m[3] != "149.112.112.112" {
		t.Errorf("DNSDone local-query groups = %v", m)
	}
	// done query, the two fixed failure phrases RouterOS emits instead of an address.
	m = DNSDone.FindStringSubmatch("done query: #677 dns name exists, but no appropriate record")
	if m == nil || m[4] != "dns name exists, but no appropriate record" {
		t.Errorf("DNSDone no-record groups = %v", m)
	}
	m = DNSDone.FindStringSubmatch("done query: #1666 dns server failure")
	if m == nil || m[4] != "dns server failure" {
		t.Errorf("DNSDone server-failure groups = %v", m)
	}

	// Wi-Fi: mac/ifc/ssid/verb captured; reason optional, signal always captured.
	m = WifiAssoc.FindStringSubmatch("AA:BB:CC:00:00:01@wifi1(MyHome) disconnected, connection lost, signal strength -69")
	if m == nil || m[1] != "AA:BB:CC:00:00:01" || m[2] != "wifi1" || m[3] != "MyHome" || m[4] != "disconnected" || m[5] != "connection lost" || m[6] != "-69" {
		t.Errorf("WifiAssoc disconnected groups = %v", m)
	}
	m = WifiAssoc.FindStringSubmatch("AA:BB:CC:00:00:01@wifi1(MyHome) connected, signal strength -71")
	if m == nil || m[4] != "connected" || m[5] != "" || m[6] != "-71" {
		t.Errorf("WifiAssoc connected groups = %v", m)
	}

	// Firewall: connection-state and src-mac captured when present; len still captured.
	fm := FirewallLog.FindStringSubmatch("aw-threat:dshield: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64")
	if fm == nil || fm[5] != "invalid" || fm[6] != "AA:BB:CC:00:00:01" || fm[7] != "TCP" || fm[13] != "64" {
		t.Errorf("FirewallLog groups = %v", fm)
	}
	// WAN-originated hit: connection-state/src-mac groups are empty, not absent.
	fm = FirewallLog.FindStringSubmatch("aw-threat:feodo: prerouting: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:44512->192.168.88.1:443, len 60")
	if fm == nil || fm[5] != "" || fm[6] != "" || fm[7] != "TCP" || fm[13] != "60" {
		t.Errorf("FirewallLog WAN-hit groups = %v", fm)
	}

	// Cross-topic negatives: each regex must reject another topic's real line on its
	// own terms, so Classify's switch-case ordering isn't the only thing standing
	// between two topics being confused.
	dnsSample := "<30>Aug 31 19:41:09 home-router query from 192.168.88.254: #1657 versioncheck-bg.addons.mozilla.org. A"
	firewallSample := "<30>Aug 31 19:47:51 home-router aw-threat:dshield: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64"
	if FirewallLog.MatchString(dnsSample) {
		t.Errorf("FirewallLog unexpectedly matched a real DNS line: %q", dnsSample)
	}
	if DNSQuery.MatchString(firewallSample) {
		t.Errorf("DNSQuery unexpectedly matched a real firewall line: %q", firewallSample)
	}
	if DNSDone.MatchString(firewallSample) {
		t.Errorf("DNSDone unexpectedly matched a real firewall line: %q", firewallSample)
	}
	if WifiAssoc.MatchString(dnsSample) || WifiAssoc.MatchString(firewallSample) {
		t.Errorf("WifiAssoc unexpectedly matched a non-Wi-Fi line")
	}
	if DHCPAssigned.MatchString(dnsSample) || DHCPAssigned.MatchString(firewallSample) {
		t.Errorf("DHCPAssigned unexpectedly matched a non-DHCP line")
	}
}
