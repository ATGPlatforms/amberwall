package intent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The values a household that adopts with the defaults gives Adopt beside the
// document: its own address on the network, and the two names Adopt fills in
// when none is given.
const (
	adoptHost    = "192.168.88.10"
	adoptCert    = "aw-rest"
	adoptKeyFile = "amberwall.pub"
)

// The rules' sentences up to the value they quote.
const (
	hostWords    = "Amberwall's address on your network must be an IPv4 address, like 192.168.88.10, not '"
	certWords    = "The name of the router's certificate must be letters without accents, digits, dots, dashes and underscores, like aw-rest, not '"
	keyFileWords = "The name of Amberwall's key file must be letters without accents, digits, dots, dashes and underscores, like amberwall.pub, not '"
)

// adoptCases holds a row for every rule id CheckAdopt raises
// (TestEveryRuleHasARow keeps it complete), and a row for every way of
// breaking a rule that spec §2.7 and Review Focus 5 name. Each row breaks one
// of the three values and gives the other two as a household adopting with
// the defaults would, so its problem is the only one.
var adoptCases = []struct {
	name                      string
	hostIP, certName, keyFile string
	path, rule, message       string
}{
	{"no address", "", adoptCert, adoptKeyFile,
		"hostIp", "host-address-required", "Amberwall needs its own address on your network, like 192.168.88.10."},
	{"a name, not an address", "amberwall.local", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + "amberwall.local'."},
	{"an address with a zone", "fe80::1%eth0", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + "fe80::1%eth0'."},
	{"an address and a size", "192.168.88.2/24", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + "192.168.88.2/24'."},
	{"a space before the address", " 192.168.88.10", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + " 192.168.88.10'."},
	{"a space after the address", "192.168.88.10 ", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + "192.168.88.10 '."},
	// The router is given the address where it takes IPv4 only, and the
	// lockout checks look for it on the router's networks, which are IPv4.
	{"an IPv6 address", "2001:db8::10", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + "2001:db8::10'."},
	{"an IPv4 address written as IPv6", "::ffff:192.168.88.10", adoptCert, adoptKeyFile,
		"hostIp", "host-address-ipv4", hostWords + "::ffff:192.168.88.10'."},
	{"a tab after the address", "192.168.88.10\t", adoptCert, adoptKeyFile,
		"hostIp", "text-control", "Amberwall's address on your network" + hidden},
	{"an address that is not UTF-8", "192.168.88.\xff", adoptCert, adoptKeyFile,
		"hostIp", "text-utf8", "Amberwall's address on your network" + unreadable},
	{"a space in the certificate's name", adoptHost, "aw rest", adoptKeyFile,
		"certName", "cert-name-format", certWords + "aw rest'."},
	{"a space before the certificate's name", adoptHost, " aw-rest", adoptKeyFile,
		"certName", "cert-name-format", certWords + " aw-rest'."},
	// A comma would make the name two where the script signs it.
	{"a comma in the certificate's name", adoptHost, "aw,rest", adoptKeyFile,
		"certName", "cert-name-format", certWords + "aw,rest'."},
	{"a line break in the certificate's name", adoptHost, "aw-rest\n", adoptKeyFile,
		"certName", "text-control", "The name of the router's certificate" + hidden},
	{"a space in the key file's name", adoptHost, adoptCert, "amber wall.pub",
		"sshKeyFile", "key-file-name-format", keyFileWords + "amber wall.pub'."},
	{"a space after the key file's name", adoptHost, adoptCert, "amberwall.pub ",
		"sshKeyFile", "key-file-name-format", keyFileWords + "amberwall.pub '."},
	{"a key file in a folder", adoptHost, adoptCert, "keys/amberwall.pub",
		"sshKeyFile", "key-file-name-format", keyFileWords + "keys/amberwall.pub'."},
	{"a DEL in the key file's name", adoptHost, adoptCert, "amberwall.pub\x7f",
		"sshKeyFile", "text-control", "The name of Amberwall's key file" + hidden},
}

// TestCheckAdoptRefuses runs every row of adoptCases. Each row's problem is
// the only one CheckAdopt finds: at exactly its path, under exactly its rule,
// in exactly its words, read as a household sentence that carries nothing the
// rule refuses.
func TestCheckAdoptRefuses(t *testing.T) {
	for _, c := range adoptCases {
		t.Run(c.name, func(t *testing.T) {
			got := CheckAdopt(c.hostIP, c.certName, c.keyFile)
			if len(got) != 1 || got[0].Path != c.path || got[0].Rule != c.rule || got[0].Message != c.message {
				t.Fatalf("CheckAdopt found:%s\nwant:\n\t%q [%s] %q", describeQuoted(got), c.path, c.rule, c.message)
			}
			p := got[0]
			if !ruleIDPattern.MatchString(p.Rule) {
				t.Errorf("rule %q is not a kebab-case id", p.Rule)
			}
			if strings.IndexFunc(p.Message, control) >= 0 || !utf8.ValidString(p.Message) {
				t.Errorf("the sentence carries what the rule refuses: %q", p.Message)
			}
			for _, bad := range []string{"%!", `"`, "VPN", "WireGuard", "wireguard", "RouterOS"} {
				if strings.Contains(p.Message, bad) {
					t.Errorf("%q carries %q", p.Message, bad)
				}
			}
		})
	}
}

// TestCheckAdoptTakesWhatTheRulesAllow: an IPv4 address alone, and names made
// of what the rules allow, draw nothing. A rule that refused more than it says
// would stop a household adopting at all.
func TestCheckAdoptTakesWhatTheRulesAllow(t *testing.T) {
	for _, c := range []struct{ name, hostIP, certName, keyFile string }{
		{"the defaults", adoptHost, adoptCert, adoptKeyFile},
		{"the rig's address, a renewed certificate and a key named for its kind", "10.0.2.2", "aw-rest-20260926", "id_ed25519.pub"},
		{"capital letters, a dot and an underscore", "172.16.5.4", "Router.Cert_2", "Amberwall.PUB"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := CheckAdopt(c.hostIP, c.certName, c.keyFile); len(got) != 0 {
				t.Fatalf("CheckAdopt(%q, %q, %q) found:%s\nwant nothing", c.hostIP, c.certName, c.keyFile, describeQuoted(got))
			}
		})
	}
}
