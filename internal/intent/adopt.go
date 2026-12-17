package intent

import (
	"net/netip"
	"regexp"
)

// adoptNamePattern is how the two names Adopt saves are written: letters
// without accents, digits, dots, dashes and underscores. Both reach the
// router's script without quotes (render's system.go signs the certificate
// and imports the key file by name, and "Show RouterOS" prints that script),
// where a space ends a name and a comma makes it two. None of these
// characters means anything there.
var adoptNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// CheckAdopt is spec §2.7's check of the three values Adopt saves beside the
// document (N14): the Amberwall computer's address on the household's
// network, the name of the router's certificate and the name of the file on
// the router that holds Amberwall's key. Adopt asks it, and Check, before it
// saves anything, and refuses every problem the two find. Adopt fills in a
// name it was not given before it asks, so the names checked are the names
// saved.
//
// None of the three is in a document, so a problem's path is the field of
// Adopt's request that carries the value, as the API names it: hostIp,
// certName or sshKeyFile. That is where a form places it.
//
// Each value is a string Amberwall keeps, so the every-string rule comes
// first (spec §2.3), in its own words: a sentence that quoted a value with a
// hidden character in it would show a value that looks right.
func CheckAdopt(hostIP, certName, keyFile string) []Problem {
	v := &validator{}
	if v.plainText("hostIp", "Amberwall's address on your network", hostIP) {
		v.hostAddress(hostIP)
	}
	if v.plainText("certName", "The name of the router's certificate", certName) && !adoptNamePattern.MatchString(certName) {
		v.addf("certName", "cert-name-format", certName, "The name of the router's certificate must be letters without accents, digits, dots, dashes and underscores, like aw-rest, not '%s'.", certName)
	}
	if v.plainText("sshKeyFile", "The name of Amberwall's key file", keyFile) && !adoptNamePattern.MatchString(keyFile) {
		v.addf("sshKeyFile", "key-file-name-format", keyFile, "The name of Amberwall's key file must be letters without accents, digits, dots, dashes and underscores, like amberwall.pub, not '%s'.", keyFile)
	}
	return v.problems
}

// hostAddress is the rule for the Amberwall computer's address: an IPv4
// address, written alone. The router is given it where it takes IPv4 only,
// in the list of addresses that may manage it (render's firewall.go) and,
// with /32 after it, in the addresses its services answer (render's
// builder.go). The lockout checks look for it on the router's networks,
// which are IPv4 too (reconcile's predict.go). So an IPv6 address, the mapped
// ::ffff: form, an address with a zone, an address with a size, a name, and an
// address with a space before or after it are each refused, with the value as
// typed.
func (v *validator) hostAddress(s string) {
	if s == "" {
		v.addf("hostIp", "host-address-required", s, "Amberwall needs its own address on your network, like 192.168.88.10.")
		return
	}
	if a, err := netip.ParseAddr(s); err != nil || !a.Is4() {
		v.addf("hostIp", "host-address-ipv4", s, "Amberwall's address on your network must be an IPv4 address, like 192.168.88.10, not '%s'.", s)
	}
}
