package intent

import "regexp"

// Normalise rewrites, in place, the values whose meaning is certain into the
// one form the rules and the renderer expect (spec §2.2). Load runs it on
// every document it reads, after migrate. It is idempotent: a normalised
// document is its own normalisation. It changes no stored bytes until the next
// write saves the document. A value whose meaning is not certain is left
// alone, for the strict tier to refuse. A later task adds its step as one more
// call here.
func Normalise(d *Document) {
	normaliseRadios(d)
	normaliseCase(d)
	normaliseNames(d)
	normaliseLeaseTimes(d)
}

// fractionalPower is a transmit power with a fraction: a whole part with no
// sign and no leading zero, a point and at least one digit.
var fractionalPower = regexp.MustCompile(`^(0|[1-9][0-9]*)\.[0-9]+$`)

// normaliseRadios reads no channel and no transmit power as automatic, which
// is how the renderer already reads them (render/wifi.go). A fractional
// transmit power keeps its whole part, which is what RouterOS stores: it
// accepts 17.5 and reads back 17 (M5b's ledger, line 146).
func normaliseRadios(d *Document) {
	for band, r := range d.Wifi.Radios {
		if r.Channel == "" {
			r.Channel = "auto"
		}
		if r.TxPower == "" {
			r.TxPower = "auto"
		}
		if m := fractionalPower.FindStringSubmatch(r.TxPower); m != nil {
			r.TxPower = m[1]
		}
		d.Wifi.Radios[band] = r
	}
}

// normaliseCase gives the time zone and each radio's country the spelling of
// RouterOS's own list, when exactly one entry matches without regard to case
// (spec §2.2): "united kingdom" is "United Kingdom". A value that no entry
// matches, or more than one, is left as typed, for the strict tier to refuse.
func normaliseCase(d *Document) {
	d.Router.Timezone = caseFixed(d.Router.Timezone, timeZones)
	for band, r := range d.Wifi.Radios {
		r.Country = caseFixed(r.Country, countries)
		d.Wifi.Radios[band] = r
	}
}

// caseFixed is s as list spells it when exactly one entry of list is s
// without regard to case, and s as it is otherwise. Case is an ASCII letter's:
// the lists are ASCII, and a letter that only looks like one of theirs, such
// as the Kelvin sign for a K, is not a case of it.
func caseFixed(s string, list []string) string {
	fixed, found := s, 0
	for _, entry := range list {
		if sameLetters(entry, s) {
			fixed = entry
			found++
		}
	}
	if found != 1 {
		return s
	}
	return fixed
}

// sameLetters reports whether a and b are the same text once every ASCII
// capital is made small.
func sameLetters(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if small(a[i]) != small(b[i]) {
			return false
		}
	}
	return true
}

// small is c made small when it is an ASCII capital, and c otherwise.
func small(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
