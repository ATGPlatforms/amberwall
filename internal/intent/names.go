package intent

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// localNamePattern is how a local name is written: as a name like
// example.com, in which an underscore may also stand. The router adds a name
// with an underscore as an ordinary record, measured on CHR 7.24.1 while
// looking for a value RouterOS refuses (de9d621's chr-broken.yaml).
var localNamePattern = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// NormaliseDomain is a website as spec §2.2 normalises it, the one a rule
// names and the one the Protect screen puts on a list alike: the white space
// around it taken off, its letters A to Z made small, and one dot at its end
// taken off, the dot a name written in full may end with. Nothing else moves,
// because nothing else is certain. A letter outside A to Z stays as typed: a
// letter that only looks like one of them, such as the Kelvin sign for a K,
// would otherwise become another name. The dot stays when what it leaves
// ends in another dot or in white space, which a second pass would take
// too, so a normalised name is its own normalisation. A name that is only
// white space and a dot comes back empty; Normalise keeps such a website as
// it was (normaliseNames).
func NormaliseDomain(s string) string {
	s = lowerASCII(strings.TrimSpace(s))
	if rest := strings.TrimSuffix(s, "."); !strings.HasSuffix(rest, ".") && strings.TrimSpace(rest) == rest {
		return rest
	}
	return s
}

// lowerASCII is s with its letters A to Z made small (small, the value
// lists' own) and every other byte as it was, so the rules read a letter
// outside A to Z, and a byte that is not UTF-8, as typed. strings.ToLower
// would make the Kelvin sign a k, and a byte that is not UTF-8 the
// replacement character.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = small(c)
	}
	return string(b)
}

// normaliseNames is spec §2.2 for the names in a document. The website a
// rule names goes through NormaliseDomain, as the Protect screen's names do
// (applyDomainPatch), unless that would leave it empty: an empty website is a
// problem Validate refuses, so a stored rule that renders would stop
// rendering. A local name has its letters A to Z made small and nothing
// more, since a name is read without regard to case. Two local names that
// differ only in case become one name twice, which still renders; the strict
// tier refuses the second record (localNames), and Check names it for the
// attention card.
func normaliseNames(d *Document) {
	for i := range d.Rules {
		t := &d.Rules[i].Target
		if n := NormaliseDomain(t.Value); t.Type == "domain" && n != "" {
			t.Value = n
		}
	}
	for i := range d.DNS.LocalRecords {
		r := &d.DNS.LocalRecords[i]
		r.Name = lowerASCII(r.Name)
	}
}

// The first thing wrong with a name, as nameShape finds it.
const (
	nameFits = iota
	nameTooLong
	nameMisspelt
	namePartTooLong
)

// nameShape is the first thing wrong with s as a name written as pattern
// says: longer than 253 characters, the most a name can have; not written as
// pattern says; or with a part between its dots longer than 63 characters.
// These are Validate's checks of a name on the blocked or the allowed list
// (domain), in its order.
func nameShape(s string, pattern *regexp.Regexp) int {
	switch {
	case len(s) > 253:
		return nameTooLong
	case !pattern.MatchString(s):
		return nameMisspelt
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) > 63 {
			return namePartTooLong
		}
	}
	return nameFits
}

// ruleDomains holds spec §2.3's rule for the website a rule names: Validate's
// rule for a name on the blocked or the allowed list, read on the value as
// Load and every write normalise it (NormaliseDomain), and never a *. The
// sentence for a * names the switch that means what a * seems to, 'Everything
// under it too', and the website to name with it. A value Validate refuses,
// empty or with a space or a / in it, is Validate's problem, and no rule here
// repeats it.
func (v *validator) ruleDomains(d *Document) {
	for i, r := range d.Rules {
		s := r.Target.Value
		if r.Target.Type != "domain" || s == "" || strings.ContainsAny(s, " /") {
			continue
		}
		p := item("rules", r.Key, i) + ".target.value"
		name := called(r.Name, r.Key)
		if strings.Contains(s, "*") {
			site := strings.TrimPrefix(s, "*.")
			if nameShape(site, domainPattern) != nameFits {
				site = "example.com"
			}
			v.addf(p, "rule-domain-wildcard", s, "The rule '%s' must name a website without a *, not '%s': name the website itself, like %s, and tick 'Everything under it too'.", name, s, site)
			continue
		}
		switch nameShape(s, domainPattern) {
		case nameTooLong:
			v.addf(p, "rule-domain-too-long", s, "The website the rule '%s' names is longer than 253 characters, the most a name can have.", name)
		case nameMisspelt:
			v.addf(p, "rule-domain-format", s, "The rule '%s' must name a website like example.com, in the letters a to z, digits and hyphens with dots between the parts, not '%s'.", name, s)
		case namePartTooLong:
			v.addf(p, "rule-domain-label-too-long", s, "The website the rule '%s' names, '%s', has a part longer than 63 characters, the most a part between dots can have.", name, s)
		}
	}
}

// localNames holds spec §2.3's rule for a local name: a name like
// example.com, in which an underscore may also stand, and one record for
// each name. A record's key on the router is its name (render's dns.go), so a
// second record under a name takes the first one's place there. Load and
// every write make a local name small first (Normalise), and a name is read
// without regard to case, so two names that differ only in case are one name
// here too. The problem's value is both records' addresses, so a write that
// moves either, while both are there, brings a problem of its own. An empty
// name is Validate's problem.
func (v *validator) localNames(d *Document) {
	first := map[string]string{} // a name, made small → its first record's address
	for i, r := range d.DNS.LocalRecords {
		if r.Name == "" {
			continue
		}
		p := item("dns.localRecords", r.Name, i) + ".name"
		switch nameShape(r.Name, localNamePattern) {
		case nameTooLong:
			v.addf(p, "local-record-name-too-long", r.Name, "A local name is longer than 253 characters, the most a name can have.")
		case nameMisspelt:
			v.addf(p, "local-record-name-format", r.Name, "The local name '%s' must be written like nas.home, in the letters a to z, digits, hyphens and underscores with dots between the parts.", r.Name)
		case namePartTooLong:
			v.addf(p, "local-record-name-label-too-long", r.Name, "The local name '%s' has a part longer than 63 characters, the most a part between dots can have.", r.Name)
		}
		key := lowerASCII(r.Name)
		if was, ok := first[key]; ok {
			v.addf(p, "local-record-duplicate", was+" "+r.Address, "The local name '%s' is given twice, to %s and to %s: a name can point to only one address, so remove one.", r.Name, was, r.Address)
			continue
		}
		first[key] = r.Address
	}
}

// routerName holds spec §2.3's rule for the router's name: at most 64 bytes
// of UTF-8, as RouterOS counts them. The name becomes the common name of the
// router's certificate (render's system.go), and on the CHR both the name and
// the common name take 32 accented letters and refuse 33 (plan Task 23): 64
// plain letters, and fewer letters that take more than a byte. An empty name
// is Validate's problem. Nor does the name start or end with a space (Review
// Focus 5).
func (v *validator) routerName(d *Document) {
	id := d.Router.Identity
	if len(id) > 64 {
		v.addf("router.identity", "identity-too-long", id, "The router's name is too long: '%s'. Use a shorter name — the router takes 64 plain letters at most, and fewer if the name has accented letters or symbols.", id)
	}
	if spaceAtAnEnd(id) {
		v.addf("router.identity", "identity-space", id, "The router's name must not start or end with a space, not '%s'.", id)
	}
}

// passphrases holds spec §2.3's rule for a Wi-Fi password: printable ASCII,
// 802.11's rule, so Validate's 8 to 63 bytes are 8 to 63 characters. Nor does
// a password start or end with a space (Review Focus 5): nothing on a screen
// shows one there. No sentence shows the password.
func (v *validator) passphrases(d *Document) {
	for i, s := range d.Wifi.SSIDs {
		p := item("wifi.ssids", s.Key, i) + ".passphrase"
		name := called(s.Name, s.Key)
		if outsideASCII(s.Passphrase) {
			v.addf(p, "wifi-password-ascii", s.Passphrase, "The Wi-Fi password for '%s' must use only letters without accents, digits, spaces and symbols like ! or #: a device may not join a network whose password has anything else.", name)
		}
		if spaceAtAnEnd(s.Passphrase) {
			v.addf(p, "wifi-password-space", s.Passphrase, "The Wi-Fi password for '%s' must not start or end with a space.", name)
		}
	}
}

// outsideASCII reports whether s holds a character printable ASCII does not:
// one after ~ that is not a control character, which the every-string rule
// refuses on its own. A byte that is not UTF-8 is that rule's too; the
// replacement character itself, typed, is outside ASCII.
func outsideASCII(s string) bool {
	for i, r := range s {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				continue
			}
		}
		if r > '~' && !control(r) {
			return true
		}
	}
	return false
}

// spaceAtAnEnd reports whether s starts or ends with white space that is not
// a control character, which the every-string rule refuses on its own: a
// space, or a space of another kind, such as the no-break space.
func spaceAtAnEnd(s string) bool {
	first, _ := utf8.DecodeRuneInString(s)
	last, _ := utf8.DecodeLastRuneInString(s)
	return spaceChar(first) || spaceChar(last)
}

// spaceChar reports whether r is white space and not a control character.
func spaceChar(r rune) bool { return unicode.IsSpace(r) && !control(r) }
