package intent

import (
	"bytes"
	"strings"
	"testing"
)

// ruleWebsite points the fixture's first rule, 'No TikTok for kids', at a
// website.
func ruleWebsite(value string) func(d *Document) {
	return func(d *Document) { d.Rules[0].Target = Target{Type: "domain", Value: value, IncludeSubdomains: true} }
}

// telnetPorts points the fixture's port rule, 'No telnet anywhere', which
// names port 23 over tcp, at other ports.
func telnetPorts(value string) func(d *Document) {
	return func(d *Document) { d.Rules[1].Target.Value = value }
}

// localName renames the fixture's one local record, which points to
// 192.168.88.10.
func localName(name string) func(d *Document) {
	return func(d *Document) { d.DNS.LocalRecords[0].Name = name }
}

// secondRecord gives the fixture a second local record after its first,
// nas.home at 192.168.88.10.
func secondRecord(name, address string) func(d *Document) {
	return func(d *Document) {
		d.DNS.LocalRecords = append(d.DNS.LocalRecords, LocalRecord{Name: name, Address: address})
	}
}

// nameOfLength is a name of n characters: parts of 63 a's, and a last part
// of what is left. n is not a multiple of 64, which would end it in a dot.
func nameOfLength(n int) string {
	return strings.Repeat(strings.Repeat("a", 63)+".", n/64) + strings.Repeat("a", n%64)
}

// domainNormalisations is spec §2.2's table for a website, the one a rule
// names and the one the Protect screen puts on a list: what NormaliseDomain
// rewrites, and what it must leave alone. Review Focus 5's spaces around a
// website are rewritten here, not refused. What it leaves alone is the strict
// tier's to refuse.
var domainNormalisations = []struct{ name, in, want string }{
	{"capitals", "TikTok.COM", "tiktok.com"},
	{"A and Z, the first and the last capital", "AZ.EXAMPLE", "az.example"},
	{"a dot at its end", "tiktok.com.", "tiktok.com"},
	{"a space before it", " tiktok.com", "tiktok.com"},
	{"a space after it", "tiktok.com ", "tiktok.com"},
	{"a tab after it, as a paste leaves one", "tiktok.com\t", "tiktok.com"},
	{"all of them", " TikTok.COM. ", "tiktok.com"},
	{"capitals A to Z only", "CAFÉ.example", "cafÉ.example"},
	{"a * and capitals", "*.TikTok.com", "*.tiktok.com"},
	{"a dot alone", ".", ""},
	{"spaces alone", "   ", ""},

	// Left alone.
	{"a website as it is saved", "tiktok.com", "tiktok.com"},
	{"two dots at its end", "tiktok.com..", "tiktok.com.."},
	{"a space before the dot at its end", "tiktok.com .", "tiktok.com ."},
	{"a dot at its start", ".tiktok.com", ".tiktok.com"},
	{"a Kelvin sign, which only looks like a K", "Kids.example", "Kids.example"},
	{"a dotted capital I", "İnstagram.com", "İnstagram.com"},
	{"a byte that is not UTF-8", "tik\xfftok.com", "tik\xfftok.com"},
}

// TestNormaliseDomain: NormaliseDomain gives each row's value, and a value it
// gives is its own normalisation.
func TestNormaliseDomain(t *testing.T) {
	for _, c := range domainNormalisations {
		t.Run(c.name, func(t *testing.T) {
			if got := NormaliseDomain(c.in); got != c.want {
				t.Errorf("NormaliseDomain(%q) = %q, want %q", c.in, got, c.want)
			}
			if again := NormaliseDomain(c.want); again != c.want {
				t.Errorf("NormaliseDomain(%q) = %q: a normalised name is not its own normalisation", c.want, again)
			}
		})
	}
}

// nameNormalisations is spec §2.2's table for the names in a document. A
// rule's website goes through NormaliseDomain; a local name has its letters
// A to Z made small, and nothing more. kind is the rule's target type, or
// "local" for the local record's name. Left alone: a value of another kind,
// a website NormaliseDomain would leave empty, which Validate would refuse
// (so a stored document that renders would stop rendering), and a local
// name's spaces and dots.
var nameNormalisations = []struct{ name, kind, in, want string }{
	{"a rule's website in capitals with a dot at its end", "domain", "TikTok.COM.", "tiktok.com"},
	{"a rule's website with a space before it", "domain", " tiktok.com", "tiktok.com"},
	{"a rule's website with a space after it", "domain", "tiktok.com ", "tiktok.com"},
	{"a local name in capitals", "local", "NAS.Home", "nas.home"},
	{"a local name's capitals A to Z only", "local", "CAFÉ.home", "cafÉ.home"},

	// Left alone.
	{"a rule's website that is a dot alone", "domain", ".", "."},
	{"a rule's website that is a no-break space alone", "domain", " ", " "},
	{"a rule's address with a space before it", "ip", " 203.0.113.7", " 203.0.113.7"},
	{"a rule's list in capitals", "list", "Kids", "Kids"},
	{"a local name with a space before it", "local", " nas.home", " nas.home"},
	{"a local name with a dot at its end", "local", "nas.home.", "nas.home."},
	{"a local name with a Kelvin sign", "local", "Kids.home", "Kids.home"},
}

// setName puts value where kind says: the first rule's target, of that type,
// or the one local record's name.
func setName(d *Document, kind, value string) {
	if kind == "local" {
		d.DNS.LocalRecords[0].Name = value
		return
	}
	d.Rules[0].Target = Target{Type: kind, Value: value}
}

// TestNormaliseNames: Normalise rewrites the one value the row names, to
// exactly the row's value, and nothing else in the document.
func TestNormaliseNames(t *testing.T) {
	for _, c := range nameNormalisations {
		t.Run(c.name, func(t *testing.T) {
			d, want := loadFixture(t), loadFixture(t)
			setName(d, c.kind, c.in)
			setName(want, c.kind, c.want)
			Normalise(d)
			got, err := d.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			w, err := want.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, w) {
				t.Errorf("%s %q: Normalise made the document\n%s\nwant\n%s", c.kind, c.in, got, w)
			}
		})
	}
}

// TestNormalisingNamesIsIdempotent: a document whose names are normalised is
// its own normalisation (spec §2.2, §6.2).
func TestNormalisingNamesIsIdempotent(t *testing.T) {
	for _, c := range nameNormalisations {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			setName(d, c.kind, c.in)
			Normalise(d)
			once, err := d.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			Normalise(d)
			twice, err := d.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(once, twice) {
				t.Errorf("%s %q: normalising twice gives\n%s\nonce gives\n%s", c.kind, c.in, twice, once)
			}
		})
	}
}

// TestLoadNormalisesNames: a stored document's names are read normalised.
func TestLoadNormalisesNames(t *testing.T) {
	d := loadFixture(t)
	d.Rules[0].Target.Value = "TikTok.COM."
	d.DNS.LocalRecords[0].Name = "NAS.Home"
	data, err := d.YAML()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Rules[0].Target.Value; got != "tiktok.com" {
		t.Errorf("the rule's website loads as %q, want tiktok.com", got)
	}
	if got := loaded.DNS.LocalRecords[0].Name; got != "nas.home" {
		t.Errorf("the local name loads as %q, want nas.home", got)
	}
}

// TestCheckAcceptsTheNamesTheRulesTake is the side of each rule a household
// lives on, at its limits: 253 characters, a part of 63, 64 bytes for the
// router's name, as RouterOS counts them, every kind of printable ASCII in a
// password, and ports written plainly.
func TestCheckAcceptsTheNamesTheRulesTake(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(d *Document)
	}{
		{"a website with a hyphen", ruleWebsite("kids-video.example")},
		{"a website in punycode", ruleWebsite("xn--bcher-kva.example")},
		{"a rule naming two ports, which is not a website", telnetPorts("80,443")},
		{"a rule's ports, plain, with a range among them", telnetPorts("22,80,8000-8080,65535")},
		{"a website of digits alone, which is not a port", ruleWebsite("080")},
		{"a website of 253 characters", ruleWebsite(nameOfLength(253))},
		{"a website with a part of 63 characters", ruleWebsite(strings.Repeat("a", 63) + ".com")},
		{"a local name with underscores", localName("_ipp._tcp.home")},
		{"a local name of one part", localName("nas")},
		{"a local name of 253 characters", localName(nameOfLength(253))},
		{"a local name with a part of 63 characters", localName(strings.Repeat("n", 63) + ".home")},
		{"a record for each of two names", secondRecord("printer.home", "192.168.88.20")},
		{"a router's name of 64 plain letters", func(d *Document) { d.Router.Identity = strings.Repeat("a", 64) }},
		{"a router's name of 32 accented letters, 64 bytes", func(d *Document) { d.Router.Identity = strings.Repeat("é", 32) }},
		{"a router's name of 16 emoji, 64 bytes", func(d *Document) { d.Router.Identity = strings.Repeat("🏠", 16) }},
		{"a router's name with a space inside it", func(d *Document) { d.Router.Identity = "home router" }},
		{"a Wi-Fi password with a space, a ! and a ~ inside it", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "Pa ss!word~42" }},
		{"a Wi-Fi password of 8 characters", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = "8letters" }},
		{"a Wi-Fi password of 63 characters", func(d *Document) { d.Wifi.SSIDs[0].Passphrase = strings.Repeat("p", 63) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.set(d)
			if problems := Check(d); len(problems) > 0 {
				t.Errorf("Check refuses it:%s", describeQuoted(problems))
			}
		})
	}
}

// TestARefusalIsNotSaidTwice: the rules here leave to Validate, and to the
// every-string rule, what those refuse already, so a household reads one
// sentence for one mistake. Each row gives every rule Check raises at the
// value's path, in order.
func TestARefusalIsNotSaidTwice(t *testing.T) {
	password := func(s string) func(d *Document) {
		return func(d *Document) { d.Wifi.SSIDs[0].Passphrase = s }
	}
	const site, pw = "rules[no-tiktok-kids].target.value", "wifi.ssids[home].passphrase"
	const ports = "rules[no-telnet].target.value"
	for _, c := range []struct {
		name, path string
		set        func(d *Document)
		rules      []string
	}{
		{"a rule with no website", site, ruleWebsite(""), []string{"rule-domain"}},
		{"a rule's website with a space inside it", site, ruleWebsite("tik tok.com"), []string{"rule-domain"}},
		{"a rule's website with a /", site, ruleWebsite("tiktok.com/foryou"), []string{"rule-domain"}},
		{"two local records with no name", "dns.localRecords[#1].name", func(d *Document) {
			d.DNS.LocalRecords = []LocalRecord{{Address: "192.168.88.10"}, {Address: "192.168.88.11"}}
		}, []string{"local-record-name-required"}},
		{"a router's name with a tab at its end", "router.identity", func(d *Document) { d.Router.Identity = "home-router\t" }, []string{"text-control"}},
		{"a Wi-Fi password with a delete character", pw, password("correct horse\x7fbattery"), []string{"text-control"}},
		{"a Wi-Fi password with a C1 character", pw, password("correct horse\u0085battery"), []string{"text-control"}},
		{"a Wi-Fi password that is not UTF-8", pw, password("correct horse\xffbattery"), []string{"text-utf8"}},
		{"no Wi-Fi password", pw, password(""), []string{"wifi-password-length"}},
		{"a Wi-Fi password of 7 characters", pw, password("7letter"), []string{"wifi-password-length"}},
		{"a Wi-Fi password of 64 characters", pw, password(strings.Repeat("p", 64)), []string{"wifi-password-length"}},
		// Validate's rule for ports is looser, and it stays: what it accepts
		// is this task's to refuse, and what it refuses is its alone.
		{"a rule's port with a plus sign", ports, telnetPorts("+80"), []string{"rule-ports-form"}},
		{"a rule's range written high to low", ports, telnetPorts("8080-8000"), []string{"rule-ports"}},
		{"a rule's port 0", ports, telnetPorts("0"), []string{"rule-ports"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			c.set(d)
			var got []string
			for _, p := range Check(d) {
				if p.Path == c.path {
					got = append(got, p.Rule)
				}
			}
			if strings.Join(got, " ") != strings.Join(c.rules, " ") {
				t.Errorf("Check raises %q at %s, want %q", got, c.path, c.rules)
			}
		})
	}
}

// TestThreeRecordsUnderOneNameAreEachTheFirstsDuplicate: every record after
// the first under a name is a problem of its own, and each names the first
// record's address, so its value moves only when it or the first moves.
func TestThreeRecordsUnderOneNameAreEachTheFirstsDuplicate(t *testing.T) {
	d := loadFixture(t)
	secondRecord("nas.home", "192.168.88.11")(d)
	secondRecord("nas.home", "192.168.88.12")(d)
	var got []string
	for _, p := range Check(d) {
		if p.Rule == "local-record-duplicate" {
			got = append(got, p.Message)
		}
	}
	want := []string{
		"The local name 'nas.home' is given twice, to 192.168.88.10 and to 192.168.88.11: a name can point to only one address, so remove one.",
		"The local name 'nas.home' is given twice, to 192.168.88.10 and to 192.168.88.12: a name can point to only one address, so remove one.",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("Check says\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestTwoLocalNamesThatDifferOnlyInCase is Review Focus 1 in intent: a
// document stored with "NAS.home" and "nas.home" loads as two records under
// one name. Validate passes it, so it still renders (render's
// TestALocalNameLoadsLowerCasedAndRendersUnderItsNewKey says how), and Check
// names the second record, which is what the attention card lists. A write
// beside the two is saved, and one that moves either is asked to remove one
// (changeCases).
func TestTwoLocalNamesThatDifferOnlyInCase(t *testing.T) {
	stored := loadFixture(t)
	stored.DNS.LocalRecords = []LocalRecord{{Name: "NAS.home", Address: "192.168.88.10"}, {Name: "nas.home", Address: "192.168.88.11"}}
	data, err := stored.YAML()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Load(data)
	if err != nil {
		t.Fatalf("the stored document no longer loads: %v", err)
	}
	if a, b := doc.DNS.LocalRecords[0].Name, doc.DNS.LocalRecords[1].Name; a != "nas.home" || b != "nas.home" {
		t.Fatalf("the names load as %q and %q, want nas.home twice", a, b)
	}
	if problems := Validate(doc); len(problems) > 0 {
		t.Fatalf("the stored document no longer validates, so it no longer renders:%s", describeQuoted(problems))
	}
	const path, rule = "dns.localRecords[nas.home].name", "local-record-duplicate"
	const message = "The local name 'nas.home' is given twice, to 192.168.88.10 and to 192.168.88.11: a name can point to only one address, so remove one."
	for _, p := range Check(doc) {
		if p.Path == path && p.Rule == rule {
			if p.Message != message {
				t.Errorf("Check says %q, want %q", p.Message, message)
			}
			return
		}
	}
	t.Errorf("Check does not name the second record: no %s problem at %s", rule, path)
}
