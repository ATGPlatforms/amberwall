package intent

import (
	"bytes"
	"strings"
	"testing"
)

// radioNormalisations is spec §2.2's table for a radio: what Normalise
// rewrites, and the values it must leave alone. A value whose meaning is not
// certain is the strict tier's to refuse, never Normalise's to guess.
var radioNormalisations = []struct {
	name, field, in, want string // field is "channel" or "txPower"
}{
	{"no channel is automatic", "channel", "", "auto"},
	{"no power is automatic", "txPower", "", "auto"},
	{"a fractional power keeps its whole part", "txPower", "17.5", "17"},
	{"a fraction of a unit", "txPower", "0.5", "0"},
	{"a fraction at the top of the range", "txPower", "40.9", "40"},
	{"a zero fraction", "txPower", "17.0", "17"},
	{"a fraction of two digits", "txPower", "17.25", "17"},

	// Left alone.
	{"an automatic channel", "channel", "auto", "auto"},
	{"a fixed channel", "channel", "2437", "2437"},
	{"a bare channel number", "channel", "6", "6"},
	{"a channel with a capital", "channel", "Auto", "Auto"},
	{"a channel that is a space", "channel", " ", " "},
	{"automatic power", "txPower", "auto", "auto"},
	{"a whole power", "txPower", "17", "17"},
	{"no power at all", "txPower", "0", "0"},
	{"a power with a capital", "txPower", "Auto", "Auto"},
	{"a negative fraction", "txPower", "-1.5", "-1.5"},
	{"a fraction with no whole part", "txPower", ".5", ".5"},
	{"a point with no fraction", "txPower", "17.", "17."},
	{"a fraction with a leading zero", "txPower", "017.5", "017.5"},
	{"two points", "txPower", "17.5.1", "17.5.1"},
	{"a comma for a point", "txPower", "17,5", "17,5"},
	{"a space before", "txPower", " 17.5", " 17.5"},
	{"a space after", "txPower", "17.5 ", "17.5 "},
	{"a unit", "txPower", "17.5dBm", "17.5dBm"},
	{"an exponent", "txPower", "1e1", "1e1"},
}

// setRadio sets field on the radio for band.
func setRadio(d *Document, band, field, value string) {
	d.Wifi.Radios[band] = withField(d.Wifi.Radios[band], field, value)
}

// withField is r with field, "channel", "txPower", "country" or
// "channelWidth", set to value. A field it does not know is a mistake in a
// table, not a row.
func withField(r Radio, field, value string) Radio {
	switch field {
	case "channel":
		r.Channel = value
	case "txPower":
		r.TxPower = value
	case "country":
		r.Country = value
	case "channelWidth":
		r.ChannelWidth = value
	default:
		panic("withField: no field " + field)
	}
	return r
}

// TestNormaliseARadio: Normalise rewrites the one field the row names, to
// exactly the row's value, and leaves the rest of the radio as it was.
func TestNormaliseARadio(t *testing.T) {
	for _, c := range radioNormalisations {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			setRadio(d, "5g", c.field, c.in)
			want := withField(d.Wifi.Radios["5g"], c.field, c.want)
			Normalise(d)
			if got := d.Wifi.Radios["5g"]; got != want {
				t.Errorf("%s %q: Normalise made the radio %+v, want %+v", c.field, c.in, got, want)
			}
		})
	}
}

// TestNormaliseIsIdempotent: a normalised document is its own normalisation
// (spec §2.2, §6.2). The pause and resume path relies on it: it loads the
// canonical JSON of a document it loaded, and compares the two to learn
// whether anything changed (reconcile/manager_pause.go).
func TestNormaliseIsIdempotent(t *testing.T) {
	for _, c := range radioNormalisations {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			setRadio(d, "2g", c.field, c.in)
			setRadio(d, "5g", c.field, c.in)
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
				t.Errorf("%s %q: normalising twice gives\n%s\nonce gives\n%s", c.field, c.in, twice, once)
			}
		})
	}
}

// TestLoadNormalises: Load normalises every document it reads, after migrate
// (spec §2.2), so a stored version is read in the one form the rules and the
// renderer expect.
func TestLoadNormalises(t *testing.T) {
	d := loadFixture(t)
	setRadio(d, "2g", "channel", "")
	setRadio(d, "2g", "txPower", "")
	setRadio(d, "5g", "txPower", "17.5")
	data, err := d.YAML()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ band, got, want string }{
		{"2g channel", loaded.Wifi.Radios["2g"].Channel, "auto"},
		{"2g power", loaded.Wifi.Radios["2g"].TxPower, "auto"},
		{"5g power", loaded.Wifi.Radios["5g"].TxPower, "17"},
	} {
		if c.got != c.want {
			t.Errorf("the %s loads as %q, want %q", c.band, c.got, c.want)
		}
	}
}

// TestLoadWritesALeaseTimeAsRouterOSStoresIt: Load writes each network's
// lease time as RouterOS stores it, so 24h loads as 1d, and loading what it
// saves changes nothing more. A lease time the rules refuse loads as it was
// typed, and the refusal quotes it.
func TestLoadWritesALeaseTimeAsRouterOSStoresIt(t *testing.T) {
	d := loadFixture(t)
	d.Networks[0].DHCP.LeaseTime = "24h"
	guestLease("90m")(d)
	data, err := d.YAML()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	if main, guest := loaded.Networks[0].DHCP.LeaseTime, loaded.Networks[1].DHCP.LeaseTime; main != "1d" || guest != "1h30m" {
		t.Errorf("24h and 90m load as %q and %q, want 1d and 1h30m", main, guest)
	}
	once, err := loaded.YAML()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Load(once)
	if err != nil {
		t.Fatal(err)
	}
	twice, err := again.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(once, twice) {
		t.Errorf("loading its own document again gives\n%s\nonce gives\n%s", twice, once)
	}

	for _, c := range []struct{ lease, rule string }{{"0s", "lease-time-zero"}, {"53w", "lease-time-too-long"}} {
		t.Run(c.lease, func(t *testing.T) {
			d := loadFixture(t)
			guestLease(c.lease)(d)
			data, err := d.YAML()
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(data)
			if err != nil {
				t.Fatal(err)
			}
			if got := loaded.Networks[1].DHCP.LeaseTime; got != c.lease {
				t.Errorf("%s loads as %q", c.lease, got)
			}
			var got []Problem
			for _, p := range Check(loaded) {
				if p.Path == "networks[guest].dhcp.leaseTime" {
					got = append(got, p)
				}
			}
			if len(got) != 1 || got[0].Rule != c.rule || !strings.Contains(got[0].Message, "not '"+c.lease+"'") {
				t.Errorf("Check on a loaded %s: %v, want one %s quoting '%s'", c.lease, got, c.rule, c.lease)
			}
		})
	}
}

// caseNormalisations is spec §2.2's case fix: a time zone or a country that
// matches exactly one entry of RouterOS's list without regard to case takes
// the list's spelling. Anything else is left as typed, for the strict tier to
// refuse: a space is not a case, and neither is a letter that only looks like
// one of the list's.
var caseNormalisations = []struct {
	name, field, in, want string // field is "timezone" or "country"
}{
	{"a time zone in lower case", "timezone", "europe/london", "Europe/London"},
	{"a time zone in capitals", "timezone", "EUROPE/LONDON", "Europe/London"},
	{"UTC in lower case", "timezone", "utc", "UTC"},
	{"a country in lower case", "country", "united kingdom", "United Kingdom"},
	{"a country in capitals", "country", "UNITED KINGDOM", "United Kingdom"},
	{"a country with a small word", "country", "Bosnia And Herzegovina", "Bosnia and Herzegovina"},
	{"Superchannel, which the strict tier refuses", "country", "superchannel", "Superchannel"},

	// Left alone.
	{"a time zone as the router spells it", "timezone", "Europe/London", "Europe/London"},
	{"a space before a time zone", "timezone", " europe/london", " europe/london"},
	{"a space after a time zone", "timezone", "Europe/London ", "Europe/London "},
	{"a city alone", "timezone", "london", "london"},
	{"no time zone", "timezone", "", ""},
	{"a country as the router spells it", "country", "United Kingdom", "United Kingdom"},
	{"a space before a country", "country", " united kingdom", " united kingdom"},
	{"a space after a country", "country", "United Kingdom ", "United Kingdom "},
	{"a country's code", "country", "gb", "gb"},
	{"a letter that only looks like a K", "country", "United \u212Aingdom", "United \u212Aingdom"},
	{"no country", "country", "", ""},
}

// setCase sets field on d: "timezone" is the router's time zone, and
// "country" the country of every radio.
func setCase(d *Document, field, value string) {
	switch field {
	case "timezone":
		d.Router.Timezone = value
	case "country":
		inCountry(d, value)
	default:
		panic("setCase: no field " + field)
	}
}

// TestNormaliseACountryOrATimeZone: Normalise gives the row's field exactly
// the row's value, and moves nothing else in the document.
func TestNormaliseACountryOrATimeZone(t *testing.T) {
	for _, c := range caseNormalisations {
		t.Run(c.name, func(t *testing.T) {
			d, want := loadFixture(t), loadFixture(t)
			setCase(d, c.field, c.in)
			setCase(want, c.field, c.want)
			Normalise(d)
			got := []string{d.Router.Timezone}
			for _, band := range []string{"2g", "5g"} {
				got = append(got, d.Wifi.Radios[band].Country)
			}
			if c.field == "timezone" && got[0] != c.want || c.field == "country" && (got[1] != c.want || got[2] != c.want) {
				t.Fatalf("%s %+q: the time zone and the two countries are %+q, want %+q", c.field, c.in, got, c.want)
			}
			gotJSON, err := d.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			wantJSON, err := want.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotJSON, wantJSON) {
				t.Errorf("%s %+q: Normalise moved something else in the document", c.field, c.in)
			}
		})
	}
}

// TestTheCaseFixIsIdempotent: a document normalised once is its own
// normalisation (spec §2.2, §6.2), for every row of the case fix.
func TestTheCaseFixIsIdempotent(t *testing.T) {
	for _, c := range caseNormalisations {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			setCase(d, c.field, c.in)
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
				t.Errorf("%s %+q: normalising twice gives\n%s\nonce gives\n%s", c.field, c.in, twice, once)
			}
		})
	}
}

// TestTheCaseFixNeedsExactlyOneEntry: RouterOS's lists have no two entries
// that differ only in case (TestTheListsAreRouterOS7241s), so the "exactly
// one" of spec §2.2 is pinned on lists made for the purpose.
func TestTheCaseFixNeedsExactlyOneEntry(t *testing.T) {
	for _, c := range []struct {
		name, in string
		list     []string
		want     string
	}{
		{"one entry", "foo", []string{"Bar", "Foo"}, "Foo"},
		{"two entries", "foo", []string{"FOO", "Foo"}, "foo"},
		{"an exact entry beside another", "Foo", []string{"FOO", "Foo"}, "Foo"},
		{"no entry", "baz", []string{"Bar", "Foo"}, "baz"},
		{"no list", "foo", nil, "foo"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := caseFixed(c.in, c.list); got != c.want {
				t.Errorf("caseFixed(%q, %q) = %q, want %q", c.in, c.list, got, c.want)
			}
		})
	}
}
