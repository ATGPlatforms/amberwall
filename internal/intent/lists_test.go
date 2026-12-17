package intent

import (
	"slices"
	"strings"
	"testing"
)

// TestTheListsAreRouterOS7241s pins the two lists built into Amberwall (spec
// §2.3): RouterOS 7.24.1's 592 time zones and 199 countries, one value to a
// line as the router spells them. None is empty or has a space at an end, and
// no two differ only in case, so each is there once and Normalise's case fix
// finds at most one entry for any value.
func TestTheListsAreRouterOS7241s(t *testing.T) {
	for _, c := range []struct {
		name string
		list []string
		want int
		has  []string
	}{
		{"time zones", TimeZones(), 592, []string{"Europe/London", "UTC", "America/New_York", "manual"}},
		{"countries", Countries(), 199, []string{"United Kingdom", "Superchannel", "ETSI 5.5-5.7 Outdoor", "UK 5.8 fixed"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if len(c.list) != c.want {
				t.Errorf("%d %s, want %d", len(c.list), c.name, c.want)
			}
			folded := map[string]string{}
			for _, s := range c.list {
				if s == "" || strings.TrimSpace(s) != s {
					t.Errorf("%q is empty, or has a space at an end", s)
				}
				if was, ok := folded[strings.ToLower(s)]; ok {
					t.Errorf("%q and %q differ only in case", was, s)
				}
				folded[strings.ToLower(s)] = s
			}
			for _, s := range c.has {
				if !slices.Contains(c.list, s) {
					t.Errorf("%q is not on the list", s)
				}
			}
		})
	}
}

// TestIsTimeZoneAndIsCountryAreExact: a value is on a list only as the
// router spells it, case and spaces and all. Superchannel is on the router's
// list; the strict tier is what refuses it.
func TestIsTimeZoneAndIsCountryAreExact(t *testing.T) {
	for _, c := range []struct {
		name string
		is   func(string) bool
		in   string
		want bool
	}{
		{"a time zone", IsTimeZone, "Europe/London", true},
		{"UTC", IsTimeZone, "UTC", true},
		{"a time zone in lower case", IsTimeZone, "europe/london", false},
		{"a time zone with a space before it", IsTimeZone, " Europe/London", false},
		{"a city alone", IsTimeZone, "London", false},
		{"no time zone", IsTimeZone, "", false},
		{"a country is not a time zone", IsTimeZone, "United Kingdom", false},
		{"a country", IsCountry, "United Kingdom", true},
		{"Superchannel", IsCountry, "Superchannel", true},
		{"a country in lower case", IsCountry, "united kingdom", false},
		{"a country with a space after it", IsCountry, "United Kingdom ", false},
		{"a country's code", IsCountry, "GB", false},
		{"no country", IsCountry, "", false},
		{"a time zone is not a country", IsCountry, "Europe/London", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.is(c.in); got != c.want {
				t.Errorf("%q: %v, want %v", c.in, got, c.want)
			}
		})
	}
}

// TestTheListsAreTheCallersOwn: TimeZones and Countries hand out a copy, so a
// caller that sorts or edits what it was given cannot change the lists the
// strict tier reads.
func TestTheListsAreTheCallersOwn(t *testing.T) {
	for name, list := range map[string]func() []string{"TimeZones": TimeZones, "Countries": Countries} {
		got := list()
		was := got[0]
		got[0] = "Atlantis"
		if again := list()[0]; again != was {
			t.Errorf("%s: an edit to the slice it gave reached the list: the first entry is now %q", name, again)
		}
	}
}

// inCountry puts every radio of d in country.
func inCountry(d *Document, country string) {
	for band := range d.Wifi.Radios {
		setRadio(d, band, "country", country)
	}
}

// TestOneCountryForEveryRadio pins spec §2.3's one country for every radio
// (D17), a row per term. The radio that differs from the first radio with a
// country draws the problem, and its sentence names both countries. A radio
// with no country differs from nothing, whichever radio it is: it is told it
// needs one.
func TestOneCountryForEveryRadio(t *testing.T) {
	for _, c := range []struct {
		name, two, five string
		want            []string // "path: sentence"
	}{
		{"one country", "United Kingdom", "United Kingdom", nil},
		{"the 5 GHz radio in another", "United Kingdom", "Germany", []string{
			"wifi.radios[5g].country: The country of the 5 GHz radio, 'Germany', isn't the 2.4 GHz radio's, 'United Kingdom': a router is in one country, so every radio needs the same one."}},
		{"the 2.4 GHz radio in another", "Germany", "United Kingdom", []string{
			"wifi.radios[5g].country: The country of the 5 GHz radio, 'United Kingdom', isn't the 2.4 GHz radio's, 'Germany': a router is in one country, so every radio needs the same one."}},
		{"a country the router doesn't know", "UK", "United Kingdom", []string{
			"wifi.radios[5g].country: The country of the 5 GHz radio, 'United Kingdom', isn't the 2.4 GHz radio's, 'UK': a router is in one country, so every radio needs the same one."}},
		{"no country on the 5 GHz radio", "United Kingdom", "", nil},
		{"no country on the 2.4 GHz radio", "", "United Kingdom", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			setRadio(d, "2g", "country", c.two)
			setRadio(d, "5g", "country", c.five)
			var got []string
			for _, p := range Check(d) {
				if p.Rule == "country-differs" {
					got = append(got, p.Path+": "+p.Message)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("country-differs problems:\n\t%q\nwant\n\t%q", got, c.want)
			}
		})
	}
}

// TestCheckAcceptsEveryTimeZoneTheRouterKnows pins spec §2.3's "every one of
// the 592 is accepted". The screens offer the places and UTC; the strict
// tier accepts every time zone on the router's list, the ones the screens
// leave out as well: a zone with no area, like GB, EST5EDT or the router's
// own manual, Etc/, and the legacy areas.
func TestCheckAcceptsEveryTimeZoneTheRouterKnows(t *testing.T) {
	d := loadFixture(t)
	for _, z := range TimeZones() {
		d.Router.Timezone = z
		for _, p := range Check(d) {
			t.Errorf("the time zone %q is the router's, and refused: %s", z, p.Message)
		}
	}
}

// TestCheckAcceptsEveryCountryTheRouterKnowsButSuperchannel pins spec §2.3's
// "exactly one of the 199, minus Superchannel", set on every radio. The
// screens also hide the two regional settings, "ETSI 5.5-5.7 Outdoor" and
// "UK 5.8 fixed"; the strict tier accepts them, as it accepts every country
// on the router's list but Superchannel, which TestCheckRejects refuses.
func TestCheckAcceptsEveryCountryTheRouterKnowsButSuperchannel(t *testing.T) {
	d := loadFixture(t)
	for _, c := range Countries() {
		if c == "Superchannel" {
			continue
		}
		inCountry(d, c)
		for _, p := range Check(d) {
			t.Errorf("the country %q is the router's, and refused: %s", c, p.Message)
		}
	}
}
