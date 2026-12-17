package intent

import (
	_ "embed"
	"maps"
	"slices"
	"strings"
)

// The value lists are RouterOS 7.24.1's own (spec §2.3): every time zone the
// router's clock takes, and every country a Wi-Fi configuration takes, one to
// a line, as the router's completion listed them. They are built into
// Amberwall, so the strict tier asks no router and stays pure. A newer
// RouterOS may add some or drop some.

//go:embed lists/routeros-7.24.1-time-zones.txt
var timeZoneList string

//go:embed lists/routeros-7.24.1-wifi-countries.txt
var countryList string

var (
	timeZones = lines(timeZoneList)
	countries = lines(countryList)
)

// superchannel is on the router's country list, and is not a country. It is
// never right for a home, so the strict tier refuses it (D2).
const superchannel = "Superchannel"

// lines is a list file's entries: one to a line, and a line break at the end.
func lines(list string) []string {
	return strings.Split(strings.TrimSuffix(list, "\n"), "\n")
}

// TimeZones is every time zone RouterOS 7.24.1 knows, 592, in its own order.
// The slice is the caller's own.
func TimeZones() []string { return slices.Clone(timeZones) }

// Countries is every country RouterOS 7.24.1 knows for Wi-Fi, 199, in its
// own order and spelt its own way ("Czech", "Viet Nam"). Three are not
// countries: Superchannel, which the strict tier refuses, and two regional
// settings, "ETSI 5.5-5.7 Outdoor" and "UK 5.8 fixed", which it accepts. The
// slice is the caller's own.
func Countries() []string { return slices.Clone(countries) }

// IsTimeZone reports whether s is one of TimeZones exactly, case and all.
func IsTimeZone(s string) bool { return slices.Contains(timeZones, s) }

// IsCountry reports whether s is one of Countries exactly, case and all.
// Superchannel is one.
func IsCountry(s string) bool { return slices.Contains(countries, s) }

// timeZone is spec §2.3's time zone rule: one of the router's own, exactly.
// Load and every write fix the case first (Normalise), so a household is
// refused only a value that no entry matches.
func (v *validator) timeZone(d *Document) {
	switch tz := d.Router.Timezone; {
	case tz == "":
		v.addf("router.timezone", "time-zone-required", "", "The router needs a time zone, like Europe/London.")
	case !IsTimeZone(tz):
		v.addf("router.timezone", "time-zone-unknown", tz, "The time zone '%s' isn't one the router knows: use a name from its list, like Europe/London, or UTC.", tz)
	}
}

// country is spec §2.3's country rule, radio by radio in band order: one of
// the router's own countries, exactly, but never Superchannel (D2); and one
// country for every radio (D17), since a router is in one country. A radio
// whose country is not the first country found draws the problem, and its
// value is both countries, so a write that moves either radio to a third
// country brings a problem of its own. A radio with no country is told it
// needs one, and differs from nothing.
func (v *validator) country(d *Document) {
	first, firstBand := "", ""
	for _, band := range slices.Sorted(maps.Keys(d.Wifi.Radios)) {
		c := d.Wifi.Radios[band].Country
		p := "wifi.radios[" + band + "].country"
		switch {
		case c == "":
			v.addf(p, "country-required", "", "The %s radio needs the country the router is in, like United Kingdom.", bandName(band))
			continue
		case c == superchannel:
			v.addf(p, "country-superchannel", c, "The country of the %s radio is Superchannel, which isn't a country: use the one the router is in, like United Kingdom.", bandName(band))
		case !IsCountry(c):
			v.addf(p, "country-unknown", c, "The country of the %s radio, '%s', isn't one the router knows: use a name from its list, like United Kingdom.", bandName(band), c)
		}
		if firstBand == "" {
			first, firstBand = c, band
		} else if c != first {
			v.addf(p, "country-differs", first+"/"+c, "The country of the %s radio, '%s', isn't the %s radio's, '%s': a router is in one country, so every radio needs the same one.", bandName(band), c, bandName(firstBand), first)
		}
	}
}
