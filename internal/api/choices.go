package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// intentChoices is GET /api/v1/intent/choices's answer: what the screens'
// selects offer (spec §2.3, §2.8). The time zones and the countries are each
// a subset of RouterOS's own list. The channels and the widths are, band by
// band, the strict tier's own lists (PW-51), so the wizard and the Network
// screen offer no channel or width the server would refuse. ExtraChannels is
// the centres a country adds to a band, country by country (A3), which a
// screen offers a radio in that country after the band's own. ChannelWidths
// is the widths a country allows on a channel that can't take all of its
// band's, country by country, band by band and channel by channel, which a
// screen offers a radio on that channel in that country in place of the
// band's. Every value in the answer is one the strict tier accepts. A
// document can hold a value that is not offered: the strict tier accepts
// every time zone and all but one country, and refuses a channel or a width
// only when a write brings it in. A screen shows such a value as it is.
type intentChoices struct {
	TimeZones []string            `json:"timeZones"`
	Countries []string            `json:"countries"`
	Channels  map[string][]int    `json:"channels"`
	Widths    map[string][]string `json:"widths"`

	ExtraChannels map[string]map[string][]int            `json:"extraChannels"`
	ChannelWidths map[string]map[string]map[int][]string `json:"channelWidths"`
}

// radioBands are the bands a radio can be on (Validate's radio-band rule),
// and the keys of the channels and the widths offered.
var radioBands = []string{"2g", "5g"}

// hiddenCountries are on the router's list and are not offered (D2):
// Superchannel, which is not a country and which the strict tier refuses,
// and two regional settings, right for a few installations and not for a
// home, which it accepts.
var hiddenCountries = []string{"ETSI 5.5-5.7 Outdoor", "Superchannel", "UK 5.8 fixed"}

// aliasAreas are the legacy areas of the time-zone list. Each of their zones
// is another name for a place the list also has, such as US/Eastern for
// America/New_York (D3).
var aliasAreas = []string{"Brazil", "Canada", "Chile", "Mexico", "US"}

// offeredTimeZones is every time zone that is a place, Area/City, and UTC
// (D3). It leaves out a zone with no area, such as GB, EST5EDT or the
// router's own manual; Etc/, the fixed offsets; and the legacy areas.
func offeredTimeZones() []string {
	var out []string
	for _, z := range intent.TimeZones() {
		area, _, place := strings.Cut(z, "/")
		if z == "UTC" || place && area != "Etc" && !slices.Contains(aliasAreas, area) {
			out = append(out, z)
		}
	}
	return out
}

// offeredCountries is every country on the router's list but the three it
// does not offer.
func offeredCountries() []string {
	return slices.DeleteFunc(intent.Countries(), func(c string) bool { return slices.Contains(hiddenCountries, c) })
}

// offeredChannels is each band's channel centres in MHz, every one a radio
// may be set to in every country.
func offeredChannels() map[string][]int {
	out := map[string][]int{}
	for _, band := range radioBands {
		out[band] = intent.Channels(band)
	}
	return out
}

// offeredWidths is each band's channel widths, every one a channel takes
// unless its country limits it.
func offeredWidths() map[string][]string {
	out := map[string][]string{}
	for _, band := range radioBands {
		out[band] = intent.Widths(band)
	}
	return out
}

// handleIntentChoices answers what the wizard's and the Network screen's
// selects offer. It reads nothing: the lists are built in.
func (s *Server) handleIntentChoices(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, intentChoices{
		TimeZones: offeredTimeZones(), Countries: offeredCountries(),
		Channels: offeredChannels(), Widths: offeredWidths(), ExtraChannels: intent.ExtraChannels(),
		ChannelWidths: intent.ChannelWidths(),
	})
}
