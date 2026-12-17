package intent

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The radio grammar (spec §2.3): what a radio's channel width, channel and
// transmit power may be, band by band. The renderer sends each one to the
// router as the document holds it (render/wifi.go), so the strict tier is
// what refuses a value the radio can't use.

// channels is the channel centres a radio on each band may be set to in every
// country, in MHz: the centre of a 20 MHz channel. 2.4 GHz is channels 1 to
// 13, from 2412 to 2472 in steps of 5. 5 GHz is the renderer's own list,
// base5GHz (render/wifi.go): channels 36–64, 100–144 and 149–165. A render
// test keeps the two 5 GHz lists the same. A country may add its own
// (extraChannels).
var channels = map[string][]int{
	"2g": {2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472},
	"5g": {5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320,
		5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700, 5720,
		5745, 5765, 5785, 5805, 5825},
}

// extraChannels is what a country adds to a band's channels: centres its
// radio may be set to by hand beyond the band's own, and the band's choices
// in words with them. The United Kingdom's two are the hAP ax3's, as the
// bench measured them (2026-09-27, A3): under "United Kingdom" the radio lists
// 5845 and 5865 MHz beside the 25 above. Only the United Kingdom was
// measured. The renderer's automatic list is base5GHz alone (render/wifi.go's
// auto5GHz), so an extra centre is never chosen for a household.
var extraChannels = map[string]map[string]countryChannels{
	"United Kingdom": {"5g": {
		centres: []int{5845, 5865},
		choices: "from 5180 to 5320, 5500 to 5720 or 5745 to 5865 MHz, in steps of 20",
	}},
}

// countryChannels is one country's extra centres on one band, and that
// band's choices in words with them.
type countryChannels struct {
	centres []int
	choices string
}

// channelZero is where each band's channel numbers count from: channel n is
// channelZero + 5n MHz, so channel 6 is 2437 and channel 36 is 5180.
var channelZero = map[string]int{"2g": 2407, "5g": 5000}

// widths is each band's channel widths, as the router spells them: the
// widths a channel takes unless its country limits it (channelWidths).
var widths = map[string][]string{
	"2g": {"20mhz", "20/40mhz"},
	"5g": {"20mhz", "20/40mhz", "20/40/80mhz"},
}

// channelWidths is what a country allows of a band's widths on a channel
// that can't take them all, by the channel's centre in MHz. A channel it
// doesn't name takes every width of its band, and an automatic channel is
// the radio's to choose, so it is never limited. The United Kingdom's are the
// hAP ax3's own, as the bench read its channel list on RouterOS 7.24.5: 5825
// and 5845 MHz pair for 40 MHz and have no 80 MHz, and 5865 MHz has no
// partner, so it runs 20 MHz alone. Only the United Kingdom was measured.
var channelWidths = map[string]map[string]map[int][]string{
	"United Kingdom": {"5g": {
		5825: {"20mhz", "20/40mhz"},
		5845: {"20mhz", "20/40mhz"},
		5865: {"20mhz"},
	}},
}

// channelChoices is each band's channels in the household's words, for the
// sentences.
var channelChoices = map[string]string{
	"2g": "from 2412 to 2472 MHz, in steps of 5",
	"5g": "from 5180 to 5320, 5500 to 5720 or 5745 to 5825 MHz, in steps of 20",
}

// wholeNumber is a whole number written plainly: digits only, with no sign,
// no point and no leading zero.
var wholeNumber = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// Channels is every channel centre a radio on band may be set to in every
// country, in MHz and in order, and none for a band there is no radio for.
// The slice is the caller's own.
func Channels(band string) []int { return slices.Clone(channels[band]) }

// ChannelsIn is every channel centre a radio on band may be set to in
// country: Channels, then the country's extras. The slice is the caller's
// own.
func ChannelsIn(band, country string) []int {
	return slices.Concat(channels[band], extraChannels[country][band].centres)
}

// ExtraChannels is every country's extra centres, band by band, for the
// screens (GET /intent/choices). The maps and slices are the caller's own.
func ExtraChannels() map[string]map[string][]int {
	out := make(map[string]map[string][]int, len(extraChannels))
	for country, bands := range extraChannels {
		out[country] = make(map[string][]int, len(bands))
		for band, c := range bands {
			out[country][band] = slices.Clone(c.centres)
		}
	}
	return out
}

// channelChoicesIn is band's choices in words, in country.
func channelChoicesIn(band, country string) string {
	if c, ok := extraChannels[country][band]; ok {
		return c.choices
	}
	return channelChoices[band]
}

// Widths is every channel width a radio on band may be set to on a channel
// its country doesn't limit (ChannelWidths), as the router spells them and in
// order, and none for a band there is no radio for. The slice is the
// caller's own.
func Widths(band string) []string { return slices.Clone(widths[band]) }

// ChannelWidths is every country's limits on its channels' widths, band by
// band and channel by channel, for the screens (GET /intent/choices): a
// channel it names takes only those widths, and any other takes its band's.
// The maps and slices are the caller's own.
func ChannelWidths() map[string]map[string]map[int][]string {
	out := make(map[string]map[string]map[int][]string, len(channelWidths))
	for country, bands := range channelWidths {
		out[country] = make(map[string]map[int][]string, len(bands))
		for band, centres := range bands {
			out[country][band] = make(map[int][]string, len(centres))
			for mhz, ws := range centres {
				out[country][band][mhz] = slices.Clone(ws)
			}
		}
	}
	return out
}

// widthsOn is the widths a radio on band may use on channel in country: the
// country's own for that channel when it limits them, and otherwise the
// band's. A channel written as anything but a centre is never limited.
func widthsOn(band, country, channel string) []string {
	for mhz, ws := range channelWidths[country][band] {
		if channel == strconv.Itoa(mhz) {
			return ws
		}
	}
	return widths[band]
}

// widthWords is ws in the household's words, as a sentence lists them:
// "20 MHz", "20 MHz or 20/40 MHz", "20 MHz, 20/40 MHz or 20/40/80 MHz".
func widthWords(ws []string) string {
	words := make([]string, len(ws))
	for i, w := range ws {
		words[i] = strings.TrimSuffix(w, "mhz") + " MHz"
	}
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " or " + words[len(words)-1]
}

// radios is spec §2.3's radio grammar, a radio at a time in band order, and
// a field at a time in the order the radio's card shows them: the width, the
// channel, the transmit power. A radio on a band there is none of is
// Validate's to refuse (radio-band), and has no channels or widths to offer,
// so it is left alone here.
func (v *validator) radios(d *Document) {
	for _, band := range slices.Sorted(maps.Keys(d.Wifi.Radios)) {
		if _, ok := channels[band]; !ok {
			continue
		}
		r := d.Wifi.Radios[band]
		p := "wifi.radios[" + band + "]"
		v.channelWidth(p+".channelWidth", band, r.Country, r.Channel, r.ChannelWidth)
		v.channel(p+".channel", band, r.Country, r.Channel)
		v.txPower(p+".txPower", band, r.TxPower)
	}
}

// channelWidth is the width rule: one of the band's own widths, never none,
// which the renderer would send to the router as an empty width, and on a
// fixed channel its country limits, one of the widths the radio runs there.
// Each sentence names the widths the radio's channel takes. A width the
// channel doesn't run is the width and the channel together, so a write that
// moves it to another channel that doesn't run it either is refused too.
func (v *validator) channelWidth(p, band, country, channel, s string) {
	allowed := widthsOn(band, country, channel)
	switch {
	case s == "":
		v.addf(p, "channel-width-required", "", "The %s radio needs a channel width: choose %s.", bandName(band), widthWords(allowed))
	case !slices.Contains(widths[band], s):
		v.addf(p, "channel-width-unknown", s, "The channel width of the %s radio, '%s', isn't one it can use: choose %s.", bandName(band), s, widthWords(allowed))
	case !slices.Contains(allowed, s):
		v.addf(p, "channel-width-unavailable", s+" "+channel, "The channel width of the %s radio, '%s', isn't one it can use on %s MHz: choose %s, or leave the channel automatic.", bandName(band), s, channel, widthWords(allowed))
	}
}

// channel is the channel rule: automatic, or a channel centre of the radio's
// band in the radio's country, written as its list writes it. A channel
// number is refused with its frequency as a hint, since that is what the
// household most likely meant.
func (v *validator) channel(p, band, country, s string) {
	if s == "auto" || s == "" {
		return
	}
	centres := ChannelsIn(band, country)
	for _, mhz := range centres {
		if s == strconv.Itoa(mhz) {
			return
		}
	}
	for _, mhz := range centres {
		if s == strconv.Itoa((mhz-channelZero[band])/5) {
			v.addf(p, "channel-number", s, "The channel of the %s radio, '%s', is a channel number, not a frequency in MHz: channel %s is %d.", bandName(band), s, s, mhz)
			return
		}
	}
	v.addf(p, "channel-unknown", s, "The channel of the %s radio, '%s', isn't one it can use: leave it automatic, or choose a frequency %s.", bandName(band), s, channelChoicesIn(band, country))
}

// txPower is the transmit power rule: automatic, or a whole number of dBm
// from 0 to 40, written plainly. Normalise has already given a fraction its
// whole part, so a point here is one it could not read.
func (v *validator) txPower(p, band, s string) {
	if s == "auto" || s == "" {
		return
	}
	if !wholeNumber.MatchString(s) {
		v.addf(p, "tx-power-format", s, "The transmit power of the %s radio, '%s', isn't a plain whole number of dBm: leave it automatic, or type a number from 0 to 40, like 17.", bandName(band), s)
		return
	}
	// Digits too many for an int read as the largest int, which is more
	// than 40 too.
	if n, _ := strconv.Atoi(s); n > 40 {
		v.addf(p, "tx-power-range", s, "The transmit power of the %s radio, '%s', is more than 40 dBm: leave it automatic, or type a number from 0 to 40.", bandName(band), s)
	}
}
