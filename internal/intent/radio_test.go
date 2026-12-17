package intent

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// radioCases is spec §2.3's radio grammar at its edges, band by band, on the
// fixture, whose radios are in the United Kingdom. A row with no rule is a
// value the radio can use; a row with one draws exactly that problem at its
// field's path, and nothing else. A channel number's row gives the frequency
// its sentence names. A channel row runs at 20 MHz, which every channel
// takes, so it asks about the channel alone. Check reads a value as the
// write sends it: Normalise has already made "17.5" into "17" by then, so a
// point that reaches Check is one Normalise could not read.
var radioCases = []struct {
	name, band, field, value, rule, mhz string
}{
	{"20 MHz on 2.4 GHz", "2g", "channelWidth", "20mhz", "", ""},
	{"20/40 MHz on 2.4 GHz", "2g", "channelWidth", "20/40mhz", "", ""},
	{"20/40/80 MHz on 2.4 GHz", "2g", "channelWidth", "20/40/80mhz", "channel-width-unknown", ""},
	{"no width on 2.4 GHz", "2g", "channelWidth", "", "channel-width-required", ""},
	{"20 MHz on 5 GHz", "5g", "channelWidth", "20mhz", "", ""},
	{"20/40 MHz on 5 GHz", "5g", "channelWidth", "20/40mhz", "", ""},
	{"20/40/80 MHz on 5 GHz", "5g", "channelWidth", "20/40/80mhz", "", ""},
	{"20/40/80/160 MHz on 5 GHz", "5g", "channelWidth", "20/40/80/160mhz", "channel-width-unknown", ""},
	{"no width on 5 GHz", "5g", "channelWidth", "", "channel-width-required", ""},
	{"a width in capitals", "5g", "channelWidth", "20MHz", "channel-width-unknown", ""},
	{"a width with a space after it", "2g", "channelWidth", "20mhz ", "channel-width-unknown", ""},

	{"an automatic channel", "2g", "channel", "auto", "", ""},
	{"no channel", "2g", "channel", "", "", ""},
	{"the lowest 2.4 GHz centre", "2g", "channel", "2412", "", ""},
	{"a 2.4 GHz centre", "2g", "channel", "2437", "", ""},
	{"the highest 2.4 GHz centre", "2g", "channel", "2472", "", ""},
	{"a step past the highest 2.4 GHz centre", "2g", "channel", "2477", "channel-unknown", ""},
	{"a step below the lowest 2.4 GHz centre", "2g", "channel", "2407", "channel-unknown", ""},
	{"channel 14's frequency", "2g", "channel", "2484", "channel-unknown", ""},
	{"a frequency between two 2.4 GHz centres", "2g", "channel", "2440", "channel-unknown", ""},
	{"a 5 GHz centre on the 2.4 GHz radio", "2g", "channel", "5180", "channel-unknown", ""},
	{"channel 1", "2g", "channel", "1", "channel-number", "2412"},
	{"channel 6", "2g", "channel", "6", "channel-number", "2437"},
	{"channel 13", "2g", "channel", "13", "channel-number", "2472"},
	{"channel 14", "2g", "channel", "14", "channel-unknown", ""},
	{"channel 0", "2g", "channel", "0", "channel-unknown", ""},
	{"a channel number with a leading zero", "2g", "channel", "06", "channel-unknown", ""},
	{"a 5 GHz channel number on the 2.4 GHz radio", "2g", "channel", "36", "channel-unknown", ""},
	{"a centre with a space after it", "2g", "channel", "2437 ", "channel-unknown", ""},
	{"a centre with a leading zero", "2g", "channel", "02437", "channel-unknown", ""},
	{"a centre with a plus sign", "2g", "channel", "+2437", "channel-unknown", ""},
	{"automatic with a capital", "2g", "channel", "Auto", "channel-unknown", ""},
	{"the lowest 5 GHz centre", "5g", "channel", "5180", "", ""},
	{"the top of the first 5 GHz block", "5g", "channel", "5320", "", ""},
	{"the bottom of the second 5 GHz block", "5g", "channel", "5500", "", ""},
	{"the top of the second 5 GHz block", "5g", "channel", "5720", "", ""},
	{"the bottom of the third 5 GHz block", "5g", "channel", "5745", "", ""},
	{"the highest 5 GHz centre every country has", "5g", "channel", "5825", "", ""},
	{"the United Kingdom's first extra 5 GHz centre", "5g", "channel", "5845", "", ""},
	{"the United Kingdom's second extra 5 GHz centre", "5g", "channel", "5865", "", ""},
	{"a step past the first 5 GHz block", "5g", "channel", "5340", "channel-unknown", ""},
	{"a step past the second 5 GHz block", "5g", "channel", "5740", "channel-unknown", ""},
	{"a step past the United Kingdom's highest 5 GHz centre", "5g", "channel", "5885", "channel-unknown", ""},
	{"a 2.4 GHz centre on the 5 GHz radio", "5g", "channel", "2437", "channel-unknown", ""},
	{"channel 36", "5g", "channel", "36", "channel-number", "5180"},
	{"channel 64", "5g", "channel", "64", "channel-number", "5320"},
	{"channel 100", "5g", "channel", "100", "channel-number", "5500"},
	{"channel 144", "5g", "channel", "144", "channel-number", "5720"},
	{"channel 149", "5g", "channel", "149", "channel-number", "5745"},
	{"channel 165", "5g", "channel", "165", "channel-number", "5825"},
	{"channel 169", "5g", "channel", "169", "channel-number", "5845"},
	{"channel 173", "5g", "channel", "173", "channel-number", "5865"},
	{"channel 177", "5g", "channel", "177", "channel-unknown", ""},
	{"a channel number between the 5 GHz blocks", "5g", "channel", "68", "channel-unknown", ""},
	{"a 2.4 GHz channel number on the 5 GHz radio", "5g", "channel", "6", "channel-unknown", ""},

	{"automatic power", "5g", "txPower", "auto", "", ""},
	{"no power", "5g", "txPower", "", "", ""},
	{"the least power", "5g", "txPower", "0", "", ""},
	{"a whole power", "5g", "txPower", "17", "", ""},
	{"the most power", "5g", "txPower", "40", "", ""},
	{"a power past the most", "5g", "txPower", "41", "tx-power-range", ""},
	{"a power of three digits", "5g", "txPower", "100", "tx-power-range", ""},
	{"a power too long for a number", "5g", "txPower", "99999999999999999999", "tx-power-range", ""},
	{"a power past the most on 2.4 GHz", "2g", "txPower", "41", "tx-power-range", ""},
	{"a negative power", "5g", "txPower", "-1", "tx-power-format", ""},
	{"a power with a plus sign", "5g", "txPower", "+17", "tx-power-format", ""},
	{"a fractional power", "5g", "txPower", "17.5", "tx-power-format", ""},
	{"a power with a leading zero", "5g", "txPower", "017", "tx-power-format", ""},
	{"a zero with a leading zero", "5g", "txPower", "00", "tx-power-format", ""},
	{"a power with a space after it", "5g", "txPower", "17 ", "tx-power-format", ""},
	{"a power with a space before it", "5g", "txPower", " 17", "tx-power-format", ""},
	{"a power with its unit", "5g", "txPower", "17dBm", "tx-power-format", ""},
	{"automatic power with a capital", "5g", "txPower", "Auto", "tx-power-format", ""},
	{"automatic power with a space after it", "2g", "txPower", "auto ", "tx-power-format", ""},
}

// TestTheRadioGrammar runs radioCases through Check on the hap-ax3-home
// fixture, which has no problem of its own. A refused value's sentence
// quotes it as typed, and a channel number's names the frequency of that
// channel on the radio's own band.
func TestTheRadioGrammar(t *testing.T) {
	for _, c := range radioCases {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			if c.field == "channel" {
				setRadio(d, c.band, "channelWidth", "20mhz")
			}
			setRadio(d, c.band, c.field, c.value)
			problems := Check(d)
			var got, want []string
			for _, p := range problems {
				got = append(got, p.Path+" ["+p.Rule+"]")
			}
			if c.rule != "" {
				want = []string{"wifi.radios[" + c.band + "]." + c.field + " [" + c.rule + "]"}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%s %q on the %s radio: Check = %q, want %q", c.field, c.value, c.band, got, want)
			}
			if c.rule == "" {
				return
			}
			msg := problems[0].Message
			if c.value != "" && !strings.Contains(msg, "'"+c.value+"'") {
				t.Errorf("%q does not quote %q as typed", msg, c.value)
			}
			if c.mhz != "" && !strings.HasSuffix(msg, ": channel "+c.value+" is "+c.mhz+".") {
				t.Errorf("%q does not say channel %s is %s", msg, c.value, c.mhz)
			}
		})
	}
}

// TestAFixedChannelTakesTheWidthsItsCountryAllowsOnIt: in the United
// Kingdom the hAP ax3 runs 5825 and 5845 MHz at 20 or 20/40 MHz, and 5865
// MHz at 20 MHz alone, so a wider width on one of them is refused at the
// width. An automatic channel is the radio's to choose, at any width; the
// channel below them takes every width; and so does every channel in every
// other country. A width the band doesn't have, or none, is refused for that
// alone, and a channel number for being one.
func TestAFixedChannelTakesTheWidthsItsCountryAllowsOnIt(t *testing.T) {
	const unavailable = "wifi.radios[5g].channelWidth [channel-width-unavailable]"
	for _, c := range []struct {
		name, country, channel, width string
		want                          []string
	}{
		{"20 MHz on 5825 MHz", "United Kingdom", "5825", "20mhz", nil},
		{"20/40 MHz on 5825 MHz", "United Kingdom", "5825", "20/40mhz", nil},
		{"20/40/80 MHz on 5825 MHz", "United Kingdom", "5825", "20/40/80mhz", []string{unavailable}},
		{"20 MHz on 5845 MHz", "United Kingdom", "5845", "20mhz", nil},
		{"20/40 MHz on 5845 MHz", "United Kingdom", "5845", "20/40mhz", nil},
		{"20/40/80 MHz on 5845 MHz", "United Kingdom", "5845", "20/40/80mhz", []string{unavailable}},
		{"20 MHz on 5865 MHz", "United Kingdom", "5865", "20mhz", nil},
		{"20/40 MHz on 5865 MHz", "United Kingdom", "5865", "20/40mhz", []string{unavailable}},
		{"20/40/80 MHz on 5865 MHz", "United Kingdom", "5865", "20/40/80mhz", []string{unavailable}},
		{"20/40/80 MHz on the channel below them", "United Kingdom", "5805", "20/40/80mhz", nil},
		{"20/40/80 MHz on an automatic channel", "United Kingdom", "auto", "20/40/80mhz", nil},
		{"20/40/80 MHz with no channel, which is automatic", "United Kingdom", "", "20/40/80mhz", nil},
		{"20/40/80 MHz on 5825 MHz in another country", "Germany", "5825", "20/40/80mhz", nil},
		{"no width on 5865 MHz", "United Kingdom", "5865", "", []string{"wifi.radios[5g].channelWidth [channel-width-required]"}},
		{"a width the band doesn't have on 5865 MHz", "United Kingdom", "5865", "40mhz", []string{"wifi.radios[5g].channelWidth [channel-width-unknown]"}},
		{"20/40/80 MHz on channel 173, which is 5865 MHz", "United Kingdom", "173", "20/40/80mhz", []string{"wifi.radios[5g].channel [channel-number]"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := loadFixture(t)
			setRadio(d, "2g", "country", c.country)
			setRadio(d, "5g", "country", c.country)
			setRadio(d, "5g", "channel", c.channel)
			setRadio(d, "5g", "channelWidth", c.width)
			var got []string
			for _, p := range Check(d) {
				got = append(got, p.Path+" ["+p.Rule+"]")
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%s on channel %q in %s: Check = %q, want %q", c.width, c.channel, c.country, got, c.want)
			}
		})
	}
}

// TestTheRadioRulesRefuseWhatNormaliseLeavesAlone joins spec §2.2 to §2.3:
// every value in Normalise's table, once normalised, is either one the radio
// can use or refused by its field's rules, on either radio. Only the values
// listed here are ones a radio can use, so a value Normalise leaves alone
// that the rules let through fails here rather than reach the router as
// typed.
func TestTheRadioRulesRefuseWhatNormaliseLeavesAlone(t *testing.T) {
	uses := map[string][]string{
		"2g channel": {"auto", "2437"},
		"5g channel": {"auto"},
		"2g txPower": {"auto", "0", "17", "40"},
		"5g txPower": {"auto", "0", "17", "40"},
	}
	rules := map[string][]string{
		"channel": {"channel-number", "channel-unknown"},
		"txPower": {"tx-power-format", "tx-power-range"},
	}
	for _, c := range radioNormalisations {
		for _, band := range []string{"2g", "5g"} {
			t.Run(band+" "+c.name, func(t *testing.T) {
				d := loadFixture(t)
				setRadio(d, band, c.field, c.in)
				Normalise(d)
				path := "wifi.radios[" + band + "]." + c.field
				var got []string
				for _, p := range Check(d) {
					if p.Path != path || !slices.Contains(rules[c.field], p.Rule) {
						t.Fatalf("%s %q on the %s radio: Check raised %s at %s, which is not one of the field's rules", c.field, c.in, band, p.Rule, p.Path)
					}
					got = append(got, p.Rule)
				}
				switch usable := slices.Contains(uses[band+" "+c.field], c.want); {
				case usable && len(got) > 0:
					t.Errorf("%s %q on the %s radio normalises to %q, which it can use, and Check refuses it: %q", c.field, c.in, band, c.want, got)
				case !usable && len(got) != 1:
					t.Errorf("%s %q on the %s radio normalises to %q, which it can't use, and Check raises %q, want one problem", c.field, c.in, band, c.want, got)
				}
			})
		}
	}
}

// TestTheRadioRulesReadTheRadiosInOrder: the rules read the radios in band
// order, which a map does not keep, and each radio's fields in the order its
// card shows them: the width, the channel, the transmit power. So the same
// document names its problems in the same order every time, and a screen
// that shows one sentence shows the same one. Two radios in no order come out
// in this one 7 times in 8, so the test asks 200 times.
func TestTheRadioRulesReadTheRadiosInOrder(t *testing.T) {
	d := loadFixture(t)
	for _, band := range []string{"2g", "5g"} {
		setRadio(d, band, "channelWidth", "")
		setRadio(d, band, "channel", "6 ")
		setRadio(d, band, "txPower", "41")
	}
	want := []string{
		"wifi.radios[2g].channelWidth", "wifi.radios[2g].channel", "wifi.radios[2g].txPower",
		"wifi.radios[5g].channelWidth", "wifi.radios[5g].channel", "wifi.radios[5g].txPower",
	}
	for range 200 {
		var got []string
		for _, p := range Check(d) {
			got = append(got, p.Path)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("Check = %q, want %q", got, want)
		}
	}
}

// TestARadioOnNoBandIsLeftToValidate: Validate refuses a radio on a band
// there is none of (radio-band). The radio rules have no channels or widths
// to offer it, so they leave it alone rather than tell the household again in
// sentences that could name no choices.
func TestARadioOnNoBandIsLeftToValidate(t *testing.T) {
	d := loadFixture(t)
	d.Wifi.Radios["6g"] = Radio{Channel: "6", TxPower: "41", Country: "United Kingdom"}
	var got []string
	for _, p := range Check(d) {
		got = append(got, p.Path+" ["+p.Rule+"]")
	}
	if want := []string{"wifi.radios[6g] [radio-band]"}; !slices.Equal(got, want) {
		t.Errorf("Check = %q, want %q", got, want)
	}
}

// TestTheChannelsAreEveryTwentyMHzCentre pins Channels to spec §2.3: 2.4 GHz
// from 2412 to 2472 in steps of 5, and 5 GHz from 5180 to 5320, 5500 to 5720
// and 5745 to 5825 in steps of 20, the blocks the sentences name. A band
// there is no radio for has none.
func TestTheChannelsAreEveryTwentyMHzCentre(t *testing.T) {
	span := func(from, to, step int) []int {
		var s []int
		for f := from; f <= to; f += step {
			s = append(s, f)
		}
		return s
	}
	for _, c := range []struct {
		band string
		want []int
	}{
		{"2g", span(2412, 2472, 5)},
		{"5g", slices.Concat(span(5180, 5320, 20), span(5500, 5720, 20), span(5745, 5825, 20))},
		{"6g", nil},
	} {
		if got := Channels(c.band); !slices.Equal(got, c.want) {
			t.Errorf("Channels(%q) = %v, want %v", c.band, got, c.want)
		}
	}
}

// TestTheUnitedKingdomsExtraChannelsAreItsOwn (A3): the hAP ax3 offers 5845
// and 5865 MHz under "United Kingdom" only, so a radio in another country is
// refused them, as it is channel 169, and the sentence names that country's
// own choices, every one of them: the tail is the whole list, so a change to
// any block fails here (check_test.go pins the sentence's head). The United
// Kingdom's sentence names its own highest centre.
func TestTheUnitedKingdomsExtraChannelsAreItsOwn(t *testing.T) {
	const elsewhere = "choose a frequency from 5180 to 5320, 5500 to 5720 or 5745 to 5825 MHz, in steps of 20."
	for _, c := range []struct{ country, value, tail string }{
		{"Germany", "5845", elsewhere},
		{"Germany", "5865", elsewhere},
		{"Germany", "169", elsewhere},
		{"United Kingdom", "5885", "choose a frequency from 5180 to 5320, 5500 to 5720 or 5745 to 5865 MHz, in steps of 20."},
	} {
		d := loadFixture(t)
		setRadio(d, "2g", "country", c.country)
		setRadio(d, "5g", "country", c.country)
		setRadio(d, "5g", "channel", c.value)
		problems := Check(d)
		if len(problems) != 1 || problems[0].Path != "wifi.radios[5g].channel" || problems[0].Rule != "channel-unknown" {
			t.Errorf("5 GHz channel %q in %s: Check = %+v, want one channel-unknown", c.value, c.country, problems)
			continue
		}
		if !strings.HasSuffix(problems[0].Message, c.tail) {
			t.Errorf("%q does not end %q", problems[0].Message, c.tail)
		}
	}
}

// TestTheChannelsInACountryAreTheBandsAndItsOwn: ChannelsIn is Channels with
// a country's extras after them, the United Kingdom's two on 5 GHz and none
// anywhere else, and ExtraChannels is those extras for the screens. Channels
// itself, which the renderer's automatic list matches (render/lists_test.go),
// is the same in every country. Both hand out copies.
func TestTheChannelsInACountryAreTheBandsAndItsOwn(t *testing.T) {
	for _, c := range []struct {
		band, country string
		want          []int
	}{
		{"5g", "United Kingdom", append(Channels("5g"), 5845, 5865)},
		{"5g", "Germany", Channels("5g")},
		{"2g", "United Kingdom", Channels("2g")},
		{"6g", "United Kingdom", nil},
	} {
		if got := ChannelsIn(c.band, c.country); !slices.Equal(got, c.want) {
			t.Errorf("ChannelsIn(%q, %q) = %v, want %v", c.band, c.country, got, c.want)
		}
	}
	extra := ExtraChannels()
	if len(extra) != 1 || len(extra["United Kingdom"]) != 1 || !slices.Equal(extra["United Kingdom"]["5g"], []int{5845, 5865}) {
		t.Fatalf("ExtraChannels() = %v, want the United Kingdom's 5845 and 5865 on 5g alone", extra)
	}
	extra["United Kingdom"]["5g"][0] = 5885
	got := ChannelsIn("5g", "United Kingdom")
	got[len(got)-1] = 5885
	if again := ExtraChannels()["United Kingdom"]["5g"]; again[0] != 5845 {
		t.Errorf("an edit to what ExtraChannels gave reached the list: %v", again)
	}
	if again := ChannelsIn("5g", "United Kingdom"); again[len(again)-1] != 5865 {
		t.Errorf("an edit to what ChannelsIn gave reached the list: %v", again)
	}
}

// TestTheChannelsAreTheCallersOwn: Channels hands out a copy, so a caller
// that edits what it was given cannot change what the strict tier accepts.
func TestTheChannelsAreTheCallersOwn(t *testing.T) {
	got := Channels("2g")
	if len(got) == 0 {
		t.Fatal(`Channels("2g") is empty, so this test proves nothing`)
	}
	got[0] = 2407
	if again := Channels("2g")[0]; again != 2412 {
		t.Errorf("an edit to the slice Channels gave reached the list: the first centre is now %d", again)
	}
}

// TestTheWidthsAreEachBandsOwn pins Widths to spec §2.3: 20 and 20/40 MHz on
// 2.4 GHz, and 20/40/80 MHz as well on 5 GHz, spelt the router's way, which a
// channel takes unless its country limits it (ChannelWidths). A band there
// is no radio for has none.
func TestTheWidthsAreEachBandsOwn(t *testing.T) {
	for _, c := range []struct {
		band string
		want []string
	}{
		{"2g", []string{"20mhz", "20/40mhz"}},
		{"5g", []string{"20mhz", "20/40mhz", "20/40/80mhz"}},
		{"6g", nil},
	} {
		if got := Widths(c.band); !slices.Equal(got, c.want) {
			t.Errorf("Widths(%q) = %q, want %q", c.band, got, c.want)
		}
	}
}

// TestTheWidthsByChannelAreTheUnitedKingdomsAlone: ChannelWidths is the
// widths a country allows on a channel that can't take all of its band's,
// for the screens: the United Kingdom's top three 5 GHz channels, as the
// hAP ax3 lists them, and nothing for another country or band. It hands out
// a copy, so a caller that edits what it was given cannot change what the
// strict tier accepts.
func TestTheWidthsByChannelAreTheUnitedKingdomsAlone(t *testing.T) {
	want := map[string]map[string]map[int][]string{"United Kingdom": {"5g": {
		5825: {"20mhz", "20/40mhz"},
		5845: {"20mhz", "20/40mhz"},
		5865: {"20mhz"},
	}}}
	got := ChannelWidths()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ChannelWidths() = %v, want %v", got, want)
	}
	got["United Kingdom"]["5g"][5865][0] = "20/40/80mhz"
	got["United Kingdom"]["5g"][5805] = []string{"20mhz"}
	if again := ChannelWidths(); !reflect.DeepEqual(again, want) {
		t.Errorf("an edit to what ChannelWidths gave reached the table: %v", again)
	}
}

// TestTheWidthsAreTheCallersOwn: Widths hands out a copy, so a caller that
// edits what it was given cannot change what the strict tier accepts.
func TestTheWidthsAreTheCallersOwn(t *testing.T) {
	got := Widths("5g")
	if len(got) == 0 {
		t.Fatal(`Widths("5g") is empty, so this test proves nothing`)
	}
	got[0] = "20/40/80/160mhz"
	if again := Widths("5g")[0]; again != "20mhz" {
		t.Errorf("an edit to the slice Widths gave reached the list: the first width is now %q", again)
	}
}
