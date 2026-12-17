package api

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestIntentChoicesAnswer pins GET /api/v1/intent/choices (spec §2.3,
// PW-51): the time zones, the countries, each band's channels and widths, and
// the channels a country adds (A3), as {timeZones, countries, channels,
// widths, extraChannels}, to a signed-in household only. It pins
// channelWidths too: the widths a country allows on a channel that can't
// take all of its band's.
func TestIntentChoicesAnswer(t *testing.T) {
	ts, c, _ := testServer(t)
	resp, err := c.Get(ts.URL + "/api/v1/intent/choices")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without a session: %d, want 401", resp.StatusCode)
	}
	setupAndLogin(t, c, ts.URL)
	resp, err = c.Get(ts.URL + "/api/v1/intent/choices")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, content type %q, want 200 and JSON", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	var body intentChoices
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	want := intentChoices{TimeZones: offeredTimeZones(), Countries: offeredCountries(),
		Channels: offeredChannels(), Widths: offeredWidths(), ExtraChannels: intent.ExtraChannels(),
		ChannelWidths: intent.ChannelWidths()}
	if got := slices.Sorted(maps.Keys(keys)); !slices.Equal(got, []string{"channelWidths", "channels", "countries", "extraChannels", "timeZones", "widths"}) {
		t.Errorf("the answer's keys are %q, want exactly channelWidths, channels, countries, extraChannels, timeZones and widths", got)
	}
	if !reflect.DeepEqual(body, want) {
		t.Errorf("the answer has %d time zones, %d countries, the channels %v, the widths %v, the extra channels %v and the widths by channel %v, want them as offered",
			len(body.TimeZones), len(body.Countries), body.Channels, body.Widths, body.ExtraChannels, body.ChannelWidths)
	}
	// JSON keys are text, so a channel is its centre written out.
	if got := string(keys["channelWidths"]); got != `{"United Kingdom":{"5g":{"5825":["20mhz","20/40mhz"],"5845":["20mhz","20/40mhz"],"5865":["20mhz"]}}}` {
		t.Errorf("the widths by channel read %s", got)
	}
}

// TestIntentChoicesIsDocumented keeps openapi.json's answer for GET
// /api/v1/intent/choices the handler's own: every key the answer carries is
// documented and required, and nothing else is.
func TestIntentChoicesIsDocumented(t *testing.T) {
	answer, err := json.Marshal(intentChoices{})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(answer, &keys); err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema struct {
						Required   []string                   `json:"required"`
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(openapiJSON, &spec); err != nil {
		t.Fatal(err)
	}
	schema := spec.Paths["/api/v1/intent/choices"]["get"].Responses["200"].Content["application/json"].Schema
	want := slices.Sorted(maps.Keys(keys))
	if got := slices.Sorted(slices.Values(schema.Required)); !slices.Equal(got, want) {
		t.Errorf("openapi.json requires %q, and the answer carries %q", got, want)
	}
	if got := slices.Sorted(maps.Keys(schema.Properties)); !slices.Equal(got, want) {
		t.Errorf("openapi.json documents %q, and the answer carries %q", got, want)
	}
}

// TestTheScreensOfferWhatTheStrictTierAccepts pins spec §2.3 and §6.2's "the
// UI's lists are subsets", a row per term. Offered, every time zone, country,
// channel and width is one the strict tier accepts. The time zones are the
// places, Area/City, and UTC (D3): not a zone with no area, not Etc/, and not
// one of the legacy areas. The countries are the router's, but for the three
// that are not countries (D2). The channels and the widths are every one the
// strict tier accepts on each band in every country (PW-51).
// On a channel its country limits, the widths offered are the country's for
// that channel, and each is accepted there.
func TestTheScreensOfferWhatTheStrictTierAccepts(t *testing.T) {
	zones, countries := offeredTimeZones(), offeredCountries()
	// 483 places and UTC; 199 countries less three. A list that came out
	// short would pass every check below.
	if len(zones) != 484 || len(countries) != 196 {
		t.Errorf("%d time zones and %d countries offered, want 484 and 196", len(zones), len(countries))
	}
	for _, c := range []struct {
		name, value string
		list        []string
		offered     bool
	}{
		{"a place", "Europe/London", zones, true},
		{"UTC", "UTC", zones, true},
		{"a zone with no area", "GB", zones, false},
		{"a rule with no area", "EST5EDT", zones, false},
		{"the router's own manual setting", "manual", zones, false},
		{"a fixed offset", "Etc/GMT+1", zones, false},
		{"a legacy area: US", "US/Eastern", zones, false},
		{"a legacy area: Canada", "Canada/Pacific", zones, false},
		{"a legacy area: Brazil", "Brazil/East", zones, false},
		{"a legacy area: Mexico", "Mexico/General", zones, false},
		{"a legacy area: Chile", "Chile/Continental", zones, false},
		{"a country", "United Kingdom", countries, true},
		{"Superchannel", "Superchannel", countries, false},
		{"a regional setting: ETSI", "ETSI 5.5-5.7 Outdoor", countries, false},
		{"a regional setting: UK 5.8", "UK 5.8 fixed", countries, false},
	} {
		if got := slices.Contains(c.list, c.value); got != c.offered {
			t.Errorf("%s: %q offered is %v, want %v", c.name, c.value, got, c.offered)
		}
	}
	data, err := os.ReadFile("../intent/testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range zones {
		doc.Router.Timezone = z
		for _, p := range intent.Check(doc) {
			t.Errorf("the time zone %q is offered, and refused: %s", z, p.Message)
		}
	}
	doc.Router.Timezone = "Europe/London"
	for _, c := range countries {
		for band, r := range doc.Wifi.Radios {
			r.Country = c
			doc.Wifi.Radios[band] = r
		}
		for _, p := range intent.Check(doc) {
			t.Errorf("the country %q is offered, and refused: %s", c, p.Message)
		}
	}
	// The channels and the widths are the strict tier's own lists (PW-51):
	// every one of them, 13 and 25 channels and 2 and 3 widths, and each
	// accepted on its band. The radios are in the last country offered,
	// which limits no channel's widths.
	channels, widths := offeredChannels(), offeredWidths()
	if len(channels) != 2 || len(channels["2g"]) != 13 || len(channels["5g"]) != 25 ||
		len(widths) != 2 || len(widths["2g"]) != 2 || len(widths["5g"]) != 3 {
		t.Errorf("the channels offered are %v and the widths %v, want 13 and 25 channels and 2 and 3 widths, on 2g and 5g",
			channels, widths)
	}
	for _, band := range radioBands {
		was, ok := doc.Wifi.Radios[band]
		if !ok {
			t.Fatalf("the fixture has no %s radio", band)
		}
		for _, mhz := range channels[band] {
			r := was
			r.Channel = strconv.Itoa(mhz)
			doc.Wifi.Radios[band] = r
			for _, p := range intent.Check(doc) {
				t.Errorf("the %s channel %d is offered, and refused: %s", band, mhz, p.Message)
			}
		}
		for _, w := range widths[band] {
			r := was
			r.ChannelWidth = w
			doc.Wifi.Radios[band] = r
			for _, p := range intent.Check(doc) {
				t.Errorf("the %s width %q is offered, and refused: %s", band, w, p.Message)
			}
		}
		doc.Wifi.Radios[band] = was
	}
	// A country's extra channels (A3) are offered for that country, and each
	// is accepted there at every width offered on it: the United Kingdom's
	// two, on 5 GHz.
	extra, limits := intent.ExtraChannels(), intent.ChannelWidths()
	if len(extra) != 1 || len(extra["United Kingdom"]["5g"]) != 2 {
		t.Errorf("the extra channels offered are %v, want the United Kingdom's two on 5g", extra)
	}
	for country, bands := range extra {
		for band, list := range bands {
			for b, r := range doc.Wifi.Radios {
				r.Country = country
				doc.Wifi.Radios[b] = r
			}
			for _, mhz := range list {
				offered, ok := limits[country][band][mhz]
				if !ok {
					offered = widths[band]
				}
				for _, w := range offered {
					r := doc.Wifi.Radios[band]
					r.Channel, r.ChannelWidth = strconv.Itoa(mhz), w
					doc.Wifi.Radios[band] = r
					for _, p := range intent.Check(doc) {
						t.Errorf("the %s channel %d is offered in %s at %q, and refused: %s", band, mhz, country, w, p.Message)
					}
				}
			}
		}
	}
	// A country's widths on a channel are offered on that channel, in place
	// of its band's, and each is accepted there: the United Kingdom's, on
	// its top three 5 GHz channels.
	if len(limits) != 1 || len(limits["United Kingdom"]["5g"]) != 3 {
		t.Errorf("the widths offered by channel are %v, want the United Kingdom's three channels on 5g", limits)
	}
	for country, bands := range limits {
		for band, centres := range bands {
			for b, r := range doc.Wifi.Radios {
				r.Country = country
				doc.Wifi.Radios[b] = r
			}
			for mhz, offered := range centres {
				for _, w := range offered {
					r := doc.Wifi.Radios[band]
					r.Channel, r.ChannelWidth = strconv.Itoa(mhz), w
					doc.Wifi.Radios[band] = r
					for _, p := range intent.Check(doc) {
						t.Errorf("the %s width %q is offered on %d MHz in %s, and refused: %s", band, w, mhz, country, p.Message)
					}
				}
			}
		}
	}
}
