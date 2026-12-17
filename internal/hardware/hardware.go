// Package hardware reads the router's own answer into the settings'
// hardware part (Any MikroTik spec D1, D4). It is the only place that turns
// routeros.Facts into intent.Hardware, so the take-over, Adopt and the label
// all build the same part from the same router.
package hardware

import (
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// tested is the short list of boards Amberwall has benched. It sets only the
// label (D3): a board not here goes through the same code path, labelled
// experimental, and is checked whenever it is shown, never stored (spec
// §8.1). "RB5009" joins it when RC-26 passes.
var tested = []string{"hAP ax^3"}

// Tested reports whether board is one Amberwall has been tested on, by the
// prefix its board name carries (the ax3's is exactly "hAP ax^3"; the
// RB5009's would match several suffixes).
func Tested(board string) bool {
	board = strings.TrimSpace(board)
	for _, prefix := range tested {
		if strings.HasPrefix(board, prefix) {
			return true
		}
	}
	return false
}

// BestBand is the best band a radio offers that Amberwall sets up: ax, then
// ac, then n (spec D4). Bands arrive with their widths after ":" and the
// widths lists arrive as entries of their own; neither names a band. "" when
// the radio offers none Amberwall sets up.
func BestBand(bands []string) string {
	best, out := 0, ""
	for _, raw := range bands {
		band, _, _ := strings.Cut(raw, ":")
		rank := 0
		switch {
		case strings.HasSuffix(band, "-ax"):
			rank = 3
		case strings.HasSuffix(band, "-ac"):
			rank = 2
		case strings.HasSuffix(band, "-n"):
			rank = 1
		}
		if rank > best {
			best, out = rank, band
		}
	}
	return out
}

// FromFacts builds the hardware part from the router's own answer: every
// Ethernet port by the default name the router gave it (a reset gives a
// renamed port that name back), and one radio per band — the first the
// router lists for each key, set to the best band it offers. The notes name
// every radio left alone: a second radio for a band, a 6 GHz radio, and a
// radio with no band Amberwall sets up (spec D4's sentences).
func FromFacts(f *routeros.Facts) (intent.Hardware, []string) {
	hw := intent.Hardware{Board: f.BoardName}
	defaults := make(map[string]string, len(f.Interfaces))
	for _, i := range f.Interfaces {
		if i.DefaultName != "" {
			defaults[i.Name] = i.DefaultName
		}
	}
	for _, i := range f.Interfaces {
		if i.Type != "ether" {
			continue
		}
		name := i.DefaultName
		if name == "" {
			name = i.Name
		}
		hw.Ports = append(hw.Ports, name)
	}
	var notes []string
	for _, r := range f.Radios {
		key, iface := radioKey(r.Bands), r.Interface
		if d, ok := defaults[iface]; ok {
			iface = d
		}
		switch {
		case key == "" && offers6GHz(r.Bands):
			notes = append(notes, iface+" is a 6 GHz radio. Amberwall sets up 2.4 and 5 GHz only, so it is left as it is.")
			continue
		case key == "":
			notes = append(notes, iface+" offers no band Amberwall sets up, so it is left as it is.")
			continue
		}
		mine := make([]string, 0, len(r.Bands))
		prefix := "2ghz-"
		if key == "5g" {
			prefix = "5ghz-"
		}
		for _, raw := range r.Bands {
			if band, _, _ := strings.Cut(raw, ":"); strings.HasPrefix(band, prefix) {
				mine = append(mine, band)
			}
		}
		band := BestBand(mine)
		if _, taken := hw.Radios[key]; taken {
			notes = append(notes, iface+", a second "+intent.BandWords[key]+" radio, is left as it is.")
			continue
		}
		if band == "" {
			notes = append(notes, iface+" offers no band Amberwall sets up, so it is left as it is.")
			continue
		}
		if hw.Radios == nil {
			hw.Radios = make(map[string]intent.HardwareRadio, 2)
		}
		hw.Radios[key] = intent.HardwareRadio{Interface: iface, Band: band}
	}
	return hw, notes
}

// radioKey is the band key a radio's own bands give it: "2g" when its first
// 2.4 GHz band comes first, "5g" when its first 5 GHz one does, "" when it
// offers neither.
func radioKey(bands []string) string {
	for _, raw := range bands {
		band, _, _ := strings.Cut(raw, ":")
		if strings.HasPrefix(band, "2ghz-") {
			return "2g"
		}
		if strings.HasPrefix(band, "5ghz-") {
			return "5g"
		}
	}
	return ""
}

// offers6GHz reports whether every band the radio offers is a 6 GHz one.
func offers6GHz(bands []string) bool {
	saw := false
	for _, raw := range bands {
		band, _, _ := strings.Cut(raw, ":")
		if strings.HasPrefix(band, "6ghz-") {
			saw = true
			continue
		}
		if band != "" && !isWidth(band) {
			return false
		}
	}
	return saw
}

// isWidth names the widths entries the bands field mixes in ("20/40mhz").
func isWidth(s string) bool {
	return !strings.Contains(s, "ghz")
}
