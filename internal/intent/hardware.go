package intent

// Hardware is the router a document is for, as Amberwall read it from the
// router (Any MikroTik spec D1). Only Amberwall writes it: the take-over and
// Adopt fill it from the router, the schema-2 upgrade fills it from the table
// below, and a document from outside either carries this router's or is
// refused (LoadFor, Task 2).
type Hardware struct {
	Board  string                   `yaml:"board" json:"board"`                       // as the router names itself, e.g. "hAP ax^3"
	Ports  []string                 `yaml:"ports" json:"ports"`                       // every Ethernet port, SFP included, by default name, in the router's order
	Radios map[string]HardwareRadio `yaml:"radios,omitempty" json:"radios,omitempty"` // "2g" and "5g" only
}

// HardwareRadio is one radio Amberwall sets up.
type HardwareRadio struct {
	Interface string `yaml:"interface" json:"interface"` // the radio's interface, by default name, e.g. "wifi1"
	Band      string `yaml:"band" json:"band"`           // the band render sets, e.g. "5ghz-ax"
}

// BandWords is each radio band as the household reads it. It moved here from
// the take-over's facts check when the strict tier took its rules over (Any
// MikroTik spec D1). A band with no entry here is Validate's own to refuse
// (radio-band), and the strict rule stays quiet for it.
var BandWords = map[string]string{"2g": "2.4 GHz", "5g": "5 GHz"}

// SameShape reports whether h and o have the same ports, compared as a set,
// and the same radios. The board is not compared: the board always comes
// from the router (Any MikroTik spec D1, LoadFor).
func (h Hardware) SameShape(o Hardware) bool {
	if len(h.Ports) != len(o.Ports) {
		return false
	}
	counts := make(map[string]int, len(h.Ports))
	for _, p := range h.Ports {
		counts[p]++
	}
	for _, p := range o.Ports {
		if counts[p] == 0 {
			return false
		}
		counts[p]--
	}
	if len(h.Radios) != len(o.Radios) {
		return false
	}
	for key, r := range h.Radios {
		other, ok := o.Radios[key]
		if !ok || r != other {
			return false
		}
	}
	return true
}

// schema2Hardware is the schema-2 upgrade's table: the hardware each profile
// name stood for, exactly as render's own tables read it today (render/
// profile.go:16-23 and render/wifi.go:12 — an ax3, an RB5009 or a CHR already
// looked after therefore renders exactly as now, spec §7 R1). It survives for
// the upgrade, which fills the part from it for a document written before
// schema 3.
var schema2Hardware = map[string]Hardware{
	"hap-ax3": {Board: "hAP ax^3",
		Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
		Radios: map[string]HardwareRadio{
			"2g": {Interface: "wifi2", Band: "2ghz-ax"},
			"5g": {Interface: "wifi1", Band: "5ghz-ax"},
		}},
	"rb5009": {Board: "RB5009",
		Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5", "ether6", "ether7", "ether8"}},
	"chr": {Board: "CHR",
		Ports: []string{"ether1", "ether2"}},
}

// hardwareFromProfile is the schema-2 table read, copied so no caller can
// reach into the table. An unknown profile leaves the part empty, and
// Validate refuses the document (hardware-ports-required) exactly as
// router-profile refused it at every write.
func hardwareFromProfile(profile string) Hardware {
	hw, ok := schema2Hardware[profile]
	if !ok {
		return Hardware{}
	}
	out := Hardware{Board: hw.Board, Ports: append([]string(nil), hw.Ports...)}
	if len(hw.Radios) > 0 {
		out.Radios = make(map[string]HardwareRadio, len(hw.Radios))
		for k, r := range hw.Radios {
			out.Radios[k] = r
		}
	}
	return out
}
