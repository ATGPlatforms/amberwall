package intent

import (
	"maps"
	"slices"
)

// hardware is the strict tier's rule for the ports and radios (Any MikroTik
// spec D1): the document's internet port and every network's ports are ports
// the part lists, and every band the settings configure has a radio. The
// names, paths and sentences are the ones the take-over's facts check used,
// so a household reads the same words whichever door refused them. A band
// Validate already refuses (radio-band) is left to it, exactly as the facts
// check left it: the guard on BandWords.
func (v *validator) hardware(d *Document) {
	hw := d.Router.Hardware
	if w := d.WAN.Interface; w != "" && !slices.Contains(hw.Ports, w) {
		v.addf("wan.interface", "internet-port-not-on-router", w,
			"This router has no port called '%s', so the internet can't come in on it.", w)
	}
	for i, n := range d.Networks {
		for j, port := range n.Ports {
			if slices.Contains(hw.Ports, port) {
				continue
			}
			v.addf(item(item("networks", n.Key, i)+".ports", port, j), "port-not-on-router", port,
				"This router has no port called '%s', so no network can use it.", port)
		}
	}
	for _, band := range slices.Sorted(maps.Keys(d.Wifi.Radios)) {
		if _, words := BandWords[band]; !words {
			continue // Validate's radio-band already spoke for it
		}
		if _, ok := hw.Radios[band]; !ok {
			v.addf("wifi.radios["+band+"]", "radio-not-on-router", band,
				"This router has no %s radio.", BandWords[band])
		}
	}
}
