package intent

import (
	"strconv"
	"strings"
)

// rulePorts holds spec §2.3's rule for the ports a rule names, as RouterOS
// reads them: each port in digits alone, with no sign and no leading zero,
// and a range written low-high with low below high. On the CHR, RouterOS
// refuses 080, and stores +80 and 80-80 as 80, so a rule written so is drift
// that never clears (plan Task 23). Validate's looser rule (validPorts)
// stays, and a value it refuses is its problem alone, so this rule reads only
// what validPorts accepts: one value, one problem. The sentence names the
// plain form. Nothing is normalised: a leading zero may be meant as octal, so
// what 080 means is not certain.
func (v *validator) rulePorts(d *Document) {
	for i, r := range d.Rules {
		s := r.Target.Value
		if r.Target.Type != "port" || !validPorts(s) || plainPorts(s) {
			continue
		}
		v.addf(item("rules", r.Key, i)+".target.value", "rule-ports-form", s, "The rule '%s' must name its ports without a plus sign, leading zeros or a range of one port: write '%s', not '%s'.", called(r.Name, r.Key), plainForm(s), s)
	}
}

// plainPorts reports whether s, which validPorts accepts, is written plainly:
// each part a plain number, or two plain numbers low-high with low below high.
func plainPorts(s string) bool {
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		if !plainNumber(lo) {
			return false
		}
		if isRange {
			a, _ := strconv.Atoi(lo)
			b, _ := strconv.Atoi(hi)
			if !plainNumber(hi) || a >= b {
				return false
			}
		}
	}
	return true
}

// plainNumber reports whether n is digits alone, with no leading zero.
// strconv.Atoi, which validPorts reads a port with, takes a sign and leading
// zeros as well.
func plainNumber(n string) bool {
	return strings.Trim(n, "0123456789") == "" && !strings.HasPrefix(n, "0")
}

// plainForm is s, which validPorts accepts, written plainly: each number as
// strconv reads it, so without its sign or leading zeros, and a range of one
// port as that port.
func plainForm(s string) string {
	parts := strings.Split(s, ",")
	for i, part := range parts {
		lo, hi, isRange := strings.Cut(part, "-")
		a, _ := strconv.Atoi(lo)
		b, _ := strconv.Atoi(hi)
		if !isRange || a == b {
			parts[i] = strconv.Itoa(a)
			continue
		}
		parts[i] = strconv.Itoa(a) + "-" + strconv.Itoa(b)
	}
	return strings.Join(parts, ",")
}
