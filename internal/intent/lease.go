package intent

import (
	"regexp"
	"strconv"
)

// leaseForm is spec §2.3's grammar for a lease time: weeks, days, hours,
// minutes and seconds, each a number and its letter, in that order, and each
// at most once. Load writes it as RouterOS stores it (CanonicalLeaseTime):
// 24h is 1d.
var leaseForm = regexp.MustCompile(`^(\d+w)?(\d+d)?(\d+h)?(\d+m)?(\d+s)?$`)

// leaseMost is the longest lease time, 52 weeks, in seconds (⚑8).
const leaseMost = 52 * 7 * 24 * 60 * 60

// leaseUnits is each of leaseForm's parts in seconds, in its order.
var leaseUnits = [...]uint64{7 * 24 * 60 * 60, 24 * 60 * 60, 60 * 60, 60, 1}

// leaseTimes holds spec §2.3's rule for each network's lease time: written in
// the router's grammar, longer than nothing, and at most 52 weeks (⚑8). The
// main network's lease time is in the take-over's LAN core (§2.6), where a
// value the router refused would stop the script before the router is
// reachable again. An empty lease time is Validate's problem.
func (v *validator) leaseTimes(d *Document) {
	for i, n := range d.Networks {
		s := n.DHCP.LeaseTime
		if s == "" {
			continue
		}
		p := item("networks", n.Key, i) + ".dhcp.leaseTime"
		name := called(n.Name, n.Key)
		secs, ok := leaseSeconds(s)
		switch {
		case !ok:
			v.addf(p, "lease-time-form", s, "The time a device on '%s' keeps its address must be written like 1d, 4h or 1w2d, not '%s'.", name, s)
		case secs == 0:
			v.addf(p, "lease-time-zero", s, "The time a device on '%s' keeps its address must be longer than 0s, like 1d or 4h, not '%s'.", name, s)
		case secs > leaseMost:
			v.addf(p, "lease-time-too-long", s, "The time a device on '%s' keeps its address can be 52 weeks (52w) at most, not '%s'.", name, s)
		}
	}
}

// leaseSeconds reads s in leaseForm's grammar and gives its length in
// seconds. A part longer than 52 weeks on its own gives one second more than
// 52 weeks, so a number too big to count in 64 bits still reads as too long,
// never as a short lease it would come round to.
func leaseSeconds(s string) (uint64, bool) {
	m := leaseForm.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	var secs uint64
	for i, part := range m[1:] {
		if part == "" {
			continue
		}
		// A number too big for 64 bits reads as the largest that fits
		// (strconv), which is too long as well.
		n, _ := strconv.ParseUint(part[:len(part)-1], 10, 64)
		if n > leaseMost/leaseUnits[i] {
			return leaseMost + 1, true
		}
		secs += n * leaseUnits[i]
	}
	return secs, true
}

// CanonicalLeaseTime is s as RouterOS stores a lease time (CHR 7.24.1):
// each unit from weeks down to seconds, as many times as it fits, with no
// zero part and no leading zero, so 24h is 1d. A value the rules refuse comes
// back as written, so each refusal still quotes what was typed.
func CanonicalLeaseTime(s string) string {
	secs, _ := leaseSeconds(s)
	if secs == 0 || secs > leaseMost {
		return s
	}
	var out []byte
	for i, unit := range leaseUnits {
		if secs >= unit {
			out = strconv.AppendUint(out, secs/unit, 10)
			out = append(out, "wdhms"[i])
			secs %= unit
		}
	}
	return string(out)
}

// normaliseLeaseTimes writes each network's lease time in the form RouterOS
// stores it, so 24h loads as 1d and the draft says what the router keeps.
func normaliseLeaseTimes(d *Document) {
	for i := range d.Networks {
		d.Networks[i].DHCP.LeaseTime = CanonicalLeaseTime(d.Networks[i].DHCP.LeaseTime)
	}
}
