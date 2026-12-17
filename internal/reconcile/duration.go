package reconcile

import (
	"strconv"
	"strings"
	"time"
)

// routerOSUnits are the units RouterOS prints a duration with. "ms" is listed
// so it is read as one unit: scanned letter by letter, "500ms" would be five
// hundred minutes followed by nothing at all.
var routerOSUnits = map[string]time.Duration{
	"ms": time.Millisecond,
	"s":  time.Second,
	"m":  time.Minute,
	"h":  time.Hour,
	"d":  24 * time.Hour,
	"w":  7 * 24 * time.Hour,
}

// parseRouterOSDuration reads RouterOS's own compact duration — "520w1d",
// "1d2h3m4s", "45s", "500ms" — and its other spelling, whole units followed by
// a clock ("51w6d10:44:32", "13:24:05"). Neither is a Go duration, and Go's own
// parser rejects both (no "w", no "d", no clock).
//
// It reports ok=false rather than a zero duration for anything it does not
// recognise, and every caller must act on that: a certificate whose
// expires-after cannot be read is "could not check", never "more than a year
// away". A negative value ("-4w2d", a certificate that expired a month ago)
// parses, so an expired certificate is a finding rather than a puzzle.
func parseRouterOSDuration(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	neg := false
	if rest, cut := strings.CutPrefix(s, "-"); cut {
		neg, s = true, rest
	}
	if s == "" {
		return 0, false
	}
	var total time.Duration
	for s != "" {
		n, rest, ok := leadingInt(s)
		if !ok {
			return 0, false
		}
		s = rest
		// A colon here ends the unit part and starts the clock: the number
		// just read is hours, and what follows is minutes and seconds.
		if strings.HasPrefix(s, ":") {
			d, ok := parseClock(n, s)
			if !ok {
				return 0, false
			}
			total += d
			s = ""
			break
		}
		i := 0
		for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
			i++
		}
		unit, ok := routerOSUnits[s[:i]]
		if !ok {
			return 0, false
		}
		if total, ok = addUnits(total, n, unit); !ok {
			return 0, false
		}
		s = s[i:]
	}
	if neg {
		total = -total
	}
	return total, true
}

// parseClock reads ":mm:ss" given the hours already scanned.
func parseClock(hours int, s string) (time.Duration, bool) {
	mins, rest, ok := leadingInt(strings.TrimPrefix(s, ":"))
	if !ok || !strings.HasPrefix(rest, ":") {
		return 0, false
	}
	secs, rest, ok := leadingInt(strings.TrimPrefix(rest, ":"))
	if !ok || rest != "" || mins > 59 || secs > 59 {
		return 0, false
	}
	// Every part goes through the guard, not just the hours (fix round 2, minor
	// 4): "2562047:59:59" fits in the hours alone and wraps negative on the
	// minutes, which would otherwise come back as a confident answer.
	total, ok := addUnits(0, hours, time.Hour)
	if !ok {
		return 0, false
	}
	if total, ok = addUnits(total, mins, time.Minute); !ok {
		return 0, false
	}
	return addUnits(total, secs, time.Second)
}

// addUnits adds n of a unit to a running total, refusing anything that would
// wrap int64. RouterOS prints nothing remotely that large, but a corrupt or
// hostile read must not fold into a comfortable-looking small number — the
// certificate check would then read "plenty of time left" from nonsense
// instead of saying it could not tell (fix round 1, minor 7).
func addUnits(total time.Duration, n int, unit time.Duration) (time.Duration, bool) {
	if n < 0 {
		return 0, false
	}
	d := time.Duration(n) * unit
	if n != 0 && d/unit != time.Duration(n) {
		return 0, false
	}
	sum := total + d
	if sum < total {
		return 0, false
	}
	return sum, true
}

// leadingInt splits the digits off the front of s. It reports false for a
// string that does not start with one, so a unit with no number ("w") is
// unparseable rather than zero.
func leadingInt(s string) (int, string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, s, false
	}
	n, err := strconv.Atoi(s[:i])
	if err != nil {
		return 0, s, false
	}
	return n, s[i:], true
}
