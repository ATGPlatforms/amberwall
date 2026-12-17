package reconcile

import (
	"testing"
	"time"
)

func TestParseRouterOSDuration(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"520w1d", 520*7*day + day, true}, // a ten-year certificate, as /certificate prints it
		{"4w2d", 4*7*day + 2*day, true},
		{"1d2h3m4s", day + 2*time.Hour + 3*time.Minute + 4*time.Second, true},
		{"2h30m", 2*time.Hour + 30*time.Minute, true},
		{"45s", 45 * time.Second, true},
		{"800w", 800 * 7 * day, true},
		// "ms" is a unit of its own: read letter by letter, "500ms" would be
		// 500 minutes plus nothing.
		{"500ms", 500 * time.Millisecond, true},
		{"1m30s500ms", time.Minute + 30*time.Second + 500*time.Millisecond, true},
		// RouterOS's other spelling: whole units, then a clock.
		{"51w6d10:44:32", 51*7*day + 6*day + 10*time.Hour + 44*time.Minute + 32*time.Second, true},
		{"13:24:05", 13*time.Hour + 24*time.Minute + 5*time.Second, true},
		// An expired certificate counts down past zero.
		{"-4w2d", -(4*7*day + 2*day), true},
		// Unparseable: never a false pass — the caller reports "could not check".
		{"", 0, false},
		{"   ", 0, false},
		{"520", 0, false},      // a number with no unit
		{"w", 0, false},        // a unit with no number
		{"1y", 0, false},       // RouterOS has no year unit
		{"soon", 0, false},     // /certificate says this for a cert with no expiry
		{"1d2x", 0, false},     // an unknown unit after a good one
		{"10:61", 0, false},    // half a clock: no seconds
		{"10:61:00", 0, false}, // a whole clock with an impossible minute
		{"10:00:61", 0, false},
		{"-", 0, false},
		// Absurd input never wraps int64 into a comfortable-looking small
		// number: it is unreadable, and the caller says so.
		{"1000000w", 0, false},
		{"9223372036854775808w", 0, false}, // wider than int64 itself
		{"9223372036854775807:00:00", 0, false},
		// The hours alone fit; the minutes are what wrap.
		{"2562047:59:59", 0, false},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, ok := parseRouterOSDuration(tc.in)
			if ok != tc.ok {
				t.Fatalf("parseRouterOSDuration(%q) ok = %v, want %v (got %v)", tc.in, ok, tc.ok, got)
			}
			if ok && got != tc.want {
				t.Errorf("parseRouterOSDuration(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
