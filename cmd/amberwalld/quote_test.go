package main

import (
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestRenderAndRouterOSEscapeValuesAlike holds RouterOS's string escape to
// one rule. The rule is written twice: render's forceQuote quotes a value for
// the take-over script, behind render.Quote, and routeros.Quote quotes one
// spliced into a console command over SSH. render may not import routeros
// (master spec §4.3), and this package may import both, so the two are held
// together here. A change made to one copy and not the other fails.
func TestRenderAndRouterOSEscapeValuesAlike(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		bare     bool // render.Quote leaves the value as it is
	}{
		{"a plain name", "ether1", true},
		{"a double quote", `ad"min`, false},
		{"a backslash", `ether\1`, false},
		{"a dollar sign", "$ether1", false},
		{"all three side by side", `a\"b\$c`, false},
		{"the interface payload", "ether1] ; /system reboot ; [find", false},
		{"the user payload", `x" ; /system reboot ; :put "`, false},
		{"empty", "", false},
		{"a non-ASCII name", "Küche", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, q := render.Quote(tc.in), routeros.Quote(tc.in)
			if tc.bare {
				// The one difference, and a deliberate one: render leaves a
				// plain value bare, and routeros.Quote quotes whatever it
				// gets. Neither escapes anything in it.
				if want := `"` + tc.in + `"`; r != tc.in || q != want {
					t.Errorf("render.Quote(%q) = %s, routeros.Quote = %s; want %s and %s", tc.in, r, q, tc.in, want)
				}
				return
			}
			if r != q {
				t.Errorf("render.Quote(%q) = %s, routeros.Quote = %s; want the same", tc.in, r, q)
			}
		})
	}
}
