package intent

import (
	"slices"
	"testing"
)

// guestLease gives the fixture's network 'Guests' a lease time.
func guestLease(lease string) func(d *Document) {
	return func(d *Document) { d.Networks[1].DHCP.LeaseTime = lease }
}

// TestCheckAcceptsALeaseTimeInTheGrammarAndTheLimit is the other side of the
// lease-time rows: every unit, units together, and 52 weeks written three
// ways, which is the most (⚑8).
func TestCheckAcceptsALeaseTimeInTheGrammarAndTheLimit(t *testing.T) {
	for _, lease := range []string{"1s", "90m", "4h", "1w2d", "364d", "8736h", "52w"} {
		t.Run(lease, func(t *testing.T) {
			d := loadFixture(t)
			guestLease(lease)(d)
			if problems := Check(d); len(problems) > 0 {
				t.Errorf("Check refuses the lease time %q:%s", lease, describeQuoted(problems))
			}
		})
	}
}

// TestAnEmptyLeaseTimeIsValidatesProblemAlone: Validate refuses an empty lease
// time, and the strict tier, which would read it as a lease time of nothing,
// leaves it to Validate's sentence.
func TestAnEmptyLeaseTimeIsValidatesProblemAlone(t *testing.T) {
	d := loadFixture(t)
	guestLease("")(d)
	var got []string
	for _, p := range Check(d) {
		if p.Path == "networks[guest].dhcp.leaseTime" {
			got = append(got, p.Rule)
		}
	}
	if want := []string{"lease-time-required"}; !slices.Equal(got, want) {
		t.Errorf("Check refuses %q, want %q", got, want)
	}
}

// TestCanonicalLeaseTimeIsRouterOSsForm is the form RouterOS stores a lease
// time in (CHR 7.24.1): each unit, weeks first, as many times as it fits,
// with no zero part and no leading zero. A value the rules refuse comes back
// as written, so each refusal still quotes what was typed.
func TestCanonicalLeaseTimeIsRouterOSsForm(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// Respelled.
		{"24h", "1d"}, {"48h", "2d"}, {"1d24h", "2d"}, {"72h", "3d"}, {"7d", "1w"}, {"14d", "2w"},
		{"60m", "1h"}, {"3600s", "1h"}, {"90m", "1h30m"}, {"120m", "2h"}, {"86400s", "1d"},
		{"01d", "1d"}, {"0w1d", "1d"}, {"007h", "7h"},
		// As sent.
		{"1d", "1d"}, {"4h", "4h"}, {"30m", "30m"}, {"12h", "12h"}, {"2w", "2w"}, {"1h30m", "1h30m"},
		{"1d12h", "1d12h"}, {"52w", "52w"}, {"1w", "1w"}, {"1s", "1s"}, {"1w2d3h4m5s", "1w2d3h4m5s"},
		// Back as written: nothing, more than 52 weeks, or outside the grammar.
		{"", ""}, {"0s", "0s"}, {"0w0d0h0m0s", "0w0d0h0m0s"}, {"53w", "53w"}, {"400d", "400d"},
		{"4294967296s", "4294967296s"}, {"99999999999999999999w", "99999999999999999999w"},
		{"24 hours", "24 hours"}, {"1D", "1D"}, {"1d ", "1d "}, {"4h\t", "4h\t"},
	} {
		if got := CanonicalLeaseTime(c.in); got != c.want {
			t.Errorf("CanonicalLeaseTime(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
