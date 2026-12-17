package intent

import "testing"

// TestASentenceNamesAThingWithoutItsHiddenCharacters: a sentence names a
// thing by what called gives, and called takes the name readable (plan
// ruling PW-31). The every-string rule refuses a name with a hidden character
// in it; every other sentence about the thing names it without the
// character, or by its key when nothing readable is left. The problem is one
// Validate raises, so the sentence is the render gate's own.
func TestASentenceNamesAThingWithoutItsHiddenCharacters(t *testing.T) {
	for _, c := range []struct{ row, name, want string }{
		{"a name with a tab", "Guests\t", "Say how long a device on 'Guests' keeps its address, like 1d or 4h."},
		{"a name made only of hidden characters", "\t\x7f\u0085", "Say how long a device on 'guest' keeps its address, like 1d or 4h."},
	} {
		t.Run(c.row, func(t *testing.T) {
			d := loadFixture(t)
			d.Networks[1].Name = c.name
			d.Networks[1].DHCP.LeaseTime = ""
			problems := Validate(d)
			for _, p := range problems {
				if p.Path == "networks[guest].dhcp.leaseTime" && p.Rule == "lease-time-required" {
					if p.Message != c.want {
						t.Errorf("Validate says %q, want %q", p.Message, c.want)
					}
					return
				}
			}
			t.Errorf("no lease-time-required problem at %q; Validate raised:%s", "networks[guest].dhcp.leaseTime", describeQuoted(problems))
		})
	}
}
