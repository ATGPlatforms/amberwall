package engine

import "testing"

func TestNormalizeMAC(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"aa:bb:cc:dd:ee:01", "AA:BB:CC:DD:EE:01", true},
		{"AA-BB-CC-DD-EE-01", "AA:BB:CC:DD:EE:01", true},
		{"junk", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := normalizeMAC(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("normalizeMAC(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestIsRandomizedMAC(t *testing.T) {
	if !isRandomizedMAC("D2:11:22:33:44:55") { // 0xD2 = …10: locally administered, unicast
		t.Fatal("D2:… must be flagged randomized")
	}
	if isRandomizedMAC("D8:3A:DD:00:00:01") { // 0xD8 = …00: globally unique (Raspberry Pi OUI)
		t.Fatal("D8:3A:DD (global OUI) must not be flagged")
	}
	if isRandomizedMAC("01:00:5E:00:00:01") { // multicast, not "randomized"
		t.Fatal("multicast must not be flagged")
	}
}
