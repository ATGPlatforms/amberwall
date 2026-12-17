package collect

import "testing"

func TestParseUptime(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		err  bool
	}{
		{"41m20s", 41*60 + 20, false},
		{"1w3d13h50m59s", 7*86400 + 3*86400 + 13*3600 + 50*60 + 59, false},
		{"59s", 59, false},
		{"1h2m3s500ms", 3600 + 120 + 3, false}, // ms ignored
		{"", 0, true},
		{"12", 0, true},
		{"3x", 0, true},
	}
	for _, c := range cases {
		got, err := ParseUptime(c.in)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("ParseUptime(%q) = %d, %v; want %d, err=%v", c.in, got, err, c.want, c.err)
		}
	}
}

func TestParseCounterIsStrict(t *testing.T) {
	if _, err := parseUint("1.5GiB"); err == nil {
		t.Fatal("rounded pretty values must be rejected, not silently parsed (spike binding)")
	}
	if v, err := parseUint("812345678"); err != nil || v != 812345678 {
		t.Fatalf("parseUint = %d %v", v, err)
	}
	if v, err := parseUint(""); err != nil || v != 0 {
		t.Fatalf("absent counter should read 0, got %d %v", v, err)
	}
}
