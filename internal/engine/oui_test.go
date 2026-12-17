package engine

import (
	"encoding/csv"
	"os"
	"strings"
	"testing"
)

// TestOUITableMatchesItsCSV guards oui_table_gen.go against drifting from
// the oui.csv it was generated from (review round 1, item 3): at ~40,000
// rows a manual diff on every change is impractical, and nothing else
// re-derives the compiled table from the committed CSV. This parses oui.csv
// directly — the same last-occurrence-wins folding genoui's buildRows
// applies, since the full IEEE registry lists a handful of prefixes more
// than once — and compares the resulting entry count and a handful of
// prefixes, spread across the file, against the compiled ouiTable. No
// network, no `go generate`: CI stays hermetic either way. A failure here
// means someone ran `go generate ./internal/engine` and did not commit the
// result, or edited oui_table_gen.go by hand.
func TestOUITableMatchesItsCSV(t *testing.T) {
	f, err := os.Open("oui.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for i, rec := range records {
		if i == 0 { // header
			continue
		}
		if len(rec) != 2 {
			t.Fatalf("oui.csv line %d: want 2 fields, got %d", i+1, len(rec))
		}
		prefix := strings.ToUpper(strings.TrimSpace(rec[0]))
		want[prefix] = strings.TrimSpace(rec[1])
	}
	if len(want) != len(ouiTable) {
		t.Fatalf("oui.csv has %d unique prefixes, ouiTable has %d — run `go generate ./internal/engine` and commit the result", len(want), len(ouiTable))
	}
	for _, prefix := range []string{"000C42", "00000C", "20E52A", "28CDC1", "F01898"} {
		wantVendor, ok := want[prefix]
		if !ok {
			t.Fatalf("test setup: %s not present in oui.csv", prefix)
		}
		if got := ouiTable[prefix]; got != wantVendor {
			t.Errorf("ouiTable[%q] = %q, want %q (from oui.csv)", prefix, got, wantVendor)
		}
	}
}

func TestVendorFor(t *testing.T) {
	cases := []struct{ mac, want string }{
		{"F0:18:98:11:22:33", "Apple, Inc."},
		{"D8:3A:DD:00:00:01", "Raspberry Pi Trading Ltd"},
		{"00:0C:42:AB:CD:EF", "Routerboard.com"},
		{"52:54:00:12:34:56", ""}, // locally administered (QEMU): no vendor
		{"D2:11:22:33:44:55", ""}, // randomized: no vendor
		{"FF:FF:FF:FF:FF:FF", ""}, // broadcast/unknown
		// A globally-administered prefix (the 0x02 bit is clear, so the lookup
		// really does run) that the IEEE has not assigned to anybody. The three
		// cases above all fail the locally-administered test first, so without
		// this one nothing proved a miss in the table itself reads as "no
		// vendor" rather than as some neighbouring entry.
		{"00:FF:FF:11:22:33", ""},
		{"junk", ""},
	}
	for _, c := range cases {
		if got := vendorFor(c.mac); got != c.want {
			t.Errorf("vendorFor(%q) = %q, want %q", c.mac, got, c.want)
		}
	}
}
