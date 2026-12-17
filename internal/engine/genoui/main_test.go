package main

import (
	"strings"
	"testing"
)

// TestBuildRowsCollapsesADuplicatePrefixInsteadOfEmittingItTwice covers the
// Task 29 OUI measurement: the full IEEE registry snapshot (unlike the
// curated 54-line one genoui previously only ever saw) contains a handful of
// prefixes listed more than once. A Go map *literal* — unlike a plain
// runtime map built with table[k]=v in a loop — rejects a repeated key
// outright as a compile error ("duplicate key ... in map literal"), so
// emitting one row per raw CSV line, duplicates included, does not risk
// stale data, it fails the build outright. The last occurrence in the CSV
// wins, the same way an ordinary map-building loop would behave.
func TestBuildRowsCollapsesADuplicatePrefixInsteadOfEmittingItTwice(t *testing.T) {
	records := [][]string{
		{"prefix", "vendor"}, // header, skipped
		{"0001C8", "First Registrant"},
		{"AABBCC", "Solo Vendor"},
		{"0001c8", "Second Registrant"}, // same prefix, different case, later row
	}
	rows, dataRows, err := buildRows(records)
	if err != nil {
		t.Fatalf("buildRows: %v", err)
	}
	if dataRows != 3 {
		t.Errorf("dataRows = %d, want 3", dataRows)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %#v, want 2 entries (the duplicate collapsed)", rows)
	}
	joined := rows[0] + rows[1]
	if want := `"0001C8": "Second Registrant",` + "\n"; !strings.Contains(joined, want) {
		t.Errorf("rows = %q, want the LAST occurrence %q to have won", joined, want)
	}
	if strings.Contains(joined, "First Registrant") {
		t.Errorf("rows = %q, the earlier occurrence must not survive", joined)
	}
}

// buildRows's own len(rec) != 2 guard is not exercised by a dedicated test:
// main's csv.Reader defaults FieldsPerRecord to the header row's own count,
// so ReadAll itself already rejects any data row with a different field
// count before buildRows ever sees it — a test constructing such a record
// directly would be exercising a path main can never actually reach
// (review round 1, item 4).

func TestBuildRowsRejectsABadPrefixLength(t *testing.T) {
	records := [][]string{
		{"prefix", "vendor"},
		{"0001C", "Too Short"},
	}
	if _, _, err := buildRows(records); err == nil {
		t.Fatal("want an error for a 5-character prefix")
	}
}
