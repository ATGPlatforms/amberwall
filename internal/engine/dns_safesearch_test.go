package engine

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The renderer owns the safe-search table (internal/render/dns.go's
// safeSearchEntries) and engine must not import render (master §4.3), so the
// eight names are written out in dns.go. This test reads the renderer's
// source and fails if the two ever disagree — reading the source directly is
// what the master's import ban requires.
func TestSafeSearchNamesMatchTheRenderer(t *testing.T) {
	src, err := os.ReadFile("../render/dns.go")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)var safeSearchEntries = \[\]struct.*?\n\}`).Find(src)
	if block == nil {
		t.Fatal("render's safeSearchEntries table has moved; this test has to move with it")
	}
	var want []string
	for _, m := range regexp.MustCompile(`\{"[^"]*", "([^"]+)", "[^"]+"\}`).FindAllSubmatch(block, -1) {
		want = append(want, string(m[1]))
	}
	if len(want) != 8 {
		t.Fatalf("read %d names out of the renderer's table: %v", len(want), want)
	}
	got := slices.Clone(safeSearchNames)
	slices.Sort(got)
	slices.Sort(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("the classifier rewrites %v; the renderer rewrites %v", got, want)
	}
}
