package feeds

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// The formula is spec §4's: KiB = clamp(ceil(entries × 200 × 1.5 / 1024),
// 2048, 98304). 200 × 1.5 is exactly 300, so it is integer arithmetic and
// there is no rounding to argue about (decision P7).
func TestCacheKiB(t *testing.T) {
	cases := []struct {
		entries, want int
		why           string
	}{
		{0, MinCacheKiB, "no lists at all still leaves the floor"},
		{1, MinCacheKiB, "one name is still the floor"},
		{6990, MinCacheKiB, "the last count that stays on the floor"},
		{6991, 2049, "one name more lifts it off the floor"},
		{79491, 23289, "HaGeZi Light on its own"},
		{219885, 64420, "all three shipped lists together, still under the warning"},
		{223692, 65535, "the last count below the 64 MiB warning"},
		{223693, WarnKiB, "the first count that reaches it"},
		{335541, MaxCacheKiB, "the first count that reaches the cap"},
		{5000000, MaxCacheKiB, "and nothing goes past it"},
		{-1, MinCacheKiB, "a negative count is a bug upstream, not a negative cache"},
	}
	for _, c := range cases {
		if got := CacheKiB(c.entries); got != c.want {
			t.Errorf("CacheKiB(%d) = %d, want %d (%s)", c.entries, got, c.want, c.why)
		}
	}
}

func TestCacheBudgetsAreTheSpecsNumbers(t *testing.T) {
	if MinCacheKiB != 2048 || MaxCacheKiB != 98304 || WarnKiB != 65536 {
		t.Fatalf("budgets = %d %d %d", MinCacheKiB, MaxCacheKiB, WarnKiB)
	}
}

// The floor has a twin: render's dnsCacheFloorKiB is what a router gets when
// the params carry no size, and render is pure — it may not import this
// package (decision P1 keeps the edges the other way too), so the number is
// written out there. This test reads the renderer's source and fails if the
// two ever drift, the same device engine.TestSafeSearchNamesMatchTheRenderer
// uses for the safe-search table.
func TestTheCacheFloorIsTheOneTheRendererWritesOut(t *testing.T) {
	src, err := os.ReadFile("../render/dns.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`dnsCacheFloorKiB = (\d+)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("render's dnsCacheFloorKiB has moved; this test has to move with it")
	}
	floor, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if floor != MinCacheKiB {
		t.Fatalf("render renders %d KiB with no size and feeds' floor is %d", floor, MinCacheKiB)
	}
}
