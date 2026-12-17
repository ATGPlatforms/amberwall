package feeds

// The router's DNS cache is sized from the total number of adlist entries
// across the enabled lists (spec §4): KiB = clamp(ceil(entries × 200 × 1.5 /
// 1024), 2048, 98304). 200 bytes per entry is RouterOS's own rough cost and
// 1.5 is the headroom the master spec §6.4 asks for.
const (
	// MinCacheKiB is what a router gets with no lists at all — the value
	// render.Params.DNSCacheKiB == 0 means. Its twin is render's own
	// dnsCacheFloorKiB, which has to be written out there because render may
	// not import this package; TestTheCacheFloorIsTheOneTheRendererWritesOut
	// reads that line and fails if the two ever drift.
	MinCacheKiB = 2048
	// MaxCacheKiB is the ceiling; past it a small router has no memory left
	// for anything else.
	MaxCacheKiB = 98304
	// WarnKiB is 64 MiB: the Protect screen and the review say "That is a
	// lot for a small router." at or above it (spec §4, §11).
	WarnKiB = 65536
	// MaxThreatEntries is the capacity budget across every threat list
	// (spec §4, D6): 60 000 rows, filled in catalogue order, and the feed
	// that crosses the line is cut short rather than dropped. The number is
	// the master spec's; what it is really bounding is the router's RAM, and
	// the bench day is what measures that.
	MaxThreatEntries = 60000
	// MinResolverEntries is the floor under a resolver source's own count
	// (decision 7, 2026-09-08). The two shipped sources parse to hundreds of
	// addresses; a body that yields fewer than ten of them has been
	// truncated, and the fetcher refuses it rather than overwrite the file
	// the router is using. Adlists are not subject to it — they keep
	// ParseList's own ten-name floor, which is a different check on a
	// different kind of body.
	MinResolverEntries = 10
	// MaxResolverEntries is the ceiling over a resolver source's own count,
	// counted after the rows that are not single public addresses are left
	// out (launch-safety spec S3). The catalogue's two sources measured
	// 2 014 (IPv4) and 1 365 (IPv6) rows; a source that keeps more than
	// 20 000 is refused, and the file the router is using stays.
	MaxResolverEntries = 20000
	// bytesPerEntry is 200 × 1.5, exactly.
	bytesPerEntry = 300
)

// CacheKiB is the router's cache-size for a given total entry count.
func CacheKiB(entries int) int {
	if entries <= 0 {
		return MinCacheKiB
	}
	// int64 because a 32 MiB body of four-byte names is about 7 M entries, and
	// entries × 300 passes MaxInt32 just past that — on a 32-bit build the
	// product would wrap and a huge list would quietly get the floor.
	kib := (int64(entries)*bytesPerEntry + 1023) / 1024
	if kib < MinCacheKiB {
		return MinCacheKiB
	}
	if kib > MaxCacheKiB {
		return MaxCacheKiB
	}
	return int(kib)
}
