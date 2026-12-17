package routeros

import (
	"os"
	"strings"
	"testing"
)

// TestTestedVersionIsTheCHRsVersion is launch-safety spec T11's drift test
// (§6.3): TestedVersion is the version CI tests on, and scripts/chr/VERSION
// is the one place CI's CHR takes its version from (scripts/chr/run.sh boots
// it; ci.yml's image cache is keyed on the file). When the ceiling rises,
// both change together. The file is read as run.sh reads it: the
// trailing newlines cut, and nothing else.
func TestTestedVersionIsTheCHRsVersion(t *testing.T) {
	b, err := os.ReadFile("../../scripts/chr/VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimRight(string(b), "\n"); got != TestedVersion {
		t.Errorf("scripts/chr/VERSION holds %q and TestedVersion is %q: raise both together", got, TestedVersion)
	}
}

// TestCompareVersions is launch-safety spec T11's one compare, which the
// floor, the ceiling and Facts.VersionAtLeast all use. Each part is a number,
// a version can have two parts, and RouterOS writes a pre-release's tag on its
// last part. Every row is also checked the other way round.
func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"7.24.1", "7.24.1", 0},
		{"7.24.0", "7.24.1", -1},
		{"7.24.2", "7.24.1", 1},
		{"7.23.9", "7.24.1", -1},
		{"7.25.0", "7.24.9", 1},
		{"6.49.10", "7.24.1", -1},
		{"8.0", "7.24.1", 1},
		// Numbers, not strings: 7.9 is older than 7.10.
		{"7.9", "7.10", -1},
		{"7.24.10", "7.24.9", 1},
		// Two parts: the missing one is 0.
		{"7.25", "7.24.1", 1},
		{"7.24", "7.24.1", -1},
		{"7.25", "7.25.0", 0},
		// A beta or a release candidate compares as the release it leads to.
		{"7.25beta2", "7.24.1", 1},
		{"7.25beta2", "7.25", 0},
		{"7.25rc1", "7.25.1", -1},
		// The channel the router prints after the version is not part of it.
		{"7.24.1 (stable)", "7.24.1", 0},
		{"7.24.4 (stable)", "7.24.1", 1},
		// No version at all is older than any.
		{"", "7.24.1", -1},
	} {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := CompareVersions(tc.b, tc.a); got != -tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

// TestVersionErrorSaysWhatToDo is Connect's refusal of a router below the
// floor, word for word: the version it runs, the one it needs, how to update
// it with internet and without, and then to try again. The packages to
// download are for the router's architecture when Connect read it; when it
// didn't, the words say where WinBox shows it.
func TestVersionErrorSaysWhatToDo(t *testing.T) {
	for _, tc := range []struct{ arch, want string }{
		{"arm64", "This router runs RouterOS 7.20. Amberwall needs 7.24.1 or newer. " +
			"If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
			"If it hasn't: on this computer, download RouterOS for arm64 from mikrotik.com/download, with the extra packages. " +
			"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
			"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot. Then try again."},
		{"", "This router runs RouterOS 7.20. Amberwall needs 7.24.1 or newer. " +
			"If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
			"If it hasn't: on this computer, download RouterOS for your router's architecture (System → Resources shows it) " +
			"from mikrotik.com/download, with the extra packages. " +
			"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
			"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot. Then try again."},
	} {
		var err error = &VersionError{Have: "7.20", Need: "7.24.1", Arch: tc.arch}
		if err.Error() != tc.want {
			t.Errorf("Error() with the architecture %q = %q, want %q", tc.arch, err.Error(), tc.want)
		}
	}
}
