package routeros

import (
	"cmp"
	"strings"
)

// The RouterOS versions Amberwall knows about (launch-safety spec T11): one
// definition, which preflight, Connect and audit item 16 all read.
//
// MinVersion is the floor. Below it the take-over stops with update
// instructions and Connect refuses with a *VersionError, both before anything
// is written. It rose from 7.20.1 to 7.24.1 on 2026-09-11 (decision 1):
// 7.20.1 is where the REST JSON CVE was fixed, but 7.24.1 was
// then the only RouterOS anything here had ever run against, and the renderer
// disables /ip/service's reverse-proxy row unconditionally — a set-only menu,
// so a build without that row fails the differ and the take-over's pre-reset
// dry run (M2b spec deviation 20). Raising the floor was the answer to that;
// verifying 7.20.x on real hardware was the alternative, and nobody has.
//
// TestedVersion is the ceiling. Above it nothing stops, but the take-over's
// found card and the Router screen say the router is newer than any Amberwall
// has been tested with, and audit item 16 says so of the update it offers.
// CI's CHR runs this version too: scripts/chr/VERSION holds it, and
// TestTestedVersionIsTheCHRsVersion fails when the two differ.
const (
	MinVersion    = "7.24.1" // the oldest RouterOS Amberwall runs on
	TestedVersion = "7.24.5" // the newest a release was benched and CI-tested on
)

// CompareVersions returns -1, 0 or 1 as RouterOS version a is older than,
// the same as, or newer than b.
//
// It reads each dot-separated part's leading number. A RouterOS pre-release
// carries its tag on its last part ("7.25rc1", "7.25beta2"), so it compares
// as the release it leads to. A missing part is 0, so "7.25" and "7.25.0" are
// the same version, and anything after the number, such as " (stable)", is
// ignored.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		x, y := 0, 0
		if i < len(pa) {
			x = leadingInt(pa[i])
		}
		if i < len(pb) {
			y = leadingInt(pb[i])
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// VersionError is Connect's refusal of a router older than MinVersion: Have
// is the version the router runs, Need the one it needs, and Arch the
// router's architecture ("arm64"), or "" when it wasn't read. The bootstrap
// returns it after reading the version and before writing anything. Its
// sentence is the household's.
type VersionError struct{ Have, Need, Arch string }

func (e *VersionError) Error() string { return e.Sentence("try again") }

// Sentence is the household's words for e: the version the router runs, the
// one it needs, UpdateSteps for its architecture, and last "Then " + again +
// ".". Connect's again is "try again", and the take-over's "check again",
// after its Check again button.
func (e *VersionError) Sentence(again string) string {
	return "This router runs RouterOS " + e.Have + ". Amberwall needs " + e.Need + " or newer. " +
		UpdateSteps(e.Arch) + " Then " + again + "."
}

// UpdateSteps is how to update RouterOS, in the household's words: from
// WinBox when the router has internet, and from packages downloaded on this
// computer when it hasn't. RouterOS updates every installed package
// together, so the steps name them all. arch is the router's architecture,
// or "" when it isn't known, and the steps then say where WinBox shows it.
// The version refusals and the audit's update advice all use these words.
func UpdateSteps(arch string) string {
	forArch := "for " + arch
	if arch == "" {
		forArch = "for your router's architecture (System → Resources shows it)"
	}
	return "If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
		"If it hasn't: on this computer, download RouterOS " + forArch + " from mikrotik.com/download, with the extra packages. " +
		"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
		"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot."
}
