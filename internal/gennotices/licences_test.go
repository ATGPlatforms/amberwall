package main

// F9 (final review): a missing licence text is an error, never a silent
// skip (the Go standard library's, Figtree's), and the Workbox entry carries
// the MIT text from web/node_modules/workbox-core/LICENSE rather than a URL.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// completeFixture is the fixtures every writtenNotices test needs (V-a1, the
// first half's follow-up): a web tree with the Workbox licence, so a licence
// test that removes ONE file fails on that file and on nothing else. At the
// base these tests passed for the wrong reason — the fixture had no
// workbox-core/LICENSE, so writtenNotices failed on the Workbox read whatever
// the test had removed, and the Go test's "LICENSE" match caught the Workbox
// message too.
func completeFixture(t *testing.T) string {
	t.Helper()
	return fixtureWeb(t, map[string]string{"workbox-core": "MIT Workbox"})
}

// seedGoLicence gives the fixture a GOROOT whose licence exists; the tests
// that want it missing set their own empty GOROOT instead.
func seedGoLicence(t *testing.T) {
	t.Helper()
	goroot := t.TempDir()
	if err := os.WriteFile(filepath.Join(goroot, "LICENSE"), []byte("Go licence"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOROOT", goroot)
}

// TestWrittenNoticesFailsWhenTheGoLicenceIsMissing: a GOROOT with no LICENSE
// (a distribution's trimmed-down Go, say) must fail the run, the way a module
// with no licence file does.
func TestWrittenNoticesFailsWhenTheGoLicenceIsMissing(t *testing.T) {
	t.Setenv("GOROOT", t.TempDir())
	_, err := writtenNotices(completeFixture(t))
	if err == nil {
		t.Fatal("a GOROOT with no LICENSE went unnoticed")
	}
	if !strings.Contains(err.Error(), "reading the Go licence") {
		t.Fatalf("err = %v, want it to name the Go licence", err)
	}
}

// TestWrittenNoticesFailsWhenTheFigtreeTextIsMissing: the font's licence
// file is part of the tree, so its absence is an error.
func TestWrittenNoticesFailsWhenTheFigtreeTextIsMissing(t *testing.T) {
	seedGoLicence(t)
	web := completeFixture(t)
	if err := os.Remove(filepath.Join(web, "public", "fonts", "figtree-OFL.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := writtenNotices(web); err == nil {
		t.Fatal("a missing Figtree licence text went unnoticed")
	} else if !strings.Contains(err.Error(), "reading the Figtree licence") {
		t.Fatalf("err = %v, want it to name the Figtree licence", err)
	}
}

// TestWrittenNoticesFailsWhenTheWorkboxTextIsMissing: the Workbox licence is
// read from web/node_modules/workbox-core/LICENSE; without it the run fails.
func TestWrittenNoticesFailsWhenTheWorkboxTextIsMissing(t *testing.T) {
	goroot := t.TempDir()
	if err := os.WriteFile(filepath.Join(goroot, "LICENSE"), []byte("Go licence"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOROOT", goroot)
	if _, err := writtenNotices(fixtureWeb(t, nil)); err == nil {
		t.Fatal("a missing Workbox licence text went unnoticed")
	}
}

// TestWrittenNoticesCarriesTheWorkboxText: the Workbox entry's text is the
// LICENSE file of web/node_modules/workbox-core, not a link to it.
func TestWrittenNoticesCarriesTheWorkboxText(t *testing.T) {
	goroot := t.TempDir()
	if err := os.WriteFile(filepath.Join(goroot, "LICENSE"), []byte("Go licence"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOROOT", goroot)
	entries, err := writtenNotices(fixtureWeb(t, map[string]string{"workbox-core": "MIT\nCopyright Google LLC"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.name, "Workbox") {
			if !strings.Contains(e.text, "Copyright Google LLC") {
				t.Fatalf("the Workbox entry carries no licence text: %q", e.text)
			}
			return
		}
	}
	t.Fatal("no Workbox entry")
}

// TestCollectCarriesEveryLicenceLikeFile (F9): beside the primary entry, a
// module's NOTICE, its extra licence files, and the licence of a linked
// package outside the module root each get their own entry, named with the
// path under the module root; the same rule gives an npm package's extra
// licence files entries of their own. The notes are the primary's, with the
// file's path where the file name stood.
func TestCollectCarriesEveryLicenceLikeFile(t *testing.T) {
	goroot := t.TempDir()
	if err := os.WriteFile(filepath.Join(goroot, "LICENSE"), []byte("Go licence"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOROOT", goroot)
	mod := fixtureModule(t, map[string]string{
		"LICENSE":            "BSD-3-Clause\n",
		"NOTICE":             "Apache NOTICE attribution\n",
		"LICENSE-MMAP-GO":    "Evan Shaw's BSD notice\n",
		"sub/pkg/LICENSE.md": "Fatih Arslan's MIT notice\n",
	})
	web := fixtureWeb(t, map[string]string{"react": "MIT\n", "workbox-core": "MIT\n"})
	if err := os.WriteFile(filepath.Join(web, "node_modules", "react", "NOTICE"), []byte("React NOTICE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deps, err := collectDeps([]goModule{{
		path:    "example.com/mod",
		dir:     mod,
		pkgDirs: []string{filepath.Join(mod, "sub", "pkg")},
	}}, []string{"react"}, web)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"example.com/mod":                      "linked into amberwalld — licence file LICENSE",
		"example.com/mod — LICENSE-MMAP-GO":    "linked into amberwalld — licence file LICENSE-MMAP-GO",
		"example.com/mod — NOTICE":             "linked into amberwalld — licence file NOTICE",
		"example.com/mod — sub/pkg/LICENSE.md": "linked into amberwalld — licence file sub/pkg/LICENSE.md",
		"react (in the UI bundle)":             "licence file LICENSE",
		"react (in the UI bundle) — NOTICE":    "licence file NOTICE",
	}
	got := map[string]string{}
	for _, d := range deps {
		if strings.HasPrefix(d.name, "example.com/mod") || strings.HasPrefix(d.name, "react") {
			got[d.name] = d.note
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %v", len(got), len(want), got)
	}
	for name, note := range want {
		if got[name] != note {
			t.Errorf("entry %q has note %q, want %q", name, got[name], note)
		}
	}
	texts := map[string]string{}
	for _, d := range deps {
		texts[d.name] = d.text
	}
	for name, wantText := range map[string]string{
		"example.com/mod — NOTICE":             "Apache NOTICE attribution\n",
		"example.com/mod — sub/pkg/LICENSE.md": "Fatih Arslan's MIT notice\n",
		"react (in the UI bundle) — NOTICE":    "React NOTICE\n",
	} {
		if texts[name] != wantText {
			t.Errorf("entry %q carries text %q, want %q", name, texts[name], wantText)
		}
	}
}
